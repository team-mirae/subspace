// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/client/bypass"
	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/client/meshdns"
	"github.com/team-mirae/subspace/client/oshook"
	"github.com/team-mirae/subspace/client/pq"
	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/client/sshd"
	"github.com/team-mirae/subspace/client/wgdev"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/wireguard"
)

// links is what the parts of a session ask of each other while they run.
// The userspace WireGuard device is made first (it is the datapath, and
// the PQ manager takes the port next to its own), the relay manager after
// it and the path selector last, yet the device asks the path selector
// about every packet's source and the PQ manager about every handshake.
// So each asks through a pointer that is set once the other exists; until
// then the answer is the one for "no such thing".
type links struct {
	paths atomic.Pointer[relaynet.Paths]
	pq    atomic.Pointer[pq.Manager]
	// mesh are the mesh's ranges as the last map applied gave them: no
	// address in them is probed on a peer's punch call (callFilter).
	mesh atomic.Pointer[[]netip.Prefix]
	// testers are the peers that may test their routes to this node.
	testers atomic.Pointer[map[relaynet.Key]bool]

	// What the datapath's socket tells the path loop (paths.go): traffic,
	// that data passed since the loop last looked; began, that a handshake
	// was begun since it last asked; wake, that one of the two is news.
	traffic, began atomic.Bool
	wake           chan struct{}

	mu    sync.Mutex
	sess  *session // the session these belong to, once it is made
	early error    // a part failed for good before that
}

func newLinks() *links { return &links{wake: make(chan struct{}, 1)} }

// isRelay reports whether a datagram's source, or a peer's endpoint, is one
// that a relay's delivery can have: a peer's virtual address, or a direct
// address relayed datagrams are being given for now (relaynet.PunchHeld).
func (l *links) isRelay(a netip.AddrPort) bool {
	if relaynet.IsVirtual(a) {
		return true
	}
	_, held := l.paths.Load().PunchHeld(a)
	return held
}

// peerOfRelayed returns the one peer that datagrams from such an address
// are taken for (findings #57).
func (l *links) peerOfRelayed(a netip.AddrPort) (wireguard.PublicKey, bool) {
	p := l.paths.Load()
	if p == nil {
		return wireguard.PublicKey{}, false
	}
	if k, ok := p.PeerOf(a); ok {
		return wireguard.PublicKey(k), true
	}
	k, ok := p.PunchHeld(a)
	return wireguard.PublicKey(k), ok
}

// deviceOptions are the userspace device's options for a session: what a
// relay path is and whose, the PQ manager's part in handshakes, and who to
// tell when the device can't go on.
func (l *links) deviceOptions(d *Daemon, filter wgdev.Filter, log *slog.Logger) wgdev.Options {
	return wgdev.Options{Filter: filter, Log: log, Date: d.clock.Now,
		// The interface's MTU (datapath brings it up with this one):
		// padding never grows a packet past it (findings P4).
		MTU:           wireguard.DefaultMTU,
		IsRelay:       l.isRelay,
		PeerOfRelayed: l.peerOfRelayed,
		// A peer whose routes the user put in an order stays on its route.
		MayRoam: func(peer wireguard.PublicKey, from netip.AddrPort) bool {
			return l.paths.Load().MayRoam(relaynet.Key(peer), from)
		},
		// A peer's initiation shows it alive: the PQ exchange with it is
		// tried again now, whatever its retries had backed off to (P1).
		OnInitiation: func(peer wireguard.PublicKey) {
			if m := l.pq.Load(); m != nil {
				m.Seen(peer)
			}
		},
		// A session due for its own rekey waits for the handshake that the
		// PSK's rotation brings, instead of handshaking twice (W3).
		RotationDue: func(peer wireguard.PublicKey) time.Time {
			if m := l.pq.Load(); m != nil {
				return m.RotationDue(peer)
			}
			return time.Time{}
		},
		OnFatal: func(err error) { l.failed(d, err) },
	}
}

// failed is told that a part of the session can't go on: the device's
// socket or TUN keeps failing, or the PQ manager's socket does.
func (l *links) failed(d *Daemon, err error) {
	l.mu.Lock()
	s := l.sess
	if s == nil {
		l.early = err
	}
	l.mu.Unlock()
	if s != nil {
		d.sessionFailed(s, err)
	}
}

// bind names the session the links belong to, and passes on a failure that
// came before there was one. The daemon's lock is held (newSession).
func (l *links) bind(d *Daemon, s *session) {
	l.mu.Lock()
	l.sess = s
	early := l.early
	l.mu.Unlock()
	if early != nil {
		go d.sessionFailed(s, early)
	}
}

// sessionFailed takes down a session of which a part can't go on, and
// starts another. A device whose socket had died used to stay as it was: a
// tunnel that was up by every sign and carried nothing, until someone
// restarted the daemon (findings P11). A session that had lasted is
// replaced at once; one that failed soon after it started, after the wait
// that tunnel starts have (startLocked), which grows.
func (d *Daemon) sessionFailed(s *session, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sess != s {
		return // taken down or replaced meanwhile
	}
	lasted := time.Since(d.sessSince) >= d.startTimes.orDefault().held
	d.pauseLocked()
	d.lastErr = "the tunnel stopped working: " + err.Error()
	if !d.st.Enrolled || !d.st.Up || d.closed {
		return
	}
	if !lasted {
		d.retryStartLocked("the tunnel stopped working soon after it came up", err)
		return
	}
	d.log.Error("the tunnel stopped working; starting it again", "err", err)
	d.startLocked()
}

// newSession brings the tunnel up: the datapath, the PQ manager, the relay
// manager with the path selector, the control client, the DNS stub, and
// the session's loops. The daemon's lock is held.
func (d *Daemon) newSession() (*session, error) {
	static, err := d.st.Static()
	if err != nil {
		return nil, err
	}
	priv := d.st.WGKey()
	userspace, why := d.useUserspace()
	if userspace && runtime.GOOS == "linux" {
		d.log.Info("using the userspace datapath", "reason", why)
	}
	if !userspace || !exitHeld(d.st) {
		// Nothing here takes over what an earlier process may have left to
		// hold the node to an exit, and it drops what isn't the userspace
		// datapath's.
		d.releaseExit()
	}
	l := newLinks()
	var sock *relaynet.Sock
	dp, err := datapath.Open(datapath.Options{Port: d.cfg.Port, Private: priv, ForceUserspace: userspace, Log: d.log,
		FlowFile: d.flowFile(), ForwardFile: filepath.Join(d.cfg.StateDir, datapath.ForwardFileName),
		WrapConn: func(u *net.UDPConn) wgdev.PacketConn {
			sock = relaynet.NewSock(u, priv)
			// A socket that stopped delivering is the device's end too.
			sock.SetOnFatal(func(err error) { l.failed(d, err) })
			// The device's side of it tells the path loop what passes.
			return watchedConn{sock, l}
		},
		NewDevice: func(priv wireguard.PrivateKey, conn wgdev.PacketConn, tun wgdev.TUN, filter wgdev.Filter, log *slog.Logger) (*wgdev.Device, error) {
			return wgdev.NewWithOptions(priv, conn, tun, l.deviceOptions(d, filter, log))
		}})
	if err != nil {
		return nil, fmt.Errorf("datapath: %w", err)
	}
	s := d.bareSession(dp, static)
	s.links, s.sock = l, sock
	// From here on s.close undoes whatever was made.
	fail := func(err error) (*session, error) {
		s.close()
		return nil, err
	}
	// Under systemd (INVOCATION_ID is set for services), sshd runs as its
	// own unit, outside this service's sandbox.
	underSystemd := runtime.GOOS == "linux" && os.Getenv("INVOCATION_ID") != ""
	s.ssh = &sshd.Manager{Dir: filepath.Join(d.cfg.StateDir, "sshd"), Log: d.log, Systemd: underSystemd, HostCert: s.hostCert, Enrollment: d.sshEnrollment()}
	s.sysSSH = &sshd.SystemSync{DropIn: sshd.SystemDropIn, HostCert: s.hostCert}
	m, err := pq.New(static, netip.AddrPortFrom(netip.IPv6Unspecified(), dp.Port()+1), s.installPSK, d.log)
	if err != nil {
		return fail(fmt.Errorf("PQ exchange port: %w", err))
	}
	s.pq = m
	if err := m.SetIdentity(priv); err != nil {
		return fail(fmt.Errorf("PQ identity: %w", err))
	}
	if err := s.setupRelays(); err != nil {
		return fail(fmt.Errorf("relays: %w", err))
	}
	s.wirePQ(m)
	if err := s.newClientLocked(); err != nil {
		return fail(err)
	}
	// Mesh DNS is best effort: the tunnel works without it.
	s.dnsHook = oshook.NewDNSHook(d.cfg.StateDir)
	if err := s.dnsHook.Recover(); err != nil {
		d.log.Warn("restoring the system's DNS settings left by an earlier run", "err", err)
	}
	// The daemon's own lookups, while its sockets are kept off the tunnel
	// for an exit node.
	bypass.SetResolvers(s.ownResolvers)
	if srv, err := meshdns.Listen(s.dnsHook.Listen(), d.log); err != nil {
		// (Something holds the stub's address, on UDP or on TCP: often the
		// process this one replaces, for a moment. watchDNS tries again.)
		d.log.Warn("mesh DNS unavailable; trying again", "listen", s.dnsHook.Listen(), "err", err)
		s.dnsErr = "the mesh DNS stub can't listen (trying again): " + err.Error()
	} else {
		s.dns = srv
	}
	// The cached map at once, so a restart doesn't wait for the coordinator.
	s.applyStored(d.st.NetMap)
	// With no map to apply, a choice of exit node is in effect all the
	// same: internet traffic waits in the tunnel for the first map.
	s.holdExit()
	d.log.Info("tunnel up", "datapath", dp.Kind(), "interface", dp.Interface(), "port", dp.Port())
	go s.syncLoop(s.ctx)
	go s.maintain(s.ctx)
	go s.pathLoop(s.ctx)
	go s.sshLoop(s.ctx)
	go s.watchNetwork(s.ctx)
	l.bind(d, s)
	return s, nil
}

// setupRelays creates the relay manager, the path selector and, per
// datapath kind, the socket adapter (userspace: s.sock, made with the
// datapath) or the loopback forwarder (kernel). Relays and tickets arrive
// with each map. The daemon's lock is held.
func (s *session) setupRelays() error {
	d, l, sock := s.d, s.links, s.sock
	roots := x509.NewCertPool()
	if root, err := x509.ParseCertificate(d.st.RootCA); err == nil {
		roots.AddCert(root)
	}
	cfg := relaynet.Config{Log: d.log, Self: relaynet.Key(d.st.WGKey().Public()), Roots: roots,
		Revoked: func() api.RevokedSet {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.netmap == nil {
				return nil
			}
			return api.NewRevokedSet(s.netmap.RevokedSerials)
		},
		Cert: func() (*tls.Certificate, error) {
			d.mu.Lock()
			defer d.mu.Unlock()
			key, err := d.st.Identity()
			if err != nil {
				return nil, err
			}
			return &tls.Certificate{Certificate: d.st.CertChain, PrivateKey: key}, nil
		},
		Deliver: s.deliver,
		// The exchanges begun before the relay was there go through it now.
		Up: func() {
			if m := l.pq.Load(); m != nil {
				m.RelayUp()
			}
		},
		// Only current peers (findings #19): the relay can't make us open
		// sockets or virtual addresses for arbitrary keys.
		IsPeer: func(src [relayproto.KeyLen]byte) bool { return l.paths.Load().Has(src) }}
	if sock != nil {
		cfg.SendUDP = sock.SendUDP
	}
	rel, err := relaynet.New(cfg)
	if err != nil {
		return err
	}
	s.rel = rel
	var paths *relaynet.Paths
	if sock != nil {
		paths = relaynet.NewPaths(rel, func(k relaynet.Key) netip.AddrPort { return paths.Virtual(k, relaynet.VirtualWGPort) })
		sock.SetRelay(rel, paths)
		sock.SetDate(d.clock.Now)
		// Punch calls (relaynet.Paths.Rounds): where this node tells a
		// relayed peer to probe it, and which of a caller's addresses it
		// probes. What a probe confirms moves an endpoint at once, not at
		// the path loop's next look.
		sock.SetCallAddrs(func(mappedOnly bool) []netip.AddrPort {
			mapped, _ := rel.Mapped()
			if mappedOnly {
				// For a gate host the map gives none of this node's
				// addresses: none of an interface's here either.
				return callAddrs(nil, netip.Addr{}, mapped, s.dp.Port())
			}
			return callAddrs(localPrefixes(), defaultSource(), mapped, s.dp.Port())
		})
		sock.SetCallFilter(l.callFilter)
		sock.SetPathPolicy(l.mayTest)
		sock.SetThrough(tunnelTests{s})
		sock.SetWired(wired)
		paths.SetNotify(func() { poke(s.pathPoke) })
	} else {
		fwd := relaynet.NewForwarder(s.dp.Port(), rel, l.paths.Load)
		// With the key it reads who sent a relayed initiation, so a relay
		// can't hand one peer's to the kernel as another's.
		if err := fwd.SetIdentity(d.st.WGKey()); err != nil {
			return err
		}
		s.fwd.Store(fwd)
		paths = relaynet.NewPaths(rel, fwd.Endpoint)
	}
	s.paths = paths
	l.paths.Store(paths)
	return nil
}

// deliver takes what a relay forwarded from a peer (the relay manager lets
// through current peers' only): a WireGuard datagram for the datapath, or a
// PQ exchange message.
func (s *session) deliver(src [relayproto.KeyLen]byte, ch byte, payload []byte) {
	l := s.links
	switch ch {
	case relayproto.ChannelWG:
		if s.sock != nil {
			// (The device reads it from its socket, which tells the path
			// loop: watchedConn. A punch call stays with the socket.)
			s.sock.Deliver(src, payload)
		} else if relayproto.IsFrame(payload) {
			// A punch call: kernel WireGuard owns the port the probes it
			// asks for would have to come from.
		} else if f := s.fwd.Load(); f != nil {
			// Kernel WireGuard reads it from the forwarder's socket: this is
			// the one place where the daemon sees that datapath's traffic.
			if trafficMessage(payload) {
				l.noteTraffic()
			}
			f.Deliver(src, payload)
		}
	case relayproto.ChannelPQ:
		if p, m := l.paths.Load(), l.pq.Load(); p != nil && m != nil {
			m.Inject(payload, p.Virtual(src, relaynet.VirtualPQPort))
		}
	}
}

// callFilter keeps, of the addresses a peer's punch call lists, those this
// node may send a probe to: what it would take from a map as that peer's
// candidates (usableEndpoints), so nothing inside the mesh. Before a map
// said what the mesh's ranges are, none.
func (l *links) callFilter(in []netip.AddrPort) []netip.AddrPort {
	mesh := l.mesh.Load()
	if mesh == nil {
		return nil
	}
	return usableEndpoints(in, *mesh)
}

// callAddrs lists where a peer may reach this node, for a punch call, best
// first: the addresses of its interfaces (subnets, as localPrefixes gives
// them), those on a point-to-point link before the others and the default
// route's (def) first among each, then the mappings relays showed it, all
// with the WireGuard port. A peer probes them in this order and moves to
// the first that answers, so a cable to the machine the peer is on, or is
// behind, is taken before the LAN both are on. The mappings always have
// their place: an interface list as long as a container host's would
// otherwise leave them out.
func callAddrs(subnets []netip.Prefix, def netip.Addr, mapped []netip.AddrPort, port uint16) []netip.AddrPort {
	var p2p, rest []netip.AddrPort
	for _, s := range subnets {
		ap := netip.AddrPortFrom(s.Addr().Unmap(), port)
		to := &rest
		if relaynet.PointToPoint(s) {
			to = &p2p
		}
		if slices.Contains(*to, ap) {
			continue
		}
		if s.Addr() == def {
			*to = slices.Insert(*to, 0, ap)
		} else {
			*to = append(*to, ap)
		}
	}
	var pub []netip.AddrPort
	for _, m := range mapped {
		m = netip.AddrPortFrom(m.Addr().Unmap(), m.Port())
		if m.IsValid() && !slices.Contains(pub, m) && !slices.Contains(p2p, m) && !slices.Contains(rest, m) && len(pub) < 2 {
			pub = append(pub, m)
		}
	}
	local := slices.Concat(p2p, rest)
	if n := relayproto.MaxCallAddrs - len(pub); len(local) > n {
		local = local[:n]
	}
	return slices.Concat(local, pub)
}

// wirePQ connects the PQ manager to the rest of the session: its frames
// for relayed peers go through the relays, it knows a relay address when
// it sees one, a PSK that ended takes the sessions agreed under it along,
// and a socket that died is the session's end.
func (s *session) wirePQ(m *pq.Manager) {
	d, l, rel, paths := s.d, s.links, s.rel, s.paths
	m.SetDate(d.clock.Now)
	m.SetVia(func(to netip.AddrPort, frame []byte) bool {
		peer, ok := paths.PeerOf(to)
		if !ok {
			return false
		}
		if relaynet.IsWGPath(to) {
			if s.sock != nil {
				s.sock.SendExchange(peer, frame)
			}
			return true
		}
		if name, ok := paths.RelayFor(peer); ok {
			rel.Send(name, peer, relayproto.ChannelPQ, frame)
		}
		return true
	})
	// What stands for a path through a relay: the manager then never
	// leaves an exchange to a relay alone while the peer has addresses of
	// its own (findings #97), and limits what it sends through one (#101).
	// (Only the virtual addresses that stand for a relay: an address the
	// device holds for a punched peer is that peer's own.)
	m.SetIsRelay(relaynet.IsRelayPath)
	if s.sock != nil {
		// The direct path WireGuard has with a peer, from WireGuard's own
		// port, is a way for the exchange as well (pq.Peer.WGPath). With
		// kernel WireGuard that port isn't the daemon's to use.
		m.SetWGPath(relaynet.IsWGPath, func(peer wireguard.PublicKey) bool {
			_, ok := paths.Direct(relaynet.Key(peer))
			return ok
		})
		s.sock.SetOnExchange(func(peer relaynet.Key, frame []byte) { m.InjectWG(wireguard.PublicKey(peer), frame) })
	}
	// A PSK that ended without a successor (it expired, or the peer's
	// static key changed) has a random one in its place, which only applies
	// to the next handshake: the sessions agreed under the old one go now
	// (findings #46).
	m.SetOnFailClosed(func(peer wireguard.PublicKey) {
		if err := s.dp.DropSessions(peer); err != nil {
			d.log.Warn("ending the sessions of a peer whose PSK ended; applying the map again", "peer", peer.String(), "err", err)
			s.retryApplyNow()
		}
	})
	m.SetOnFatal(func(err error) { l.failed(d, err) })
	l.pq.Store(m)
}
