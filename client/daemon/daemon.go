// SPDX-License-Identifier: BSD-2-Clause

// Package daemon is the subspace node daemon (docs/spec.md §1a, §2, §5): it
// enrolls the node, follows the coordinator's signed network maps, drives the
// datapath and the post-quantum PSK exchange, renews certificates, and
// answers the CLI over a Unix socket.
package daemon

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/team-mirae/subspace/client/control"
	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/client/meshdns"
	"github.com/team-mirae/subspace/client/oshook"
	"github.com/team-mirae/subspace/client/pq"
	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/client/sshd"
	"github.com/team-mirae/subspace/client/state"
	"github.com/team-mirae/subspace/client/wgdev"
	"github.com/team-mirae/subspace/core"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/pqpsk"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/release"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Config configures the daemon.
type Config struct {
	StateDir       string
	Socket         string
	Port           uint16 // WireGuard port; the PQ exchange uses Port+1
	ForceUserspace bool
	// ForceKernel keeps kernel WireGuard on Linux even behind NAT (by
	// default a NAT'd Linux node uses the userspace datapath so it can
	// hole-punch; see useUserspace).
	ForceKernel bool
	Log         *slog.Logger
	// GateSocket answers only "gate" (zeropoint's route fetch), so that
	// zeropoint's user needn't be in the CLI socket's group. It is owned by
	// GateGroup (mode 0660) if that group exists, else root only. Empty
	// disables it.
	GateSocket string
	GateGroup  string
}

// DefaultSocket is the CLI socket path.
const DefaultSocket = "/var/run/subspace.sock"

// DefaultGateSocket and DefaultGateGroup are the gate socket's defaults.
const (
	DefaultGateSocket = "/var/run/subspace-gate.sock"
	DefaultGateGroup  = "zeropoint"
)

// Daemon is the running node agent.
type Daemon struct {
	cfg Config
	log *slog.Logger
	// peerUID reads a socket caller's uid (tests replace it).
	peerUID func(net.Conn) (int, error)
	// openSession brings the tunnel up (newSession; tests replace it).
	openSession func() (*session, error)

	mu     sync.Mutex
	st     *state.State
	sess   *session
	enroll *EnrollInfo
	// enrollArgs is what enroll was asked for: a later up that asks for
	// something else replaces it.
	enrollArgs enrollArgs
	// enrollCancel ends the wait for enroll's approval (cancelEnrollLocked).
	enrollCancel context.CancelFunc
	lastErr      string
	// The tunnel should be up and isn't: startTimer tries again after
	// startWait, which doubles with each failure (startLocked). sessSince is
	// when sess was started. closed: Run is over, nothing starts any more.
	startTimer *time.Timer
	startWait  time.Duration
	startTimes startTimes
	sessSince  time.Time
	closed     bool

	// callers counts the socket connections being served, per kind of
	// caller (enter, leave).
	callMu  sync.Mutex
	callers [callerKinds]int
}

// restoreDNS undoes what an earlier daemon process left of the system's DNS
// configuration (a variable so that no test touches the system's).
var restoreDNS = oshook.RestoreDNS

// A tunnel that can't be brought up is tried again after startRetryMin,
// then after twice as long each time, up to startRetryMax. A session that
// lasted startHeld has shown that starting works: the waits begin again.
const (
	startRetryMin = time.Second
	startRetryMax = 5 * time.Minute
	startHeld     = time.Minute
)

// startTimes are those three for one daemon (tests shorten them; a zero
// value is the constant).
type startTimes struct {
	first, most, held time.Duration
}

func (t startTimes) orDefault() startTimes {
	if t.first <= 0 {
		t.first = startRetryMin
	}
	if t.most <= 0 {
		t.most = startRetryMax
	}
	if t.held <= 0 {
		t.held = startHeld
	}
	return t
}

// enrollArgs are the arguments of an up that enrolls, as the request was
// made with them (the name after its default).
type enrollArgs struct {
	server, caFile, tranche, name string
}

// EnrollInfo is shown while waiting for approval.
type EnrollInfo struct {
	UserCode        string    `json:"user_code"`
	VerificationURL string    `json:"verification_url"`
	ExpiresAt       time.Time `json:"expires_at"`
	// Fingerprint identifies the coordinator (api.CoordinatorFingerprint);
	// the approval page shows the same value. Empty from old coordinators.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// New loads state and returns a daemon.
func New(cfg Config) (*Daemon, error) {
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	if cfg.Port == 0 {
		cfg.Port = datapath.DefaultPort
	}
	st, err := state.Load(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	return &Daemon{cfg: cfg, log: cfg.Log, st: st}, nil
}

// Run serves the CLI socket and, if the node is enrolled and was up,
// brings the tunnel up. It returns when ctx is done.
func (d *Daemon) Run(ctx context.Context) error {
	// First of all: a process before this one may have ended (a crash, a
	// kill, a power cut) with the system's DNS pointing at its stub. Until
	// that is undone nothing on the machine resolves, the coordinator's
	// name included, and it used to be undone only deep inside a tunnel
	// start that succeeded (finding #110).
	if err := restoreDNS(d.cfg.StateDir); err != nil {
		d.log.Warn("restoring the system's DNS settings left by an earlier run", "err", err)
	}
	l, err := listenSocket(d.cfg.Socket, cliGroup())
	if err != nil {
		return err
	}
	defer l.Close()
	go d.serve(l, false)
	if d.cfg.GateSocket != "" {
		if gl, err := listenSocket(d.cfg.GateSocket, d.cfg.GateGroup); err != nil {
			d.log.Warn("gate socket unavailable", "socket", d.cfg.GateSocket, "err", err)
		} else {
			defer gl.Close()
			go d.serve(gl, true)
		}
	}
	d.mu.Lock()
	if d.st.Enrolled && d.st.Up {
		d.startLocked()
	}
	d.mu.Unlock()
	<-ctx.Done()
	d.mu.Lock()
	d.closed = true
	d.stopLocked()
	d.mu.Unlock()
	return nil
}

// cliGroup is the group whose members may use the CLI socket.
func cliGroup() string {
	if runtime.GOOS == "darwin" {
		return "admin"
	}
	return "subspace"
}

// listenSocket listens on a Unix socket open to root and, if it exists,
// group (mode 0660); otherwise to root only. The socket's mode only decides
// who may connect: what each caller may do is decided per command from its
// peer credentials (authorize).
func listenSocket(path, group string) (net.Listener, error) {
	os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	mode := os.FileMode(0o600)
	if g, err := user.LookupGroup(group); group != "" && err == nil {
		if gid, err := strconv.Atoi(g.Gid); err == nil && os.Chown(path, 0, gid) == nil {
			mode = 0o660
		}
	}
	os.Chmod(path, mode)
	return l, nil
}

// ---- tunnel session ----

type session struct {
	d      *Daemon
	cancel context.CancelFunc
	dp     datapath.Datapath
	pq     *pq.Manager
	static *pqpsk.Static
	key    []byte // pinned coordinator Ed25519 key

	dns            *meshdns.Server
	dnsHook        oshook.DNSHook
	dnsKey         string // what the last installed map asked for (dnsWant)
	dnsAll         bool   // the stub takes all of the system's queries
	dnsCaptureSaid string // last capture-listener error logged
	dnsErr         string // last install error ("" when installed)
	dnsSaid        string // last error logged at warn level (log each distinct error once)
	dnsDropSaid    string // last set of dropped search domains logged
	dnsRedo        int    // times the installed config was found overwritten and re-applied
	// dnsFallbackSaid: the last list of fallback resolvers some of which
	// were refused, as logged. outsideSaid: the last set of addresses a map
	// named outside the mesh's ranges, as logged.
	dnsFallbackSaid, outsideSaid string
	// closedNames are the short names the last live map made resolvable:
	// what the stub answers NXDOMAIN while the node has failed closed.
	closedNames []string

	rel   *relaynet.Manager
	paths *relaynet.Paths
	sock  *relaynet.Sock                 // userspace datapath: the shared WireGuard socket
	fwd   *relaynet.Forwarder            // kernel datapath: loopback endpoints for relayed peers
	byKey map[wireguard.PublicKey]string // peer WireGuard key -> node id (current map)

	ssh     sshServer
	sshPoke chan struct{} // reconcile the managed sshd now
	resync  chan struct{} // cut the current long-poll short (e.g. the SSH port changed)

	mu     sync.Mutex
	client *control.Client
	netmap *api.NetMap
	psks   map[wireguard.PublicKey]wireguard.PresharedKey
	addr   netip.Addr
	err    string
}

// sshServer is the managed sshd as the session drives it (*sshd.Manager;
// tests put another in its place).
type sshServer interface {
	Reconcile(ctx context.Context, w sshd.Want)
	Port() uint16
	Info() sshd.Info
	Stop()
	Exited() <-chan struct{}
	Next() time.Time
}

// flowFile is where the userspace filter's connections wait for the next
// daemon process (datapath.Options.FlowFile).
func (d *Daemon) flowFile() string { return filepath.Join(d.cfg.StateDir, "flows.json") }

// startLocked brings the tunnel up. If that fails it is tried again, after
// a wait that doubles each time: it used to be tried once, and a start that
// failed for a reason that passes (the port still held by the process being
// replaced, no utun to be had for a moment, the network not there yet at
// boot) left the node down until someone ran subspace up (findings #110,
// P9).
func (d *Daemon) startLocked() {
	if d.sess != nil || d.closed {
		return
	}
	if d.startTimer != nil {
		d.startTimer.Stop()
		d.startTimer = nil
	}
	// No coordinator call can succeed with a certificate for another key
	// (each fails in the TLS handshake): say what is wrong instead. Trying
	// again changes nothing about it.
	if err := d.certForOwnKey(d.st.CertChain); err != nil {
		d.lastErr = err.Error() + "; run subspace logout, have the node deleted on the coordinator (hyperspace node delete), then run subspace up again"
		d.log.Error("cannot bring the tunnel up", "err", d.lastErr)
		return
	}
	open := d.openSession
	if open == nil {
		open = d.newSession
	}
	s, err := open()
	if err != nil {
		d.lastErr = err.Error()
		d.retryStartLocked("cannot bring the tunnel up", err)
		return
	}
	d.sess, d.sessSince, d.lastErr = s, time.Now(), ""
}

// retryStartLocked sets the tunnel's next start after one that failed (or
// after the session ended by itself), a longer wait each time.
func (d *Daemon) retryStartLocked(what string, err error) {
	times := d.startTimes.orDefault()
	d.startWait = min(max(2*d.startWait, times.first), times.most)
	d.log.Error(what+"; trying again", "err", err, "in", d.startWait)
	if d.startTimer != nil {
		d.startTimer.Stop()
	}
	d.startTimer = time.AfterFunc(d.startWait, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		// (Down, logout or the daemon's end may have come first.)
		if d.sess == nil && d.st.Enrolled && d.st.Up {
			d.startLocked()
		}
	})
}

// stopLocked takes the tunnel down, and ends the wait for another start
// of it.
func (d *Daemon) stopLocked() {
	if d.startTimer != nil {
		d.startTimer.Stop()
		d.startTimer = nil
	}
	if d.sess == nil {
		return
	}
	if time.Since(d.sessSince) >= d.startTimes.orDefault().held {
		d.startWait = 0
	}
	d.sess.close()
	d.sess = nil
}

// close ends the session and takes its interface, routes, DNS hook and
// sshd away.
func (s *session) close() {
	s.cancel()
	if s.rel != nil {
		s.rel.Close()
	}
	if s.fwd != nil {
		s.fwd.Close()
	}
	if s.pq != nil {
		s.pq.Close()
	}
	if s.ssh != nil {
		s.ssh.Stop()
	}
	if s.dnsHook != nil {
		// Also when the stub never came up: what an earlier process left
		// is this hook's to undo too.
		if err := s.dnsHook.Remove(); err != nil {
			s.d.log.Warn("removing the DNS hook", "err", err)
		}
	}
	if s.dns != nil {
		s.dns.Close()
	}
	if s.dp != nil {
		s.dp.Close()
	}
}

func (d *Daemon) newSession() (*session, error) {
	static, err := d.st.Static()
	if err != nil {
		return nil, err
	}
	self := relaynet.Key(d.st.WGKey().Public())
	var sock *relaynet.Sock
	userspace, why := d.useUserspace()
	if userspace && runtime.GOOS == "linux" {
		d.log.Info("using the userspace datapath", "reason", why)
	}
	dp, err := datapath.Open(datapath.Options{Port: d.cfg.Port, Private: d.st.WGKey(), ForceUserspace: userspace, Log: d.log,
		FlowFile: d.flowFile(),
		WrapConn: func(u *net.UDPConn) wgdev.PacketConn {
			sock = relaynet.NewSock(u, d.st.WGKey())
			return sock
		}})
	if err != nil {
		return nil, fmt.Errorf("datapath: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{d: d, cancel: cancel, dp: dp, static: static, key: d.st.CoordinatorKey, psks: map[wireguard.PublicKey]wireguard.PresharedKey{},
		sshPoke: make(chan struct{}, 1), resync: make(chan struct{}, 1)}
	// Under systemd (INVOCATION_ID is set for services), sshd runs as its
	// own unit, outside this service's sandbox.
	underSystemd := runtime.GOOS == "linux" && os.Getenv("INVOCATION_ID") != ""
	s.ssh = &sshd.Manager{Dir: filepath.Join(d.cfg.StateDir, "sshd"), Log: d.log, Systemd: underSystemd, HostCert: func(ctx context.Context, pub string) (*api.SSHHostResponse, error) {
		s.mu.Lock()
		c := s.client
		s.mu.Unlock()
		return c.SSHHostCert(ctx, pub)
	}}
	s.pq, err = pq.New(static, netip.AddrPortFrom(netip.IPv6Unspecified(), dp.Port()+1), s.installPSK, d.log)
	if err != nil {
		cancel()
		dp.Close()
		return nil, fmt.Errorf("PQ exchange port: %w", err)
	}
	if err := s.pq.SetIdentity(d.st.WGKey()); err != nil {
		cancel()
		s.pq.Close()
		dp.Close()
		return nil, fmt.Errorf("PQ identity: %w", err)
	}
	if err := s.setupRelays(sock, self); err != nil {
		cancel()
		s.pq.Close()
		dp.Close()
		return nil, fmt.Errorf("relays: %w", err)
	}
	if err := s.newClient(); err != nil {
		cancel()
		s.pq.Close()
		dp.Close()
		return nil, err
	}
	// Mesh DNS is best effort: the tunnel works without it.
	s.dnsHook = oshook.NewDNSHook(d.cfg.StateDir)
	if err := s.dnsHook.Recover(); err != nil {
		d.log.Warn("restoring the system's DNS settings left by an earlier run", "err", err)
	}
	if srv, err := meshdns.Listen(s.dnsHook.Listen(), d.log); err != nil {
		d.log.Warn("mesh DNS unavailable", "listen", s.dnsHook.Listen(), "err", err)
	} else {
		s.dns = srv
	}
	// The cached map at once, so a restart doesn't wait for the coordinator.
	s.applyStored(d.st.NetMap)
	d.log.Info("tunnel up", "datapath", dp.Kind(), "interface", dp.Interface(), "port", dp.Port())
	go s.syncLoop(ctx)
	go s.maintain(ctx)
	go s.pathLoop(ctx)
	go s.sshLoop(ctx)
	return s, nil
}

// applyStored applies the map kept from the last run, if the pinned key
// signed it. With its lease over it still gives the address, the mesh
// ranges and the mesh domain, and the names that must not be looked up
// anywhere else meanwhile.
func (s *session) applyStored(sm *api.SignedNetMap) {
	if sm == nil {
		return
	}
	m, err := sm.Verify(s.key)
	if err != nil {
		return
	}
	if !time.Now().Before(m.LeaseExpires) {
		s.mu.Lock()
		s.closedNames = meshdns.ShortNames(m)
		s.mu.Unlock()
		m = closedMap(m, m.LeaseExpires)
	}
	s.apply(m)
}

func (s *session) newClient() error {
	key, err := s.d.st.Identity()
	if err != nil {
		return err
	}
	// Enrolled: the coordinator is authenticated by the pinned mesh root
	// only, never the public web PKI (finding #11; CAFile is first contact
	// only).
	c, err := control.NewPinned(s.d.st.Server, s.d.st.RootCA, &tls.Certificate{Certificate: s.d.st.CertChain, PrivateKey: key})
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.client = c
	s.mu.Unlock()
	return nil
}

func (s *session) installPSK(peer wireguard.PublicKey, psk wireguard.PresharedKey, rekey bool) {
	s.mu.Lock()
	s.psks[peer] = psk
	s.mu.Unlock()
	if err := s.dp.SetPSK(peer, psk, rekey); err != nil {
		s.d.log.Warn("set PSK", "peer", peer.String(), "err", err)
	}
}

// placeholderPSK gives a peer a random PSK until the PQ exchange completes:
// WireGuard handshakes fail until then (never a zero PSK; spec §2).
func (s *session) pskFor(peer wireguard.PublicKey) wireguard.PresharedKey {
	if psk, ok := s.psks[peer]; ok {
		return psk
	}
	var r wireguard.PresharedKey
	rand.Read(r[:])
	s.psks[peer] = r
	return r
}

func (s *session) syncLoop(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		s.mu.Lock()
		known := uint64(0)
		if s.netmap != nil {
			known = s.netmap.Version
		}
		c := s.client
		s.mu.Unlock()
		req := api.SyncRequest{KnownVersion: known, Endpoints: localEndpoints(s.dp.Port()), WGPort: s.dp.Port(), PQPort: s.dp.Port() + 1,
			SSHPort: s.ssh.Port(), Observed: s.observed(), ClientVersion: core.Version, SSHHostLegacy: sshd.SystemDropInLegacy(), Datapath: s.dp.Kind(), OS: runtime.GOOS, Arch: runtime.GOARCH}
		if s.sock != nil {
			req.Mapped, req.NAT = s.rel.Mapped()
		}
		rctx, rcancel := context.WithCancel(ctx)
		go func() {
			select {
			case <-s.resync:
				rcancel()
			case <-rctx.Done():
			}
		}()
		sm, err := c.Sync(rctx, req)
		cut := rctx.Err() != nil && ctx.Err() == nil
		rcancel()
		switch {
		case err != nil && cut: // resync requested: report the new state now
			continue
		case err == nil:
			m, verr := sm.Verify(s.key)
			var rejected string
			if verr != nil || m.Self.NodeID != s.d.st.NodeID {
				rejected = "received a network map not signed by the pinned coordinator key; ignoring it"
			} else {
				s.mu.Lock()
				held := s.netmap
				s.mu.Unlock()
				if !newerMap(held, m, time.Now()) {
					rejected = fmt.Sprintf("received a network map issued %s, older than the current one (%s); ignoring it (is the coordinator's clock wrong?)",
						m.Issued.UTC().Format(time.RFC3339), held.Issued.UTC().Format(time.RFC3339))
				}
			}
			if rejected != "" {
				// The coordinator answers at once while our version differs
				// from its own, so retrying at once would spin: back off.
				s.setErr(rejected)
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				backoff = min(backoff*2, time.Minute)
				continue
			}
			backoff = time.Second
			s.apply(m)
			s.d.mu.Lock()
			s.d.st.NetMap = sm
			s.d.st.Save()
			s.d.mu.Unlock()
			continue
		case errors.Is(err, control.ErrNoChange):
			backoff = time.Second
			continue
		}
		var he *control.HTTPError
		if errors.As(err, &he) {
			switch he.Status {
			case 409: // identity changed (demotion/transfer): renew into it
				rerr := s.renew(ctx)
				if rerr == nil {
					continue
				}
				// Back off: the renewal is rate limited (429) or failing, and
				// the next sync would get the same 409 at once.
				s.setErr("renew after identity change: " + rerr.Error())
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				backoff = min(backoff*2, time.Minute)
				continue
			case 401:
				s.setErr("the coordinator rejected this node (revoked or deleted); run subspace up again to re-enroll")
				s.mu.Lock()
				held := s.netmap
				s.mu.Unlock()
				s.apply(closedMap(held, time.Now()))
				return
			}
		}
		s.setErr("sync: " + err.Error())
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

// dnsWant identifies the DNS installation a map asks for, so an unchanged
// map doesn't reinstall.
func (s *session) dnsWant(m *api.NetMap) string {
	domain, search := s.dnsDomains(m)
	return fmt.Sprint(domain, search, fallbackResolvers(m))
}

// fallbackResolvers are the network-wide resolvers of a map that the stub
// will send this machine's other queries to. Not a loopback address (the
// stub itself, or whatever else listens on this machine), not an
// unspecified or multicast one, and not an address in the mesh: failed
// closed, the tunnel drops what is sent there, and every lookup on the
// machine would wait for it first (finding #111).
func fallbackResolvers(m *api.NetMap) []netip.AddrPort {
	mesh := meshRanges(m.MeshRanges)
	var out []netip.AddrPort
	for _, u := range m.DNSUpstreams {
		a := u.Addr().Unmap()
		if !u.IsValid() || u.Port() == 0 || a.Zone() != "" || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() ||
			slices.ContainsFunc(mesh, func(p netip.Prefix) bool { return p.Contains(a) }) {
			continue
		}
		if u = netip.AddrPortFrom(a, u.Port()); !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}

// installDNS installs the DNS hook for a map. With network-wide fallback
// resolvers in the map the stub takes all of the system's queries: it
// tries those resolvers in order, then the system's own. If the stub can't
// listen where that needs (macOS: 127.0.0.1:53), the system's DNS is left
// alone and only the mesh domain comes to the stub. Caller holds s.mu.
func (s *session) installDNS(m *api.NetMap) error {
	domain, search := s.dnsDomains(m)
	fallback := fallbackResolvers(m)
	if len(fallback) != len(m.DNSUpstreams) {
		if said := fmt.Sprint(m.DNSUpstreams); said != s.dnsFallbackSaid {
			s.d.log.Warn("ignoring fallback resolvers from the coordinator that can't be one (loopback, unspecified, or inside the mesh)", "given", m.DNSUpstreams, "used", fallback)
			s.dnsFallbackSaid = said
		}
	}
	all := len(fallback) > 0
	if a := s.dnsHook.CaptureListen(); all && a.IsValid() && !s.dns.Listening(a) {
		if err := s.dns.AddListener(a); err != nil {
			if msg := err.Error(); msg != s.dnsCaptureSaid {
				s.d.log.Warn("mesh DNS can't take the system's DNS; leaving it as it is", "listen", a, "err", err)
				s.dnsCaptureSaid = msg
			}
			all = false
		}
	}
	if all {
		s.dns.SetFallback(fallback)
	} else {
		s.dns.SetFallback(nil)
	}
	s.dnsAll = all
	s.dns.SetUpstreamSource(s.dnsHook.Upstreams)
	return s.dnsHook.Install(s.dp.Interface(), domain, search, all)
}

// dnsDomains returns the map's mesh and search domains, cleaned for the
// DNS hook; search domains it had to drop are logged once per map.
func (s *session) dnsDomains(m *api.NetMap) (string, []string) {
	domain, search, dropped := oshook.CleanDomains(m.MeshDomain, m.SearchDomains)
	if len(dropped) > 0 {
		said := "dropped " + strings.Join(dropped, " ")
		if said != s.dnsDropSaid {
			s.d.log.Warn("ignoring invalid search domains from the coordinator", "domains", dropped)
			s.dnsDropSaid = said
		}
	}
	return domain, search
}

// mapClockSlack is how far a map's issue time may be from this node's
// clock and still count as fresh.
const mapClockSlack = 5 * time.Minute

// newerMap decides whether a verified map m may replace the held one.
// Never go back: a correctly signed but older map (a replay within its
// lease) could undo a quarantine or revocation. One exception: a held map
// issued in the future by this node's clock came from a coordinator whose
// clock ran ahead; once it is corrected, a map that is fresh by this
// node's clock replaces it (a replay can't be fresher than its original),
// rather than every map being refused until the future time arrives.
func newerMap(held, m *api.NetMap, now time.Time) bool {
	if held == nil || !m.Issued.Before(held.Issued) {
		return true
	}
	return held.Issued.After(now.Add(mapClockSlack)) && m.Issued.After(now.Add(-mapClockSlack)) && !m.Issued.After(now.Add(mapClockSlack))
}

func (s *session) setErr(msg string) {
	s.d.log.Warn(msg)
	s.mu.Lock()
	s.err = msg
	s.mu.Unlock()
}

// apply configures the datapath from a verified map.
func (s *session) apply(m *api.NetMap) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.netmap, s.err = m, ""
	poke(s.sshPoke)
	// Everything a map says about addresses is held to the mesh's ranges,
	// and those to being private: each address becomes a route into the
	// tunnel, and one outside them would take traffic that was never the
	// mesh's (finding #111).
	ranges := meshRanges(m.MeshRanges)
	inMesh := func(a netip.Addr) bool {
		return a.IsValid() && slices.ContainsFunc(ranges, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	var outside []string // what the map names that is not in the mesh
	switch {
	case !m.Self.MeshIP4.IsValid() || m.Self.MeshIP4 == s.addr:
	case !inMesh(m.Self.MeshIP4):
		outside = append(outside, "this node's address "+m.Self.MeshIP4.String())
	default:
		if err := s.dp.SetAddress(m.Self.MeshIP4); err != nil {
			s.d.log.Error("set mesh address", "err", err)
		} else {
			s.addr = m.Self.MeshIP4
		}
	}
	// The mesh's ranges go to the tunnel whatever follows (finding #28).
	if len(ranges) > 0 {
		if err := s.dp.SetMeshRanges(ranges); err != nil {
			s.d.log.Warn("routing the mesh ranges to the tunnel", "err", err)
		}
	}
	var peers []datapath.Peer
	var pqPeers []pq.Peer
	keep := map[wireguard.PublicKey]bool{}
	cands := map[relaynet.Key][]netip.AddrPort{}
	byKey := map[wireguard.PublicKey]string{}
	// Behind NAT (no public address on this host), keep mappings open so
	// peers can keep reaching us (spec §8 NAT traversal).
	var keepalive time.Duration
	if behindNAT(localEndpoints(s.dp.Port())) {
		keepalive = 25 * time.Second
	}
	if time.Now().Before(m.LeaseExpires) && !m.Quarantined {
		for _, p := range m.Peers {
			var pk wireguard.PublicKey
			copy(pk[:], p.WGPublicKey)
			var allowed []netip.Prefix
			for _, a := range []netip.Addr{p.MeshIP4, p.MeshIP6} {
				switch {
				case !a.IsValid():
				case !inMesh(a):
					outside = append(outside, "peer "+p.NodeID+"'s address "+a.String())
				default:
					allowed = append(allowed, netip.PrefixFrom(a, a.BitLen()))
				}
			}
			if len(allowed) == 0 {
				continue // a peer with no address in the mesh is no peer
			}
			keep[pk] = true
			byKey[pk] = p.NodeID
			eps := usableEndpoints(p.Endpoints, ranges)
			best := pickEndpoint(eps, m.Self.PublicAddr, localPrefixes())
			cands[relaynet.Key(pk)] = append([]netip.AddrPort{best}, eps...)
			peers = append(peers, datapath.Peer{PublicKey: pk, PSK: s.pskFor(pk), AllowedIPs: allowed, Keepalive: keepalive})
			// The relay path for PQ messages first: it works whenever a relay
			// does; direct addresses follow.
			pqEps := []netip.AddrPort{s.paths.Virtual(relaynet.Key(pk), relaynet.VirtualPQPort)}
			for _, e := range eps {
				if p.PQPort != 0 {
					pqEps = append(pqEps, netip.AddrPortFrom(e.Addr(), p.PQPort))
				}
			}
			pqPeers = append(pqPeers, pq.Peer{WG: pk, SPK: p.MLKEMStatic, Endpoints: pqEps, AuthInit: pqAuthInit(p.ClientVersion)})
		}
	}
	for k := range s.psks {
		if !keep[k] {
			delete(s.psks, k)
		}
	}
	s.byKey = byKey
	s.paths.SetPeers(cands)
	for i := range peers {
		peers[i].Endpoint = s.paths.Initial(relaynet.Key(peers[i].PublicKey))
	}
	if time.Now().Before(m.LeaseExpires) && !m.Quarantined {
		s.rel.Update(m.Relays, m.Tickets)
	} else {
		s.rel.Update(nil, nil)
	}
	if s.fwd != nil {
		fk := map[relaynet.Key]bool{}
		for k := range keep {
			fk[relaynet.Key(k)] = true
		}
		s.fwd.Retain(fk)
	}
	if err := s.dp.SetPeers(peers); err != nil {
		s.d.log.Error("configure peers", "err", err)
	}
	if err := s.dp.SetInbound(m.Inbound); err != nil {
		s.d.log.Error("configure filter", "err", err)
	}
	s.pq.SetPeers(pqPeers)
	if len(outside) > 0 {
		// Said once per set, and shown in status: a coordinator that sends
		// such a map is broken, or not the coordinator.
		if said := strings.Join(outside, ", "); said != s.outsideSaid {
			s.d.log.Error("the network map names addresses outside the mesh's private ranges; they are ignored", "ranges", ranges, "addresses", said)
			s.outsideSaid = said
		}
		s.err = "the network map names addresses outside the mesh's private ranges, which are ignored: " + strings.Join(outside, ", ")
	}
	// The names the mesh's search domains made resolvable are remembered
	// from the last map that was live. Failed closed (the lease over, the
	// node quarantined or rejected) they are answered NXDOMAIN by the stub
	// instead of going, as bare names, to the system's own resolvers, where
	// whoever answers for the local network could name an address of their
	// own for them (finding #111).
	closed := !time.Now().Before(m.LeaseExpires) || m.Quarantined
	if !closed {
		s.closedNames = meshdns.ShortNames(m)
	}
	if s.dns != nil && m.MeshDomain != "" {
		// Failed closed, the stub keeps the mesh domain but has no names
		// in it: a stale answer would point at an address with no peer.
		dm := m
		if closed && len(m.DNS) > 0 {
			c := *m
			c.DNS = nil
			dm = &c
		}
		if closed {
			s.dns.SetClosedNames(s.closedNames)
		} else {
			s.dns.SetClosedNames(nil)
		}
		s.dns.Update(dm)
		if key := s.dnsWant(m); key != s.dnsKey {
			if err := s.installDNS(m); err != nil {
				if err.Error() != s.dnsSaid {
					s.d.log.Warn("installing the DNS hook", "method", s.dnsHook.Name(), "err", err)
					s.dnsSaid = err.Error()
				} else {
					s.d.log.Debug("installing the DNS hook", "method", s.dnsHook.Name(), "err", err)
				}
				s.dnsErr = err.Error()
			} else {
				s.dnsKey, s.dnsErr, s.dnsSaid = key, "", ""
			}
		}
	}
}

// closedMap is what a node applies when it fails closed (the lease held ran
// out at until, or the coordinator rejected the node): no peers, no inbound
// rules and no names, but the same address, mesh ranges and DNS setup.
// Mesh addresses stay routed to the tunnel, which drops them, and mesh
// names stop resolving; nothing falls through to the system's routes and
// resolvers (finding #28). held may be nil.
func closedMap(held *api.NetMap, until time.Time) *api.NetMap {
	if held == nil {
		return &api.NetMap{LeaseExpires: until}
	}
	return &api.NetMap{Self: held.Self, LeaseExpires: until, MeshDomain: held.MeshDomain, SearchDomains: held.SearchDomains,
		DNSUpstreams: held.DNSUpstreams, MeshRanges: held.MeshRanges}
}

// privateBlocks are the address blocks a mesh can lie in: RFC 1918 and the
// unique local addresses (what netip.Addr.IsPrivate goes by).
var privateBlocks = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7")}

// meshRanges keeps the ranges of a map that can be a mesh's: canonical, no
// wider than a /8, and private from their first address to their last. A
// wrong one must not take the node's other traffic into the tunnel. Only
// the first address used to be looked at, so 192.168.0.0/13, which runs
// from 192.168.0.0 to 192.175.255.255, passed (finding #111).
func meshRanges(in []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range in {
		whole := slices.ContainsFunc(privateBlocks, func(b netip.Prefix) bool { return b.Bits() <= p.Bits() && b.Contains(p.Addr()) })
		if p.IsValid() && p == p.Masked() && whole && p.Bits() >= 8 && len(out) < 8 {
			out = append(out, p)
		}
	}
	return out
}

// usableEndpoints keeps the candidates of a peer this node can send
// WireGuard packets to (finding #30: one with a zone made the kernel refuse
// the whole peer update). Addresses inside the mesh are no underlay
// either: they would loop into the tunnel.
func usableEndpoints(in []netip.AddrPort, mesh []netip.Prefix) []netip.AddrPort {
	var out []netip.AddrPort
	for _, e := range in {
		ip := e.Addr()
		if !e.IsValid() || ip.Zone() != "" || e.Port() == 0 {
			continue
		}
		ip = ip.Unmap()
		if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
			slices.ContainsFunc(mesh, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			continue
		}
		if e = netip.AddrPortFrom(ip, e.Port()); !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

// pqAuthInit says whether the PQ exchange with a peer on client version v
// uses authenticated Inits. Unauthenticated ones are only for peers the map
// positively shows on a release older than v0.3.0. A version that is
// unknown (not reported since the coordinator started) or not a release (a
// dev or git-describe build) gets the current form; with a peer that really
// is old, that only delays the exchange until the map carries its version.
// (Clients older than v0.2.0 speak only the v1 exchange, removed in v0.5.5:
// no PSK, so no traffic, with them.)
func pqAuthInit(v string) bool {
	if _, err := release.ParseVersion(v); err != nil {
		return true
	}
	return release.Compare(v, "v0.3.0") >= 0
}

// pickEndpoint prefers a public address (the coordinator's observed one),
// then any other.
func pickEndpoint(eps []netip.AddrPort, selfPublic netip.Addr, local []netip.Prefix) netip.AddrPort {
	// Same NAT as us (the peer's candidates include our own public
	// address): its public address needs the router to hairpin, which most
	// don't. Use its LAN address, preferring one on a subnet we're on.
	if selfPublic.IsValid() && slices.ContainsFunc(eps, func(e netip.AddrPort) bool { return e.Addr() == selfPublic }) {
		var lan netip.AddrPort
		for _, e := range eps {
			if !e.Addr().IsPrivate() {
				continue
			}
			if slices.ContainsFunc(local, func(p netip.Prefix) bool { return p.Contains(e.Addr()) }) {
				return e
			}
			if !lan.IsValid() {
				lan = e
			}
		}
		if lan.IsValid() {
			return lan
		}
	}
	for _, e := range eps {
		if !e.Addr().IsPrivate() && !e.Addr().IsLoopback() {
			return e
		}
	}
	if len(eps) > 0 {
		return eps[0]
	}
	return netip.AddrPort{}
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// behindNAT reports whether none of this host's addresses is public.
func behindNAT(eps []netip.AddrPort) bool {
	for _, e := range eps {
		if !e.Addr().IsPrivate() && e.Addr().IsGlobalUnicast() {
			return false
		}
	}
	return true
}

// localEndpoints lists this host's addresses as candidate endpoints.
func localEndpoints(port uint16) []netip.AddrPort {
	var out []netip.AddrPort
	// Best first: the address the OS uses for the default route (e.g.
	// Ethernet, not a power-saving Wi-Fi on the same subnet), then the rest
	// in interface order. Peers try candidates in this order.
	def := defaultSource()
	for _, p := range localPrefixes() {
		if p.Addr() == def {
			out = append([]netip.AddrPort{netip.AddrPortFrom(p.Addr(), port)}, out...)
		} else {
			out = append(out, netip.AddrPortFrom(p.Addr(), port))
		}
	}
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

// localPrefixes lists this host's LAN-usable addresses with their subnets.
func localPrefixes() []netip.Prefix {
	var out []netip.Prefix
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			pfx, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			ip := pfx.Addr()
			if ip.IsLinkLocalUnicast() || ip.IsLoopback() || cgnat.Contains(ip) || (ip.Is4() && pfx.Bits() == 32) {
				continue // skip link-local, Tailscale, and point-to-point tunnel addresses
			}
			out = append(out, netip.PrefixFrom(ip, pfx.Bits()))
		}
	}
	return out
}

func poke(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// sshLoop keeps the managed sshd in the wanted state: on (the node
// setting), with a valid, non-quarantined map and a mesh address.
func (s *session) sshLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		s.d.mu.Lock()
		on := !s.d.st.SSHServerOff
		s.d.mu.Unlock()
		s.mu.Lock()
		m, addr := s.netmap, s.addr
		s.mu.Unlock()
		w := sshd.Want{Addr: addr}
		if m != nil {
			w.On = on && !m.Quarantined && time.Now().Before(m.LeaseExpires)
			w.Tranche, w.FQDN = m.Self.Tranche, m.Self.FQDN
		}
		before := s.ssh.Port()
		s.ssh.Reconcile(ctx, w)
		if s.ssh.Port() != before {
			poke(s.resync)
		}
		select {
		case <-ctx.Done():
			s.ssh.Stop()
			return
		case <-t.C:
		case <-s.sshPoke:
		}
	}
}

// SetSSHServer turns the managed sshd on or off and persists the choice.
func (d *Daemon) SetSSHServer(on bool) (Status, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.st.SSHServerOff = !on
	if err := d.st.Save(); err != nil {
		return d.statusLocked(), err
	}
	if d.sess != nil {
		poke(d.sess.sshPoke)
	}
	return d.statusLocked(), nil
}

// maintain renews the node certificate and enforces the map lease.
func (s *session) maintain(ctx context.Context) {
	go s.watchDNS(ctx)
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		s.mu.Lock()
		m := s.netmap
		s.mu.Unlock()
		if m != nil && time.Now().After(m.LeaseExpires) && (len(m.Peers) > 0 || len(m.DNS) > 0) {
			s.d.log.Warn("network map lease expired; removing all peers until the coordinator answers")
			s.apply(closedMap(m, m.LeaseExpires))
		}
		// Renew when due, or at once when the node was renamed: the
		// coordinator then retires the certificates naming the old name.
		if leaf, err := s.d.st.Leaf(); err == nil && (time.Until(leaf.NotAfter) < 3*24*time.Hour ||
			m != nil && m.Self.FQDN != "" && !slices.Contains(leaf.DNSNames, m.Self.FQDN)) {
			if err := s.renew(ctx); err != nil {
				s.setErr("certificate renewal: " + err.Error())
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *session) renew(ctx context.Context) error {
	s.mu.Lock()
	c := s.client
	s.mu.Unlock()
	cr, err := c.Renew(ctx)
	if err != nil {
		return err
	}
	if len(cr.CertChain) == 0 {
		return errors.New("renewal returned no certificate")
	}
	leaf, err := x509.ParseCertificate(cr.CertChain[0])
	if err != nil {
		return err
	}
	// The renewed certificate must be for this node's key: a wrong one
	// would lock the node out of the coordinator at the next restart.
	if old, err := s.d.st.Leaf(); err == nil && !samePublicKey(old.PublicKey, leaf.PublicKey) {
		return errors.New("renewal returned a certificate for another key")
	}
	s.d.mu.Lock()
	s.d.st.CertChain = cr.CertChain
	if len(leaf.DNSNames) > 0 {
		s.d.st.FQDN = leaf.DNSNames[0]
	}
	err = s.d.st.Save()
	s.d.mu.Unlock()
	if err != nil {
		return err
	}
	s.d.log.Info("node certificate renewed", "not_after", cr.NotAfter)
	if err := s.newClient(); err != nil {
		return err
	}
	// Relays drop registrations made with a certificate the coordinator
	// retires (a rename or identity change): register with the new one now.
	s.mu.Lock()
	rel := s.rel
	s.mu.Unlock()
	if rel != nil {
		rel.Reregister()
	}
	return nil
}

// ---- enrollment ----

// Up enrolls the node if needed and brings the tunnel up.
// fingerprint, if set, is the coordinator fingerprint the operator expects
// (api.CheckShownFingerprint).
//
// While an enrollment waits for approval, an up without arguments returns
// it. One with arguments is compared with it: the same ones return it too,
// after checking the fingerprint given now against the one it was shown;
// other ones end it and start a new request. It used to be returned
// whatever the arguments were, so an up repeated with --fingerprint, or for
// another coordinator, succeeded and showed the first attempt's code and
// fingerprint, compared with nothing (finding #109).
func (d *Daemon) Up(server, caFile, tranche, name, fingerprint string) (Status, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.st.Enrolled {
		if server != "" && server != d.st.Server {
			return d.statusLocked(), fmt.Errorf("already enrolled with %s; run subspace logout first", d.st.Server)
		}
		// A fingerprint names the coordinator to enroll with: on an enrolled
		// node it can only be the one that was pinned.
		if pinned := api.CoordinatorFingerprint(d.st.RootCA, d.st.CoordinatorKey); fingerprint != "" &&
			api.NormalizeFingerprint(fingerprint) != api.NormalizeFingerprint(pinned) {
			return d.statusLocked(), fmt.Errorf("already enrolled with the coordinator whose fingerprint is %s, not %s; run subspace logout first", pinned, fingerprint)
		}
		d.st.Up = true
		d.st.Save()
		d.startWait = 0 // asked for by hand: now, and the waits begin again
		d.startLocked()
		return d.statusLocked(), nil
	}
	pending := d.enroll != nil && time.Now().Before(d.enroll.ExpiresAt)
	bare := server == "" && caFile == "" && tranche == "" && name == ""
	if !(pending && bare) && (server == "" || tranche == "") {
		// (Before a request that waits is touched: an up that can't enroll
		// replaces nothing.)
		return d.statusLocked(), errors.New("not enrolled: give --server and --tranche")
	}
	if name == "" {
		name = defaultName()
	}
	args := enrollArgs{server, caFile, tranche, name}
	if pending && (bare || args == d.enrollArgs) {
		// The request that waits is the one asked for. It was shown a
		// fingerprint when it was made: one given now must be that one, or
		// the code on the screen is for a coordinator the operator doesn't
		// mean, and must not be approved.
		if err := api.CheckShownFingerprint(d.enroll.Fingerprint, fingerprint); err != nil {
			d.cancelEnrollLocked()
			d.lastErr = "enrollment: " + err.Error()
			return d.statusLocked(), err
		}
		return d.statusLocked(), nil
	}
	// Another server, CA, tranche or name than the request that waits (or
	// that one has expired): its wait is over, whatever becomes of this one.
	d.cancelEnrollLocked()
	d.st.Server, d.st.CAFile, d.st.Tranche, d.st.Name = server, caFile, tranche, name
	c, err := control.New(server, caFile, nil)
	if err != nil {
		return d.statusLocked(), err
	}
	idKey, err := d.st.Identity()
	if err != nil {
		return d.statusLocked(), err
	}
	static, err := d.st.Static()
	if err != nil {
		return d.statusLocked(), err
	}
	kind := "kernel"
	if u, _ := d.useUserspace(); u || runtime.GOOS != "linux" {
		kind = "userspace"
	}
	wgPub := d.st.WGKey().Public()
	req := api.EnrollStart{Name: name, Tranche: tranche, OS: runtime.GOOS, Arch: runtime.GOARCH, ClientVersion: core.Version,
		Datapath: kind, WGPublicKey: wgPub[:], MLKEMStatic: static.Public()}
	if err := control.SignEnroll(&req, idKey); err != nil {
		return d.statusLocked(), err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	resp, err := c.StartEnroll(ctx, req)
	cancel()
	if err != nil {
		return d.statusLocked(), err
	}
	if err := api.CheckShownFingerprint(resp.Fingerprint, fingerprint); err != nil {
		return d.statusLocked(), err
	}
	info := &EnrollInfo{UserCode: resp.UserCode, VerificationURL: resp.VerificationURL, ExpiresAt: resp.ExpiresAt,
		Fingerprint: resp.Fingerprint}
	wctx, wcancel := context.WithDeadline(context.Background(), resp.ExpiresAt)
	d.enroll, d.enrollArgs, d.enrollCancel = info, args, wcancel
	d.lastErr = ""
	go d.waitApproval(wctx, c, resp, info)
	return d.statusLocked(), nil
}

// cancelEnrollLocked forgets the enrollment waiting for approval, if any,
// and ends its wait. The request carries the keys the state held when it
// was made: once those are gone (logout), its approval must not be used.
func (d *Daemon) cancelEnrollLocked() {
	if d.enrollCancel != nil {
		d.enrollCancel()
	}
	d.enroll, d.enrollArgs, d.enrollCancel = nil, enrollArgs{}, nil
}

// certForOwnKey checks that chain's leaf certifies this node's identity
// key. A certificate for any other key makes every mTLS call fail in the
// handshake ("tls: error decrypting message").
func (d *Daemon) certForOwnKey(chain [][]byte) error {
	if len(chain) == 0 {
		return errors.New("no node certificate")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return fmt.Errorf("bad node certificate: %w", err)
	}
	id, err := d.st.Identity()
	if err != nil {
		return err
	}
	if !samePublicKey(leaf.PublicKey, &id.PublicKey) {
		return errors.New("the node certificate is not for this node's key")
	}
	return nil
}

func defaultName() string {
	h, _ := os.Hostname()
	out := []byte{}
	for _, r := range []byte(h) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			out = append(out, r)
		case r >= 'A' && r <= 'Z':
			out = append(out, r+32)
		case r == '.':
			goto done
		default:
			if len(out) > 0 && out[len(out)-1] != '-' {
				out = append(out, '-')
			}
		}
	}
done:
	for len(out) > 0 && out[len(out)-1] == '-' {
		out = out[:len(out)-1]
	}
	if len(out) == 0 {
		return "node"
	}
	if len(out) > 63 {
		out = out[:63]
	}
	return string(out)
}

// waitApproval waits for the approval of the enrollment info (started by
// Up, which made ctx) and stores its result.
func (d *Daemon) waitApproval(ctx context.Context, c *control.Client, resp *api.EnrollStartResponse, info *EnrollInfo) {
	res, err := c.PollEnroll(ctx, resp.DeviceCode, time.Duration(max(resp.Interval, 1))*time.Second)
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.enroll != info {
		// Cancelled by a logout, or replaced by a later request: this one
		// was made with keys the state no longer holds. Storing its
		// certificate next to the new keys locked a node out (2026-11-26).
		if err == nil {
			d.log.Warn("an enrollment was approved after this node dropped it; delete that node on the coordinator (hyperspace node delete)", "node", res.FQDN)
		}
		return
	}
	d.cancelEnrollLocked()
	if err != nil {
		d.lastErr = "enrollment: " + err.Error()
		return
	}
	// The root and key pinned now must be the ones whose fingerprint was
	// shown next to the approval code.
	if err := api.CheckEnrollFingerprint(resp.Fingerprint, res); err != nil {
		d.lastErr = "enrollment: " + err.Error()
		return
	}
	// The certificate must be for the key this node holds now; nothing is
	// saved otherwise.
	if err := d.certForOwnKey(res.CertChain); err != nil {
		d.lastErr = "enrollment: " + err.Error() + "; have the node deleted on the coordinator (hyperspace node delete) and run subspace up again"
		d.log.Error(d.lastErr, "node", res.FQDN)
		return
	}
	d.st.NodeID, d.st.FQDN, d.st.CertChain = res.NodeID, res.FQDN, res.CertChain
	d.st.RootCA, d.st.CoordinatorKey = res.RootCA, res.CoordinatorKey
	d.st.Enrolled, d.st.Up = true, true
	if err := d.st.Save(); err != nil {
		d.lastErr = "save state: " + err.Error()
		return
	}
	d.log.Info("enrolled", "node", res.FQDN)
	d.startLocked()
}

// Down takes the tunnel down (the node stays enrolled).
func (d *Daemon) Down() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sess == nil {
		// Nothing to stop, so nothing that would put the system's DNS
		// back: a tunnel that didn't come up, or a process before this one,
		// may have left it pointing at a stub that isn't there (finding
		// #110). down is what an operator runs to get out of that.
		if err := restoreDNS(d.cfg.StateDir); err != nil {
			d.log.Warn("restoring the system's DNS settings", "err", err)
		}
	}
	d.stopLocked()
	os.Remove(d.flowFile()) // taken down on purpose: nothing carries over
	d.st.Up = false
	d.st.Save()
	return d.statusLocked()
}

// Logout takes the tunnel down and forgets the enrollment and keys.
func (d *Daemon) Logout() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopLocked()
	os.Remove(d.flowFile())
	// A request still waiting for approval carries the keys discarded here.
	d.cancelEnrollLocked()
	d.st.Reset()
	d.st.Save()
	return d.statusLocked()
}

// ---- status ----

// Status is the daemon's state for the CLI.
type Status struct {
	Version  string `json:"version"`
	Enrolled bool   `json:"enrolled"`
	Up       bool   `json:"up"`
	Running  bool   `json:"running"`
	Server   string `json:"server,omitempty"`
	// Fingerprint of the coordinator this node pinned at enrollment
	// (api.CoordinatorFingerprint): what `subspace up --fingerprint` on
	// another machine should be given.
	Fingerprint string    `json:"coordinator_fingerprint,omitempty"`
	Node        string    `json:"node,omitempty"`
	FQDN        string    `json:"fqdn,omitempty"`
	Tranche     string    `json:"tranche,omitempty"`
	Owner       string    `json:"owner,omitempty"`
	MeshIP      string    `json:"mesh_ip,omitempty"`
	MeshIP6     string    `json:"mesh_ip6,omitempty"`
	Datapath    string    `json:"datapath,omitempty"`
	Interface   string    `json:"interface,omitempty"`
	Port        uint16    `json:"port,omitempty"`
	MapVersion  uint64    `json:"map_version,omitempty"`
	MapLease    time.Time `json:"map_lease,omitzero"`
	Quarantined bool      `json:"quarantined,omitempty"`
	CertExpires time.Time `json:"cert_expires,omitzero"`
	KeyExpires  time.Time `json:"key_expires,omitzero"`
	DNS         string    `json:"dns,omitempty"`
	DNSMethod   string    `json:"dns_method,omitempty"`
	// DNSAll: the stub takes all of the system's queries, sending non-mesh
	// ones to DNSFallback in order, then to DNSOwn (the system's own).
	DNSAll      bool     `json:"dns_all,omitempty"`
	DNSFallback []string `json:"dns_fallback,omitempty"`
	DNSOwn      []string `json:"dns_own,omitempty"`
	DNSError    string   `json:"dns_error,omitempty"`       // the hook isn't installed: why
	DNSRedone   int      `json:"dns_overwritten,omitempty"` // times another program overwrote it
	// RouteErrors: mesh addresses and ranges that are not routed to the
	// tunnel, each with why. Traffic for them follows the system's other
	// routes until that is fixed.
	RouteErrors []string  `json:"route_errors,omitempty"`
	SSHServer   sshd.Info `json:"ssh_server"`
	// Relays, this node's public mapping(s) as relays see them, and the NAT
	// type from comparing two relays (userspace datapath only).
	Relays     []relaynet.RelayState `json:"relays,omitempty"`
	Mapped     []string              `json:"mapped,omitempty"`
	NAT        string                `json:"nat,omitempty"`
	Executable string                `json:"executable,omitempty"` // the daemon's binary (subspace update replaces it)
	Peers      []PeerInfo            `json:"peers,omitempty"`
	Enroll     *EnrollInfo           `json:"enroll,omitempty"`
	Error      string                `json:"error,omitempty"`
}

// PeerInfo is one peer's state.
type PeerInfo struct {
	Name          string    `json:"name"`
	FQDN          string    `json:"fqdn"`
	Tranche       string    `json:"tranche"`
	MeshIP        string    `json:"mesh_ip"`
	MayOpen       bool      `json:"may_open"`
	Ports         string    `json:"ports,omitempty"`
	Endpoint      string    `json:"endpoint,omitempty"`
	LastHandshake time.Time `json:"last_handshake,omitzero"`
	PQEstablished time.Time `json:"pq_established,omitzero"`
	PQFailed      bool      `json:"pq_failed,omitempty"` // PSK expired without renewal: failed closed
	Path          string    `json:"path"`                // direct | punched | relay | none
	Relay         string    `json:"relay,omitempty"`
	PathWhy       string    `json:"path_why,omitempty"`
	RxBytes       uint64    `json:"rx_bytes"`
	TxBytes       uint64    `json:"tx_bytes"`
}

// Status returns the current state.
func (d *Daemon) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.statusLocked()
}

func (d *Daemon) statusLocked() Status {
	st := Status{Version: core.Version, Enrolled: d.st.Enrolled, Up: d.st.Up, Server: d.st.Server, FQDN: d.st.FQDN,
		Enroll: d.enroll, Error: d.lastErr}
	if d.st.Enrolled {
		st.Fingerprint = api.CoordinatorFingerprint(d.st.RootCA, d.st.CoordinatorKey)
	}
	st.Executable, _ = Executable()
	if leaf, err := d.st.Leaf(); err == nil {
		st.CertExpires = leaf.NotAfter
	}
	st.SSHServer.State = "off"
	s := d.sess
	if s == nil {
		return st
	}
	st.SSHServer = s.ssh.Info()
	if d.st.SSHServerOff && st.SSHServer.Port == 0 {
		st.SSHServer.State = "off"
	}
	st.Running, st.Datapath, st.Interface, st.Port = true, s.dp.Kind(), s.dp.Interface(), s.dp.Port()
	st.DNSMethod = s.dnsHook.Name()
	// A mesh address or range that isn't routed to the tunnel follows the
	// system's other routes: that is to be seen, not only logged (finding
	// #111).
	for _, e := range datapath.FailedRoutes(s.dp) {
		st.RouteErrors = append(st.RouteErrors, e.Error())
	}
	stats := s.dp.Stats()
	st.Relays = s.rel.States()
	if s.sock != nil {
		mapped, nat := s.rel.Mapped()
		for _, m := range mapped {
			st.Mapped = append(st.Mapped, m.String())
		}
		st.NAT = nat
	}
	now := time.Now()
	s.mu.Lock()
	if s.err != "" {
		st.Error = s.err
	}
	st.DNSError, st.DNSRedone = s.dnsErr, s.dnsRedo
	if s.dns != nil {
		st.DNS = s.dnsHook.Name() + " -> " + s.dns.Addr().String()
		if s.dnsAll && s.netmap != nil {
			st.DNSAll = true
			for _, u := range fallbackResolvers(s.netmap) {
				st.DNSFallback = append(st.DNSFallback, u.String())
			}
		}
	}
	st.peersLocked(s, stats, now)
	s.mu.Unlock()
	if st.DNSAll {
		// (Outside the session's lock: on macOS this may run scutil.)
		for _, u := range s.dnsHook.Upstreams() {
			st.DNSOwn = append(st.DNSOwn, u.String())
		}
	}
	// On, but not up yet (right after up): say so, unless it's off because
	// the node is quarantined.
	if !d.st.SSHServerOff && st.SSHServer.State == "off" && !st.Quarantined {
		st.SSHServer.State = "starting"
	}
	return st
}

// peersLocked fills in what the session's map says: this node and its
// peers. s.mu is held.
func (st *Status) peersLocked(s *session, stats map[wireguard.PublicKey]datapath.Stats, now time.Time) {
	if m := s.netmap; m != nil {
		st.Node, st.Tranche, st.Owner, st.MeshIP = m.Self.Name, m.Self.Tranche, m.Self.Owner, m.Self.MeshIP4.String()
		if m.Self.MeshIP6.IsValid() {
			st.MeshIP6 = m.Self.MeshIP6.String()
		}
		st.MapVersion, st.MapLease, st.Quarantined, st.KeyExpires = m.Version, m.LeaseExpires, m.Quarantined, m.Self.KeyExpiresAt
		for _, p := range m.Peers {
			var pk wireguard.PublicKey
			copy(pk[:], p.WGPublicKey)
			ps := stats[pk]
			pi := PeerInfo{Name: p.Name, FQDN: p.FQDN, Tranche: p.Tranche, MeshIP: p.MeshIP4.String(), MayOpen: p.MayOpen,
				LastHandshake: ps.LastHandshake, RxBytes: ps.RxBytes, TxBytes: ps.TxBytes, PQEstablished: s.pq.Established(pk)}
			if ps.Endpoint.IsValid() {
				pi.Endpoint = ps.Endpoint.String()
			}
			pi.Ports = formatPorts(p)
			pi.PQFailed = s.pq.FailedClosed(pk)
			info := s.paths.Info(relaynet.Key(pk), relaynet.PeerStats{Endpoint: ps.Endpoint, LastHandshake: ps.LastHandshake}, now)
			pi.Path, pi.Relay, pi.PathWhy = string(info.Mode), info.Relay, info.Why
			if relaynet.IsVirtual(ps.Endpoint) || ps.Endpoint.Addr().IsLoopback() {
				pi.Endpoint = "relay"
			}
			st.Peers = append(st.Peers, pi)
		}
	}
}

func formatPorts(p api.Peer) string {
	var out []string
	for _, r := range p.Ports {
		switch {
		case r.From == 1 && r.To == 65535:
			out = append(out, r.Proto+"/*")
		case r.From == r.To:
			out = append(out, fmt.Sprintf("%s/%d", r.Proto, r.From))
		default:
			out = append(out, fmt.Sprintf("%s/%d-%d", r.Proto, r.From, r.To))
		}
	}
	return strings.Join(out, ",")
}

// RootPEM returns the mesh root CA (for subspace trust install).
func (d *Daemon) RootPEM() ([]byte, string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.st.RootCA) == 0 {
		return nil, "", errors.New("not enrolled")
	}
	c, err := x509.ParseCertificate(d.st.RootCA)
	if err != nil {
		return nil, "", err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d.st.RootCA}), c.Subject.CommonName, nil
}

// ServiceCert issues <name>.<node fqdn> with a fresh key and returns the
// chain and key as PEM.
func (d *Daemon) ServiceCert(name string) (certPEM, keyPEM []byte, fqdn string, err error) {
	d.mu.Lock()
	s := d.sess
	d.mu.Unlock()
	if s == nil {
		return nil, nil, "", errors.New("the tunnel is down (subspace up)")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	s.mu.Lock()
	c := s.client
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cr, err := c.ServiceCert(ctx, name, pub)
	if err != nil {
		return nil, nil, "", err
	}
	if len(cr.CertChain) == 0 {
		return nil, nil, "", errors.New("coordinator returned no certificate")
	}
	leaf, err := x509.ParseCertificate(cr.CertChain[0])
	if err != nil {
		return nil, nil, "", fmt.Errorf("coordinator returned a bad certificate: %w", err)
	}
	if len(leaf.DNSNames) == 0 || !samePublicKey(leaf.PublicKey, &key.PublicKey) {
		return nil, nil, "", errors.New("coordinator returned a certificate for another name or key")
	}
	for _, der := range cr.CertChain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	return certPEM, keyPEM, leaf.DNSNames[0], nil
}

// samePublicKey compares two parsed public keys.
func samePublicKey(a, b any) bool {
	k, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && k.Equal(b)
}

func (d *Daemon) client() (*control.Client, error) {
	d.mu.Lock()
	s := d.sess
	d.mu.Unlock()
	if s == nil {
		return nil, errors.New("the tunnel is down (subspace up)")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.client, nil
}

// SSHCert asks the coordinator for an SSH user certificate.
func (d *Daemon) SSHCert(req api.SSHCertRequest) (*api.SSHCertResponse, error) {
	c, err := d.client()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return c.SSHCert(ctx, req)
}

// SSHHostCert asks the coordinator for a host certificate.
func (d *Daemon) SSHHostCert(pub string) (*api.SSHHostResponse, error) {
	c, err := d.client()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return c.SSHHostCert(ctx, pub)
}

// GateConfig fetches this gate node's routes for the local zeropoint.
func (d *Daemon) GateConfig() (*api.GateConfig, error) {
	c, err := d.client()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return c.GateConfig(ctx)
}

// setupRelays creates the relay manager, the path selector and, per
// datapath kind, the socket adapter (userspace) or loopback forwarder
// (kernel). Relays and tickets arrive with each map.
func (s *session) setupRelays(sock *relaynet.Sock, self relaynet.Key) error {
	d := s.d
	roots := x509.NewCertPool()
	if root, err := x509.ParseCertificate(d.st.RootCA); err == nil {
		roots.AddCert(root)
	}
	cfg := relaynet.Config{Log: d.log, Self: self, Roots: roots,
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
		Deliver: func(src [relayproto.KeyLen]byte, ch byte, payload []byte) {
			switch ch {
			case relayproto.ChannelWG:
				if s.sock != nil {
					s.sock.Deliver(src, payload)
				} else if s.fwd != nil {
					s.fwd.Deliver(src, payload)
				}
			case relayproto.ChannelPQ:
				s.pq.Inject(payload, s.paths.Virtual(src, relaynet.VirtualPQPort))
			}
		},
		// Only current peers (findings #19): the relay can't make us open
		// sockets or virtual addresses for arbitrary keys.
		IsPeer: func(src [relayproto.KeyLen]byte) bool { return s.paths.Has(src) }}
	if sock != nil {
		cfg.SendUDP = sock.SendUDP
	}
	rel, err := relaynet.New(cfg)
	if err != nil {
		return err
	}
	s.rel, s.sock = rel, sock
	if sock != nil {
		var paths *relaynet.Paths
		paths = relaynet.NewPaths(rel, func(k relaynet.Key) netip.AddrPort { return paths.Virtual(k, relaynet.VirtualWGPort) })
		s.paths = paths
		sock.SetRelay(rel, paths)
	} else {
		s.fwd = relaynet.NewForwarder(s.dp.Port(), rel, func() *relaynet.Paths { return s.paths })
		s.paths = relaynet.NewPaths(rel, s.fwd.Endpoint)
	}
	paths := s.paths
	s.pq.SetVia(func(to netip.AddrPort, frame []byte) bool {
		peer, ok := paths.PeerOf(to)
		if !ok {
			return false
		}
		if name, ok := paths.RelayFor(peer); ok {
			rel.Send(name, peer, relayproto.ChannelPQ, frame)
		}
		return true
	})
	return nil
}

// pathLoop applies path selection: every second it checks handshakes and
// moves peers between direct addresses and relays; every 30 s it sends
// hole-punch probes to relayed peers (userspace datapath).
func (s *session) pathLoop(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var lastProbe time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		stats := map[relaynet.Key]relaynet.PeerStats{}
		for k, st := range s.dp.Stats() {
			stats[relaynet.Key(k)] = relaynet.PeerStats{Endpoint: st.Endpoint, LastHandshake: st.LastHandshake}
		}
		for k, ep := range s.paths.Evaluate(stats, time.Now()) {
			if err := s.dp.SetEndpoint(wireguard.PublicKey(k), ep); err != nil {
				s.d.log.Debug("set endpoint", "err", err)
			}
		}
		if s.sock != nil && time.Since(lastProbe) > 30*time.Second {
			lastProbe = time.Now()
			for k, cs := range s.paths.ProbeTargets() {
				s.sock.Probe(k, cs)
			}
		}
	}
}

// observed lists where this node sees its peers (live direct paths only),
// for the coordinator to offer as candidates to others.
// observedFor is how long after a peer's last handshake the address it came
// from is reported to the coordinator as a candidate.
const observedFor = 15 * time.Minute

func (s *session) observed() []api.ObservedEndpoint {
	s.mu.Lock()
	byKey := s.byKey
	s.mu.Unlock()
	var out []api.ObservedEndpoint
	for k, st := range s.dp.Stats() {
		ep := st.Endpoint
		// Reported for observedFor after the handshake, not just while the
		// session is live: an idle session's handshake is older than that
		// every other minute, and each time an observation came or went
		// the coordinator sent every node a new map.
		if !ep.IsValid() || relaynet.IsVirtual(ep) || ep.Addr().IsLoopback() || time.Since(st.LastHandshake) > observedFor {
			continue
		}
		if id, ok := byKey[k]; ok {
			out = append(out, api.ObservedEndpoint{Peer: id, Addr: ep})
		}
	}
	// Stats is a map: sort, so an unchanged set of observations is the same
	// report on every sync (the coordinator pushes a new map to every node
	// whenever a report changes).
	slices.SortFunc(out, func(a, b api.ObservedEndpoint) int {
		return cmp.Or(strings.Compare(a.Peer, b.Peer), a.Addr.Compare(b.Addr))
	})
	return out
}

// defaultSource returns the source address the OS picks for the default
// route (a UDP "connect" sends nothing).
func defaultSource() netip.Addr {
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

// watchDNS checks the DNS hook every 2 s (Intact is a small file read, or
// nothing): systemd-resolved in uplink mode regenerates its resolv.conf as
// soon as the mesh interface appears, right after the first install.
func (s *session) watchDNS(ctx context.Context) {
	start := time.Now()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.checkDNS(time.Since(start) < time.Minute)
	}
}

// checkDNS re-applies the DNS hook if another program overwrote it (e.g.
// NetworkManager rewriting resolv.conf). Overwrites while the tunnel is
// coming up (settling) are expected (resolved reacting to the new
// interface) and not counted as a problem.
func (s *session) checkDNS(settling bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dns == nil || s.dnsKey == "" || s.dnsHook.Intact() {
		return
	}
	if settling {
		s.d.log.Info("mesh DNS configuration rewritten while the tunnel came up; re-applying", "method", s.dnsHook.Name())
	} else {
		s.dnsRedo++
		s.d.log.Warn("mesh DNS configuration was overwritten by another program; re-applying", "method", s.dnsHook.Name(), "times", s.dnsRedo)
	}
	s.dnsKey = "" // the next apply installs again
	if m := s.netmap; m != nil && m.MeshDomain != "" {
		if err := s.installDNS(m); err != nil {
			s.dnsErr = err.Error()
		} else {
			s.dnsKey, s.dnsErr = s.dnsWant(m), ""
		}
	}
}

// useUserspace decides the Linux datapath. Kernel WireGuard owns its UDP
// port, so the daemon can't send or answer hole-punch probes from it: a
// kernel node that falls back to a relay stays relayed. Behind NAT (no
// public address on this host), where punching matters, Linux nodes use the
// userspace datapath like macOS; -kernel / -userspace override.
func (d *Daemon) useUserspace() (bool, string) {
	switch {
	case d.cfg.ForceUserspace:
		return true, "-userspace"
	case d.cfg.ForceKernel:
		return false, "-kernel"
	case runtime.GOOS != "linux":
		return true, "platform"
	case behindNAT(localEndpoints(0)):
		return true, "behind NAT: hole punching needs the daemon to own the WireGuard port (-kernel to override)"
	}
	return false, ""
}
