// SPDX-License-Identifier: BSD-2-Clause

// Package daemon is the subspace node daemon (docs/spec.md §1a, §2, §5): it
// enrolls the node, follows the coordinator's signed network maps, drives the
// datapath and the post-quantum PSK exchange, renews certificates, and
// answers the CLI over a Unix socket.
package daemon

import (
	"context"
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
	"github.com/team-mirae/subspace/client/sshd"
	"github.com/team-mirae/subspace/client/state"
	"github.com/team-mirae/subspace/core"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/pqpsk"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Config configures the daemon.
type Config struct {
	StateDir       string
	Socket         string
	Port           uint16 // WireGuard port; the PQ exchange uses Port+1
	ForceUserspace bool
	Log            *slog.Logger
}

// DefaultSocket is the CLI socket path.
const DefaultSocket = "/var/run/subspace.sock"

// Daemon is the running node agent.
type Daemon struct {
	cfg Config
	log *slog.Logger

	mu      sync.Mutex
	st      *state.State
	sess    *session
	enroll  *EnrollInfo
	lastErr string
}

// EnrollInfo is shown while waiting for approval.
type EnrollInfo struct {
	UserCode        string    `json:"user_code"`
	VerificationURL string    `json:"verification_url"`
	ExpiresAt       time.Time `json:"expires_at"`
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
	l, err := listenSocket(d.cfg.Socket)
	if err != nil {
		return err
	}
	defer l.Close()
	go d.serve(l)
	d.mu.Lock()
	if d.st.Enrolled && d.st.Up {
		d.startLocked()
	}
	d.mu.Unlock()
	<-ctx.Done()
	d.mu.Lock()
	d.stopLocked()
	d.mu.Unlock()
	return nil
}

func listenSocket(path string) (net.Listener, error) {
	os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// Group-restricted: the CLI runs unprivileged for members of the
	// subspace group (Linux) or admin (macOS); otherwise root only.
	mode := os.FileMode(0o600)
	group := "subspace"
	if runtime.GOOS == "darwin" {
		group = "admin"
	}
	if g, err := user.LookupGroup(group); err == nil {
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

	dns     *meshdns.Server
	dnsHook oshook.DNSHook
	dnsKey  string // domain + search domains last installed

	ssh     *sshd.Manager
	sshPoke chan struct{} // reconcile the managed sshd now
	resync  chan struct{} // cut the current long-poll short (e.g. the SSH port changed)

	mu     sync.Mutex
	client *control.Client
	netmap *api.NetMap
	psks   map[wireguard.PublicKey]wireguard.PresharedKey
	addr   netip.Addr
	err    string
}

func (d *Daemon) startLocked() {
	if d.sess != nil {
		return
	}
	s, err := d.newSession()
	if err != nil {
		d.lastErr = err.Error()
		d.log.Error("cannot bring the tunnel up", "err", err)
		return
	}
	d.sess, d.lastErr = s, ""
}

func (d *Daemon) stopLocked() {
	if d.sess == nil {
		return
	}
	d.sess.cancel()
	d.sess.pq.Close()
	d.sess.ssh.Stop()
	if d.sess.dns != nil {
		if err := d.sess.dnsHook.Remove(); err != nil {
			d.log.Warn("removing the DNS hook", "err", err)
		}
		d.sess.dns.Close()
	}
	d.sess.dp.Close()
	d.sess = nil
}

func (d *Daemon) newSession() (*session, error) {
	static, err := d.st.Static()
	if err != nil {
		return nil, err
	}
	dp, err := datapath.Open(datapath.Options{Port: d.cfg.Port, Private: d.st.WGKey(), ForceUserspace: d.cfg.ForceUserspace, Log: d.log})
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
	if err := s.newClient(); err != nil {
		cancel()
		s.pq.Close()
		dp.Close()
		return nil, err
	}
	// Mesh DNS is best effort: the tunnel works without it.
	s.dnsHook = oshook.NewDNSHook(d.cfg.StateDir)
	if srv, err := meshdns.Listen(s.dnsHook.Listen(), d.log); err != nil {
		d.log.Warn("mesh DNS unavailable", "listen", s.dnsHook.Listen(), "err", err)
	} else {
		s.dns = srv
	}
	// Apply the cached map at once (if its lease is still valid), so a
	// restart doesn't wait for the coordinator.
	if d.st.NetMap != nil {
		if m, err := d.st.NetMap.Verify(s.key); err == nil && time.Now().Before(m.LeaseExpires) {
			s.apply(m)
		}
	}
	d.log.Info("tunnel up", "datapath", dp.Kind(), "interface", dp.Interface(), "port", dp.Port())
	go s.syncLoop(ctx)
	go s.maintain(ctx)
	go s.sshLoop(ctx)
	return s, nil
}

func (s *session) newClient() error {
	key, err := s.d.st.Identity()
	if err != nil {
		return err
	}
	c, err := control.New(s.d.st.Server, s.d.st.CAFile, &tls.Certificate{Certificate: s.d.st.CertChain, PrivateKey: key})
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
			SSHPort: s.ssh.Port(), ClientVersion: core.Version, Datapath: s.dp.Kind(), OS: runtime.GOOS, Arch: runtime.GOARCH}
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
			backoff = time.Second
			m, verr := sm.Verify(s.key)
			if verr != nil || m.Self.NodeID != s.d.st.NodeID {
				s.setErr("received a network map not signed by the pinned coordinator key; ignoring it")
				continue
			}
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
				if rerr := s.renew(ctx); rerr != nil {
					s.setErr("renew after identity change: " + rerr.Error())
				}
				continue
			case 401:
				s.setErr("the coordinator rejected this node (revoked or deleted); run subspace up again to re-enroll")
				s.apply(&api.NetMap{LeaseExpires: time.Now()})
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
	if m.Self.MeshIP4.IsValid() && m.Self.MeshIP4 != s.addr {
		if err := s.dp.SetAddress(m.Self.MeshIP4); err != nil {
			s.d.log.Error("set mesh address", "err", err)
		} else {
			s.addr = m.Self.MeshIP4
		}
	}
	var peers []datapath.Peer
	var pqPeers []pq.Peer
	keep := map[wireguard.PublicKey]bool{}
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
			keep[pk] = true
			allowed := []netip.Prefix{netip.PrefixFrom(p.MeshIP4, 32)}
			if p.MeshIP6.IsValid() {
				allowed = append(allowed, netip.PrefixFrom(p.MeshIP6, 128))
			}
			peers = append(peers, datapath.Peer{PublicKey: pk, PSK: s.pskFor(pk), Endpoint: pickEndpoint(p.Endpoints, m.Self.PublicAddr, localPrefixes()), AllowedIPs: allowed, Keepalive: keepalive})
			var eps []netip.AddrPort
			for _, e := range p.Endpoints {
				if p.PQPort != 0 {
					eps = append(eps, netip.AddrPortFrom(e.Addr(), p.PQPort))
				}
			}
			pqPeers = append(pqPeers, pq.Peer{WG: pk, SPK: p.MLKEMStatic, Endpoints: eps})
		}
	}
	for k := range s.psks {
		if !keep[k] {
			delete(s.psks, k)
		}
	}
	if err := s.dp.SetPeers(peers); err != nil {
		s.d.log.Error("configure peers", "err", err)
	}
	if err := s.dp.SetInbound(m.Inbound); err != nil {
		s.d.log.Error("configure filter", "err", err)
	}
	s.pq.SetPeers(pqPeers)
	if s.dns != nil && m.MeshDomain != "" {
		s.dns.Update(m)
		key := m.MeshDomain + " " + strings.Join(m.SearchDomains, " ")
		if key != s.dnsKey {
			if err := s.dnsHook.Install(s.dp.Interface(), m.MeshDomain, m.SearchDomains); err != nil {
				s.d.log.Warn("installing the DNS hook", "method", s.dnsHook.Name(), "err", err)
			} else {
				s.dnsKey = key
				s.dns.SetUpstreams(s.dnsHook.Upstreams())
			}
		}
	}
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
	for _, p := range localPrefixes() {
		out = append(out, netip.AddrPortFrom(p.Addr(), port))
	}
	slices.SortFunc(out, func(a, b netip.AddrPort) int { return a.Compare(b) })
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
			w.Tranche = m.Self.Tranche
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
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		s.mu.Lock()
		m := s.netmap
		s.mu.Unlock()
		if m != nil && time.Now().After(m.LeaseExpires) && len(m.Peers) > 0 {
			s.d.log.Warn("network map lease expired; removing all peers until the coordinator answers")
			s.apply(&api.NetMap{Self: m.Self, LeaseExpires: m.LeaseExpires})
		}
		if leaf, err := s.d.st.Leaf(); err == nil && time.Until(leaf.NotAfter) < 3*24*time.Hour {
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
	leaf, err := x509.ParseCertificate(cr.CertChain[0])
	if err != nil {
		return err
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
	return s.newClient()
}

// ---- enrollment ----

// Up enrolls the node if needed and brings the tunnel up.
func (d *Daemon) Up(server, caFile, tranche, name string) (Status, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.st.Enrolled {
		if server != "" && server != d.st.Server {
			return d.statusLocked(), fmt.Errorf("already enrolled with %s; run subspace logout first", d.st.Server)
		}
		d.st.Up = true
		d.st.Save()
		d.startLocked()
		return d.statusLocked(), nil
	}
	if d.enroll != nil && time.Now().Before(d.enroll.ExpiresAt) {
		return d.statusLocked(), nil // already waiting for approval
	}
	if server == "" || tranche == "" {
		return d.statusLocked(), errors.New("not enrolled: give --server and --tranche")
	}
	if name == "" {
		name = defaultName()
	}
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
	kind := "userspace"
	if runtime.GOOS == "linux" && !d.cfg.ForceUserspace {
		kind = "kernel"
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
	d.enroll = &EnrollInfo{UserCode: resp.UserCode, VerificationURL: resp.VerificationURL, ExpiresAt: resp.ExpiresAt}
	d.lastErr = ""
	go d.waitApproval(c, resp)
	return d.statusLocked(), nil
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

func (d *Daemon) waitApproval(c *control.Client, resp *api.EnrollStartResponse) {
	ctx, cancel := context.WithDeadline(context.Background(), resp.ExpiresAt)
	defer cancel()
	res, err := c.PollEnroll(ctx, resp.DeviceCode, time.Duration(max(resp.Interval, 1))*time.Second)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.enroll = nil
	if err != nil {
		d.lastErr = "enrollment: " + err.Error()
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
	d.stopLocked()
	d.st.Up = false
	d.st.Save()
	return d.statusLocked()
}

// Logout takes the tunnel down and forgets the enrollment and keys.
func (d *Daemon) Logout() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopLocked()
	d.st.Reset()
	d.st.Save()
	return d.statusLocked()
}

// ---- status ----

// Status is the daemon's state for the CLI.
type Status struct {
	Version     string      `json:"version"`
	Enrolled    bool        `json:"enrolled"`
	Up          bool        `json:"up"`
	Running     bool        `json:"running"`
	Server      string      `json:"server,omitempty"`
	Node        string      `json:"node,omitempty"`
	FQDN        string      `json:"fqdn,omitempty"`
	Tranche     string      `json:"tranche,omitempty"`
	Owner       string      `json:"owner,omitempty"`
	MeshIP      string      `json:"mesh_ip,omitempty"`
	Datapath    string      `json:"datapath,omitempty"`
	Interface   string      `json:"interface,omitempty"`
	Port        uint16      `json:"port,omitempty"`
	MapVersion  uint64      `json:"map_version,omitempty"`
	MapLease    time.Time   `json:"map_lease,omitzero"`
	Quarantined bool        `json:"quarantined,omitempty"`
	CertExpires time.Time   `json:"cert_expires,omitzero"`
	KeyExpires  time.Time   `json:"key_expires,omitzero"`
	DNS         string      `json:"dns,omitempty"`
	SSHServer   sshd.Info   `json:"ssh_server"`
	Executable  string      `json:"executable,omitempty"` // the daemon's binary (subspace update replaces it)
	Peers       []PeerInfo  `json:"peers,omitempty"`
	Enroll      *EnrollInfo `json:"enroll,omitempty"`
	Error       string      `json:"error,omitempty"`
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
	if s.dns != nil {
		st.DNS = s.dnsHook.Name() + " -> " + s.dns.Addr().String()
	}
	stats := s.dp.Stats()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != "" {
		st.Error = s.err
	}
	if m := s.netmap; m != nil {
		st.Node, st.Tranche, st.Owner, st.MeshIP = m.Self.Name, m.Self.Tranche, m.Self.Owner, m.Self.MeshIP4.String()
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
			st.Peers = append(st.Peers, pi)
		}
	}
	return st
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
	for _, der := range cr.CertChain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
	leaf, _ := x509.ParseCertificate(cr.CertChain[0])
	return certPEM, keyPEM, leaf.DNSNames[0], nil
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
