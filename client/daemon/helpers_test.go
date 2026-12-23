// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/bypass"
	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/client/pq"
	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/client/sshd"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/crypto/suite"
	"github.com/team-mirae/subspace/core/wireguard"
)

// restored lists the state directories whose DNS restore was asked for.
var restored struct {
	mu   sync.Mutex
	dirs []string
}

func restoredFor(dir string) int {
	restored.mu.Lock()
	defer restored.mu.Unlock()
	n := 0
	for _, d := range restored.dirs {
		if d == dir {
			n++
		}
	}
	return n
}

// No test may touch the DNS configuration of the machine it runs on: the
// restore that the daemon runs when it starts is only recorded here.
func TestMain(m *testing.M) {
	restoreDNS = func(dir string) error {
		restored.mu.Lock()
		restored.dirs = append(restored.dirs, dir)
		restored.mu.Unlock()
		return nil
	}
	// Nor its nftables tables.
	dropExitGuard = func() error { exitDrops.Add(1); return nil }
	os.Exit(m.Run())
}

// exitDrops counts the times an earlier process's exit guard was to go.
var exitDrops atomic.Int64

// ---- a mesh's certificates ----

// meshDomain is the test mesh's domain; the coordinator's mesh name is
// under it (api.CoordinatorServerName).
const meshDomain = "mesh.test"

// meshPKI is a mesh root as nodes pin it, and the coordinator's key for
// signing maps.
type meshPKI struct {
	t       *testing.T
	rootDER []byte
	root    *x509.Certificate
	rootKey *ecdsa.PrivateKey
	pub     []byte // suite-tagged
	priv    suite.PrivateKey

	mu     sync.Mutex
	serial int64
}

func newMeshPKI(t *testing.T) *meshPKI {
	t.Helper()
	p := &meshPKI{t: t, serial: 100}
	p.rootKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test mesh root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{meshDomain}}
	var err error
	if p.rootDER, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &p.rootKey.PublicKey, p.rootKey); err != nil {
		t.Fatal(err)
	}
	p.root, _ = x509.ParseCertificate(p.rootDER)
	sx1, _ := suite.Lookup(suite.SX1)
	p.priv, _ = sx1.Signature().GenerateKey()
	p.pub = suite.Tag(suite.SX1, p.priv.Public().Bytes())
	return p
}

// issue signs a certificate for name and pub, good until notAfter, and
// returns it with its serial (hex, as the coordinator lists serials).
func (p *meshPKI) issue(name string, pub any, notAfter time.Time) ([]byte, string) {
	p.t.Helper()
	return p.issueFrom(name, pub, time.Now().Add(-5*time.Minute), notAfter)
}

// issueFrom is issue for a certificate that began at notBefore.
func (p *meshPKI) issueFrom(name string, pub any, notBefore, notAfter time.Time) ([]byte, string) {
	p.t.Helper()
	p.mu.Lock()
	p.serial++
	serial := big.NewInt(p.serial)
	p.mu.Unlock()
	leaf := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, p.root, pub, p.rootKey)
	if err != nil {
		p.t.Fatal(err)
	}
	return der, serial.Text(16)
}

// serverCert is the coordinator's certificate under its mesh name.
func (p *meshPKI) serverCert() tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := p.issue(api.CoordinatorServerName(meshDomain), &key.PublicKey, time.Now().Add(time.Hour))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// sign signs a map as the coordinator does.
func (p *meshPKI) sign(m *api.NetMap) *api.SignedNetMap {
	p.t.Helper()
	sm, err := api.SignNetMap(p.priv, m)
	if err != nil {
		p.t.Fatal(err)
	}
	return &sm
}

// enroll makes d's state that of a node enrolled in the mesh as name, with
// a certificate good until notAfter, and returns that certificate's serial.
func (p *meshPKI) enroll(d *Daemon, server, name string, notAfter time.Time) string {
	p.t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	id, err := d.st.Identity()
	if err != nil {
		p.t.Fatal(err)
	}
	fqdn := name + ".core." + meshDomain
	// A week's certificate, like the coordinator's: one with a day left is
	// six days old.
	der, serial := p.issueFrom(fqdn, &id.PublicKey, notAfter.Add(-7*24*time.Hour), notAfter)
	d.st.Server, d.st.NodeID, d.st.FQDN, d.st.Name, d.st.Tranche = server, "node-"+name, fqdn, name, "core"
	d.st.CertChain, d.st.RootCA, d.st.CoordinatorKey = [][]byte{der}, p.rootDER, p.pub
	d.st.Enrolled, d.st.Up = true, true
	return serial
}

// ---- a session without an operating system ----

// fakeDP is a datapath that records what it is told. A step named in fail
// returns that error.
type fakeDP struct {
	mu      sync.Mutex
	kind    string
	addr    netip.Addr
	ranges  []netip.Prefix
	peers   []datapath.Peer
	inbound []api.InboundRule
	eps     map[wireguard.PublicKey][]netip.AddrPort
	stats   map[wireguard.PublicKey]datapath.Stats
	fail    map[string]error
	calls   map[string]int
	routes  []*datapath.RouteError
	guard   error
	closed  bool
	dropped []wireguard.PublicKey // peers whose sessions were dropped
	rekeyed []wireguard.PublicKey // SetPSK calls that asked for a handshake
	// The exit side: whether internet traffic is routed into the tunnel,
	// the warning SetExitRoute returns with it, and the clients this node
	// forwards for, with the mesh ranges it was given for them.
	exitRouted  bool
	exitGuarded bool // what holds the traffic to the tunnel is in place
	exitLeft    bool // ... and is no longer this datapath's to take away
	exitWarn    error
	exitClients []netip.Addr
	exitMesh    []netip.Prefix
	// serveErr and serveWarn are what it says about that role.
	serveErr  error
	serveWarn string
}

// SetExitRoute and SetExitClients make fakeDP a datapath that can use an
// exit node and be one (when its kind is the userspace one).
func (f *fakeDP) SetExitRoute(on bool) (error, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := "exitRoute"
	if !on {
		name = "exitRouteOff"
	}
	if err := f.step(name); err != nil {
		return nil, err
	}
	f.exitRouted = on
	if on {
		f.exitGuarded = true
		return f.exitWarn, nil
	}
	f.exitGuarded = f.exitLeft
	return nil, nil
}

func (f *fakeDP) LeaveExitGuard() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exitLeft = f.exitGuarded
	return f.exitLeft
}

// guardLeft reports whether what holds the traffic to the tunnel is still in
// place, left for the next daemon.
func (f *fakeDP) guardLeft() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.exitGuarded && f.exitLeft
}

func (f *fakeDP) SetExitClients(clients []netip.Addr, mesh []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.step("exitClients"); err != nil {
		return err
	}
	f.exitClients, f.exitMesh = slices.Clone(clients), slices.Clone(mesh)
	return nil
}

func (f *fakeDP) ExitErr() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.serveErr
}

func (f *fakeDP) ExitWarning() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.serveWarn
}

func (f *fakeDP) exit() (routed bool, clients []netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.exitRouted, slices.Clone(f.exitClients)
}

func newFakeDP() *fakeDP {
	return &fakeDP{kind: "userspace", eps: map[wireguard.PublicKey][]netip.AddrPort{}, stats: map[wireguard.PublicKey]datapath.Stats{},
		fail: map[string]error{}, calls: map[string]int{}}
}

// step counts a call and returns the error set for it.
func (f *fakeDP) step(name string) error {
	f.calls[name]++
	return f.fail[name]
}

func (f *fakeDP) setFail(name string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		delete(f.fail, name)
	} else {
		f.fail[name] = err
	}
}

func (f *fakeDP) called(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[name]
}

func (f *fakeDP) Kind() string      { return f.kind }
func (f *fakeDP) Interface() string { return "utun-test" }
func (f *fakeDP) Port() uint16      { return 41820 }

func (f *fakeDP) SetAddress(ip netip.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.step("address"); err != nil {
		return err
	}
	f.addr = ip
	return nil
}

func (f *fakeDP) SetPeers(p []datapath.Peer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.step("peers"); err != nil {
		return err
	}
	f.peers = slices.Clone(p)
	return nil
}

func (f *fakeDP) SetMeshRanges(r []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.step("ranges"); err != nil {
		return err
	}
	f.ranges = slices.Clone(r)
	return nil
}

func (f *fakeDP) SetEndpoint(k wireguard.PublicKey, ep netip.AddrPort) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls["endpoint"]++
	f.eps[k] = append(f.eps[k], ep)
	return nil
}

func (f *fakeDP) SetPSK(k wireguard.PublicKey, _ wireguard.PresharedKey, rekey bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if rekey {
		f.rekeyed = append(f.rekeyed, k)
	}
	return nil
}

func (f *fakeDP) DropSessions(k wireguard.PublicKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dropped = append(f.dropped, k)
	return f.step("drop")
}

func (f *fakeDP) DropStaleSessions() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls["stale"]++
	return 0
}

func (f *fakeDP) SetInbound(r []api.InboundRule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.step("inbound"); err != nil {
		return err
	}
	f.inbound = slices.Clone(r)
	return nil
}

// Stats reports every configured peer: with the endpoint it was last given,
// and whatever the test set for it (setStats).
func (f *fakeDP) Stats() map[wireguard.PublicKey]datapath.Stats {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls["stats"]++
	out := make(map[wireguard.PublicKey]datapath.Stats, len(f.peers))
	for _, p := range f.peers {
		st := f.stats[p.PublicKey]
		if !st.Endpoint.IsValid() {
			st.Endpoint = p.Endpoint
			if eps := f.eps[p.PublicKey]; len(eps) > 0 {
				st.Endpoint = eps[len(eps)-1]
			}
		}
		out[p.PublicKey] = st
	}
	return out
}

// setStats sets what the datapath reports for a peer.
func (f *fakeDP) setStats(k wireguard.PublicKey, st datapath.Stats) {
	f.mu.Lock()
	f.stats[k] = st
	f.mu.Unlock()
}

// peer returns a configured peer.
func (f *fakeDP) peer(k wireguard.PublicKey) (datapath.Peer, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.peers {
		if p.PublicKey == k {
			return p, true
		}
	}
	return datapath.Peer{}, false
}

func (f *fakeDP) FailedRoutes() []*datapath.RouteError {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.routes)
}

func (f *fakeDP) GuardErr() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.guard
}

func (f *fakeDP) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	f.exitGuarded = f.exitGuarded && f.exitLeft
	return nil
}

// RemoveBackstops counts the call, and records whether it came before
// Close.
func (f *fakeDP) RemoveBackstops() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.calls["backstops removed while open"]++
	}
	return f.step("removebackstops")
}

// peerKeys returns the keys of the peers configured last, sorted.
func (f *fakeDP) peerKeys() []wireguard.PublicKey {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []wireguard.PublicKey
	for _, p := range f.peers {
		out = append(out, p.PublicKey)
	}
	slices.SortFunc(out, func(a, b wireguard.PublicKey) int { return slices.Compare(a[:], b[:]) })
	return out
}

// fakeSSH is a managed sshd that is never started: it records what it is
// asked to be.
type fakeSSH struct {
	mu     sync.Mutex
	wants  []sshd.Want
	port   uint16
	next   time.Time
	exited chan struct{}
}

func newFakeSSH() *fakeSSH { return &fakeSSH{exited: make(chan struct{}, 1)} }

func (f *fakeSSH) Reconcile(_ context.Context, w sshd.Want) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wants = append(f.wants, w)
	if w.On && w.Addr.IsValid() {
		f.port = sshd.DefaultPort
	} else {
		f.port = 0
	}
}

func (f *fakeSSH) Port() uint16 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.port
}

func (f *fakeSSH) Info() sshd.Info {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.port != 0 {
		return sshd.Info{State: "running", Port: f.port}
	}
	return sshd.Info{State: "off"}
}

func (f *fakeSSH) Stop()                   {}
func (f *fakeSSH) Exited() <-chan struct{} { return f.exited }

func (f *fakeSSH) Next() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.next
}

// reconciles is how often the sshd was reconciled, and what it was last
// asked to be.
func (f *fakeSSH) reconciles() (int, sshd.Want) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.wants) == 0 {
		return 0, sshd.Want{}
	}
	return len(f.wants), f.wants[len(f.wants)-1]
}

// fakeHook is a DNS hook that changes nothing on the system.
type fakeHook struct {
	mu        sync.Mutex
	listen    netip.AddrPort
	capture   netip.AddrPort // where the stub must also listen to take all queries (zero: nowhere else)
	installs  int
	removes   int
	domain    string
	all       bool
	broken    bool // Intact says no
	fail      error
	changes   chan struct{}
	upstreams []netip.AddrPort // the system's own resolvers
}

func newFakeHook() *fakeHook {
	return &fakeHook{listen: netip.MustParseAddrPort("127.0.0.1:0"), changes: make(chan struct{}, 1)}
}

func (h *fakeHook) Name() string                  { return "test hook" }
func (h *fakeHook) Listen() netip.AddrPort        { return h.listen }
func (h *fakeHook) CaptureListen() netip.AddrPort { return h.capture }
func (h *fakeHook) Searches() bool                { return true }
func (h *fakeHook) Recover() error                { return nil }

func (h *fakeHook) Upstreams() []netip.AddrPort {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.upstreams
}

func (h *fakeHook) Changes() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.changes
}

func (h *fakeHook) Install(_ string, domain string, _ []string, all bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.installs++
	if h.fail != nil {
		return h.fail
	}
	h.domain, h.all, h.broken = domain, all, false
	return nil
}

func (h *fakeHook) Remove() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.removes++
	h.domain = ""
	return nil
}

func (h *fakeHook) Intact() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return !h.broken
}

func (h *fakeHook) installed() (int, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.installs, h.domain
}

// testSession is a session for d on fake OS pieces: a datapath that records
// what it is told, an sshd that is never started and a DNS hook that
// touches nothing, with the real PQ manager, relay manager and path
// selector on loopback sockets. Nothing runs until the test starts a loop.
type testSession struct {
	*session
	dp   *fakeDP
	ssh  *fakeSSH
	hook *fakeHook
	pq   *recPQ
	// pin is what the session's sockets are pinned to for an exit node
	// ("": not pinned), and noDefault that the machine has no default
	// route to pin them to.
	pinMu     sync.Mutex
	pin       string
	noDefault bool
}

func (ts *testSession) pinned() string {
	ts.pinMu.Lock()
	defer ts.pinMu.Unlock()
	return ts.pin
}

func (ts *testSession) setNoDefault(none bool) {
	ts.pinMu.Lock()
	defer ts.pinMu.Unlock()
	ts.noDefault = none
}

func newTestSession(t *testing.T, d *Daemon) *testSession {
	t.Helper()
	return newTestSessionOn(t, d, "userspace")
}

// startSync runs the session's sync loop, and waits for its end when the
// test is over: it may be writing the state file then, in a directory the
// test is about to remove.
func (ts *testSession) startSync(t *testing.T) {
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		ts.syncLoop(ts.ctx)
	}()
	t.Cleanup(func() {
		ts.cancel()
		<-ended
	})
}

// newTestSessionOn is newTestSession for a datapath of the given kind. The
// userspace kind has the shared socket (on loopback) and virtual addresses
// for relayed peers; the kernel kind has the loopback forwarder instead.
// The session's parts are wired as newSession wires them.
func newTestSessionOn(t *testing.T, d *Daemon, kind string) *testSession {
	t.Helper()
	d.mu.Lock()
	static, err := d.st.Static()
	priv := d.st.WGKey()
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	ts := &testSession{dp: newFakeDP(), ssh: newFakeSSH(), hook: newFakeHook()}
	ts.dp.kind = kind
	d.mu.Lock()
	s := d.bareSession(ts.dp, static)
	d.mu.Unlock()
	ts.session = s
	t.Cleanup(s.close)
	s.ssh, s.dnsHook, s.links = ts.ssh, ts.hook, newLinks()
	// By default as a host with a public address: no keepalives.
	s.behindNAT = func() bool { return false }
	// And nothing is sent to a peer's mesh address (tests replace it).
	s.nudge = func(netip.Addr) {}
	// No socket of the test process is pinned to a real interface: the
	// machine's default route is on "test0", and pinning is recorded.
	s.exitDefault = func(string) (bypass.Iface, error) {
		ts.pinMu.Lock()
		defer ts.pinMu.Unlock()
		if ts.noDefault {
			return bypass.Iface{}, errors.New("no IPv4 default route outside the tunnel")
		}
		return bypass.Iface{Name: "test0", Index: 7}, nil
	}
	s.exitPin = func(on bool, ifc bypass.Iface) error {
		ts.pinMu.Lock()
		defer ts.pinMu.Unlock()
		ts.pin = ""
		if on {
			ts.pin = ifc.Name
		}
		return nil
	}
	if kind == "userspace" {
		udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		s.sock = relaynet.NewSock(udp, priv)
		t.Cleanup(func() { s.sock.Close() })
	}
	// (No identity for the PQ manager: without one it starts no exchange,
	// so nothing is sent to the addresses a test gives its peers.)
	m, err := pq.New(static, netip.MustParseAddrPort("127.0.0.1:0"), s.installPSK, nil)
	if err != nil {
		t.Fatal(err)
	}
	ts.pq = &recPQ{Manager: m}
	s.pq = ts.pq
	d.mu.Lock()
	err = s.setupRelays()
	d.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	s.wirePQ(m)
	s.links.bind(d, s)
	return ts
}

// recPQ is the PQ manager with a record of what the session asked of it.
type recPQ struct {
	*pq.Manager
	mu      sync.Mutex
	renewed []wireguard.PublicKey
	kicks   int
}

func (r *recPQ) Renew(peer wireguard.PublicKey) {
	r.mu.Lock()
	r.renewed = append(r.renewed, peer)
	r.mu.Unlock()
	r.Manager.Renew(peer)
}

func (r *recPQ) KickAll() {
	r.mu.Lock()
	r.kicks++
	r.mu.Unlock()
	r.Manager.KickAll()
}

// renewals returns the peers whose PSK the session asked to be replaced,
// in order.
func (r *recPQ) renewals() []wireguard.PublicKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.renewed)
}

// open makes ts the session d.startLocked starts.
func (ts *testSession) open(d *Daemon) {
	d.openSession = func() (*session, error) { return ts.session, nil }
}

// testPeer is a peer with keys of its own, as a map lists it.
// testPeer is a peer's map entry. Its keys follow from its node id, as a
// node's do for as long as it has that id: a map that shows the id with
// other keys is one this node does not take the peer from (pinStore), and
// rekeyed makes such an entry.
func testPeer(t *testing.T, id string, ip string) api.Peer {
	t.Helper()
	return peerWithKeys(t, id, ip, id)
}

// rekeyed is testPeer with keys that are not the node id's own.
func rekeyed(t *testing.T, id string, ip string) api.Peer {
	t.Helper()
	return peerWithKeys(t, id, ip, id+" with other keys")
}

func peerWithKeys(t *testing.T, id, ip, seed string) api.Peer {
	t.Helper()
	// A stream that follows from the seed, for the keys.
	stream := func(label string, n int) []byte {
		var out []byte
		for i := 0; len(out) < n; i++ {
			h := sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d", seed, label, i)))
			out = append(out, h[:]...)
		}
		return out[:n]
	}
	priv, err := wireguard.GeneratePrivateKey(bytes.NewReader(stream("wg", 32)))
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public()
	kem := stream("kem", 1184) // an ML-KEM-768 key's size; nothing here uses it
	return api.Peer{NodeID: id, Name: id, FQDN: id + ".core." + meshDomain, Tranche: "core", WGPublicKey: pub[:], MLKEMStatic: kem,
		MeshIP4: netip.MustParseAddr(ip), PQPort: 41821, ClientVersion: "v0.5.7", MayOpen: true}
}

func wgKey(p api.Peer) wireguard.PublicKey {
	var k wireguard.PublicKey
	copy(k[:], p.WGPublicKey)
	return k
}

// The test mesh's ranges and this node's address in it.
var (
	testRanges = []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12"), netip.MustParsePrefix("fd7a:5ab::/48")}
	testAddr   = netip.MustParseAddr("10.96.0.5")
)

// testMap is a live map for the node pki.enroll makes of a daemon as
// "laptop", with the given peers.
func testMap(version uint64, peers ...api.Peer) *api.NetMap {
	now := time.Now().Round(0) // as decoded from a map: no monotonic reading
	return &api.NetMap{Version: version, Issued: now, LeaseExpires: now.Add(time.Hour), MeshDomain: meshDomain,
		Self: api.Self{NodeID: "node-laptop", Name: "laptop", FQDN: "laptop.core." + meshDomain, Tranche: "core", Owner: "tester",
			MeshIP4: testAddr, KeyExpiresAt: now.Add(100 * 24 * time.Hour)},
		MeshRanges: testRanges, SearchDomains: []string{"core." + meshDomain}, Peers: peers}
}

// eventually waits for cond to hold.
func eventually(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(within); ; time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("not within %v: %s", within, what)
		}
	}
}

// never checks that cond stays false for a while.
func never(t *testing.T, during time.Duration, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(during); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if cond() {
			t.Fatalf("%s", what)
		}
	}
}

// shortDir is a temporary directory with a path short enough for a Unix
// socket's (t.TempDir's is too long on macOS).
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ss")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

var errTest = errors.New("made to fail by the test")

// dialUnix connects to a daemon socket made by a test.
func dialUnix(t *testing.T, path string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
