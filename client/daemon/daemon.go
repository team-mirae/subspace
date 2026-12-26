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
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/team-mirae/subspace/client/bypass"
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
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/client/control"
	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/client/meshdns"
	"github.com/team-mirae/subspace/client/meshtime"
	"github.com/team-mirae/subspace/client/oshook"
	"github.com/team-mirae/subspace/client/pq"
	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/client/sshd"
	"github.com/team-mirae/subspace/client/state"
	"github.com/team-mirae/subspace/core"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/keyx"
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
	// GateSocket answers only "gate" (midway's route fetch), so that
	// midway's user needn't be in the CLI socket's group. It is owned by
	// GateGroup (mode 0660) if that group exists, else root only. Empty
	// disables it.
	GateSocket string
	GateGroup  string
	// AllowDevUpdate lets `subspace update` replace this build with a
	// release although its own version can't be placed among the releases
	// (a "dev" build, a bare commit): such a build then counts as older
	// than every release. Without it the update is refused: there is no
	// telling whether what is offered is an upgrade (finding #71). It is
	// for test meshes that update a development build.
	AllowDevUpdate bool
}

// DefaultSocket is the CLI socket path.
const DefaultSocket = "/var/run/subspace.sock"

// DefaultGateSocket and DefaultGateGroup are the gate socket's defaults.
const (
	DefaultGateSocket = "/var/run/subspace-gate.sock"
	DefaultGateGroup  = "midway"
)

// Daemon is the running node agent.
type Daemon struct {
	cfg Config
	// exitChoice is the exit node chosen (st.ExitNode, st.ExitHold),
	// readable without d.mu (applyLocked). It is a copy: whatever changes
	// the choice in the state (SetExit, Logout) stores it here too.
	exitChoice atomic.Pointer[exitPick]
	// exitID is the node id of the exit node chosen (state.ExitNodeID): ""
	// until the name has been seen in a map. pins are the peers' keys as
	// first seen (pinStore).
	exitID atomic.Pointer[string]
	// orders are the orders of the routes to peers, by node id
	// (st.PathOrders), read without mu.
	orders atomic.Pointer[map[string][]netip.Addr]
	// tests are the last tests of routes (subspace path test).
	testMu sync.Mutex
	tests  map[routeKey]relaynet.RouteTest
	pins   *pinStore
	log    *slog.Logger
	// clock is the coordinator's time, which the messages between nodes are
	// dated by. The control client of each session keeps it right (askTime).
	clock *meshtime.Clock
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

	// relMu is held while the highest release sequence offered is compared
	// and replaced (releaseFreshness).
	relMu sync.Mutex

	// gate is what midway was last given, and the long-poll for what
	// comes after it (GateConfig).
	gate gateState

	// sshWin holds each local user's SSH touch-window tokens (SSHCertFor).
	sshWin sshWindows
}

// restoreDNS undoes what an earlier daemon process left of the system's DNS
// configuration (a variable so that no test touches the system's).
var restoreDNS = oshook.RestoreDNS

// dropExitGuard takes away what an earlier daemon process left to hold the
// node's traffic to an exit node (a variable for the same reason).
var dropExitGuard = datapath.DropExitGuard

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
	d := &Daemon{cfg: cfg, log: cfg.Log, st: st, pins: newPinStore(st.Pins), clock: meshtime.New(cfg.Log)}
	d.clock.Load(cfg.StateDir)
	d.exitChoice.Store(&exitPick{name: st.ExitNode, hold: st.ExitHold})
	d.exitID.Store(&st.ExitNodeID)
	d.loadOrders(st)
	return d, nil
}

// Run serves the CLI socket and, if the node is enrolled and was up,
// brings the tunnel up. It returns when ctx is done.
func (d *Daemon) Run(ctx context.Context) error {
	// A daemon that answers on the socket is not this one's to replace:
	// before anything here touches the system (the DNS settings below are
	// that daemon's while it runs).
	if err := CheckNoOtherDaemon(d.cfg.Socket, OtherDaemonTimeout); err != nil {
		return err
	}
	// Then: a process before this one may have ended (a crash, a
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
	d.pauseLocked()
	d.mu.Unlock()
	// (After the session: nothing is dated later than this any more.)
	if err := d.clock.Save(d.cfg.StateDir); err != nil {
		d.log.Warn("saving the coordinator's time for the next start", "err", err)
	}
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
	d *Daemon
	// exit is what this session does about exit nodes (s.mu; exit.go).
	exit exitState
	// ctx ends with the session (cancel): its loops and its calls to the
	// coordinator end with it.
	ctx    context.Context
	cancel context.CancelFunc
	dp     datapath.Datapath
	pq     pqExchange
	static *keyx.Static
	key    []byte // pinned coordinator Ed25519 key
	// instance is this session's token (api.SyncRequest.Instance): random,
	// new each time the tunnel comes up, and sent with every report. Peers
	// that see another one know this daemon started over.
	instance string

	// dns is the DNS stub (s.mu; nil while its address couldn't be listened
	// on: watchDNS tries again).
	dns            *meshdns.Server
	dnsHook        oshook.DNSHook
	dnsKey         string // what the last installed map asked for (dnsWant)
	dnsAll         bool   // the stub takes all of the system's queries
	dnsCaptureSaid string // last capture-listener error logged
	dnsCaptureOwed bool   // ... and the map wants what that listener is for: tried again (watchDNS)
	dnsErr         string // why there is no mesh DNS, or no hook for it ("" when installed)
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
	sock  *relaynet.Sock // userspace datapath: the shared WireGuard socket
	// fwd (kernel datapath) holds the loopback endpoints for relayed peers.
	// The relay manager, which is made before it, delivers to it.
	fwd   atomic.Pointer[relaynet.Forwarder]
	byKey map[wireguard.PublicKey]string // peer WireGuard key -> node id (current map)
	// links is what the session's parts ask of each other (wiring.go).
	links *links
	// behindNAT, if set, says whether this host is behind NAT (tests; it is
	// read off the host's addresses otherwise: natted).
	behindNAT func() bool
	// What the exit side asks of the system, if set (tests; exit.go): the
	// physical interface with the default route, pinning the daemon's
	// sockets to it, and the address a packet to a resolver leaves from.
	exitDefault func(skip string) (bypass.Iface, error)
	exitPin     func(on bool, ifc bypass.Iface) error
	sourceFor   func(netip.AddrPort) netip.Addr
	// ownFallback are the map's fallback resolvers as last installed, for
	// the daemon's own lookups (ownResolvers), which don't take s.mu.
	ownFallback atomic.Pointer[[]netip.AddrPort]

	ssh sshServer
	// sshNeedsGuard: the managed sshd is not started while the mesh address
	// is not shielded from the machine's other networks (see reconcileSSH).
	sshNeedsGuard bool
	sshPoke       chan struct{} // reconcile the managed sshd now
	resync        chan struct{} // cut the current long-poll short (e.g. the SSH port changed)
	maintPoke     chan struct{} // something the maintenance loop waits for has moved
	pathPoke      chan struct{} // the path loop is to look at the peers now

	// How long failed steps wait for their next try, and the loops' own
	// waits (tests shorten these).
	applyTimes applyTimes
	renewTimes renewTimes
	syncTimes  syncTimes
	asking     atomic.Bool // the coordinator is being asked for the time (askTime)
	pathTimes  pathTimes
	dnsTimes   dnsTimes
	netTimes   netTimes
	// maintRuns, sshRuns, dnsRuns and pathLooks count the passes of the
	// maintenance loop, the ssh loop and the DNS watch, and the path loop's
	// looks; kicks, the times the session was told of a sleep or another
	// network (kick), which the sync loop also reads (a network change ends
	// the wait after a sync that got no answer). The others are for tests.
	maintRuns, sshRuns, dnsRuns, pathLooks, kicks atomic.Uint64
	// netEvents, netSig and netNow, if set, stand in for the kernel's
	// announcements of network changes, for what says where the machine is,
	// and for the clock that shows a sleep (tests; see watchNetwork).
	netEvents func(done <-chan struct{}) <-chan struct{}
	netSig    func() string
	netNow    func() time.Time
	// renewing is held by the renewal under way (renew); the sync loop
	// waits for it before each sync.
	renewing gate
	// kem keeps the peers' ML-KEM keys, which the coordinator sends once
	// and names by hash afterwards (takeMap).
	kem *control.KEMKeys

	mu sync.Mutex
	// signed is the last map taken from the coordinator, or from the state
	// at the start, as it was signed: the one whose peers' keys kem keeps.
	// The coordinator may send the next as what changed in it
	// (syncRequest). It stays when the map in force is given up (its lease
	// ran out, the node was refused): it is what the next map is made from,
	// not a map to go by.
	signed *api.SignedNetMap
	// client is the control client for every call to the coordinator, and
	// clientLeaf the node certificate it was made with. A renewal replaces
	// both, and so does anything that wants new connections (newClient).
	client     *control.Client
	clientLeaf []byte
	netmap     *api.NetMap
	// The lease of netmap: leaseLeft is how long it had to run when the map
	// became the session's, at leaseAt (leaseValidLocked). lapsed: the map
	// was last applied with its lease over.
	leaseAt   time.Time
	leaseLeft time.Duration
	lapsed    bool
	psks      map[wireguard.PublicKey]wireguard.PresharedKey
	addr      netip.Addr
	// instances are the peers' session tokens as the maps last gave them
	// (api.Peer.Instance): another one for a peer means its daemon started
	// over; versions are their client versions, kept for the same reason
	// (a peer updated from a client that sent no token). restarted are the
	// peers that started over and are still owed a handshake from this
	// side (and, on kernel WireGuard, the end of their old session), when
	// the next PSK for them is installed. nudge sends the datagram that
	// starts it (nudgePeer; tests replace it).
	instances map[wireguard.PublicKey]string
	versions  map[wireguard.PublicKey]string
	restarted map[wireguard.PublicKey]bool
	nudge     func(mesh netip.Addr)
	// measured is when the routes to a peer were last probed for a listing.
	measured map[wireguard.PublicKey]time.Time
	// remade are the peers the kernel was made to forget (remakeSilent),
	// with their stats from before.
	remade map[wireguard.PublicKey]datapath.Stats
	// What is wrong, for status: err with the coordinator (the last sync),
	// renewErr with the certificate's renewal, applyErr with applying the
	// map to this system, mapErr with the map itself.
	err, renewErr, applyErr, mapErr string
	// errLogged is the sync error last logged, at errLoggedAt; errRepeats
	// counts the times it came again since without being logged (setErr).
	errLogged   string
	errLoggedAt time.Time
	errRepeats  int
	// sshRefused: why the managed sshd, which is wanted, is not started
	// (the mesh address is not shielded; reconcileSSH). Empty: it is not
	// being refused.
	sshRefused string
	// sysSSH keeps the system sshd that `subspace ssh setup-host`
	// configured bound to this node's current name and tranche CA (nil:
	// not here). After it failed, sysSSHRetry is when it is tried again,
	// and sysSSHSaid what was last logged.
	sysSSH      *sshd.SystemSync
	sysSSHRetry time.Time
	sysSSHSaid  string
	// sysSSHWait, if set, replaces sysSSHRetryAfter (tests).
	sysSSHWait time.Duration
	// keyWarned: how close to their end the node's keys were when that was
	// last logged (keyExpiry's level): each step is logged once.
	keyWarned int
	// An apply that failed: what was last logged of it, how often in a row,
	// and when it is tried again (zero: nothing is owed).
	applySaid    string
	applyTries   int
	applyRetryAt time.Time
	// A renewal that failed: how often in a row, and when it is tried again.
	renewTries   int
	renewRetryAt time.Time
	// saveRetryAt: the state couldn't be saved after a renewal; when that
	// is tried again (zero: nothing is owed).
	saveRetryAt time.Time
}

// errLocked is what status shows as the session's error: the first of its
// errors there is. s.mu is held.
func (s *session) errLocked() string {
	for _, e := range []string{s.err, s.renewErr, s.applyErr, s.mapErr} {
		if e != "" {
			return e
		}
	}
	return ""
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
		d.lastErr = err.Error() + "; run subspace logout, have the node deleted on the coordinator (master node delete), then run subspace up again"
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

// pauseLocked is stopLocked for a tunnel that is to come back: the daemon
// ends or starts anew, or the session failed. A node held to an exit node
// stays held meanwhile, for as long as the datapath leaves its guard in
// place (closeExit): a restart must not send its traffic out directly.
func (d *Daemon) pauseLocked() {
	if d.sess != nil && d.st.Up && exitHeld(d.st) {
		d.sess.mu.Lock()
		d.sess.exit.leave = true
		d.sess.mu.Unlock()
	}
	d.stopLocked()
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
	// Whoever is applying a map just now finishes first, and nothing is
	// applied after this: with the session over, applyLocked configures
	// nothing, so what is taken away below stays away (a DNS hook installed
	// again after its removal would point the system at a stub that is
	// gone). The stub is read here for the same reason: watchDNS may be
	// starting it, and closes its own once it sees the session over.
	s.mu.Lock()
	stub := s.dns
	s.mu.Unlock()
	s.closeExit()
	if s.rel != nil {
		s.rel.Close()
	}
	if f := s.fwd.Load(); f != nil {
		f.Close()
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
	if stub != nil {
		stub.Close()
	}
	if s.dp != nil {
		s.dp.Close()
	}
}

// bareSession is a session on dp with what every session starts from: its
// channels, an empty PSK table, the pinned coordinator key, and the ML-KEM
// keys kept from the last run. Its parts (the PQ manager, the relays, the
// sshd, the DNS hook, the control client) are the caller's to add. The
// daemon's lock is held.
func (d *Daemon) bareSession(dp datapath.Datapath, static *keyx.Static) *session {
	ctx, cancel := context.WithCancel(context.Background())
	var token [8]byte
	rand.Read(token[:])
	return &session{d: d, ctx: ctx, cancel: cancel, dp: dp, static: static, key: d.st.CoordinatorKey, psks: map[wireguard.PublicKey]wireguard.PresharedKey{},
		sshPoke: make(chan struct{}, 1), resync: make(chan struct{}, 1), maintPoke: make(chan struct{}, 1), pathPoke: make(chan struct{}, 1),
		kem: control.NewKEMKeys(d.st.KEMKeys), instance: hex.EncodeToString(token[:]), sshNeedsGuard: true,
		instances: map[wireguard.PublicKey]string{}, versions: map[wireguard.PublicKey]string{}, restarted: map[wireguard.PublicKey]bool{},
		remade: map[wireguard.PublicKey]datapath.Stats{}}
}

// pqExchange is the PQ manager as the session drives it (*pq.Manager; tests
// put a recorder around it).
type pqExchange interface {
	SetPeers(peers []pq.Peer)
	Renew(peer wireguard.PublicKey)
	KickAll()
	Established(peer wireguard.PublicKey) time.Time
	Path(peer wireguard.PublicKey) string
	FailedClosed(peer wireguard.PublicKey) bool
	Close()
}

// applyStored applies the map kept from the last run, if the pinned key
// signed it. With its lease over it still gives the address, the mesh
// ranges and the mesh domain, and the names that must not be looked up
// anywhere else meanwhile.
//
// A stored map may name ML-KEM keys by their hash; the keys are stored
// beside it. If one is not there (a state file another version wrote, or a
// damaged one), there is nothing to configure that peer from: the map is
// applied in its closed form, and the first sync, which then names version
// 0, is answered with every key.
func (s *session) applyStored(sm *api.SignedNetMap) {
	if sm == nil {
		return
	}
	m, err := sm.Verify(s.key)
	if err != nil {
		return
	}
	until := m.LeaseExpires
	lacking := s.kem.Resolve(m)
	if len(lacking) > 0 {
		s.d.log.Warn("the stored network map names ML-KEM keys that are not stored with it; starting without peers until the coordinator sends them", "peers", len(lacking))
		until = time.Now()
	} else {
		s.mu.Lock()
		s.signed = sm
		s.mu.Unlock()
	}
	if !time.Now().Before(until) {
		s.mu.Lock()
		s.closedNames = meshdns.ShortNames(m)
		s.mu.Unlock()
		m = closedMap(m, until)
	}
	s.apply(s.pinned(m))
}

func (s *session) installPSK(peer wireguard.PublicKey, psk wireguard.PresharedKey, rekey bool) {
	s.mu.Lock()
	s.psks[peer] = psk
	restarted := s.restarted[peer]
	delete(s.restarted, peer)
	var mesh netip.Addr
	if restarted && s.netmap != nil {
		for _, p := range s.netmap.Peers {
			if string(p.WGPublicKey) == string(peer[:]) {
				mesh = p.MeshIP4
			}
		}
	}
	nudge := s.nudge
	s.mu.Unlock()
	// Where a relay carried the exchange, the handshake it is for may do
	// better to begin there too.
	if m, paths := s.links.pq.Load(), s.links.paths.Load(); m != nil && paths != nil && m.Path(peer) == pq.PathRelay {
		if ep, ok := paths.AnsweredByRelay(relaynet.Key(peer), time.Now()); ok {
			if err := s.dp.SetEndpoint(peer, ep); err != nil {
				s.d.log.Debug("set endpoint", "err", err)
			}
			poke(s.pathPoke)
		}
	}
	// For a peer whose daemon started over (applyLocked marked it), the
	// handshake starts from this side whichever of the two made the PSK:
	// the peer has lost this node's address with its sessions, and toward
	// a peer it may only answer the map gives it none (finding #37).
	if err := s.dp.SetPSK(peer, psk, rekey || restarted); err != nil {
		s.d.log.Warn("set PSK", "peer", peer.String(), "err", err)
	}
	if !restarted {
		return
	}
	if s.dp.Kind() == "kernel" {
		// The session the kernel holds is dead on the peer's side, and the
		// kernel would go on sending into it until its own rekey. With the
		// session gone, the next packet handshakes, with this PSK.
		if err := s.dp.DropSessions(peer); err != nil {
			s.d.log.Warn("ending the session with a peer that started over; applying the map again", "peer", peer.String(), "err", err)
			s.retryApplyNow()
		}
	}
	// And that next packet is sent now: one datagram to the peer's discard
	// port through the tunnel. The kernel can't be told to handshake, and
	// without it a connection on which only the peer has something to say
	// (it answers, then closes) would hang until this node spoke.
	if mesh.IsValid() {
		if nudge == nil {
			nudge = nudgePeer
		}
		go nudge(mesh)
	}
}

// nudgePeer sends one byte to a peer's mesh address, UDP port 9 (discard),
// so that this node's WireGuard has a packet for it and handshakes.
// Nothing listens there, and the peer's filter drops the datagram unless
// its policy admits the port; the handshake and the authenticated packet
// are what it is for (the peer learns where this node is).
func nudgePeer(mesh netip.Addr) {
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(mesh, 9)))
	if err != nil {
		return
	}
	defer c.Close()
	c.SetWriteDeadline(time.Now().Add(time.Second))
	c.Write([]byte{0})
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

// dnsWant identifies the DNS installation a map asks for, so an unchanged
// map doesn't reinstall.
func (s *session) dnsWant(m *api.NetMap) string {
	domain, search := s.dnsDomains(m)
	return fmt.Sprint(domain, search, fallbackResolvers(m), s.exit.namesHeld())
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
	s.ownFallback.Store(&fallback)
	// So it does while the node's internet traffic is held to an exit
	// node, fallback resolvers or none: the stub then asks only resolvers
	// that are reached through the tunnel (exitDNSLocked), and the system's
	// own would be asked directly otherwise.
	all := len(fallback) > 0 || s.exit.namesHeld()
	s.dnsCaptureOwed = false
	if a := s.dnsHook.CaptureListen(); all && a.IsValid() && !s.dns.Listening(a) {
		if err := s.dns.AddListener(a); err != nil {
			if msg := err.Error(); msg != s.dnsCaptureSaid {
				s.d.log.Warn("mesh DNS can't take the system's DNS; leaving it as it is, and trying again", "listen", a, "err", err)
				s.dnsCaptureSaid = msg
			}
			all = false
			s.dnsCaptureOwed = true // watchDNS tries the address again
		}
	}
	if all {
		s.dns.SetFallback(fallback)
	} else {
		s.dns.SetFallback(nil)
	}
	s.dnsAll = all
	s.dns.SetUpstreamSource(s.dnsHook.Upstreams)
	s.dns.SetSearched(len(search) > 0 && s.dnsHook.Searches())
	return s.dnsHook.Install(s.dp.Interface(), domain, search, all)
}

// dnsDomains returns the map's mesh and search domains, cleaned for the
// DNS hook; search domains it had to drop are logged once per map.
func (s *session) dnsDomains(m *api.NetMap) (string, []string) {
	domain, search, dropped := oshook.CleanDomains(m.MeshDomain, meshdns.SearchOrder(m))
	if len(dropped) > 0 {
		said := "dropped " + strings.Join(dropped, " ")
		if said != s.dnsDropSaid {
			s.d.log.Warn("ignoring invalid search domains from the coordinator", "domains", dropped)
			s.dnsDropSaid = said
		}
	}
	return domain, search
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

// SavedMeshRanges are the mesh ranges of the network map saved in the
// state in dir, as the daemon routes them (meshRanges): the ranges a
// daemon that ran from that state put unreachable routes beneath. None
// when the node is not enrolled, has no map, or the map is not signed by
// the coordinator the node pinned. Uninstall removes those routes only,
// with the daemon gone.
func SavedMeshRanges(dir string) []netip.Prefix {
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err != nil {
		return nil
	}
	st, err := state.Load(dir)
	if err != nil || !st.Enrolled || st.NetMap == nil {
		return nil
	}
	m, err := st.NetMap.Verify(st.CoordinatorKey)
	if err != nil {
		return nil
	}
	return meshRanges(m.MeshRanges)
}

// SavedExitHeld reports whether the state in dir has the node's tunnel up
// and its traffic held to an exit node: once the daemon has stopped,
// however it did, what holds the traffic stays for a restart
// (datapath.RemoveLeftovers).
func SavedExitHeld(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err != nil {
		return false
	}
	st, err := state.Load(dir)
	return err == nil && st.Enrolled && st.Up && exitHeld(st)
}

// usableEndpoints keeps the candidates of a peer this node can send
// WireGuard packets to (finding #30: one with a zone made the kernel refuse
// the whole peer update). Addresses inside the mesh are no underlay
// either: they would loop into the tunnel. Nor are the addresses that
// stand for a peer through a relay (relaynet.IsVirtual), which a peer
// could otherwise list to have this node send its traffic to another peer,
// nor the IPv4 "this network" block and the broadcast address.
func usableEndpoints(in []netip.AddrPort, mesh []netip.Prefix) []netip.AddrPort {
	var out []netip.AddrPort
	for _, e := range in {
		ip := e.Addr()
		if !e.IsValid() || ip.Zone() != "" || e.Port() == 0 {
			continue
		}
		ip = ip.Unmap()
		e = netip.AddrPortFrom(ip, e.Port())
		if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
			relaynet.IsVirtual(e) || thisNetwork.Contains(ip) || ip == broadcast4 ||
			slices.ContainsFunc(mesh, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			continue
		}
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

var (
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	broadcast4  = netip.AddrFrom4([4]byte{255, 255, 255, 255})
)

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

// sshLoop keeps the managed sshd in the wanted state (reconcileSSH). It
// acts when something changes: the node setting or the map (sshPoke), sshd
// exiting by itself, and the time the manager names for its next look (a
// retry after a failure, the host certificate's renewal). It used to
// reconcile every minute whether anything had happened or not (finding
// W1).
func (s *session) sshLoop(ctx context.Context) {
	t := time.NewTimer(time.Hour)
	defer t.Stop()
	// Read before the first reconcile, so a guard that changes right after
	// it is a change the watcher sees.
	go s.watchGuard(ctx, datapath.GuardChanges(s.dp), datapath.GuardErr(s.dp) == nil)
	for {
		s.reconcileSSH(ctx)
		next := s.ssh.Next()
		// The system sshd's retry and renewal (setup-host), which is all
		// there is by the clock when the managed sshd is off: its retry
		// after a failure used to wait for the next map change, and a quiet
		// mesh left it trusting no CA (round-7 #204). (A time already past,
		// which Sync didn't act on, is a minute from now: it must not make
		// this loop busy.)
		if sys := s.sysSSHNext(); !sys.IsZero() {
			if now := time.Now(); !sys.After(now) {
				sys = now.Add(time.Minute)
			}
			if next.IsZero() || sys.Before(next) {
				next = sys
			}
		}
		if next.IsZero() {
			t.Stop() // sshd is off: nothing to wait for but a change
		} else {
			// (No sooner than a second: a time that is already past must not
			// make this a busy loop. No later than the maintenance loop's
			// longest sleep, for the same reason as there: the timer's clock
			// stops while the machine sleeps, and the certificate's doesn't.)
			t.Reset(min(max(time.Until(next), time.Second), maintainMax))
		}
		s.sshRuns.Add(1)
		select {
		case <-ctx.Done():
			s.ssh.Stop()
			return
		case <-t.C:
		case <-s.sshPoke:
		case <-s.ssh.Exited():
		}
	}
}

// guardPoll is how often watchGuard looks at the guard of a datapath that
// doesn't tell when it changes (a variable for tests).
var guardPoll = 5 * time.Second

// watchGuard pokes the ssh loop when the mesh address becomes shielded or
// stops being so (datapath.GuardErr): on macOS IP forwarding is turned on
// and off by other programs and pf reloaded, and on Linux another program
// removes the policy table. The datapath looks after its guard and says
// when it found it otherwise (datapath.GuardChanges); it used to be asked
// every 5 s as well.
//
// Every word from the datapath goes on to the ssh loop, which asks for
// itself. Comparing with an answer of this function's own would lose a
// change: the ssh loop may have stopped sshd on an answer that was never
// seen here, because the guard was back by the time the word was heard.
//
// changes is nil for a datapath that can't tell. was is the guard as the
// caller saw it before its own first look, for that one.
func (s *session) watchGuard(ctx context.Context, changes <-chan struct{}, was bool) {
	if !s.sshNeedsGuard {
		return
	}
	var tick <-chan time.Time
	if changes == nil {
		t := time.NewTicker(guardPoll)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-changes:
			poke(s.sshPoke)
		case <-tick:
			if now := datapath.GuardErr(s.dp) == nil; now != was {
				was = now
				poke(s.sshPoke)
			}
		}
	}
}

// reconcileSSH moves the managed sshd toward what is wanted: on (the node
// setting) with a live, non-quarantined map and a mesh address that only
// the tunnel reaches.
//
// sshd listens on the mesh address, and the mesh's policy is applied to
// what arrives through the tunnel. While the address can be reached from
// the machine's other networks too (datapath.GuardErr), hosts there would
// reach sshd past the policy, so it isn't started, and one that runs is
// stopped (finding #62). On Linux that is a rule of the datapath's that is
// missing; on macOS, the datapath's pf anchor missing while IP forwarding is
// on (Internet Sharing, a virtual machine's shared network), which turns off
// the kernel's own check. The operator may accept that and run it anyway
// (SSHServerUnguarded).
func (s *session) reconcileSSH(ctx context.Context) {
	s.d.mu.Lock()
	on, unguardedOK := !s.d.st.SSHServerOff, s.d.st.SSHServerUnguarded
	s.d.mu.Unlock()
	var unguarded string
	if s.sshNeedsGuard && !unguardedOK {
		if err := datapath.GuardErr(s.dp); err != nil {
			unguarded = err.Error()
		}
	}
	s.mu.Lock()
	m, addr, live := s.netmap, s.addr, s.leaseValidLocked(time.Now())
	w := sshd.Want{Addr: addr}
	if m != nil {
		w.On = on && !m.Quarantined && live
		w.Tranche, w.FQDN = m.Self.Tranche, m.Self.FQDN
	}
	if !w.On {
		unguarded = "" // not wanted anyway: nothing is being refused
	}
	if unguarded != "" {
		w.On = false
		if unguarded != s.sshRefused {
			s.d.log.Error("not starting the ssh server", "err", unguarded)
		}
	}
	s.sshRefused = unguarded
	var fqdn string
	if m != nil {
		fqdn = m.Self.FQDN
	}
	s.mu.Unlock()
	before := s.ssh.Port()
	s.ssh.Reconcile(ctx, w)
	if s.ssh.Port() != before {
		poke(s.resync)
	}
	if fqdn != "" {
		// The address configured on the interface, not the map's: they
		// differ while setting the map's failed (or it is outside the mesh's
		// ranges), and sshd made to listen on an address the host lacks exits
		// at its reload (round-7 #202).
		s.syncSystemSSH(ctx, fqdn, addr)
	}
}

// sysSSHRetryAfter is how long after a failure the system sshd's refresh
// is tried again (it is disabled meanwhile).
const sysSSHRetryAfter = 10 * time.Minute

// syncSystemSSH brings the system sshd setup-host configured in line with
// the node's name in the map (sshd.SystemSync): after a rename or a move
// to another tranche it would go on accepting certificates for the old
// name from the old tranche's CA, which another node can now hold. It also
// renews that sshd's host certificate when due. addr is the mesh address
// configured on the interface.
func (s *session) syncSystemSSH(ctx context.Context, fqdn string, addr netip.Addr) {
	if s.sysSSH == nil || time.Now().Before(s.sysSSHRetry) {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	res, err := s.sysSSH.Sync(cctx, fqdn, addr)
	cancel()
	retryAfter := sysSSHRetryAfter
	if s.sysSSHWait > 0 {
		retryAfter = s.sysSSHWait
	}
	const sys = "system sshd (subspace ssh setup-host): "
	switch {
	case res == sshd.SystemStillTrusted:
		// Logged at every try, not once: the old name's certificates are
		// accepted there until someone acts (round-7 #202).
		s.sysSSHRetry, s.sysSSHSaid = time.Now().Add(retryAfter), err.Error()
		s.d.log.Error(sys+"could not bind it to this node's current name, and could NOT empty its subspace user CA file: "+
			"it STILL TRUSTS the old user CA and accepts certificates for the node's old name, which another node may hold now. "+
			"An administrator must act now: empty or remove the user CA file (TrustedUserCAKeys) and reload sshd, then re-run sudo subspace ssh setup-host",
			"fqdn", fqdn, "err", err)
	case err != nil:
		s.sysSSHRetry = time.Now().Add(retryAfter)
		if said := err.Error(); said != s.sysSSHSaid {
			s.sysSSHSaid = said
			msg := sys + "could not check it against this node's current name; re-run sudo subspace ssh setup-host"
			switch res {
			case sshd.SystemDisabled:
				msg = sys + "could not bind it to this node's current name, so it trusts no subspace user CA now; trying again in " +
					retryAfter.String() + ", or re-run sudo subspace ssh setup-host"
			case sshd.SystemCurrent:
				msg = sys + "could not renew its host certificate; it keeps the one it has until that ends, and is tried again in " + retryAfter.String()
			}
			s.d.log.Error(msg, "fqdn", fqdn, "err", said)
		}
	case res == sshd.SystemRefreshed:
		s.sysSSHRetry, s.sysSSHSaid = time.Time{}, ""
		s.d.log.Warn(sys+"this node's name or tranche changed; host certificate, user CA and principals now follow it", "fqdn", fqdn)
	case res == sshd.SystemCertRenewed:
		s.sysSSHRetry, s.sysSSHSaid = time.Time{}, ""
		s.d.log.Info(sys+"host certificate renewed", "fqdn", fqdn, "next_renewal", s.sysSSH.Next())
	default:
		s.sysSSHRetry, s.sysSSHSaid = time.Time{}, ""
	}
}

// sysSSHNext is when the ssh loop next looks at the system sshd by the
// clock (zero: not until something changes): the retry after a failure,
// else its host certificate's renewal.
func (s *session) sysSSHNext() time.Time {
	if s.sysSSH == nil {
		return time.Time{}
	}
	if !s.sysSSHRetry.IsZero() {
		return s.sysSSHRetry
	}
	return s.sysSSH.Next()
}

// SetSSHServer turns the managed sshd on or off and persists the choice.
// unguarded (with on) runs it even while the mesh address can be reached
// from the machine's other networks (reconcileSSH); on alone takes that
// back.
func (d *Daemon) SetSSHServer(on, unguarded bool) (Status, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.st.SSHServerOff, d.st.SSHServerUnguarded = !on, on && unguarded
	err := d.st.Save()
	if err != nil {
		err = fmt.Errorf("in effect until the daemon's next start only: it can't be saved: %w", err)
	}
	if d.sess != nil {
		poke(d.sess.sshPoke)
	}
	return d.statusLocked(), err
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
	res, err := c.PollEnroll(ctx, resp.DeviceCode, resp.PollEvery())
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.enroll != info {
		// Cancelled by a logout, or replaced by a later request: this one
		// was made with keys the state no longer holds. Storing its
		// certificate next to the new keys locked a node out (2026-11-26).
		if err == nil {
			d.log.Warn("an enrollment was approved after this node dropped it; delete that node on the coordinator (master node delete)", "node", res.FQDN)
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
		d.lastErr = "enrollment: " + err.Error() + "; have the node deleted on the coordinator (master node delete) and run subspace up again"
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

// Down takes the tunnel down (the node stays enrolled). An error means that
// it is down now and not for good: the daemon's next start brings it up.
func (d *Daemon) Down() (Status, error) {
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
	d.removeBackstopsLocked()
	d.stopLocked()
	d.releaseExit()
	os.Remove(d.flowFile()) // taken down on purpose: nothing carries over
	d.st.Up = false
	if err := d.st.Save(); err != nil {
		d.log.Error("down can't be saved", "err", err)
		return d.statusLocked(), fmt.Errorf("the tunnel is down, but that can't be saved, and the daemon's next start brings it up again: %w", err)
	}
	return d.statusLocked(), nil
}

// removeBackstopsLocked takes away the unreachable routes the datapath put
// beneath the mesh ranges, which outlive the tunnel on a restart or a
// crash (datapath.RemoveBackstops): the tunnel is being taken down on
// purpose. d.mu is held.
func (d *Daemon) removeBackstopsLocked() {
	if d.sess == nil || d.sess.dp == nil {
		return
	}
	if err := datapath.RemoveBackstops(d.sess.dp); err != nil {
		d.log.Warn("removing the unreachable routes beneath the mesh ranges", "err", err)
	}
}

// Logout takes the tunnel down and forgets the enrollment and keys. An error
// means that they are still on the disk: this process has forgotten them, and
// the next one is enrolled again.
func (d *Daemon) Logout() (Status, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.removeBackstopsLocked()
	d.stopLocked()
	d.releaseExit()
	os.Remove(d.flowFile())
	// What the managed sshd trusted came from the coordinator of this
	// enrollment and ends with it, its host key included.
	if err := sshd.Forget(d.sshDir()); err != nil {
		d.log.Warn("removing the managed sshd's files", "err", err)
	}
	// A request still waiting for approval carries the keys discarded here.
	d.cancelEnrollLocked()
	// Whatever enrollment comes next may be with another coordinator.
	d.gate.mu.Lock()
	d.gate.held = nil
	d.gate.mu.Unlock()
	d.sshWin.clear()
	d.st.Reset()
	// The choice of exit node goes with the enrollment it was made under,
	// here as in the state: the next network's map may name an exit of the
	// same name, and nobody chose that one.
	d.exitChoice.Store(&exitPick{})
	d.exitID.Store(new(string))
	d.loadOrders(d.st)
	d.pins.clear()
	if err := d.st.Discard(); err != nil {
		d.log.Error("logout can't be saved", "err", err)
		return d.statusLocked(), fmt.Errorf("NOT logged out for good: this node's keys and certificate are still in %s, and the daemon's next start uses them again: %w; "+
			"have the node deleted on the coordinator (master node delete), and remove that directory", d.cfg.StateDir, err)
	}
	return d.statusLocked(), nil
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
	// KeyWarning: the node's keys end within 30 days, or have ended: when,
	// and what to do about it (empty before that; keyExpiry).
	KeyWarning string `json:"key_warning,omitempty"`
	DNS        string `json:"dns,omitempty"`
	DNSMethod  string `json:"dns_method,omitempty"`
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
	RouteErrors []string `json:"route_errors,omitempty"`
	// GuardError: why the node's mesh address is reachable from the
	// machine's other networks, where no mesh policy applies (empty: it is
	// reachable through the tunnel only). The managed sshd is not started
	// while this is set, unless the operator said so (SSHServerUnguarded).
	GuardError string `json:"guard_error,omitempty"`
	// KeyChanges names the peers left out of the map because their keys
	// are not the ones their node id had before (pinStore): the
	// coordinator never changes a node's keys.
	KeyChanges []string `json:"key_changes,omitempty"`
	// Exit: the exit node chosen (subspace exit) and in effect. ExitHold:
	// its traffic is held back while the exit is unavailable. ExitActive:
	// internet traffic goes through it now. ExitBlocked: it does not, and
	// goes nowhere: it is held in the tunnel and dropped there until the
	// exit is available again or `subspace exit off` sends it out directly.
	// Neither: internet traffic goes out directly (no exit chosen, the
	// tunnel down, the exit unavailable and not held to, or the choice
	// can't be put into effect). ExitError says why a chosen exit is not
	// in use; ExitWarning what is not covered while one is chosen (IPv6
	// that could not be routed into the tunnel, DNS that could not be
	// taken over).
	Exit        string `json:"exit,omitempty"`
	ExitHold    bool   `json:"exit_hold,omitempty"`
	ExitActive  bool   `json:"exit_active,omitempty"`
	ExitBlocked bool   `json:"exit_blocked,omitempty"`
	ExitError   string `json:"exit_error,omitempty"`
	ExitWarning string `json:"exit_warning,omitempty"`
	// ExitClients: this node is an exit node, forwarding for that many
	// nodes. ExitServeError: why it is not forwarding for the nodes the
	// map names (its table can't be installed, forwarding can't be turned
	// on, the datapath can't). ExitServeWarning: what it does without while it
	// is (its kernel can't limit the clients' connections).
	ExitClients      int       `json:"exit_clients,omitempty"`
	ExitServeError   string    `json:"exit_serve_error,omitempty"`
	ExitServeWarning string    `json:"exit_serve_warning,omitempty"`
	SSHServer        sshd.Info `json:"ssh_server"`
	// PublicAddr is the address the coordinator sees this node's syncs come
	// from (the map's self.public_addr): the coordinator's claim, shown and
	// nothing else. Empty until a map says one.
	PublicAddr string `json:"public_addr,omitempty"`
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

// PeerInfo is one peer's state. A peer this node may not open connections
// to (MayOpen false) has no FQDN and no tranche here, and its mesh address
// for a name: the map says no more about it (v0.5.8).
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
	// PQPath is the way the last key exchange with the peer went: on the
	// direct path WireGuard has (wireguard), between the exchange's own
	// ports (direct) or through a relay.
	PQPath string `json:"pq_path,omitempty"`
	Path   string `json:"path"` // direct | punched | relay | none
	Relay  string `json:"relay,omitempty"`
	// PathWhy says why there is no path, or why it is the relay: "idle" for
	// a peer nothing is being sent to, which says nothing about its path.
	PathWhy string `json:"path_why,omitempty"`
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
}

// Status returns the current state.
func (d *Daemon) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.statusLocked()
}

func (d *Daemon) statusLocked() Status {
	st := Status{Version: core.Version, Enrolled: d.st.Enrolled, Up: d.st.Up, Server: d.st.Server, FQDN: d.st.FQDN,
		Enroll: d.enroll, Error: d.lastErr, Exit: d.st.ExitNode, ExitHold: d.st.ExitNode != "" && d.st.ExitHold}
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
	// So is a mesh address that hosts on the machine's other networks can
	// reach, past the mesh's policy (finding #62).
	if err := datapath.GuardErr(s.dp); err != nil {
		st.GuardError = err.Error()
	}
	st.KeyChanges = d.pins.names()
	// And whether an exit node's host still forwards for its clients.
	serveErr, serveWarn := datapath.ExitErr(s.dp), datapath.ExitWarning(s.dp)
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
	if e := s.errLocked(); e != "" {
		st.Error = e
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
	s.addRemadeLocked(stats)
	st.peersLocked(s, stats, now)
	s.exitStatusLocked(&st, serveErr, serveWarn)
	if s.sshRefused != "" && st.SSHServer.Port == 0 {
		// On, and not started: say why (reconcileSSH).
		st.SSHServer.State, st.SSHServer.Error = "error", "not started: "+s.sshRefused+" (sudo subspace ssh server unguarded runs it anyway)"
	}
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
		// The address as parsed, never the map's text. One with a zone is
		// not an address the coordinator can have seen, and a zone is free
		// text: left out.
		if a := m.Self.PublicAddr.Unmap(); a.IsValid() && m.Self.PublicAddr.Zone() == "" && !a.IsUnspecified() && !a.IsMulticast() {
			st.PublicAddr = a.String()
		}
		st.MapVersion, st.MapLease, st.Quarantined, st.KeyExpires = m.Version, m.LeaseExpires, m.Quarantined, m.Self.KeyExpiresAt
		_, st.KeyWarning = keyExpiry(m.Self.Name, m.Self.KeyExpiresAt, now)
		for _, p := range m.Peers {
			var pk wireguard.PublicKey
			copy(pk[:], p.WGPublicKey)
			if _, configured := s.byKey[pk]; !configured {
				continue // no address in the mesh: no peer (the status error says so)
			}
			ps := stats[pk]
			ip := p.MeshIP4
			if !ip.IsValid() {
				ip = p.MeshIP6
			}
			// A peer this node may not open connections to comes without a
			// name (v0.5.8): its mesh address stands for it.
			pi := PeerInfo{Name: cmp.Or(p.Name, ip.String()), FQDN: p.FQDN, Tranche: p.Tranche, MeshIP: ip.String(), MayOpen: p.MayOpen,
				LastHandshake: ps.LastHandshake, RxBytes: ps.RxBytes, TxBytes: ps.TxBytes, PQEstablished: s.pq.Established(pk), PQPath: s.pq.Path(pk)}
			if ps.Endpoint.IsValid() {
				pi.Endpoint = ps.Endpoint.String()
			}
			pi.Ports = formatPorts(p)
			pi.PQFailed = s.pq.FailedClosed(pk)
			info := s.paths.Info(relaynet.Key(pk), pathStats(ps), now)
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
	s, err := d.session()
	if err != nil {
		return nil, nil, "", err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	pub, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var cr *api.CertResponse
	err = s.call(ctx, func(c *control.Client) (err error) {
		cr, err = c.ServiceCert(ctx, name, pub)
		return err
	})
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

// session returns the tunnel's session, through which every call to the
// coordinator goes (session.call), or an error while the tunnel is down.
func (d *Daemon) session() (*session, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.sess == nil {
		return nil, errors.New("the tunnel is down (subspace up)")
	}
	return d.sess, nil
}

// SSHCert asks the coordinator for an SSH user certificate.
func (d *Daemon) SSHCert(req api.SSHCertRequest) (resp *api.SSHCertResponse, err error) {
	s, err := d.session()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err = s.call(ctx, func(c *control.Client) (err error) {
		resp, err = c.SSHCert(ctx, req)
		return err
	})
	return resp, err
}

// SSHHostCert asks the coordinator for a host certificate.
func (d *Daemon) SSHHostCert(pub string) (resp *api.SSHHostResponse, err error) {
	s, err := d.session()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return s.hostCert(ctx, pub)
}

// hostCert asks the coordinator for a host certificate for the sshd key
// pub (the managed sshd's, or the system's for setup-host).
func (s *session) hostCert(ctx context.Context, pub string) (resp *api.SSHHostResponse, err error) {
	err = s.call(ctx, func(c *control.Client) (err error) {
		resp, err = c.SSHHostCert(ctx, pub)
		return err
	})
	return resp, err
}

// observed lists where this node sees its peers (live direct paths only),
// for the coordinator to offer as candidates to others.
// observedFor is how long after a peer's last handshake the address it came
// from is reported to the coordinator as a candidate.
const observedFor = 15 * time.Minute

func (s *session) observed() []api.ObservedEndpoint {
	stats := s.dp.Stats()
	s.mu.Lock()
	byKey := s.byKey
	s.addRemadeLocked(stats)
	s.mu.Unlock()
	var out []api.ObservedEndpoint
	for k, st := range stats {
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
	// Pinned like the daemon's sockets, so an exit node's routes don't
	// make the tunnel's own address the answer.
	c, err := (&net.Dialer{Control: bypass.Control}).Dial("udp4", "192.0.2.1:9")
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

// useUserspace decides the Linux datapath. Kernel WireGuard owns its UDP
// port, so the daemon can't send or answer hole-punch probes from it: a
// kernel node that falls back to a relay stays relayed. Behind NAT (no
// public address on this host), where punching matters, Linux nodes use the
// userspace datapath like macOS; -kernel / -userspace override.
//
// A node whose internet traffic is held to an exit node (ExitHold) uses the
// userspace datapath too: only it can send that traffic through an exit, or
// hold it back while the exit is unavailable. The daemon's lock is held.
func (d *Daemon) useUserspace() (bool, string) {
	return d.useUserspaceWith(exitPick{name: d.st.ExitNode, hold: d.st.ExitHold})
}

// useUserspaceWith is useUserspace for a node whose choice of exit node is
// pick.
func (d *Daemon) useUserspaceWith(pick exitPick) (bool, string) {
	switch {
	case d.cfg.ForceUserspace:
		return true, "-userspace"
	case d.cfg.ForceKernel:
		return false, "-kernel"
	case runtime.GOOS != "linux":
		return true, "platform"
	case pick.name != "" && pick.hold:
		return true, "internet traffic is held to an exit node (subspace exit), which kernel WireGuard can't do"
	case behindNAT(localEndpoints(0)):
		return true, "behind NAT: hole punching needs the daemon to own the WireGuard port (-kernel to override)"
	}
	return false, ""
}
