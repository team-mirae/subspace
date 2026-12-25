// SPDX-License-Identifier: BSD-2-Clause

// Package pq runs the post-quantum PSK exchange (core/keyx) with every peer
// and injects the results into the datapath (docs/spec.md §2).
//
// The exchange uses its own UDP port: the kernel datapath owns WireGuard's
// port, so PQ messages can't share it there; using a separate port on every
// platform keeps one behavior. Messages (an Init or a response is about
// 3.5 KB under sx1) are split into fragments below typical path MTUs instead
// of relying on IP fragmentation.
//
// PSKs rotate every Rotate (keyx.Rotate, 30 s). The peer with the lower
// WireGuard key is the designated initiator; either side initiates when it
// has no PSK yet, the other side starts a rotation the designated one is a
// few seconds late with, and simultaneous initiations are resolved in favor
// of the lower key, for as long as its exchange is in flight and no longer:
// one that ends unfinished makes way for the peer's (see yield). If no
// exchange succeeds for MaxPSKAge (keyx.MaxAge, 150 s) the peer's PSK is
// replaced with a random one, so the tunnel fails closed instead of ever
// falling back to a zero PSK.
package pq

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"github.com/team-mirae/subspace/client/bypass"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/ahead"
	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Timing and limits.
const (
	Rotate     = keyx.Rotate
	RetryEvery = 5 * time.Second
	// After quickRetries attempts RetryEvery apart with no sign of the peer,
	// the wait doubles up to maxRetryEvery (see retryWait).
	quickRetries  = 3
	maxRetryEvery = 5 * time.Minute
	MaxPSKAge     = keyx.MaxAge
	// lateStart is how long past a PSK's rotation time the side that
	// doesn't hold the lower key waits before it starts the rotation
	// itself: time for the designated side's first attempt and its retry.
	// Only the designated side used to rotate; when its Init couldn't reach
	// the peer (a NAT that forgot the PQ port's mapping while the pair was
	// idle between rotations), nothing happened until the PSK expired on
	// both, at every MaxPSKAge (findings P2). It must stay well below
	// Rotate.
	lateStart = 8 * time.Second
	// leadBy is how long before a PSK's rotation time the other side starts
	// where its exchanges are the ones that need no relay (leads): enough
	// for its Init to be there before the designated side sends its own.
	leadBy = 2 * time.Second

	pendingTTL      = 10 * time.Second // initiator: give up waiting for a Resp
	confirmTTL      = 10 * time.Second // responder: wait this long for InitConf
	lateResp        = 5 * time.Second  // initiator: how long after an exchange its response, come again, says anything
	confResend      = time.Second      // initiator: resend InitConf until acked
	confTries       = 5
	minInitInterval = time.Second // responder: at most one Init per peer per second (but see openInit)
	// answerWait is how long an exchange of our own waits after we took an
	// Init of the peer's: as long as the peer goes on sending the InitConf
	// that completes its exchange (see attemptIn).
	answerWait = (confTries - 1) * confResend
	// yieldWait is how long the designated side starts no exchange of its
	// own after one that ended unfinished while the peer was trying to start
	// its own (see yield): until the peer's next attempt has come, whichever
	// of its two rhythms it keeps (RetryEvery, or waitOut after our last
	// Init), and been answered.
	yieldWait = pendingTTL + answerWait
	// waitOut is how long after an Init of a peer that holds the lower key
	// and doesn't yield (a client from before Peer.RespTag) an exchange of
	// our own is not started again: until the peer's has ended on its side
	// (pendingTTL there) and a moment more, for the two clocks and the path.
	waitOut = pendingTTL + time.Second
	// kickWait is how far a kicked attempt keeps from the one before it:
	// more than minInitInterval, or it could reach the peer a moment inside
	// the second and be refused.
	kickWait = 1500 * time.Millisecond
	// maxTargets is how many addresses one attempt goes to, maxConfTargets
	// how many the InitConf goes to (every path the response came by).
	maxTargets     = 4
	maxConfTargets = 4
	// maxCopies is how many other paths a copy of one Init is answered on,
	// each once (see answerCopy and crossed).
	maxCopies = 8
	// maxUnlisted is how many of those places, in each list, addresses may
	// take that the peer is not known at (see admit).
	maxUnlisted = 2
	// maxReAcks is how often the Ack of a finished exchange is sent again
	// for a retransmitted InitConf from where the first came from, and
	// maxOtherReAcks how often for one from anywhere else.
	maxReAcks      = 8
	maxOtherReAcks = 2
	// What goes through a relay is charged to this node's share of the
	// relay's daily cap, and a peer chooses how often it makes us answer.
	// Per peer, a burst and then one every relayEvery: for the responses
	// to its Inits, for the Acks of its InitConfs, and for our own Inits
	// (which its messages can bring forward). An honest pair needs one of
	// each per rotation (findings #101).
	relayRespBurst = 3
	relayAckBurst  = 3
	relayInitBurst = 4
	relayEvery     = 10 * time.Second
)

// Peer is someone to exchange PSKs with.
type Peer struct {
	WG        wireguard.PublicKey
	SPK       []byte           // static suite KEM public key (keyx), from the signed map
	Endpoints []netip.AddrPort // candidate PQ addresses (IP + peer's PQ port)
	// AuthInit is no longer read. Every Init is authenticated with a MAC
	// keyed from the X25519 secret of both WireGuard keys (and a
	// timestamp), which responders check before any KEM work (findings
	// #25); the unauthenticated Init of clients older than v0.3.0 is
	// refused since v0.5.8 (#47). The field stays so callers compile.
	AuthInit bool
	// LargeFragments: the peer's client is a release from v0.5.8 on, which
	// takes an Init and a response in fragments of 1200 bytes, one fragment
	// fewer each than at 1100 (findings G9; three instead of four under
	// sx1). Older clients took only the 1100-byte cut, so the default is
	// the old size; both are accepted from anyone.
	// It decides the form of the first Init of an exchange only: a retry
	// goes in the old size, and a response in the form its Init came in.
	LargeFragments bool
	// RespTag: the peer's client lists the capability "pq-resp-tag" in the
	// signed map. Such a client answers an Init2 with a response that
	// carries a tag only it can have made for that Init, which is checked
	// before anything a response costs (keyx.Initiate2, keyx.PreCheck), and
	// as the designated initiator it makes way for this side's exchange when
	// its own ends unfinished (yield). Every exchange started with such a
	// peer is an Init2, the retries too: which form an exchange takes is
	// decided by the signed map alone, never by what did or did not arrive,
	// so there is no falling back to the form without the tag. A client
	// without it ignores an Init2; whichever form arrives from a peer is
	// answered in kind, whatever this says.
	RespTag bool
	// Sealed: the peer's client lists the capability "pq-sealed-frames" in
	// the signed map: it opens sealed frames (seal.go). Everything this node
	// starts with such a peer goes sealed, the retries too, and as with
	// RespTag the map alone decides: there is no falling back to frames in
	// the clear when nothing comes back. A client without it drops a sealed
	// frame; what arrives from a peer is answered in the form it came in,
	// whatever this says.
	Sealed bool
	// WGPath stands for the direct path WireGuard has with the peer, as a
	// way for the exchange: frames for it go out of the socket WireGuard
	// uses, to where the peer's WireGuard is (SetVia), and what the peer
	// sends the same way comes from it (InjectWG). It is a way whenever
	// WireGuard has a direct path (SetWGPath), and only then. The
	// exchange's own port is another one, which a firewall may keep shut
	// and for which a NAT has another mapping, or none: a pair that
	// WireGuard connected directly, by punching or because its port alone
	// is open, had its exchanges carried by a relay for good, 8 kB every
	// Rotate. Zero: the datapath's socket is not the daemon's (kernel
	// WireGuard).
	WGPath netip.AddrPort
	// WGPort: the peer's client lists the capability "pq-wg-port" in the
	// signed map, so an exchange with it may be started on WGPath. What
	// comes from there is answered there whatever this says.
	WGPort bool
}

// Installer receives each new PSK (and random ones on expiry). rekey asks
// the datapath to start a WireGuard handshake now.
type Installer func(peer wireguard.PublicKey, psk wireguard.PresharedKey, rekey bool)

// Manager runs exchanges for a set of peers.
type Manager struct {
	static  *keyx.Static
	conn    *net.UDPConn
	install Installer
	log     *slog.Logger
	now     func() time.Time
	// date is the clock for the times Inits carry (nil: now), and sentTime
	// the last one sent.
	date     atomic.Pointer[func() time.Time]
	sentTime atomic.Uint64

	frags  fragTable   // messages in assembly (its own lock)
	trials trialBudget // scans for an Init's sender (its own lock)
	// sealedFrags are the messages in assembly that came sealed: apart, so
	// that no frame in the clear is ever in their way. hints is the budget
	// of the searches for who sealed a frame (openFrame).
	sealedFrags fragTable
	hints       hintBudget
	// knownSrc is m.known and allPeers m.auth, for readers that don't take
	// m.mu (sourceNear, openFrame); exactSrc the addresses and ports peers
	// are known at (sourceKnown).
	knownSrc atomic.Pointer[map[netip.Addr][]authKey]
	allPeers atomic.Pointer[[]authKey]
	exactSrc atomic.Pointer[map[netip.AddrPort]struct{}]
	// respSources: checks of responses from addresses their peer is not
	// known at, per source and in all (see mayCheckResp). respChecks
	// counts the checks made, respRefused the responses refused before one
	// (keyx.PreCheck; tests).
	respSources trialBudget
	// respAll: checks of responses from listed addresses, all peers together.
	respAll     bucket
	respChecks  atomic.Uint64
	respRefused atomic.Uint64
	// work runs what the socket's reader hands over (see dispatch).
	work workQueue

	// timer wakes the loop when the next thing is due (see schedule), and
	// not otherwise: with no peer nothing ever wakes. ticks counts its
	// firings, for tests. manual (tests that move the clock themselves)
	// keeps the timer from being set at all: such a test reads due, when
	// the timer would fire (zero: never), and runs the pass itself then.
	timer  *time.Timer
	ticks  atomic.Uint64
	manual bool
	due    time.Time
	// before (tests): this manager behaves as a client from before
	// Peer.RespTag did, to show what a pair with one in it does: it ignores
	// an Init2, and as the designated side never makes way (yield). unsealed
	// (tests): as a client from before sealed frames, which ignores them;
	// one from before the tag is that too.
	before, unsealed bool

	mu           sync.Mutex
	via          func(to netip.AddrPort, frame []byte) bool
	isRelay      func(netip.AddrPort) bool
	isWGPath     func(netip.AddrPort) bool
	wgDirect     func(wireguard.PublicKey) bool
	onFatal      func(error)
	onFailClosed func(wireguard.PublicKey)
	fatalErr     error // the socket keeps failing (nil again once a read works)
	fatal        bool  // onFatal was called
	peers        map[wireguard.PublicKey]*peerState
	// auth and known are what openInit reads to find an Init's sender; see
	// reindex.
	auth  []authKey
	known map[netip.Addr][]authKey
	// sids finds the peers with an exchange under a session id (bySID).
	sids map[[8]byte][]*peerState
	// done finds the peer whose exchange finished last under an id
	// (lateResponse).
	done map[[8]byte]*peerState
	// failClose lists peers whose static key changed: tick installs a
	// random PSK for them (SetPeers runs under the daemon's lock, where
	// installing would deadlock).
	failClose map[wireguard.PublicKey]bool
	wgPriv    *ecdh.PrivateKey // our WireGuard key, for Init authentication
	installMu sync.Mutex       // serializes check-and-install (see installIfCurrent)
	closed    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

type peerState struct {
	Peer
	pskAt       time.Time // when the current PSK was established (zero = none)
	pskPath     string    // which way that was (Path)
	lastAttempt time.Time
	// tries counts attempts since the peer last showed itself, for the
	// retry backoff (retryWait). sinceOK counts them since an exchange
	// last completed, and is what decides where an attempt goes (targets):
	// nothing short of a completed exchange sets it back, so a path that
	// carries half an exchange can't keep the attempts to itself.
	tries, sinceOK int
	// kicked: the next attempt needn't wait out the backoff (Kick).
	kicked bool
	// renew: replace the PSK now although it is fresh (Renew).
	renew    bool
	failedAt time.Time // the PSK expired without renewal (failed closed); zero once renewed

	// Where the peer is. lastDirect is the address it last answered from
	// on a direct path, which may be WGPath (zero if the last exchange
	// needed a relay), viaRelay its relay address as learned from what a
	// relay delivered, heard the direct source of an authenticated message
	// since the last completed exchange.
	lastDirect, viaRelay, heard netip.AddrPort
	// turn and likely say which of the peer's addresses the next rotation of
	// a relayed pair tries beside the relay (targets): the one whose turn it
	// is, and how many rotations in a row tried the likeliest one.
	turn, likely int
	// lead: the next rotation is this node's to start, although the peer
	// holds the lower key (leads).
	lead bool
	// wgMoved: this node changed networks or slept since the last completed
	// exchange (KickAll), so WGPath may not lead to the peer as things are.
	wgMoved bool

	// v2 initiator. pending: Init sent, no response yet; pendingMsg is the
	// Init as sent, pendingTo where it was sent again on the peer's
	// prompting (crossed).
	pending    *keyx.Pending
	pendingAt  time.Time
	pendingMsg []byte
	pendingTo  []netip.AddrPort
	// pendingForm: the form it was sent in.
	pendingForm form
	// refused: while our exchange now in flight has been, an Init of the
	// peer's was left unanswered for it (ownWins). yieldedAt: when an
	// exchange of ours last made way for the peer's (yield).
	refused   bool
	yieldedAt time.Time
	// crossTried: our last attempt went out while an exchange of the peer's
	// was in flight that it couldn't win against (crosses).
	crossTried bool
	// confirming: Resp2 checked (confResp), InitConf sent to every address
	// the response came from (confTo) in the form it came in (confForm),
	// waiting for the Ack.
	confirming *keyx.Confirmed
	confResp   []byte
	confTo     []netip.AddrPort
	confForm   form
	confAt     time.Time // when the first one was sent
	confSent   time.Time // and the last
	confCount  int
	// checking is held while a response to our Init is checked and what came
	// of it recorded (takeResp). It is taken before Manager.mu.
	checking sync.Mutex
	// doneSID and doneResp are the id of the exchange of ours that finished
	// last and the hash of its response (lateResponse).
	doneSID  [8]byte
	doneResp [sha256.Size]byte

	// v2 responder: Init2 answered, waiting for InitConf (by session id);
	// acked keeps recent Acks to answer InitConf retransmissions.
	// live is the address the peer's WireGuard packets come from now, if
	// it has a direct endpoint (SetLive).
	live       netip.Addr
	awaiting   map[[8]byte]*awaitConf
	answered   uint64 // Inits answered so far (awaitConf.n)
	acked      map[[8]byte]*ackedConf
	lastInit   time.Time
	lastApart  bool       // that Init's time was well ahead of ours, or more than maxInitSkew behind
	authKey    []byte     // MAC key for authenticated Inits (from the X25519 static-static secret)
	frames     *frameKeys // keys for sealed frames (from the same)
	lastTS     int64      // its time: 0 until one was taken
	lastMAC    []byte     // that Init's MAC: other copies of it (other paths) get lastResp again
	lastResp   []byte     // our Resp2 to it
	respForm   form       // sent in the form its Init came in
	lastRespAt time.Time
	dupFrom    []netip.AddrPort // copies that arrived before lastResp existed
	respTo     []netip.AddrPort // where lastResp went: each source is answered once
	skewLogged time.Time        // when this peer's clock was last reported as off
	// skewTS is the newest Init of the peer's whose time was more than
	// maxInitSkew off ours, skewSeen how many such came in a row, each
	// newer than the one before (two are needed to report the clocks).
	skewTS   int64
	skewSeen int
	// Replay guard: the time of the newest Init taken from this peer, and
	// apart from it those taken that were well ahead of our clock, or are
	// since it was set back (openInit).
	newest int64
	ahead  ahead.Times[int64]

	// What we may still send this peer through a relay (see relayEvery).
	relayResp, relayAck, relayReAck, relayInit bucket
	// How many responses to our Inits may still be checked (two KEM
	// decapsulations each): those from where the peer is known, and those
	// from anywhere else (see mayCheckResp).
	respListed, respOther bucket

	// seq numbers PSK decisions; an install happens only if no newer
	// decision was made meanwhile (a fresh PSK is never overwritten by a
	// stale fail-closed one).
	seq uint64
	// gen counts changes of the peer's static key. Work done without the
	// lock (answering an Init, checking a response) is dropped if the key
	// changed meanwhile: nothing agreed with the old key may be kept.
	gen uint64
}

type awaitConf struct {
	c  *keyx.Confirmed
	at time.Time
	// n counts the peer's answered Inits: the highest is the newest.
	n uint64
}

// ackedConf is a finished exchange, kept to acknowledge its InitConf again
// if the Ack was lost.
type ackedConf struct {
	conf []byte         // the InitConf that was accepted
	from netip.AddrPort // and where it came from
	ack  []byte
	at   time.Time
	// How often the Ack was sent again: to from, and to anywhere else.
	resent, resentOther int
}

// New starts a manager listening on listen.
func New(static *keyx.Static, listen netip.AddrPort, install Installer, log *slog.Logger) (*Manager, error) {
	return newManager(static, listen, install, log, time.Now)
}

func newManager(static *keyx.Static, listen netip.AddrPort, install Installer, log *slog.Logger, now func() time.Time) (*Manager, error) {
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(listen))
	if err != nil {
		return nil, err
	}
	bypass.Track(conn) // off the tunnel while an exit node carries the rest
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	m := &Manager{static: static, conn: conn, install: install, log: log, now: now,
		peers: map[wireguard.PublicKey]*peerState{}, closed: make(chan struct{})}
	m.frags.known = m.sourceKnown
	m.frags.near = func(from netip.AddrPort, _ bool) bool { return m.sourceNear(from) }
	m.sealedFrags.known, m.sealedFrags.near = m.frags.known, m.frags.near
	m.sealedFrags.perSrc = maxSealedPerSrc
	m.sealedFrags.caps = [3]int{poolUnknown: maxSealedOther, poolNear: maxSealedOther, poolKnown: maxSealedKnown}
	m.work.wake = make(chan struct{}, 1)
	m.timer = time.NewTimer(time.Hour)
	m.timer.Stop() // nothing is due until there are peers
	m.wg.Add(3)
	go m.read()
	go m.loop()
	go m.worker()
	return m, nil
}

// since is how long ago then was, as of now: by the wall clock too, so
// that a node that slept sees its PSKs as old as they are. On the
// monotonic clock alone, which stops during a sleep, a laptop woke
// believing its keys as fresh as when the lid closed, while its peers had
// failed closed long before and backed off (findings P1).
func (m *Manager) since(now, then time.Time) time.Duration { return wireguard.Elapsed(now, then) }

// Port returns the UDP port.
func (m *Manager) Port() uint16 { return uint16(m.conn.LocalAddr().(*net.UDPAddr).Port) }

// Close stops the manager. It may be called more than once, and from more
// than one goroutine: the owner's own Close and the one it makes from
// OnFatal can come together.
func (m *Manager) Close() {
	m.closeOnce.Do(func() {
		close(m.closed)
		bypass.Untrack(m.conn)
		m.conn.Close()
	})
	m.wg.Wait()
	// Nothing reads the exchanges in progress any more: wipe their secrets.
	m.mu.Lock()
	defer m.mu.Unlock()
	m.timer.Stop()
	for _, st := range m.peers {
		if st.pending != nil {
			st.pending.Wipe()
		}
		st.dropExchanges()
	}
}

// SetPeers replaces the peer set, keeping state for peers that remain.
func (m *Manager) SetPeers(peers []Peer) {
	var wipe []*keyx.Pending
	m.mu.Lock()
	keep := map[wireguard.PublicKey]bool{}
	for _, p := range peers {
		keep[p.WG] = true
		if st, ok := m.peers[p.WG]; ok {
			if !slices.Equal(st.Endpoints, p.Endpoints) {
				st.tries = 0 // new addresses to try: the peer may be back
			}
			if !bytes.Equal(st.SPK, p.SPK) {
				// Key changed: start over, and fail closed now: the old PSK
				// must not outlive the key it was agreed with.
				if st.pending != nil {
					wipe = append(wipe, st.pending)
				}
				st.dropExchanges()
				st.pskAt = time.Time{}
				st.gen++
				if m.failClose == nil {
					m.failClose = map[wireguard.PublicKey]bool{}
				}
				m.failClose[p.WG] = true
			}
			st.Peer = p
			continue
		}
		st := &peerState{Peer: p}
		st.authKey, st.frames = m.pairKeys(p.WG)
		m.peers[p.WG] = st
	}
	for k, st := range m.peers {
		if !keep[k] {
			if st.pending != nil {
				wipe = append(wipe, st.pending)
			}
			delete(m.done, st.doneSID)
			st.dropExchanges()
			delete(m.peers, k)
		}
	}
	m.reindex()
	m.schedule() // new peers and new addresses are tried at once
	m.mu.Unlock()
	// Outside the lock: wiping waits for a response being checked.
	for _, p := range wipe {
		p.Wipe()
	}
}

// SetVia routes frames for some addresses (relayed peers' virtual
// addresses) elsewhere: via returns true if it took the frame.
func (m *Manager) SetVia(via func(to netip.AddrPort, frame []byte) bool) {
	m.mu.Lock()
	m.via = via
	m.mu.Unlock()
}

// SetIsRelay tells the manager which of a peer's addresses stand for a
// path through a relay (the virtual addresses SetVia takes). A relay
// carries what it chooses to: an exchange must not depend on one while the
// peer has addresses of its own, so an attempt never goes to relay
// addresses alone when there are others, and a rotation goes first to
// where the peer last answered directly (findings #97). What goes through
// a relay is also limited per peer (#101). Without this the manager knows
// a relay address only once something arrived through it (Inject).
// isRelay is called with the manager's lock held: it must not call back.
func (m *Manager) SetIsRelay(isRelay func(netip.AddrPort) bool) {
	m.mu.Lock()
	m.isRelay = isRelay
	m.mu.Unlock()
}

// SetWGPath tells the manager of the paths WireGuard has (Peer.WGPath): is
// says whether an address stands for one, direct whether WireGuard has a
// direct path to a peer now. Without it there are none. Both are called with
// the manager's lock held: they must not call back.
func (m *Manager) SetWGPath(is func(netip.AddrPort) bool, direct func(wireguard.PublicKey) bool) {
	m.mu.Lock()
	m.isWGPath, m.wgDirect = is, direct
	m.mu.Unlock()
}

// onWGPath reports whether st's peer can be reached on the path WireGuard
// has with it now. m.mu is held.
func (m *Manager) onWGPath(st *peerState) bool {
	return st.WGPath.IsValid() && m.wgDirect != nil && m.wgDirect(st.WG)
}

// Ways an exchange was finished (Path).
const (
	PathWireGuard = "wireguard" // the direct path WireGuard has (Peer.WGPath)
	PathDirect    = "direct"    // the exchange's own port
	PathRelay     = "relay"
)

// Path says which way the message came that finished the last exchange with a
// peer, for status: "" if there is no PSK. (Not where an Init came from: on a
// path that carries one direction only, a relay carries the rest.)
func (m *Manager) Path(peer wireguard.PublicKey) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.peers[peer]; ok && !st.pskAt.IsZero() {
		return st.pskPath
	}
	return ""
}

// SetOnFailClosed sets what is called after the manager replaced a peer's
// PSK with a random one, because its static key changed or its PSK reached
// MaxPSKAge. A new PSK only applies to the next WireGuard handshake: the
// caller drops the peer's established sessions, which were agreed under the
// PSK that just ended (findings #46). It is called like the Installer,
// right after it, with no manager lock held.
func (m *Manager) SetOnFailClosed(f func(peer wireguard.PublicKey)) {
	m.mu.Lock()
	m.onFailClosed = f
	m.mu.Unlock()
}

// SetOnFatal sets what is called, once and on its own goroutine, when the
// manager's socket keeps failing: PSKs can no longer rotate, and the owner
// should start over with a new manager (it may close this one from f). If
// the socket is failing already, f is called now.
func (m *Manager) SetOnFatal(f func(error)) {
	m.mu.Lock()
	m.onFatal = f
	err, tell := m.fatalErr, m.tellFatal()
	m.mu.Unlock()
	if tell != nil {
		go tell(err)
	}
}

// tellFatal returns the function to tell that the socket keeps failing, if
// it is failing, there is one, and it wasn't told. m.mu is held.
func (m *Manager) tellFatal() func(error) {
	if m.fatalErr == nil || m.onFatal == nil || m.fatal {
		return nil
	}
	m.fatal = true
	return m.onFatal
}

// Kick makes the next exchange with a peer start as soon as it is due,
// whatever the retry backoff had reached: for when the caller has reason
// to think the path is back (the system woke, the network changed). An
// exchange is due when there is no PSK or the PSK is at its rotation
// time; a fresh PSK is left alone. Attempts stay kickWait apart.
//
// A caller that notices the system woke should call KickAll. PSK ages
// count the time asleep, but the manager wakes on a timer that doesn't.
// Left alone it sees how old its PSKs are when the datapath next shows a
// peer at work (Seen, RotationDue), and failing that only when the timer
// set before the sleep runs down: up to Rotate after waking, or
// maxRetryEvery if it had backed off (findings P1).
func (m *Manager) Kick(peer wireguard.PublicKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st := m.peers[peer]; st != nil {
		st.tries, st.kicked = 0, true
		m.schedule()
	}
}

// Renew makes the manager replace the PSK with a peer now, however fresh
// it is and whichever side would rotate it next: the caller has learned
// that the peer started over (the map shows its daemon restarted) and so
// holds no PSK and no session any more. The peer itself can't always start
// the exchange: towards peers it may only answer, it is given no address
// (finding #37), and until v0.5.8 that left such a pair without a tunnel
// until this side's next rotation. The attempt goes to
// every address the peer has, in the fragment size every client takes.
func (m *Manager) Renew(peer wireguard.PublicKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st := m.peers[peer]; st != nil {
		st.renew, st.tries, st.kicked = true, 0, true
		st.sinceOK = max(st.sinceOK, 1)
		m.schedule()
	}
}

// KickAll is Kick for every peer, after a change of network or a sleep. The
// path WireGuard had with a peer is then not enough by itself for the next
// attempt (wgMoved): the peer takes frames there only from where its own
// WireGuard has this node, and that may be the address of a network it left.
func (m *Manager) KickAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, st := range m.peers {
		st.tries, st.kicked, st.wgMoved = 0, true, true
	}
	m.schedule()
}

// RelayUp tells the manager that a relay can be sent through which couldn't
// a moment ago: it took this node's registration. What an exchange under way
// sent for a relay before that went nowhere (at the start of a daemon, whose
// first exchanges begin before any relay has answered, that is every Init).
// The Init goes to the peer's relay address now, and not with the next attempt
// RetryEvery after the first.
func (m *Manager) RelayUp() {
	type again struct {
		outgoing
		to netip.AddrPort
	}
	var out []again
	now := m.now()
	m.mu.Lock()
	for _, st := range m.peers {
		if st.pending == nil || st.pendingMsg == nil {
			continue
		}
		for _, e := range st.Endpoints {
			if m.relayed(st, e) && st.relayInit.take(now, 1/relayEvery.Seconds(), relayInitBurst) {
				out = append(out, again{outgoing{st.pendingMsg, st.pendingForm}, e})
			}
		}
	}
	m.mu.Unlock()
	for _, a := range out {
		m.send(a.msg, a.to, a.form)
	}
}

// Seen tells the manager the datapath saw the peer alive: a valid
// WireGuard handshake initiation arrived from it. The retry backoff starts
// over, as it does for the peer's own PQ messages, so a peer that was
// switched off or asleep is tried again within RetryEvery of coming back
// instead of at the next step of a backoff that had reached minutes. It
// can't make attempts more frequent than RetryEvery, however often it is
// called: a peer chooses when its initiations arrive.
//
// It is also a moment to look at the clock: if this node slept, what is
// due for the peer is done now and not when the timer set before the sleep
// runs down (see nudge).
func (m *Manager) Seen(peer wireguard.PublicKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.peers[peer]
	switch {
	case st == nil:
	case st.tries != 0:
		st.tries = 0
		m.schedule()
	default:
		m.nudge(st, m.now())
	}
}

// dropExchanges forgets every exchange in progress with the peer, wiping
// the PSK copies they hold. The pending one is the caller's to wipe,
// outside the manager's lock.
func (st *peerState) dropExchanges() {
	st.pending, st.pendingMsg, st.pendingTo = nil, nil, nil
	st.refused, st.yieldedAt, st.crossTried = false, time.Time{}, false
	if st.confirming != nil {
		st.confirming.Wipe()
	}
	st.confirming, st.confResp, st.confTo = nil, nil, nil
	st.doneSID = [8]byte{}
	for _, a := range st.awaiting {
		a.c.Wipe()
	}
	st.awaiting, st.acked = nil, nil
	st.lastResp, st.dupFrom, st.respTo = nil, nil, nil
}

// forgetAcked drops the finished exchanges whose InitConf can no longer be
// a retransmission worth acknowledging. m.mu is held.
func (st *peerState) forgetAcked(m *Manager, now time.Time) {
	for sid, a := range st.acked {
		if m.since(now, a.at) >= confirmTTL {
			delete(st.acked, sid)
		}
	}
}

// Established reports when the current PSK with a peer was set up.
func (m *Manager) Established(peer wireguard.PublicKey) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.peers[peer]; ok {
		return st.pskAt
	}
	return time.Time{}
}

// FailedClosed reports whether the peer's PSK expired without renewal and
// hasn't been renewed since (its tunnel is down until an exchange succeeds).
func (m *Manager) FailedClosed(peer wireguard.PublicKey) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.peers[peer]
	return ok && !st.failedAt.IsZero()
}

// RotationDue reports when the PSK with a peer is due to be replaced: the
// install that follows makes the datapath handshake anew. A datapath that
// would otherwise rekey on its own timer just before can wait for it
// instead of handshaking twice (findings W3). Zero: there is no PSK.
func (m *Manager) RotationDue(peer wireguard.PublicKey) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.peers[peer]
	if !ok || st.pskAt.IsZero() {
		return time.Time{}
	}
	now := m.now()
	// The datapath asks when a session of its own is due to be replaced: if
	// this node slept, the rotation is overdue and the timer doesn't know.
	m.nudge(st, now)
	return now.Add(Rotate - m.since(now, st.pskAt))
}

// retryWait is how long after an attempt the next one may follow when
// tries were made since the peer last showed itself: RetryEvery for the
// first few, then doubling up to maxRetryEvery. Each attempt is a 3.5 kB
// Init to up to four of the peer's addresses; every RetryEvery forever, to
// every peer that is switched off, that was nearly all the traffic of an
// idle node (and went to addresses that may no longer be the peer's). A
// peer that comes back starts its own exchange at once, and new addresses
// for it in a map start over here.
func retryWait(tries int) time.Duration {
	if tries <= quickRetries {
		return RetryEvery
	}
	return min(RetryEvery<<min(tries-quickRetries, 16), maxRetryEvery)
}

func (m *Manager) designated(peer wireguard.PublicKey) bool {
	return bytes.Compare(m.static.WG[:], peer[:]) < 0
}

// ownWins reports whether our own v2 exchange with st's peer is in flight
// and takes precedence over the peer's (we hold the lower key). m.mu is
// held.
func (m *Manager) ownWins(st *peerState) bool {
	return (st.pending != nil || st.confirming != nil) && m.designated(st.WG)
}

// yield makes way for the peer's exchange: ours, which ended unfinished
// while an Init of the peer's was refused for it, is dropped, and none of our
// own starts for yieldWait, so the peer's next Init finds nothing of ours in
// flight and is answered. The lower key's exchange wins a crossing because
// one of the two must, and that holds for an exchange that can still
// complete: precedence belongs to an exchange in flight, not to the side
// that holds the lower key, so one that drew no response by the time its
// retry is due does not pass it on to the retry. A pair then needs only
// one of its two directions to work. Ours is dropped before the peer's is
// answered, so the two can still never both complete. It returns our
// pending exchange, if there is one, for the caller to wipe once the lock is
// released. m.mu is held.
func (m *Manager) yield(st *peerState, now time.Time) *keyx.Pending {
	old := st.pending
	st.pending, st.pendingMsg, st.pendingTo = nil, nil, nil
	st.refused, st.yieldedAt = false, now
	m.log.Debug("PQ exchange unfinished and the peer is starting one: making way for it", "peer", st.WG.String())
	return old
}

// relayed reports whether a is a relay address of st's peer. m.mu is held.
func (m *Manager) relayed(st *peerState, a netip.AddrPort) bool {
	return a.IsValid() && (a == st.viaRelay || (m.isRelay != nil && m.isRelay(a)))
}

// listed reports whether a is an address the peer is known at: one of the
// map's, the path WireGuard has with it, where it last answered directly, its
// relay address, or where a message of its own (not a copy of one) came from
// since the last completed exchange. m.mu is held.
func (st *peerState) listed(a netip.AddrPort) bool {
	return a.IsValid() && (a == st.lastDirect || a == st.viaRelay || a == st.heard || a == st.WGPath || slices.Contains(st.Endpoints, a))
}

// admit reports whether from may join list, the addresses one message of an
// exchange went to (a response, a confirmation, our own Init again): each
// once, the addresses the peer is known at up to max, and any others up to
// maxUnlisted. A copy of a message can be sent from anywhere by whoever saw
// it. While every place went to whichever source came first, four copies
// from addresses that mean nothing used them up, and the copy that came by
// the path that works drew no answer. m.mu is held.
func (m *Manager) admit(st *peerState, list []netip.AddrPort, from netip.AddrPort, max int) bool {
	if slices.Contains(list, from) {
		return false
	}
	known := st.listed(from)
	n := 0
	for _, a := range list {
		if st.listed(a) == known {
			n++
		}
	}
	if known {
		return n < max
	}
	return n < maxUnlisted
}

// targets is where the next attempt for st goes. m.mu is held.
func (m *Manager) targets(st *peerState) []netip.AddrPort {
	var direct, relay []netip.AddrPort
	add := func(l []netip.AddrPort, a netip.AddrPort) []netip.AddrPort {
		if !a.IsValid() || slices.Contains(l, a) {
			return l
		}
		return append(l, a)
	}
	// The path WireGuard has is a way as long as it has one. Where the peer
	// last answered comes first; then WireGuard's path, which carries the
	// pair's packets as it is, before addresses that only might work.
	wg := m.onWGPath(st)
	if st.lastDirect != st.WGPath || wg {
		direct = add(direct, st.lastDirect)
	}
	if wg && st.WGPort {
		direct = add(direct, st.WGPath)
	}
	for _, e := range st.Endpoints {
		if m.relayed(st, e) {
			relay = add(relay, e)
		} else {
			direct = add(direct, e)
		}
	}
	relay = add(relay, st.viaRelay)
	// A rotation goes first only to where the peer last answered directly:
	// one Init instead of four, and no relay sees it. Only if something
	// else says the peer is at that address, though: the message that
	// taught it can be a copy of the peer's own, sent first from anywhere
	// by whoever saw it, and the rotation's one Init then went wherever
	// they chose, with five seconds lost before the retry (round 11).
	if st.sinceOK == 0 && !st.pskAt.IsZero() && st.lastDirect.IsValid() && m.vouched(st, st.lastDirect) && !(st.wgMoved && st.lastDirect == st.WGPath) {
		return direct[:1]
	}
	if len(relay) == 0 {
		return direct[:min(len(direct), maxTargets)]
	}
	// A rotation with a peer whose last exchange needed the relay goes there
	// and to one other address, each of the peer's in turn. They have not
	// worked for as long as the pair is relayed, an Init is some 3.7 kB at
	// each of them, and there is a rotation every 30 s. One that has begun to
	// work is found when its turn comes. Where WireGuard has a direct path,
	// the likeliest one (reachesWG) is tried first, and two times in three. Not
	// every time: it can carry WireGuard's packets and not ours. But more often
	// than not: two nodes behind NATs meet only if both try the right one
	// within half a minute, one after the other. (They take turns in starting:
	// leads.)
	if st.sinceOK == 0 && !st.pskAt.IsZero() && !st.lastDirect.IsValid() && !st.wgMoved && len(direct) > 1 {
		i := slices.IndexFunc(direct, st.reachesWG)
		if st.likely++; i < 0 || st.likely > 2 {
			i, st.likely = st.turn%len(direct), 0
			st.turn++
		}
		return []netip.AddrPort{direct[i], relay[0]}
	}
	// Otherwise every path at once: a first exchange, or a retry. The relay
	// path is one of them and never the only one while the peer has
	// addresses of its own. A relay that carried one exchange used to get
	// every later attempt to itself for as long as it let the response
	// through, and by dropping the confirmation it kept a pair with a
	// working direct path from ever agreeing again (findings #97).
	direct = direct[:min(len(direct), maxTargets-1)]
	return append(direct, relay[0])
}

// reachesWG reports whether a, one of the peer's direct addresses, is where
// WireGuard's packets go: its path, or the exchange's port at the address the
// peer's WireGuard packets come from (SetLive).
func (st *peerState) reachesWG(a netip.AddrPort) bool {
	return a == st.WGPath || st.live.IsValid() && a.Addr().Unmap() == st.live
}

// vouched reports whether something other than a message of the key
// exchange says the peer is at a's address: the map lists an endpoint of
// the peer's there (a NAT gives the exchange's socket a port of its own, so
// the address is compared and not the port), or the peer's WireGuard
// packets, which nobody can send for it, come from there (SetLive). The path
// WireGuard has is where they come from, for as long as it has one. m.mu is
// held.
func (m *Manager) vouched(st *peerState, a netip.AddrPort) bool {
	if a == st.WGPath {
		return m.onWGPath(st)
	}
	ip := a.Addr().Unmap()
	if st.live.IsValid() && st.live == ip {
		return true
	}
	for _, e := range st.Endpoints {
		if !m.relayed(st, e) && e.Addr().Unmap() == ip {
			return true
		}
	}
	return false
}

// SetLive says where each peer's WireGuard packets come from now (the
// address of its current endpoint, for the peers that have a direct one):
// see vouched. A peer that is not named has none.
func (m *Manager) SetLive(live map[wireguard.PublicKey]netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, st := range m.peers {
		st.live = live[k].Unmap()
	}
}

// heardAt records where an authenticated message of the peer's came from.
// copy: it is one we had already (the same Init or response by another
// path). Whoever saw a message can send it again from any address while it
// still counts as a copy, so a copy teaches no new address: it only says
// which of the addresses the peer is known at carries its messages now.
// (A recorded Init, sent again from an address of the sender's choosing,
// used to become where the next rotation's only Init went.) m.mu is held.
func (m *Manager) heardAt(st *peerState, from netip.AddrPort, relayed, copy bool) {
	if copy && from != st.lastDirect && from != st.viaRelay && from != st.WGPath && !slices.Contains(st.Endpoints, from) {
		return
	}
	// The path WireGuard has with another peer is no way to this one: the
	// address a frame came from had just changed hands, or was made up.
	if from != st.WGPath && m.isWGPath != nil && m.isWGPath(from) {
		return
	}
	if !relayed {
		if st.heard != from {
			st.heard = from
			// Its messages are expected from there: reassembly counts that
			// address and port for itself from now on.
			if !m.sourceKnown(from, false) {
				m.reindex()
			}
		}
		return
	}
	// A relay names the sender of what it delivers. Once the caller has
	// listed the peer's own relay address, a message the relay attributed
	// to another address (another peer's) doesn't move the peer's.
	if m.isRelay != nil && slices.ContainsFunc(st.Endpoints, m.isRelay) && !slices.Contains(st.Endpoints, from) {
		return
	}
	if st.viaRelay != from {
		st.viaRelay = from
		m.reindex() // its Inits are expected from there
	}
}

// lateResponse takes a response that no exchange of ours waits for. It can be
// the one our last exchange took, come again by a direct way after a relay
// carried that exchange to its end. The response went where our Init had come
// from, so the way works in both directions, and the next rotation begins
// there. (Without this it went every way again, was finished through the
// relay again, and so on for as long as the relay's copies were handled
// first.) As in heardAt, a copy says this only of an address the peer is
// known at.
func (m *Manager) lateResponse(sid [8]byte, msg []byte, from netip.AddrPort) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.done[sid]
	if st == nil || !m.isDone(sid, st, m.now()) || st.lastDirect.IsValid() || m.relayed(st, from) ||
		from != st.WGPath && !slices.Contains(st.Endpoints, from) || sha256.Sum256(msg) != st.doneResp {
		return
	}
	st.lastDirect = from
	m.reindex()
	m.leads(st, true)
	m.schedule()
}

// isDone reports whether the last exchange with st finished under sid, not
// more than lateResp ago. m.mu is held.
func (m *Manager) isDone(sid [8]byte, st *peerState, now time.Time) bool {
	return m.peers[st.WG] == st && st.doneSID == sid && !st.pskAt.IsZero() && m.since(now, st.pskAt) < lateResp
}

// completed records that an exchange with st just finished, with a message
// that came from from; own: this node started it. m.mu is held.
func (m *Manager) completed(st *peerState, from netip.AddrPort, relayed, own bool, now time.Time) {
	st.pskAt, st.failedAt = now, time.Time{}
	switch {
	case relayed || m.relayed(st, from):
		st.pskPath = PathRelay
	case m.isWGPath != nil && m.isWGPath(from):
		st.pskPath = PathWireGuard
	default:
		st.pskPath = PathDirect
	}
	st.tries, st.sinceOK, st.kicked, st.renew, st.wgMoved = 0, 0, false, false, false
	st.refused, st.crossTried = false, false
	// The next rotation goes to where the peer answered directly during
	// this exchange; if only the relay carried it, to every path again.
	if st.lastDirect != st.heard {
		st.lastDirect = st.heard
		m.reindex()
	}
	st.heard = netip.AddrPort{}
	m.leads(st, own)
}

// leads decides whether this node starts the next rotation with st's peer
// although the peer holds the lower key. own: it started the last one. Often
// only one of two nodes can reach the other: one has a public address, and the
// other is behind a NAT, which lets in answers and no Init. If that one holds
// the higher key, each exchange the peer starts needs the relay, although
// WireGuard's packets come directly. So after such a one this node starts the
// next, and goes on for as long as its own find a direct way. Where both take
// the exchange on WireGuard's path, that is the way. m.mu is held.
func (m *Manager) leads(st *peerState, own bool) {
	st.lead = own == st.lastDirect.IsValid() && st.live.IsValid() && !m.designated(st.WG) && !(st.WGPort && m.onWGPath(st))
}

// loop runs tick when something is due. It used to run it every second,
// peers or not (findings W1).
func (m *Manager) loop() {
	defer m.wg.Done()
	for {
		select {
		case <-m.closed:
			return
		case <-m.timer.C:
		}
		m.ticks.Add(1)
		m.tick()
	}
}

// retryIn is how long until the next attempt may follow the last one.
func (m *Manager) retryIn(st *peerState, now time.Time) time.Duration {
	wait := retryWait(st.tries)
	if st.kicked {
		wait = kickWait
	}
	return wait - m.since(now, st.lastAttempt)
}

// attemptIn reports how long until an exchange with st is to be started
// (zero or less: now), and whether one is to be started at all as things
// stand. m.mu is held.
func (m *Manager) attemptIn(st *peerState, now time.Time) (time.Duration, bool) {
	if st.confirming != nil || st.authKey == nil || (len(st.Endpoints) == 0 && !st.lastDirect.IsValid() && !st.viaRelay.IsValid()) {
		return 0, false
	}
	var due time.Duration // until the PSK wants renewing
	switch {
	case st.pskAt.IsZero(), st.renew:
	case m.designated(st.WG):
		due = Rotate - m.since(now, st.pskAt)
	case st.lead:
		due = Rotate - leadBy - m.since(now, st.pskAt)
	default:
		due = Rotate + lateStart - m.since(now, st.pskAt)
	}
	wait := max(due, m.retryIn(st, now))
	// The peer started an exchange a moment ago, which we are answering or
	// have answered: it is about to complete, and one of our own started
	// now would cross it, to be thrown away or to throw the peer's away.
	// (An Init is often what makes ours due: it shows the peer is back, and
	// may be the first we hear of where it is. With a timer that fires the
	// moment something is due, ours went out while the answer was being
	// made.) Not if the exchange the peer started before that one is still
	// waiting for its InitConf: then the peer's don't complete, and ours
	// may.
	if hold := answerWait - m.since(now, st.lastInit); hold > 0 && !st.lastInit.IsZero() && !m.ownWins(st) {
		stalled := false
		for _, a := range st.awaiting {
			stalled = stalled || m.since(now, a.at) >= answerWait
		}
		if !stalled {
			wait = max(wait, hold)
		}
	}
	// An exchange of ours just made way for the peer's (yield).
	if hold := yieldWait - m.since(now, st.yieldedAt); hold > 0 && !st.yieldedAt.IsZero() {
		wait = max(wait, hold)
	}
	// The peer holds the lower key and is a client that never makes way:
	// while an exchange of its own is in flight it answers none of ours, and
	// each Init of ours has it start its retries over, RetryEvery apart and
	// each in flight until the next. Left alone, its retries thin out, and
	// an Init that arrives once its last one has ended is answered. So when
	// an attempt of ours has gone out into an exchange of the peer's (which
	// may be what shows the peer where we are: crossed), the next waits
	// until the peer has sent no Init for waitOut; the one after that may
	// cross again. With a peer whose own exchanges complete this never comes
	// up, and with one that makes way it is not needed.
	if st.crossTried && m.crosses(st, now) {
		wait = max(wait, waitOut-m.since(now, st.lastInit))
	}
	return wait, true
}

// crosses reports whether an exchange of ours started now would find one of
// the peer's in flight that it can't win against: the peer holds the lower
// key, is not known to make way (Peer.RespTag), and sent an Init less than
// waitOut ago. m.mu is held.
func (m *Manager) crosses(st *peerState, now time.Time) bool {
	return !m.before && !m.designated(st.WG) && !st.RespTag && !st.lastInit.IsZero() && m.since(now, st.lastInit) < waitOut
}

// schedule sets the timer for the earliest thing tick has to do, or stops
// it when there is nothing. It is called whenever that may have changed.
// m.mu is held.
func (m *Manager) schedule() {
	now := m.now()
	next, any := time.Duration(0), len(m.failClose) > 0
	for _, st := range m.peers {
		if d, ok := m.dueIn(st, now); ok && (!any || d < next) {
			next, any = d, true
		}
	}
	if !any {
		m.due = time.Time{}
		if !m.manual {
			m.timer.Stop()
		}
		return
	}
	m.due = now.Add(next)
	if !m.manual {
		m.timer.Reset(next)
	}
}

// dueIn is how long until tick has something to do for st (zero: now), and
// whether it will have at all as things stand. m.mu is held.
func (m *Manager) dueIn(st *peerState, now time.Time) (time.Duration, bool) {
	const none = time.Duration(-1)
	next := none
	want := func(d time.Duration) {
		if d = max(d, 0); next == none || d < next {
			next = d
		}
	}
	if !st.pskAt.IsZero() {
		want(MaxPSKAge - m.since(now, st.pskAt))
	}
	if st.pending != nil {
		want(pendingTTL - m.since(now, st.pendingAt))
	}
	for _, a := range st.awaiting {
		want(confirmTTL - m.since(now, a.at))
	}
	if st.confirming != nil {
		want(confResend - m.since(now, st.confSent))
	}
	if d, ok := m.attemptIn(st, now); ok {
		want(d)
	}
	return next, next != none
}

// nudge sets the timer anew if something is due for st sooner than the
// timer is set for. That can't be while the system is awake, but the timer
// counts the time awake and ages count the time asleep as well: after a
// sleep a PSK can be past its rotation, or its end, while the timer set
// before the sleep has minutes to run. Whatever shows the peer or the
// datapath at work (Seen, RotationDue) is a moment to look. m.mu is held.
func (m *Manager) nudge(st *peerState, now time.Time) {
	// (By more than a second: the two clocks never agree to the microsecond
	// on how long ago something was.)
	if d, ok := m.dueIn(st, now); ok && (m.due.IsZero() || m.due.Sub(now.Add(d)) > time.Second) {
		m.schedule()
	}
}

// tick does what is due and sets the timer for what comes next.
func (m *Manager) tick() {
	now := m.now()
	type job struct {
		st      *peerState
		wg      wireguard.PublicKey
		spk     []byte
		authKey []byte
		eps     []netip.AddrPort
		form    form
		tagged  bool
		gen     uint64
	}
	var jobs []job
	type resend struct {
		msg  []byte
		to   []netip.AddrPort
		form form
	}
	var resends []resend
	var installs []install
	// Pending exchanges are wiped once the lock is released: Wipe waits
	// for a response being checked against them.
	var wipe []*keyx.Pending
	m.mu.Lock()
	for k := range m.failClose {
		if st, ok := m.peers[k]; ok {
			installs = append(installs, m.decide(st, randomPSK(), false, true))
		}
	}
	m.failClose = nil
	for k, st := range m.peers {
		// Our exchange is in flight up to this pass, and an Init of the
		// peer's was refused for it: if it is not to be given more time, it
		// makes way (yield), and no other of ours follows it at once.
		blocking := st.refused && !m.before
		// Every comparison here is "at or past" what schedule set the
		// timer for, so a wake at exactly that time does the work.
		if !st.pskAt.IsZero() && m.since(now, st.pskAt) >= MaxPSKAge {
			st.pskAt, st.failedAt = time.Time{}, now
			m.log.Warn("PQ PSK expired without renewal; failing closed", "peer", k.String())
			installs = append(installs, m.decide(st, randomPSK(), false, true))
		}
		if st.pending != nil && m.since(now, st.pendingAt) >= pendingTTL {
			wipe = append(wipe, st.pending)
			st.pending, st.pendingMsg, st.pendingTo = nil, nil, nil
			// (Whether the peer's Inits were refused for it counts only if
			// another of ours would follow now; see below.)
			st.refused = false
		}
		for sid, a := range st.awaiting {
			if m.since(now, a.at) >= confirmTTL {
				a.c.Wipe()
				delete(st.awaiting, sid)
			}
		}
		// (Nothing wakes for these: they hold no secret, and go here or
		// when the next exchange is acknowledged.)
		st.forgetAcked(m, now)
		if c := st.confirming; c != nil && m.since(now, st.confSent) >= confResend {
			// (Too long since the first: the system slept meanwhile.)
			if st.confCount >= confTries || m.since(now, st.confAt) >= confirmTTL {
				c.Wipe()
				st.confirming, st.confResp, st.confTo = nil, nil, nil // the next attempt starts over
				// This one was answered and its confirmation sent: the peer
				// may hold its PSK already and have no reason to start an
				// exchange, so ours is tried again at once, not held back
				// for one of the peer's.
				st.refused, blocking = false, false
			} else {
				st.confSent, st.confCount = now, st.confCount+1
				resends = append(resends, resend{c.Conf(), slices.Clone(st.confTo), st.confForm})
			}
		}
		if d, ok := m.attemptIn(st, now); !ok || d > 0 {
			continue
		}
		if blocking {
			// Our next attempt is due and the one before it drew no
			// response: the peer's exchange goes first.
			if old := m.yield(st, now); old != nil {
				wipe = append(wipe, old)
			}
			continue
		}
		var eps []netip.AddrPort
		for _, e := range m.targets(st) {
			if !m.relayed(st, e) || st.relayInit.take(now, 1/relayEvery.Seconds(), relayInitBurst) {
				eps = append(eps, e)
			}
		}
		// The larger fragments only on the first attempt for a peer marked
		// as taking them. If the mark is wrong (the map's version of the
		// peer is behind a rollback), that attempt is lost and the retry,
		// in the size every client takes, is not.
		how := form{large: st.LargeFragments && st.sinceOK == 0}
		if st.Sealed && !m.before && !m.unsealed {
			how.keys = st.frames
		}
		st.crossTried = m.crosses(st, now)
		st.lastAttempt, st.kicked = now, false
		st.tries++
		st.sinceOK++
		if len(eps) > 0 { // else: only a relay, and too much went through it lately
			jobs = append(jobs, job{st: st, wg: st.WG, spk: st.SPK, authKey: st.authKey, eps: eps, form: how, tagged: st.RespTag && !m.before, gen: st.gen})
		}
	}
	m.sweepSIDs() // ids of what ended above
	for sid, st := range m.done {
		if !m.isDone(sid, st, now) {
			delete(m.done, sid)
		}
	}
	m.schedule()
	m.mu.Unlock()
	for _, p := range wipe {
		p.Wipe()
	}
	for _, in := range installs {
		m.installIfCurrent(in)
	}
	for _, r := range resends {
		for _, to := range r.to {
			m.send(r.msg, to, r.form)
		}
	}
	for _, j := range jobs {
		initiate := m.static.Initiate
		if j.tagged {
			initiate = m.static.Initiate2
		}
		init, pend, err := initiate(j.wg, j.spk)
		if err != nil {
			continue
		}
		msg := m.sealInit(j.authKey, init)
		m.mu.Lock()
		if m.peers[j.wg] != j.st || j.st.gen != j.gen {
			// The peer went, or its static key changed, while the Init was
			// made: it was made for the old key.
			m.mu.Unlock()
			pend.Wipe()
			continue
		}
		old := j.st.pending
		j.st.pending, j.st.pendingAt, j.st.pendingMsg, j.st.pendingTo = pend, now, msg, nil
		j.st.pendingForm, j.st.refused = j.form, false
		m.noteSID(pend.SessionID, j.st)
		m.schedule()
		m.mu.Unlock()
		if old != nil {
			old.Wipe()
		}
		for _, ep := range j.eps {
			m.send(msg, ep, j.form)
		}
	}
}

// Inject handles a frame that arrived another way (through a relay), as if
// it came from from: the sender's virtual address, which the relay code
// derives from the peer the relay named. Like InjectWG it is called on the
// reader of the socket WireGuard uses, where that is the socket the relay's
// frames come in on.
func (m *Manager) Inject(frame []byte, from netip.AddrPort) {
	m.inject(frame, from, true)
}

// InjectWG handles a frame that arrived on the socket WireGuard uses, from
// where WireGuard's direct path to peer leads (Peer.WGPath). As at the
// exchange's own port, the address is no proof of the sender, and every
// message is checked for itself. It is called on the reader of that socket,
// which has the tunnel's packets to read: what takes time, or the caller's
// locks, is left to the worker.
func (m *Manager) InjectWG(peer wireguard.PublicKey, frame []byte) {
	m.mu.Lock()
	st := m.peers[peer]
	var from netip.AddrPort
	if st != nil {
		from = st.WGPath
	}
	m.mu.Unlock()
	if from.IsValid() {
		m.inject(frame, from, false)
	}
}

// inject takes a frame from an address that stands for one peer, on the
// reader of a socket that carries more than the exchange: what takes time,
// or the caller's locks, is left to the worker.
func (m *Manager) inject(frame []byte, from netip.AddrPort, relayed bool) {
	// (Such an address is a source of its own, with room of its own.)
	msgs, how := m.receive(frame, from, true)
	for _, msg := range msgs {
		switch msg[0] {
		case TypeInitAuth, keyx.TypeResp, keyx.TypeResp2:
			m.dispatch(msg, from, relayed, how)
		case keyx.TypeConf, keyx.TypeAck:
			// (These end an exchange: the PSK is installed, under the
			// datapath's and the daemon's locks.)
			if k, ok := m.finishes(msg); ok {
				m.work.add(lane{k, relayed}, func() { m.handleForm(msg, from, relayed, how) })
			}
		}
	}
}

// finishes returns the peer whose exchange an InitConf or an Ack is part of.
// One that nobody made must not take the place in the worker's lane that the
// peer's own needs, like a response's (dispatch): the check is one
// comparison, for a message under the id of an exchange in progress.
func (m *Manager) finishes(msg []byte) (wireguard.PublicKey, bool) {
	sid, ok := keyx.ConfSession(msg)
	if !ok {
		return wireguard.PublicKey{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.bySID(sid) {
		if msg[0] == keyx.TypeAck {
			if s.confirming != nil && s.confirming.SessionID == sid && s.confirming.CheckAck(msg) {
				return s.WG, true
			}
			continue
		}
		if a, ok := s.awaiting[sid]; ok && a.c.CheckConf(msg) {
			return s.WG, true
		}
		if a, ok := s.acked[sid]; ok && subtle.ConstantTimeCompare(a.conf, msg) == 1 {
			return s.WG, true
		}
	}
	return wireguard.PublicKey{}, false
}

// send cuts msg into frames of form how and sends them to to.
func (m *Manager) send(msg []byte, to netip.AddrPort, how form) {
	m.mu.Lock()
	via := m.via
	m.mu.Unlock()
	for _, frame := range how.frames(msg) {
		if via != nil && via(to, frame) {
			continue
		}
		m.conn.WriteToUDPAddrPort(frame, to)
	}
}

// A read that fails is tried again after a pause that doubles up to a
// second, and after readFailuresFatal in a row the owner is told. It used
// to be tried again at once: a socket that failed for good spun a core and
// nobody learned of it (findings P11).
const (
	readPause         = 10 * time.Millisecond
	maxReadPause      = time.Second
	readFailuresFatal = 8
)

func (m *Manager) read() {
	defer m.wg.Done()
	buf := make([]byte, 2048)
	fails := 0
	for {
		n, from, err := m.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-m.closed:
				return
			default:
			}
			fails++
			if fails == readFailuresFatal {
				ferr := fmt.Errorf("pq: reading the socket: %w", err)
				m.mu.Lock()
				m.fatalErr = ferr
				tell := m.tellFatal()
				m.mu.Unlock()
				m.log.Error("PQ socket keeps failing; PSKs can't rotate", "err", err)
				if tell != nil {
					// On its own goroutine: Close waits for this reader.
					go tell(ferr)
				}
			}
			select {
			case <-m.closed:
				return
			case <-time.After(min(readPause<<min(fails-1, 10), maxReadPause)):
			}
			continue
		}
		if fails >= readFailuresFatal {
			m.mu.Lock()
			m.fatalErr = nil // it works again: an owner that asks later isn't told of this
			m.mu.Unlock()
		}
		fails = 0
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		msgs, how := m.receive(buf[:n], from, false)
		for _, msg := range msgs {
			m.dispatch(msg, from, false, how)
		}
	}
}

// handle processes one message that came in the clear. relayed: it came
// through a relay (Inject). large: it came in the larger fragments.
func (m *Manager) handle(msg []byte, from netip.AddrPort, relayed, large bool) {
	m.handleForm(msg, from, relayed, form{large: large})
}

// handleForm is handle for a message that came in form how.
func (m *Manager) handleForm(msg []byte, from netip.AddrPort, relayed bool, how form) {
	if len(msg) == 0 {
		return
	}
	switch msg[0] {
	case TypeInitAuth:
		// Authenticated before any KEM work. (A bare Init2, which
		// clients older than v0.3.0 sent, is not handled at all any more:
		// anyone could send one, and each cost a decapsulation and two
		// encapsulations and used the peer's one-per-second slot; findings
		// #47.)
		o, ok := m.openInit(msg, from, relayed, how.keys)
		switch {
		case !ok:
		case o.dup:
			m.answerCopy(o.peer, from, relayed)
		default:
			m.handleInit(o, from, relayed, how)
		}
	case keyx.TypeConf:
		m.handleInitConf(msg, from, relayed, how)
	case keyx.TypeResp, keyx.TypeResp2:
		m.handleResp(msg, from, relayed, how)
	case keyx.TypeAck:
		m.handleAck(msg, from, relayed)
	}
}

// outgoing is a message and the form it goes in.
type outgoing struct {
	msg  []byte
	form form
}

// crossed is called, with m.mu held, when an Init of the peer's arrives
// from from while our own exchange is in flight and takes precedence (we
// hold the lower key): the peer's is not answered. But it shows where the
// peer can be reached right now, and our own messages may not have got
// there: behind a NAT that forgot the PQ port's mapping, the peer's Init
// is what opens the way for ours (findings P2). So our Init (or, past
// that, our InitConf) goes again to where the peer's came from, once per
// address for each exchange of ours. The peer doesn't hold the lower key
// and answers it, and both ends end with our exchange's PSK, as the
// tie-break wants.
func (m *Manager) crossed(st *peerState, from netip.AddrPort, now time.Time) (again []outgoing) {
	if st.pending != nil && st.pendingMsg != nil && m.admit(st, st.pendingTo, from, maxCopies) &&
		(!m.relayed(st, from) || st.relayInit.take(now, 1/relayEvery.Seconds(), relayInitBurst)) {
		st.pendingTo = append(st.pendingTo, from)
		again = append(again, outgoing{st.pendingMsg, st.pendingForm})
	}
	if st.confirming != nil && m.admit(st, st.confTo, from, maxConfTargets) {
		st.confTo = append(st.confTo, from)
		again = append(again, outgoing{st.confirming.Conf(), st.confForm})
	}
	return again
}

// answerCopy answers another copy of the Init we last accepted from peer,
// which arrived from from, with the response that Init got: once per
// source, so a recorded Init can't be used to send our response to an
// address again and again (findings #79).
func (m *Manager) answerCopy(peer wireguard.PublicKey, from netip.AddrPort, relayed bool) {
	now := m.now()
	m.mu.Lock()
	st := m.peers[peer]
	if st == nil {
		m.mu.Unlock()
		return
	}
	m.heardAt(st, from, relayed, true)
	if m.ownWins(st) {
		again := m.crossed(st, from, now)
		m.mu.Unlock()
		for _, a := range again {
			m.send(a.msg, from, a.form)
		}
		return
	}
	resp, how := st.lastResp, st.respForm
	switch {
	case resp == nil:
		// The response is still being made: answered once it exists.
		if m.admit(st, st.dupFrom, from, maxCopies) {
			st.dupFrom = append(st.dupFrom, from)
		}
	case m.since(now, st.lastRespAt) >= confirmTTL, !m.admit(st, st.respTo, from, maxCopies):
		resp = nil
	default:
		st.respTo = append(st.respTo, from)
		if relayed && !st.relayResp.take(now, 1/relayEvery.Seconds(), relayRespBurst) {
			resp = nil
		}
	}
	m.mu.Unlock()
	if resp != nil {
		m.send(resp, from, how)
	}
}

// handleInit answers a fresh authenticated Init, which came in form how: in
// larger fragments, so its sender takes them, or sealed, so it opens sealed
// frames. The response goes the same way: whatever the map says of the
// peer's client (which lags an upgrade, and a rollback), a response is in
// the form its Init was. So it is with the tag: an Init2 is answered with a
// Resp2 and an Init with a Resp (keyx.Respond), whatever the map says the
// peer takes. The Init's MAC covers its type, so which of the two a peer
// asked for is its own word.
func (m *Manager) handleInit(o opened, from netip.AddrPort, relayed bool, how form) {
	if len(o.inner) == 0 || (o.inner[0] != keyx.TypeInit && (o.inner[0] != keyx.TypeInit2 || m.before)) {
		return
	}
	now := m.now()
	m.mu.Lock()
	st := m.peers[o.peer]
	if st == nil {
		m.mu.Unlock()
		return
	}
	st.tries = 0 // the peer is there
	m.heardAt(st, from, relayed, false)
	// Both sides initiated at once: the lower key's exchange wins, for
	// as long as it is in flight (Init sent, or InitConf sent and not
	// yet acked). Answering the other side's Init in the second half
	// let both exchanges finish, in a different order at each end.
	if m.ownWins(st) {
		st.refused = true // and should ours end unfinished, the peer's goes first (yield)
		again := m.crossed(st, from, now)
		m.schedule()
		m.mu.Unlock()
		for _, a := range again {
			m.send(a.msg, from, a.form)
		}
		return
	}
	st.refused = false
	spk, gen := st.SPK, st.gen
	m.schedule() // the backoff started over, whatever comes of this Init
	m.mu.Unlock()

	// openInit identified the sender by its MAC; the encrypted identity
	// inside must be the same peer.
	resp, c, err := m.static.Respond(o.inner, func(k wireguard.PublicKey) ([]byte, bool) { return spk, k == o.peer })
	if err != nil {
		m.log.Debug("PQ init rejected", "from", from, "err", err)
		return
	}
	m.mu.Lock()
	if m.peers[c.Peer] != st || c.Peer != o.peer || st.gen != gen {
		m.mu.Unlock()
		c.Wipe()
		return // the peer went, or its key changed, while this was answered
	}
	if m.ownWins(st) { // our own exchange started meanwhile
		st.refused = true
		again := m.crossed(st, from, now)
		m.schedule()
		m.mu.Unlock()
		c.Wipe()
		for _, a := range again {
			m.send(a.msg, from, a.form)
		}
		return
	}
	if st.awaiting == nil {
		st.awaiting = map[[8]byte]*awaitConf{}
	}
	if len(st.awaiting) >= 4 { // keep the newest few
		var oldest [8]byte
		first := true
		for sid, x := range st.awaiting {
			if first || x.n < st.awaiting[oldest].n {
				oldest, first = sid, false
			}
		}
		st.awaiting[oldest].c.Wipe()
		delete(st.awaiting, oldest)
	}
	st.answered++
	st.awaiting[c.SessionID] = &awaitConf{c: c, at: now, n: st.answered}
	m.noteSID(c.SessionID, st)
	all := []netip.AddrPort{from}
	// The response is what copies of the Init get, and copies that came by
	// other paths while it was being made are answered too: as long as
	// this Init is still the one taken last. If a newer one was taken
	// meanwhile, the copies are its copies, and the state is its (unopen
	// may yet have to put back what was before it); setting it here gave
	// the newer Init's copies this response, and kept unopen from undoing
	// the newer one (round-7 #201).
	if st.lastTS == o.ts && hmac.Equal(st.lastMAC, o.mac) {
		st.lastResp, st.lastRespAt, st.respForm = resp, now, how
		for _, a := range st.dupFrom {
			if !slices.Contains(all, a) {
				all = append(all, a)
			}
		}
		st.dupFrom, st.respTo = nil, all
	}
	var to []netip.AddrPort
	for _, a := range all {
		if !m.relayed(st, a) || st.relayResp.take(now, 1/relayEvery.Seconds(), relayRespBurst) {
			to = append(to, a)
		}
	}
	m.schedule()
	m.mu.Unlock()
	// Nothing changes until the initiator proves the key (InitConf).
	for _, a := range to {
		m.send(resp, a, how)
	}
}

func (m *Manager) handleInitConf(msg []byte, from netip.AddrPort, relayed bool, how form) {
	sid, ok := keyx.ConfSession(msg)
	if !ok {
		return
	}
	now := m.now()
	// What goes back through a relay is limited, the Ack like the response
	// before it: a peer that sent its Inits directly and its InitConfs
	// through the relay drew nine Acks a second there (findings #101). An
	// exchange's first Ack and the repeats count apart, so that repeats
	// can't use up what the next exchange needs.
	mayAck := func(b *bucket) bool {
		return !relayed || b.take(now, 1/relayEvery.Seconds(), relayAckBurst)
	}
	m.mu.Lock()
	var st *peerState
	var a *awaitConf
	var again []byte
	// Session ids travel in clear, so another peer can use one it saw:
	// every peer waiting on this id is tried, not only the first found
	// (which made the right peer's InitConf miss; findings #78). Only the
	// peers that have an exchange under this id are looked at (bySID): a
	// 43-byte message no longer walks every peer under the lock.
	for _, s := range m.bySID(sid) {
		// (One that was not finished in time is over although the timer has
		// yet to clear it away: it doesn't run while the system sleeps.)
		if x, ok := s.awaiting[sid]; ok && m.since(now, x.at) < confirmTTL && x.c.CheckConf(msg) {
			st, a = s, x
			break
		}
		// A retransmission of the InitConf of a finished exchange: its Ack
		// was lost, so it is sent again. Only for that very InitConf, and
		// not without end (findings #79). Copies from addresses the peer is
		// not known at have a count of their own, which they can't use up
		// for the peer's.
		if x, ok := s.acked[sid]; ok && subtle.ConstantTimeCompare(x.conf, msg) == 1 {
			n, limit := &x.resentOther, maxOtherReAcks
			if from == x.from || s.listed(from) {
				n, limit = &x.resent, maxReAcks
			}
			if *n < limit && mayAck(&s.relayReAck) {
				*n++
				again = x.ack
			}
		}
	}
	if a == nil {
		m.mu.Unlock()
		if again != nil {
			m.send(again, from, how)
		}
		return
	}
	// The initiator has one exchange in flight, the last it began: an
	// InitConf of an older one is not its doing now. Someone on the path
	// held it back; taken before the newer one's gets here, it would
	// install the older PSK and end the exchange the initiator is
	// confirming, and the two ends would differ until the next one. It
	// ends only its own exchange.
	for _, x := range st.awaiting {
		if x.n > a.n {
			a.c.Wipe()
			delete(st.awaiting, sid)
			m.mu.Unlock()
			return
		}
	}
	// And this InitConf shows which exchange that is: the others the
	// initiator began are given up, so they go with this one.
	// Left awaiting, a held-back InitConf of an older one would install
	// its PSK over the one both ends agreed on here.
	for s, x := range st.awaiting {
		if s != sid {
			x.c.Wipe()
		}
		delete(st.awaiting, s)
	}
	if m.ownWins(st) {
		// An Init we answered before starting our own exchange: ours
		// wins, so this one must not install here either (the peer gets
		// no Ack and takes ours).
		st.refused = true
		a.c.Wipe()
		m.schedule()
		m.mu.Unlock()
		return
	}
	// Our own attempt lost the race; drop all of it, so a late Ack
	// can't put our PSK back over the one both ends now hold.
	lost := st.pending
	st.pending, st.pendingMsg, st.pendingTo = nil, nil, nil
	if st.confirming != nil {
		st.confirming.Wipe()
	}
	st.confirming, st.confResp, st.confTo = nil, nil, nil
	m.heardAt(st, from, relayed, false)
	m.completed(st, from, relayed, false, now)
	// Older ones go now: on a pair that rotates on time nothing else
	// would ever come due for this side, and they would pile up.
	st.forgetAcked(m, now)
	if st.acked == nil {
		st.acked = map[[8]byte]*ackedConf{}
	}
	ack := a.c.Ack()
	st.acked[sid] = &ackedConf{conf: bytes.Clone(msg), from: from, ack: ack, at: now}
	sendAck := mayAck(&st.relayAck)
	in := m.decide(st, a.c.PSK, false, false)
	a.c.Wipe()
	m.schedule()
	m.mu.Unlock()
	if lost != nil {
		lost.Wipe()
	}
	m.installIfCurrent(in)
	if sendAck {
		m.send(ack, from, how)
	}
	m.log.Debug("PQ PSK established (responder)", "peer", in.peer.String(), "path", m.Path(in.peer))
}

// handleResp takes a response to an Init of ours: a Resp, or the Resp2 an
// Init2 asked for. In order: the exchange it names is found by its session
// id; keyx.PreCheck refuses what is not that exchange's (the wrong form, and
// for a Resp2 the tag, which costs one hash); only then is a check taken
// from the budgets (mayCheckResp), and the response checked in full
// (keyx.Finish, two decapsulations). The order matters: a budget bounds
// work, and should count only what could be the peer's. Of an exchange
// begun with an Init2 the budgets count only responses its peer made.
func (m *Manager) handleResp(msg []byte, from netip.AddrPort, relayed bool, how form) {
	sid, ok := keyx.SessionOf(msg)
	if !ok {
		return
	}
	now := m.now()
	m.mu.Lock()
	var st *peerState
	for _, s := range m.bySID(sid) {
		// (Not one whose time is over: see handleInitConf.)
		if s.pending != nil && s.pending.SessionID == sid && m.since(now, s.pendingAt) < pendingTTL {
			st = s
		}
		// The response we already checked, by another path (the Init went
		// out on several): the peer hears us on that path too, so the
		// InitConf goes there as well. Whichever path carries it and the
		// Ack completes the exchange; before, it was the path of the first
		// response only, and a relay that was faster than the direct path
		// and then dropped the InitConf held the exchange up.
		if s.confirming != nil && s.confirming.SessionID == sid && bytes.Equal(msg, s.confResp) {
			m.heardAt(s, from, relayed, true)
			var conf []byte
			if m.admit(s, s.confTo, from, maxConfTargets) {
				s.confTo = append(s.confTo, from)
				conf = s.confirming.Conf()
			}
			m.mu.Unlock()
			if conf != nil {
				m.send(conf, from, how)
			}
			return
		}
	}
	if st == nil {
		m.mu.Unlock()
		if !relayed {
			m.lateResponse(sid, msg, from)
		}
		return
	}
	pend, gen := st.pending, st.gen
	m.mu.Unlock()
	// Without the manager's lock: the timer and the other handlers must not
	// wait for the hashing, however many responses arrive.
	if !m.static.PreCheck(pend, msg) {
		m.respRefused.Add(1)
		m.log.Debug("PQ response refused unchecked: not this exchange's", "from", from)
		return
	}
	conf, again := m.takeResp(st, pend, gen, msg, from, relayed, how)
	if again {
		m.handleResp(msg, from, relayed, how) // now a copy, or a late one
		return
	}
	if conf != nil {
		m.send(conf, from, how)
	}
}

// takeResp checks msg in full as the answer to pend, st's exchange when its
// key was of generation gen, and returns the InitConf to send. again: the
// exchange went on while msg waited for its turn, and msg is to be looked at
// anew.
//
// Copies of a response come by several ways at once. The worker handles them
// one after the other, and should two be handled side by side, they take
// turns here. A direct copy that came while a relay's was being checked used
// to find the exchange taken and was dropped, as if it were nobody's; that
// the direct way works was then not learned, and with a pair whose copies
// always met like this every rotation went through the relay.
func (m *Manager) takeResp(st *peerState, pend *keyx.Pending, gen uint64, msg []byte, from netip.AddrPort, relayed bool, how form) (conf []byte, again bool) {
	now := m.now()
	st.checking.Lock()
	defer st.checking.Unlock()
	m.mu.Lock()
	if m.peers[st.WG] != st || st.pending != pend {
		again = m.peers[st.WG] == st
		m.mu.Unlock()
		return nil, again
	}
	if !m.mayCheckResp(st, from, relayed, now) {
		m.mu.Unlock()
		return nil, false // there is no room
	}
	m.mu.Unlock()
	// The pending state survives a failed check: a forged response
	// (the session id is visible on the wire) can't cancel it. It is
	// checked without the manager's lock; the timer may wipe it meanwhile,
	// which the pending state's own lock makes safe.
	m.respChecks.Add(1)
	c, err := m.static.Finish(pend, msg)
	if err != nil {
		m.log.Debug("PQ response rejected", "from", from, "err", err)
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.peers[c.Peer] != st || st.gen != gen {
		c.Wipe()
		return nil, false // the peer went, or its key changed, while this was checked
	}
	if st.pending == pend {
		st.pending, st.pendingMsg, st.pendingTo = nil, nil, nil
	}
	if st.confirming != nil {
		st.confirming.Wipe()
	}
	st.confirming, st.confResp, st.confTo = c, bytes.Clone(msg), []netip.AddrPort{from}
	st.confForm, st.confAt, st.confCount = how, m.now(), 1
	st.confSent = st.confAt
	// The peer answered, so it is there: should this exchange not finish
	// (its Ack lost), the next attempt needn't wait out a backoff that grew
	// while the peer was away. Without this a pair whose first exchange
	// after an outage half finished held different PSKs for minutes, the
	// initiator at one attempt per five minutes and the peer, its PSK
	// fresh, with no reason to start. Where attempts go is not decided by
	// this count (see targets): a relay that passes responses and drops
	// confirmations no longer gets the attempts to itself by it.
	st.tries = 0
	m.heardAt(st, from, relayed, false)
	m.schedule()
	return c.Conf(), false
}

func (m *Manager) handleAck(msg []byte, from netip.AddrPort, relayed bool) {
	sid, ok := keyx.ConfSession(msg)
	if !ok {
		return
	}
	now := m.now()
	m.mu.Lock()
	var st *peerState
	for _, s := range m.bySID(sid) {
		// (Not one the peer has long given up: see handleInitConf.)
		if s.confirming != nil && s.confirming.SessionID == sid && m.since(now, s.confAt) < confirmTTL && s.confirming.CheckAck(msg) {
			st = s
			break
		}
	}
	if st == nil {
		m.mu.Unlock()
		return
	}
	c := st.confirming
	st.doneSID, st.doneResp = sid, sha256.Sum256(st.confResp)
	if m.done == nil {
		m.done = map[[8]byte]*peerState{}
	}
	m.done[sid] = st
	st.confirming, st.confResp, st.confTo = nil, nil, nil
	// Our exchange is the one both ends hold now: an Init of the peer's
	// that we answered meanwhile must not complete after it.
	for sid, a := range st.awaiting {
		a.c.Wipe()
		delete(st.awaiting, sid)
	}
	m.heardAt(st, from, relayed, false)
	m.completed(st, from, relayed, true, now)
	in := m.decide(st, c.PSK, true, false)
	c.Wipe()
	m.schedule()
	m.mu.Unlock()
	m.installIfCurrent(in)
	m.log.Debug("PQ PSK established (initiator)", "peer", in.peer.String(), "path", m.Path(in.peer))
}

type install struct {
	peer  wireguard.PublicKey
	psk   wireguard.PresharedKey
	rekey bool
	// failClosed: psk is random, ending the PSK the peer's sessions were
	// agreed under.
	failClosed bool
	seq        uint64
}

// decide records a new PSK decision for st (m.mu held) and returns it.
func (m *Manager) decide(st *peerState, psk wireguard.PresharedKey, rekey, failClosed bool) install {
	st.seq++
	return install{peer: st.WG, psk: psk, rekey: rekey, failClosed: failClosed, seq: st.seq}
}

// installIfCurrent installs a decision unless a newer one superseded it.
// Never called with m.mu held: the installer takes the daemon's lock.
func (m *Manager) installIfCurrent(in install) {
	m.installMu.Lock()
	defer m.installMu.Unlock()
	m.mu.Lock()
	st, ok := m.peers[in.peer]
	current := ok && st.seq == in.seq
	dropSessions := m.onFailClosed
	m.mu.Unlock()
	if !current {
		return
	}
	m.install(in.peer, in.psk, in.rekey)
	if in.failClosed && dropSessions != nil {
		dropSessions(in.peer)
	}
}

func randomPSK() wireguard.PresharedKey {
	var r wireguard.PresharedKey
	rand.Read(r[:])
	return r
}
