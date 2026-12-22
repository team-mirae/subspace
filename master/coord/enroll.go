// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"

	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/ratelimit"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Enrollment limits. Starts are also rate limited per client address and
// network (limits.go). Requests waiting for approval are capped per client
// address (an IPv4 address, an IPv6 /64), per network (an IPv4 /24, an
// IPv6 /48), per allocation (an IPv4 /16, an IPv6 /32) and in all. At an
// address, network or allocation cap, the oldest waiting request there
// makes room, but only once it is older than enrollGrace: a request
// someone may be typing the code of right now is never pushed out by its
// own network, and the new start is refused instead (ErrEnrollBusy). At
// the allocation cap it is the oldest request of the network (then
// address) there holding the most that makes room: at any age for a
// newcomer from a network there that would hold fewer, and once it is
// past enrollGrace for one from a network that would hold as many. A few
// /24s (/48s) inside one /16 (/32), each under its caps, kept the
// allocation's slots young and locked everyone else in it out (round-8
// #281 follow-up).
//
// The table as a whole is shared: a full one makes room from the
// allocation (then network, then address) with the most waiting
// requests, for a newcomer whose own holds fewer, at any age (as the
// coordinator's pending connections do). Otherwise only a request past
// enrollGrace makes room, the most-represented first, and only for a
// newcomer whose own would hold no more than that request's does
// (roomFor). A flood from a few hundred networks each under its caps kept
// the table full of young requests and refused every other start (round-8
// #281); it now has to come from as many allocations as the table has
// slots. A request being approved, or approved and not yet collected, is
// never dropped.
//
// A start that is refused changes nothing: what it would have replaced or
// pushed out stays.
const (
	EnrollTTL         = 10 * time.Minute
	enrollPollEvery   = 3
	maxPendingEnroll  = 1000
	maxPendingPerHost = 10
	maxPendingPerNet  = 40
	maxPendingPerWide = 4 * maxPendingPerNet
	enrollGrace       = 2 * time.Minute
)

// Errors shown to the enrolling user or node.
var (
	ErrEnrollPending = errors.New("waiting for approval")
	ErrEnrollExpired = errors.New("enrollment request expired; run subspace up again")
	ErrEnrollDenied  = errors.New("enrollment was denied")
	ErrUnknownCode   = errors.New("unknown or expired code")
	// ErrEnrollReplay: this signed request (or one of its signature's
	// equivalent encodings) is waiting already. A device that starts over
	// signs anew, and its new request replaces its old one.
	ErrEnrollReplay = errors.New("this enrollment request was sent already")
	// ErrApproving: another approval of this code is being committed.
	ErrApproving = errors.New("this enrollment is being approved; wait a moment")
)

type enrollments struct {
	mu      sync.Mutex
	pending map[string]*pending // device code -> request
}

type pending struct {
	req      api.EnrollStart
	userCode string
	remote   string
	// host and net are the client address keys the request counts under
	// (the first and last of ratelimit.ClientPrefixes), and wide its
	// allocation (ratelimit.WideKey).
	host, net, wide string
	// identity is the SHA-256 of the request's identity key, and sigR the
	// r of its signature: one key has one request waiting, and the same r
	// under that key is the same signature again (s and n-s both verify).
	identity [sha256.Size]byte
	sigR     string
	created  time.Time
	expires  time.Time
	denied   bool
	// approving: an approval holds this request and is committing it. It
	// must not be dropped or expire under the approval, or the node would
	// exist without its device ever learning its certificate.
	approving bool
	result    *api.EnrollResult
	// approvedBy and node are the approval, kept until the request goes
	// (collected stays set once the device took its result): an approval
	// sent again is answered with the same node.
	approvedBy string
	node       model.Node
	collected  bool
}

// waiting reports whether the request still waits for approval: it counts
// against the caps and may be dropped for room.
func (p *pending) waiting() bool { return !p.approving && p.result == nil && !p.collected }

// PendingInfo is shown on the approval page.
type PendingInfo struct {
	UserCode, Name, Tranche, OS, Arch, Remote string
	Created                                   time.Time
	// Fingerprint identifies this coordinator (api.CoordinatorFingerprint);
	// the device prints the same value.
	Fingerprint string
}

// Fingerprint is api.CoordinatorFingerprint of this coordinator's root and
// identity key: what a node pins at enrollment.
func (c *Coordinator) Fingerprint() string {
	root, _ := c.CA.Root()
	return api.CoordinatorFingerprint(root.Raw, c.CA.IdentityPublic())
}

// User codes avoid vowels and look-alikes so they can't spell words and are
// easy to read aloud.
const userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"

func newUserCode() string {
	b := make([]byte, 8)
	rand.Read(b)
	var sb strings.Builder
	for i, x := range b {
		if i == 4 {
			sb.WriteByte('-')
		}
		sb.WriteByte(userCodeAlphabet[int(x)%len(userCodeAlphabet)])
	}
	return sb.String()
}

// token reports whether s is a short identifier such as an OS or
// architecture name (GOOS, GOARCH): what the node reports is printed by
// master node list and on the approval page.
func token(s string, max int, extra string) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte(extra, c) >= 0) {
			return false
		}
	}
	return true
}

// cleanVersion returns a node-reported version string if it looks like one
// (core.Version: "0.2.0", "0.2.0-dev+abc"), else "".
func cleanVersion(v string) string {
	if !token(strings.ToLower(v), 64, ".-+_") {
		return ""
	}
	return v
}

// cleanInstance returns a node's session token (api.SyncRequest.Instance)
// if it is a short lowercase token, else "": it goes into its peers' maps.
func cleanInstance(v string) string {
	if !token(v, 32, "") {
		return ""
	}
	return v
}

// checkPlatform validates what an enrolling node says about itself.
func checkPlatform(req api.EnrollStart) error {
	if !token(req.OS, 16, "_") || !token(req.Arch, 16, "_") {
		return errors.New("bad os or arch")
	}
	switch req.Datapath {
	case "", model.DatapathKernel, model.DatapathUserspace, "relay":
	default:
		return errors.New("bad datapath")
	}
	if req.ClientVersion != "" && cleanVersion(req.ClientVersion) == "" {
		return errors.New("bad client version")
	}
	return nil
}

func normalizeUserCode(s string) string {
	s = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
	if len(s) == 8 && !strings.Contains(s, "-") {
		s = s[:4] + "-" + s[4:]
	}
	return s
}

// StartEnrollment validates a node's request and returns the codes. remote
// is the client's address (host only).
func (c *Coordinator) StartEnrollment(req api.EnrollStart, remote string) (api.EnrollStartResponse, error) {
	// The tranche here is only what the request asks for; the store checks
	// the name again against the tranche the node is really created in.
	checkName := validate.NodeName
	if req.Tranche == model.RelayTrancheName {
		checkName = validate.RelayNodeName
	}
	if err := checkName(req.Name); err != nil {
		return api.EnrollStartResponse{}, err
	}
	if err := checkPlatform(req); err != nil {
		return api.EnrollStartResponse{}, err
	}
	if len(req.WGPublicKey) != 32 {
		return api.EnrollStartResponse{}, errors.New("bad WireGuard public key")
	}
	// Parsed, not only measured: a key that doesn't decode would fail
	// every PQ exchange with this node, as late as its peers' first try.
	if !keyx.ValidPublic(req.MLKEMStatic) {
		return api.EnrollStartResponse{}, errors.New("bad static KEM public key")
	}
	pub, err := x509.ParsePKIXPublicKey(req.IdentityKey)
	if err != nil {
		return api.EnrollStartResponse{}, errors.New("bad identity key")
	}
	ek, ok := pub.(*ecdsa.PublicKey)
	if !ok || ek.Curve != elliptic.P256() {
		return api.EnrollStartResponse{}, errors.New("identity key must be ECDSA P-256")
	}
	h := sha256.Sum256(req.SigningBytes())
	if !ecdsa.VerifyASN1(ek, h[:], req.Sig) {
		return api.EnrollStartResponse{}, errors.New("identity key proof-of-possession failed")
	}
	sigR, ok := signatureR(req.Sig)
	if !ok {
		return api.EnrollStartResponse{}, errors.New("identity key proof-of-possession failed")
	}
	// The tranche is checked for its form only. Whether it exists is the
	// approver's to learn, at approval: this call is unauthenticated, and
	// "no tranche X" told anyone which tranche names exist (finding #85).
	if req.Tranche != model.RelayTrancheName {
		if err := validate.Label(req.Tranche); err != nil {
			return api.EnrollStartResponse{}, errors.New("bad tranche name")
		}
	}

	now := c.Now()
	prefixes := ratelimit.ClientPrefixes(remote)
	p := &pending{req: req, userCode: newUserCode(), remote: remote, host: prefixes[0], net: prefixes[len(prefixes)-1], wide: ratelimit.WideKey(remote),
		identity: sha256.Sum256(req.IdentityKey), sigR: sigR, created: now, expires: now.Add(EnrollTTL)}
	c.enroll.mu.Lock()
	defer c.enroll.mu.Unlock()
	e := &c.enroll
	e.prune(now)
	// What this start takes out of the table goes for good only if the
	// start is accepted: a refused one costs nobody their request, the
	// device's own earlier one included.
	out := map[string]*pending{}
	take := func(code string) {
		out[code] = e.pending[code]
		delete(e.pending, code)
	}
	refuse := func(err error) (api.EnrollStartResponse, error) {
		for code, o := range out {
			e.pending[code] = o
		}
		return api.EnrollStartResponse{}, err
	}
	// One waiting request per identity key. The same signature again is a
	// copy (anyone who saw the request could send it on and on, from as
	// many addresses as they have), kept out for as long as the request it
	// copies is held. A new signature is the device itself starting over:
	// it replaces the device's request that waits. (One that is approved
	// stays until it is collected or expires: its node exists.)
	var own []string
	for code, o := range e.pending {
		if o.identity != p.identity {
			continue
		}
		if o.sigR == p.sigR {
			return api.EnrollStartResponse{}, ErrEnrollReplay
		}
		if o.waiting() {
			own = append(own, code)
		}
	}
	for _, code := range own {
		take(code)
	}
	old := func(o *pending) bool { return o.waiting() && now.Sub(o.created) >= enrollGrace }
	// Counted again after each request taken out: the allocation's check
	// counted one dropped at the address or network cap, and refused a
	// start it had room for.
	n := e.counts()
	if n.host[p.host] >= maxPendingPerHost {
		v := e.oldest(func(o *pending) bool { return o.host == p.host && old(o) })
		if v == "" {
			return refuse(ErrEnrollBusy)
		}
		take(v)
		n = e.counts()
	}
	if n.net[p.net] >= maxPendingPerNet {
		v := e.oldest(func(o *pending) bool { return o.net == p.net && old(o) })
		if v == "" {
			return refuse(ErrEnrollBusy)
		}
		take(v)
		n = e.counts()
	}
	if n.wide[p.wide] >= maxPendingPerWide {
		// Within the allocation, as in the whole table.
		v := e.roomFor(n, p, now, func(o *pending) bool { return o.wide == p.wide })
		if v == "" {
			return refuse(ErrEnrollBusy)
		}
		take(v)
	}
	// Collected requests go first (they are kept only to answer an
	// approval sent twice); then a waiting request that gives way to the
	// newcomer.
	if len(e.pending) >= maxPendingEnroll {
		v := e.oldest(func(o *pending) bool { return o.collected })
		if v == "" {
			v = e.roomFor(e.counts(), p, now, func(*pending) bool { return true })
		}
		if v == "" {
			return refuse(ErrEnrollBusy)
		}
		take(v)
	}
	dc := make([]byte, 32)
	rand.Read(dc)
	device := base64.RawURLEncoding.EncodeToString(dc)
	e.pending[device] = p
	return api.EnrollStartResponse{
		DeviceCode: device, UserCode: p.userCode, VerificationURL: c.Origin + api.PathDevicePage, // the user types the code (#20)
		ExpiresAt: p.expires, Interval: enrollPollEvery, Fingerprint: c.Fingerprint(),
	}, nil
}

// signatureR returns the r of an ASN.1 ECDSA signature: the same for every
// encoding of one signature (r, s and r, n-s both verify), and new for each
// signing.
func signatureR(sig []byte) (string, bool) {
	var rs struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(sig, &rs)
	if err != nil || len(rest) != 0 || rs.R == nil {
		return "", false
	}
	return rs.R.Text(16), true
}

// ErrEnrollBusy means too many requests wait for approval, from the
// client's address or network or in all, and none is old enough to make
// room: a new request must wait.
var ErrEnrollBusy = errors.New("too many enrollment requests are waiting for approval; try again in a minute")

// prune removes requests that can't be used any more: expired a while ago
// (an approval in progress excepted), or collected and expired. Caller
// holds mu.
func (e *enrollments) prune(now time.Time) {
	for code, p := range e.pending {
		if p.collected && now.After(p.expires) || !p.approving && now.After(p.expires.Add(EnrollTTL)) {
			delete(e.pending, code)
		}
	}
}

// enrollCounts are the waiting requests per address, network and
// allocation.
type enrollCounts struct{ host, net, wide map[string]int }

// counts counts the waiting requests. Caller holds mu.
func (e *enrollments) counts() enrollCounts {
	n := enrollCounts{map[string]int{}, map[string]int{}, map[string]int{}}
	for _, o := range e.pending {
		if o.waiting() {
			n.host[o.host]++
			n.net[o.net]++
			n.wide[o.wide]++
		}
	}
	return n
}

// before reports whether waiting request a makes room before b: the one
// whose allocation holds more waiting requests, then network, then
// address; then the older.
func (n enrollCounts) before(a, b *pending) bool {
	switch {
	case n.wide[a.wide] != n.wide[b.wide]:
		return n.wide[a.wide] > n.wide[b.wide]
	case n.net[a.net] != n.net[b.net]:
		return n.net[a.net] > n.net[b.net]
	case n.host[a.host] != n.host[b.host]:
		return n.host[a.host] > n.host[b.host]
	}
	return a.created.Before(b.created)
}

// yields reports whether waiting request v makes room for newcomer p at
// any age: at the widest of allocation, network and address where the two
// differ, p's would hold fewer than v's even with p counted. Two that
// tie keep what they hold, so two crowds can't take turns pushing each
// other's requests out. With orTie (v is past enrollGrace), p's may hold
// as many.
func (n enrollCounts) yields(v, p *pending, orTie bool) bool {
	fewer := func(np, nv int) bool { return np+1 < nv || orTie && np+1 == nv }
	switch {
	case p.wide != v.wide:
		return fewer(n.wide[p.wide], n.wide[v.wide])
	case p.net != v.net:
		return fewer(n.net[p.net], n.net[v.net])
	case p.host != v.host:
		return fewer(n.host[p.host], n.host[v.host])
	}
	return orTie
}

// roomFor picks the waiting request among those in selects that makes room
// for newcomer p; "" if none does. It is the most-represented one (before)
// of those that give way to p (yields): at any age if p's allocation
// (then network, then address) would hold fewer than that request's with
// p counted, and once past enrollGrace if p's would hold as many.
//
// Age alone makes room for nobody whose own would hold more. A device may
// sign its request again as often as it likes, and its new one replaces
// the old, so a crowd's requests can all be younger than enrollGrace: the
// requests past it are then other people's, and they keep the time their
// user was told they have against a newcomer of the crowd. Caller holds mu.
func (e *enrollments) roomFor(n enrollCounts, p *pending, now time.Time, in func(*pending) bool) string {
	return e.victim(n, func(o *pending) bool {
		return in(o) && o.waiting() && n.yields(o, p, now.Sub(o.created) >= enrollGrace)
	})
}

// victim is the request match selects that makes room first (before);
// "" if there is none. Caller holds mu.
func (e *enrollments) victim(n enrollCounts, match func(*pending) bool) string {
	var best string
	for code, o := range e.pending {
		if match(o) && (best == "" || n.before(o, e.pending[best])) {
			best = code
		}
	}
	return best
}

// oldest is the oldest pending request that match selects; "" if there is
// none. Caller holds mu.
func (e *enrollments) oldest(match func(*pending) bool) string {
	var oldest string
	for code, p := range e.pending {
		if match(p) && (oldest == "" || p.created.Before(e.pending[oldest].created)) {
			oldest = code
		}
	}
	return oldest
}

// byUserCode finds the request waiting for approval under a user code.
// Caller holds mu.
func (c *Coordinator) byUserCode(code string) (*pending, bool) {
	code = normalizeUserCode(code)
	for _, p := range c.enroll.pending {
		if p.userCode == code && c.Now().Before(p.expires) && !p.denied && p.waiting() {
			return p, true
		}
	}
	return nil, false
}

// approvedByUserCode finds the request under a user code that user
// approved or is approving. Caller holds mu.
func (c *Coordinator) approvedByUserCode(code, userID string) (*pending, bool) {
	code = normalizeUserCode(code)
	for _, p := range c.enroll.pending {
		if p.userCode == code && !p.waiting() && p.approvedBy == userID {
			return p, true
		}
	}
	return nil, false
}

// LookupEnrollment returns what a user code would enroll, for the
// approval page.
func (c *Coordinator) LookupEnrollment(code string) (PendingInfo, bool) {
	c.enroll.mu.Lock()
	defer c.enroll.mu.Unlock()
	p, ok := c.byUserCode(code)
	if !ok {
		return PendingInfo{}, false
	}
	return PendingInfo{UserCode: p.userCode, Name: p.req.Name, Tranche: p.req.Tranche, OS: p.req.OS, Arch: p.req.Arch,
		Remote: p.remote, Created: p.created, Fingerprint: c.Fingerprint()}, true
}

// DenyEnrollment rejects a pending request.
func (c *Coordinator) DenyEnrollment(code string) {
	c.enroll.mu.Lock()
	defer c.enroll.mu.Unlock()
	if p, ok := c.byUserCode(code); ok {
		p.denied = true
	}
}

// enrollBinding is what an approval of request p is bound to: its user
// code and the device's identity key.
func enrollBinding(p *pending) []byte {
	return append([]byte(p.userCode+"\x00"), p.identity[:]...)
}

// BeginEnrollApproval starts the key assertion that approves the request
// waiting under code, and nothing else (auth.PurposeEnroll). A request
// this user approved already gets one too: approving it again answers
// with the same node.
func (c *Coordinator) BeginEnrollApproval(sess model.Session, user model.User, code string) (string, auth.RequestOptions, error) {
	c.enroll.mu.Lock()
	p, ok := c.byUserCode(code)
	if !ok {
		p, ok = c.approvedByUserCode(code, user.ID)
	}
	var binding []byte
	if ok {
		binding = enrollBinding(p)
	}
	c.enroll.mu.Unlock()
	if !ok {
		return "", auth.RequestOptions{}, ErrUnknownCode
	}
	return c.Auth.BeginBound(sess, user, auth.PurposeEnroll, binding)
}

// ApproveEnrollment enrolls the node owned by the signed-in user, in the
// requested tranche (spec §3a), on ap: an assertion by one of the user's
// keys made for this request (BeginEnrollApproval). A fresh session alone
// approved it until round 8 (#210).
func (c *Coordinator) ApproveEnrollment(sess model.Session, user model.User, code string, ap auth.Approval) (model.Node, error) {
	c.enroll.mu.Lock()
	p, ok := c.byUserCode(code)
	if !ok {
		// The same approval again (a page sent it twice, or its answer was
		// lost): the same node, not "a node named X already exists".
		q, mine := c.approvedByUserCode(code, user.ID)
		c.enroll.mu.Unlock()
		switch {
		case mine && q.approving:
			return model.Node{}, ErrApproving
		case mine:
			return q.node, nil
		}
		return model.Node{}, ErrUnknownCode
	}
	// Held from here until the approval ends: the request can't be dropped
	// for room, expire or be approved a second time while its node is
	// committed, so the certificate always reaches it.
	p.approving, p.approvedBy = true, user.ID
	req := p.req
	binding := enrollBinding(p)
	c.enroll.mu.Unlock()
	approved := false
	defer func() {
		if !approved {
			c.enroll.mu.Lock()
			p.approving, p.approvedBy = false, ""
			c.enroll.mu.Unlock()
		}
	}()
	// Verified with the request held: the assertion's own commit may wait
	// for the store.
	actor, err := c.Auth.Approve(sess, ap, auth.PurposeEnroll, binding)
	if err != nil {
		return model.Node{}, err
	}
	if testHookApproved != nil {
		testHookApproved()
	}
	pub, _ := x509.ParsePKIXPublicKey(req.IdentityKey)

	var node model.Node
	var result api.EnrollResult
	// One answer for a tranche that doesn't exist, one the user may not
	// enroll into, and a name another user's node holds: the approver is
	// any signed-in member, and the separate answers ("no tranche X", "a
	// node named Y already exists") let one map every tranche and node name
	// in the mesh (finding #85).
	refused := fmt.Errorf("this enrollment can't be approved: you may not enroll nodes into tranche %q, or the name %q is taken; "+
		"pick another name (subspace up --name) or ask an admin", req.Tranche, req.Name)
	err = c.Store.Update(actor, "node.enroll", func(tx *store.Tx) error {
		// A node enrolled after its owner was suspended, or on a key that
		// was removed meanwhile, would be there when they come back.
		if !c.Auth.Stands(tx, actor) {
			return auth.ErrSignInFailed
		}
		u, _ := store.Get(tx, db.Users, user.ID)
		ts := store.Filter(tx, db.Tranches, func(t *model.Tranche) bool { return t.Name == req.Tranche })
		if len(ts) != 1 {
			return refused
		}
		t := ts[0]
		owner := user.ID
		var ip netip.Addr
		if t.Relay {
			// Relays (docs/relay.md): only admins approve them; they are
			// owned by svc-relay, have no mesh address, and start disabled.
			// (The relay tranche is built in: saying so reveals nothing.)
			if !u.AtLeast(model.RoleAdmin) {
				return errors.New("only admins may approve relay enrollments")
			}
			svc, err := ensureRelayServiceUser(tx, t.ID)
			if err != nil {
				return err
			}
			owner = svc.ID
		} else if !slices.Contains(u.EnrollTranches, t.ID) {
			return refused
		}
		if held := store.Filter(tx, db.Nodes, func(n *model.Node) bool { return n.Name == req.Name }); len(held) > 0 {
			if held[0].OwnerUserID != user.ID {
				return refused
			}
			return fmt.Errorf("a node named %q already exists; pick another name (subspace up --name)", req.Name)
		}
		// Nor a name another owner's node had until not long ago (that host
		// may still answer to it), a tranche's name, or the short name of an
		// operator's DNS record (the node would answer for either in its
		// peers' search domains). The same answer again: the approver learns
		// no names from it. The log says which it was.
		if err := db.CheckNodeName(tx, &model.Node{OwnerUserID: owner, TrancheID: t.ID}, req.Name); errors.Is(err, db.ErrNodeNameTaken) {
			c.Log.Info("enrollment refused", "user", u.Username, "name", req.Name, "tranche", t.Name, "why", err)
			return refused
		} else if err != nil {
			return err
		}
		// Each node has keys of its own. The store holds WireGuard keys
		// unique; ML-KEM keys are held so here. (Its answer would name the
		// node that holds the key.)
		if len(store.Filter(tx, db.Nodes, func(n *model.Node) bool {
			return bytes.Equal(n.WGPublicKey, req.WGPublicKey) || bytes.Equal(n.MLKEMStatic, req.MLKEMStatic)
		})) > 0 {
			return errKeysInUse
		}
		if !t.Relay {
			var err error
			if ip, err = AllocIP4(tx, t); err != nil {
				return err
			}
		}
		now := tx.Now()
		node = model.Node{
			ID: db.NewID(), OwnerUserID: owner, TrancheID: t.ID, Name: req.Name, MeshIP4: ip,
			OS: req.OS, Arch: req.Arch, Datapath: req.Datapath, ClientVersion: req.ClientVersion,
			WGPublicKey: req.WGPublicKey, MLKEMStatic: req.MLKEMStatic,
			KeyExpiresAt: now.Add(KeyLifetime(t)), Status: model.NodeActive, CreatedAt: now,
			// The key whose assertion approved this request, which need
			// not be the key the session signed in with.
			EnrollCredentialID: actor.CredentialID, LastCredentialID: actor.CredentialID, LastCredentialAt: now,
		}
		if t.Relay {
			// Relays report datapath "relay" and throwaway WireGuard/ML-KEM
			// keys (their WG key is still unique, and denylisting it is moot).
			node.Datapath = ""
		}
		fqdn := c.FQDN(node, t)
		// For a relay, fqdn is its identity <name>.relay.<mesh_domain>, issued
		// by the relay intermediate.
		chain, leaf, err := c.CA.IssueNode(api.NodeIdentity{NodeID: node.ID, OwnerID: owner, TrancheID: t.ID}, fqdn, pub, now)
		if err != nil {
			return err
		}
		// What is certified is the key this request proved it holds
		// (StartEnrollment), never one from a record: a certificate for
		// any other key locks the node out at its first mTLS call.
		if !sameKey(leaf.PublicKey, pub) {
			return errors.New("the issued certificate is not for the enrolling node's key")
		}
		node.CertSerial, node.CertNotAfter = leaf.SerialNumber.Text(16), leaf.NotAfter
		node.NodeCerts = []model.IssuedCert{{Serial: node.CertSerial, NotAfter: leaf.NotAfter}}
		root, _ := c.CA.Root()
		result = api.EnrollResult{NodeID: node.ID, FQDN: fqdn, CertChain: chain, RootCA: root.Raw,
			CoordinatorKey: c.CA.IdentityPublic(), KeyExpiresAt: node.KeyExpiresAt}
		if err := store.Insert(tx, db.Nodes, node); err != nil {
			return err
		}
		if t.Relay {
			return store.Insert(tx, db.Relays, model.Relay{NodeID: node.ID, Status: model.RelayDisabled, CreatedAt: now})
		}
		return nil
	})
	if err != nil {
		return model.Node{}, c.publicErr("enrollment approval", err)
	}
	c.enroll.mu.Lock()
	p.approving, p.result, p.node = false, &result, node
	approved = true
	c.enroll.mu.Unlock()
	return node, nil
}

// testHookApproved, if set, runs between an approval's verification and the
// commit it is for.
var testHookApproved func()

// errKeysInUse refuses an enrollment whose keys another node holds.
var errKeysInUse = errors.New("this enrollment can't be approved: the device's WireGuard or ML-KEM key is another node's; " +
	"the device must make new keys (subspace logout, then subspace up)")

// sameKey reports whether two parsed public keys are the same key.
func sameKey(a, b any) bool {
	k, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && k.Equal(b)
}

// PollEnrollment returns the result once approved (exactly once).
func (c *Coordinator) PollEnrollment(device string) (*api.EnrollResult, error) {
	c.enroll.mu.Lock()
	defer c.enroll.mu.Unlock()
	p, ok := c.enroll.pending[device]
	switch {
	case !ok, p.collected:
		return nil, ErrUnknownCode
	case p.result != nil:
		// Kept, without the result, for an approval sent again (until it
		// expires or makes room).
		res := p.result
		p.result, p.collected = nil, true
		return res, nil
	case p.approving:
		return nil, ErrEnrollPending // committing: the result is moments away
	case p.denied:
		delete(c.enroll.pending, device)
		return nil, ErrEnrollDenied
	case c.Now().After(p.expires):
		delete(c.enroll.pending, device)
		return nil, ErrEnrollExpired
	}
	return nil, ErrEnrollPending
}
