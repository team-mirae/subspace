// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/server/auth"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

// Enrollment limits. Starts are also rate limited per client address
// (limits.go); when the table is full the oldest request is dropped.
const (
	EnrollTTL        = 10 * time.Minute
	enrollPollEvery  = 3
	maxPendingEnroll = 1000
	maxPendingPerIP  = 10
)

// Errors shown to the enrolling user or node.
var (
	ErrEnrollPending = errors.New("waiting for approval")
	ErrEnrollExpired = errors.New("enrollment request expired; run subspace up again")
	ErrEnrollDenied  = errors.New("enrollment was denied")
	ErrUnknownCode   = errors.New("unknown or expired code")
)

type enrollments struct {
	mu      sync.Mutex
	pending map[string]*pending // device code -> request
}

type pending struct {
	req      api.EnrollStart
	userCode string
	remote   string
	created  time.Time
	expires  time.Time
	denied   bool
	result   *api.EnrollResult
}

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
// hyperspace node list and on the approval page.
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

// StartEnrollment validates a node's request and returns the codes.
func (c *Coordinator) StartEnrollment(req api.EnrollStart, remote string) (api.EnrollStartResponse, error) {
	if err := validate.Label(req.Name); err != nil {
		return api.EnrollStartResponse{}, err
	}
	if err := checkPlatform(req); err != nil {
		return api.EnrollStartResponse{}, err
	}
	if len(req.WGPublicKey) != 32 || len(req.MLKEMStatic) != model.MLKEM768PublicKeySize {
		return api.EnrollStartResponse{}, errors.New("bad WireGuard or ML-KEM public key")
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
	// The tranche is checked for its form only. Whether it exists is the
	// approver's to learn, at approval: this call is unauthenticated, and
	// "no tranche X" told anyone which tranche names exist (finding #85).
	if req.Tranche != model.RelayTrancheName {
		if err := validate.Label(req.Tranche); err != nil {
			return api.EnrollStartResponse{}, errors.New("bad tranche name")
		}
	}

	now := c.Now()
	c.enroll.mu.Lock()
	defer c.enroll.mu.Unlock()
	fromHere := 0
	for code, p := range c.enroll.pending {
		if now.After(p.expires.Add(EnrollTTL)) {
			delete(c.enroll.pending, code)
		} else if p.remote == remote && p.result == nil {
			fromHere++
		}
	}
	// Full: drop the oldest request (from this address first), so a flood
	// can't block enrollment, only push out what is oldest.
	if fromHere >= maxPendingPerIP {
		c.enroll.dropOldest(func(p *pending) bool { return p.remote == remote && p.result == nil })
	}
	// Never drop an approved request whose device hasn't collected its
	// result: the node exists by then and would be left orphaned. If only
	// approved requests remain, refuse until devices collect them.
	if len(c.enroll.pending) >= maxPendingEnroll && !c.enroll.dropOldest(func(p *pending) bool { return p.result == nil }) {
		return api.EnrollStartResponse{}, ErrEnrollBusy
	}
	dc := make([]byte, 32)
	rand.Read(dc)
	device := base64.RawURLEncoding.EncodeToString(dc)
	p := &pending{req: req, userCode: newUserCode(), remote: remote, created: now, expires: now.Add(EnrollTTL)}
	c.enroll.pending[device] = p
	return api.EnrollStartResponse{
		DeviceCode: device, UserCode: p.userCode, VerificationURL: c.Origin + api.PathDevicePage, // the user types the code (#20)
		ExpiresAt: p.expires, Interval: enrollPollEvery, Fingerprint: c.Fingerprint(),
	}, nil
}

// ErrEnrollBusy means the pending table holds only approved requests
// waiting for their devices; a new request must wait.
var ErrEnrollBusy = errors.New("too many approved enrollments waiting to be collected; try again shortly")

// dropOldest removes the oldest pending request that match selects and
// reports whether there was one. Caller holds mu.
func (e *enrollments) dropOldest(match func(*pending) bool) bool {
	var oldest string
	for code, p := range e.pending {
		if match(p) && (oldest == "" || p.created.Before(e.pending[oldest].created)) {
			oldest = code
		}
	}
	if oldest == "" {
		return false
	}
	delete(e.pending, oldest)
	return true
}

func (c *Coordinator) byUserCode(code string) (*pending, bool) {
	code = normalizeUserCode(code)
	for _, p := range c.enroll.pending {
		if p.userCode == code && c.Now().Before(p.expires) && !p.denied && p.result == nil {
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

// ApproveEnrollment enrolls the node owned by the signed-in user, in the
// requested tranche (spec §3a). It needs a fresh session: the user touched
// their key within the step-up window.
func (c *Coordinator) ApproveEnrollment(sess model.Session, user model.User, code string) (model.Node, error) {
	if !c.Auth.Fresh(sess) {
		return model.Node{}, auth.ErrNotFresh
	}
	c.enroll.mu.Lock()
	p, ok := c.byUserCode(code)
	var req api.EnrollStart
	if ok {
		req = p.req
	}
	c.enroll.mu.Unlock()
	if !ok {
		return model.Node{}, ErrUnknownCode
	}
	pub, _ := x509.ParsePKIXPublicKey(req.IdentityKey)

	var node model.Node
	var result api.EnrollResult
	actor := store.Actor{UserID: user.ID, CredentialID: sess.CredentialID, AuthClass: sess.AuthClass}
	// One answer for a tranche that doesn't exist, one the user may not
	// enroll into, and a name another user's node holds: the approver is
	// any signed-in member, and the separate answers ("no tranche X", "a
	// node named Y already exists") let one map every tranche and node name
	// in the mesh (finding #85).
	refused := fmt.Errorf("this enrollment can't be approved: you may not enroll nodes into tranche %q, or the name %q is taken; "+
		"pick another name (subspace up --name) or ask an admin", req.Tranche, req.Name)
	err := c.Store.Update(actor, "node.enroll", func(tx *store.Tx) error {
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
			if !u.HasRole(model.RoleAdmin) {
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
			EnrollCredentialID: sess.CredentialID, LastCredentialID: sess.CredentialID, LastCredentialAt: now,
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
		return model.Node{}, err
	}
	c.enroll.mu.Lock()
	p.result = &result
	c.enroll.mu.Unlock()
	return node, nil
}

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
	case !ok:
		return nil, ErrUnknownCode
	case p.result != nil:
		delete(c.enroll.pending, device)
		return p.result, nil
	case p.denied:
		delete(c.enroll.pending, device)
		return nil, ErrEnrollDenied
	case c.Now().After(p.expires):
		delete(c.enroll.pending, device)
		return nil, ErrEnrollExpired
	}
	return nil, ErrEnrollPending
}
