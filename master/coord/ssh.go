// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/sshcert"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// SSH certificate lifetimes (spec §7).
const (
	SSHUserCertLifetime = 5 * time.Minute
	SSHHostCertLifetime = 30 * 24 * time.Hour
	sshTouchTTL         = 3 * time.Minute
	// A touch also covers the same login again (same source node, target
	// and principal) for sshTouchWindow after the touch, for the one
	// caller that holds the window token the touched issuance returned. It
	// does not slide: the window ends sshTouchWindow after the touch
	// however often it is used.
	sshTouchWindow = 10 * time.Minute
	// maxSSHTouchesPerNode bounds the pending touch approvals of a node
	// whose requests name no requester (older clients), and
	// maxSSHWindowsPerNode a node's open touch windows.
	maxSSHTouchesPerNode = 16
	maxSSHWindowsPerNode = 16
	// A node's daemon names the local user behind each request
	// (SSHCertRequest.Requester). Each of them has
	// maxSSHTouchesPerRequester pending approvals of its own, and a new
	// one past that replaces that requester's oldest, nobody else's: a
	// local user who asks in a loop can no longer push out the approval
	// another local user is about to touch. The node as a
	// whole is bounded too, far above what its users reach together.
	maxSSHTouchesPerRequester = 4
	maxSSHTouchesPerNodeAll   = 64
)

// Wire types live in core/api.
type (
	SSHCertRequest  = api.SSHCertRequest
	SSHCertResponse = api.SSHCertResponse
	SSHHostRequest  = api.SSHHostRequest
	SSHHostResponse = api.SSHHostResponse
)

type sshTouch struct {
	srcNode, dstNode, principal, owner string
	// key is the hash of the public key the approval was asked for, and
	// requester the local user of the node that asked. The approval
	// certifies that key for that requester and nothing else: its id,
	// which other local users of the node can come to know (it is in the
	// approval URL), is not enough to collect the certificate.
	key        [32]byte
	requester  string
	expires    time.Time
	approved   bool
	approvedBy store.Actor
	approvedAt time.Time
}

type sshTouches struct {
	mu sync.Mutex
	m  map[string]*sshTouch
	// window holds the logins a touch still covers, by the hash of the
	// window token handed out with the touched certificate.
	window map[[32]byte]*sshTouchWindowEntry
}

// sshTouchWindowEntry is a login covered by an earlier touch, for the
// holder of its token (it lives in memory only: a restart ends every
// window).
type sshTouchWindowEntry struct {
	srcNode, dstNode, principal string
	approvedBy                  store.Actor
	until                       time.Time
}

func windowTokenHash(tok string) [32]byte { return sha256.Sum256([]byte(tok)) }

// approverUsable reports whether a touch by approver may still issue a
// certificate for a login from a node owned by ownerID: the key must be an
// active, unflagged key of that owner, the owner an active user, a
// classical key must still be allowed (spec §3b: classical sign-ins end at
// the cutoff, and so does what a classical touch approved), and the key
// must still be one that signs its owner in (the hardware-key rule, when
// it is turned on or the owner became an admin since the touch).
func (c *Coordinator) approverUsable(approver store.Actor, ownerID string, now time.Time) bool {
	if approver.UserID != ownerID || approver.CredentialID == "" {
		return false
	}
	usable := false
	c.Store.View(func(v *store.View) error {
		cred, ok := store.Get(v, db.Credentials, approver.CredentialID)
		user, uok := store.Get(v, db.Users, ownerID)
		usable = ok && cred.UserID == ownerID && cred.Status == model.CredentialActive && cred.Flagged == "" &&
			(cred.PQ() || c.classicalAllowed(now)) &&
			uok && user.Status == model.UserActive &&
			(c.Auth == nil || !c.Auth.KeyRefused(v, user, cred))
		return nil
	})
	return usable
}

func (c *Coordinator) classicalAllowed(now time.Time) bool {
	return c.Auth == nil || c.Auth.Env == nil || c.Auth.Env.ClassicalAllowed(now)
}

// touchWindow reports whether the window token tok covers this login, and
// if so returns who approved it. A window covers only the login it was
// opened for, and only for the caller that holds its token.
func (c *Coordinator) touchWindow(tok string, src *model.Node, dst *model.Node, principal string) (store.Actor, bool) {
	if tok == "" {
		return store.Actor{}, false // older clients: a touch every time
	}
	now := c.Now()
	key := windowTokenHash(tok)
	c.ssh.mu.Lock()
	w, ok := c.ssh.window[key]
	if ok && !now.Before(w.until) {
		delete(c.ssh.window, key)
		ok = false
	}
	c.ssh.mu.Unlock()
	if !ok || w.srcNode != src.ID || w.dstNode != dst.ID || w.principal != principal {
		return store.Actor{}, false
	}
	usable := c.approverUsable(w.approvedBy, src.OwnerUserID, now)
	c.ssh.mu.Lock()
	defer c.ssh.mu.Unlock()
	if cur, ok := c.ssh.window[key]; !ok || cur != w {
		return store.Actor{}, false // ended meanwhile
	}
	if !usable {
		delete(c.ssh.window, key)
		return store.Actor{}, false
	}
	return w.approvedBy, true
}

// openTouchWindowLocked starts the window for a login just approved by a
// touch and returns its token. Called with c.ssh.mu held.
func (c *Coordinator) openTouchWindowLocked(t *sshTouch) string {
	now := c.Now()
	if c.ssh.window == nil {
		c.ssh.window = map[[32]byte]*sshTouchWindowEntry{}
	}
	var mine int
	var oldest [32]byte
	for k, w := range c.ssh.window {
		if !now.Before(w.until) {
			delete(c.ssh.window, k)
		} else if w.srcNode == t.srcNode {
			if mine == 0 || w.until.Before(c.ssh.window[oldest].until) {
				oldest = k
			}
			mine++
		}
	}
	if mine >= maxSSHWindowsPerNode {
		delete(c.ssh.window, oldest)
	}
	start := t.approvedAt
	if start.IsZero() || start.After(now) {
		start = now
	}
	b := make([]byte, 32)
	rand.Read(b)
	tok := base64.RawURLEncoding.EncodeToString(b)
	c.ssh.window[windowTokenHash(tok)] = &sshTouchWindowEntry{srcNode: t.srcNode, dstNode: t.dstNode, principal: t.principal,
		approvedBy: t.approvedBy, until: start.Add(sshTouchWindow)}
	return tok
}

func randID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func randSerial() uint64 {
	var b [8]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint64(b[:])
}

func (c *Coordinator) findTarget(mv *meshView, target string) (model.Node, bool) {
	target = strings.TrimSuffix(strings.ToLower(target), ".")
	ip, ipErr := netip.ParseAddr(target)
	for _, n := range mv.snap.Nodes {
		if n.Name == target || c.FQDN(n, mv.snap.Tranches[n.TrancheID]) == target || (ipErr == nil && n.MeshIP4 == ip) {
			return n, true
		}
	}
	return model.Node{}, false
}

// handleSSHCert issues a short-lived user certificate (spec §7), signed by
// the target tranche's user CA, if the tranche ceiling and policy let the
// caller's owner log in as the principal. require_touch rules (default for
// exposed tranches) first need the owner to approve with their key.
func (c *Coordinator) handleSSHCert(w http.ResponseWriter, r *http.Request) {
	an := callerNode(r)
	if !an.strict {
		apiErr(w, http.StatusConflict, errors.New("node identity changed; renew first"))
		return
	}
	var req SSHCertRequest
	if err := readJSON(w, r, &req); err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("malformed request"))
		return
	}
	pub, _, err := sshcert.ParseAuthorizedKey([]byte(req.PublicKey))
	if err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("bad SSH public key"))
		return
	}
	pubLine, err := sshcert.MarshalAuthorizedKey(pub, "")
	if err != nil || len(req.Requester) > api.MaxSSHRequester {
		apiErr(w, http.StatusBadRequest, errors.New("malformed request"))
		return
	}
	keyHash := sha256.Sum256([]byte(pubLine))
	// Whatever a policy stored before logins were checked may hold: no
	// certificate for a login that isn't a login name (finding #89).
	if err := validate.LoginName(req.Principal); err != nil {
		apiErr(w, http.StatusBadRequest, err)
		return
	}
	var dst model.Node
	var dstT model.Tranche
	var grant policy.SSHGrant
	var owner model.User
	mv := c.mesh()
	snap := mv.snap
	src, ok := snap.Nodes[an.id.NodeID]
	err = func() error {
		if !ok {
			return errors.New("node not found")
		}
		// A gate node (midway) is an HTTP client on its routed ports and
		// nothing more (spec §3e): no user certificate from any tranche's
		// CA, whatever its routes or its owner's rules. SSHAccess refuses
		// it too; this keeps the refusal ahead of every other check.
		if snap.Tranches[src.TrancheID].Gate {
			return errors.New("gate nodes get no SSH certificates")
		}
		// One answer for "no such node" and for every node this caller may
		// open nothing on: the reason a connection is refused names the
		// target's tranche, level and status, and a node must not learn
		// those about nodes it can't see (spec §3c), by name or by sweeping
		// mesh addresses. That goes for a node that may open connections
		// here too: the caller has its mesh address in its map, but
		// neither its name nor its tranche (buildNetMap, finding #37).
		if dst, ok = c.findTarget(mv, req.Target); !ok || snap.Grants(&src, &dst).Empty() {
			return fmt.Errorf("no node %q that this node can reach", req.Target)
		}
		dstT, owner = snap.Tranches[dst.TrancheID], snap.Users[src.OwnerUserID]
		var perr error
		grant, perr = snap.SSHAccess(&src, &dst)
		return perr
	}()
	principals, touch := grant.Principals, grant.Touch
	if err != nil {
		apiErr(w, http.StatusForbidden, err)
		return
	}
	if !grant.Allows(req.Principal) {
		apiErr(w, http.StatusForbidden, fmt.Errorf("you may log in to %s as %s only", dst.Name, strings.Join(principals, ", ")))
		return
	}
	var approver store.Actor
	var windowToken string
	windowed := false
	if touch && req.Approval == "" {
		approver, windowed = c.touchWindow(req.WindowToken, &src, &dst, req.Principal)
	}
	if touch && !windowed {
		c.ssh.mu.Lock()
		if c.ssh.m == nil {
			c.ssh.m = map[string]*sshTouch{}
		}
		t, ok := c.ssh.m[req.Approval]
		// An approval answers for the key and the requester it was asked
		// for. Presented with another key or by another requester, its id
		// is treated like one that doesn't exist: the caller gets a new
		// approval of its own, and the one named stays as it is.
		valid := ok && t.srcNode == src.ID && t.dstNode == dst.ID && t.principal == req.Principal && c.Now().Before(t.expires) &&
			t.key == keyHash && t.requester == req.Requester
		if valid && t.approved {
			delete(c.ssh.m, req.Approval)
			c.ssh.mu.Unlock()
			// The key that approved it may have been removed or flagged, or
			// passed the classical cutoff, since the touch.
			if !c.approverUsable(t.approvedBy, src.OwnerUserID, c.Now()) {
				apiErr(w, http.StatusForbidden, errors.New("the key that approved this login may no longer approve it; ask again"))
				return
			}
			approver = t.approvedBy
			c.ssh.mu.Lock()
			windowToken = c.openTouchWindowLocked(t)
			c.ssh.mu.Unlock()
		} else {
			id := req.Approval
			if !valid {
				// Bounded per requester on the node: the oldest pending
				// request of the same requester goes first.
				var mine, all int
				var oldestMine, oldest string
				for k, x := range c.ssh.m {
					if c.Now().After(x.expires) {
						delete(c.ssh.m, k)
					} else if x.srcNode == src.ID {
						all++
						if oldest == "" || x.expires.Before(c.ssh.m[oldest].expires) {
							oldest = k
						}
						if x.requester == req.Requester {
							mine++
							if oldestMine == "" || x.expires.Before(c.ssh.m[oldestMine].expires) {
								oldestMine = k
							}
						}
					}
				}
				limit := maxSSHTouchesPerRequester
				if req.Requester == "" {
					limit = maxSSHTouchesPerNode
				}
				switch {
				case mine >= limit:
					delete(c.ssh.m, oldestMine)
				case all >= maxSSHTouchesPerNodeAll:
					delete(c.ssh.m, oldest)
				}
				id = randID()
				c.ssh.m[id] = &sshTouch{srcNode: src.ID, dstNode: dst.ID, principal: req.Principal, owner: src.OwnerUserID,
					key: keyHash, requester: req.Requester, expires: c.Now().Add(sshTouchTTL)}
			}
			c.ssh.mu.Unlock()
			writeJSON(w, http.StatusPreconditionRequired, SSHCertResponse{ApproveURL: c.Origin + "/ssh-approve?id=" + id, Approval: id})
			return
		}
	}
	ca, ok := c.CA.SSHCA("user", dst.TrancheID)
	if !ok {
		apiErr(w, http.StatusInternalServerError, errors.New("no SSH user CA for the target tranche"))
		return
	}
	// Counted where a certificate is about to be issued, not per request:
	// a refusal, or a wait for a touch, writes nothing to the journal.
	if !c.allow(w, limitSSHCertOwner, src.OwnerUserID) {
		return
	}
	now := c.Now()
	reqID := randID()
	fqdn := c.FQDN(dst, dstT)
	ds, haveState := c.state(dst.ID)
	// login@fqdn only: no host but the target accepts it. (Until v0.5.6 a
	// target that looked old, by its own report or by not having synced
	// since a restart, also got the plain login, which every such host in
	// the tranche accepted: finding #31.)
	certPrincipals := []string{sshcert.TargetPrincipal(req.Principal, fqdn)}
	ext := sshcert.DefaultUserExtensions()
	if grant.AllowsForwarding(req.Principal) {
		ext = sshcert.ForwardingExtensions()
	}
	cert := &sshcert.Certificate{
		Key: pub, Serial: randSerial(), Type: sshcert.UserCert,
		KeyID:           sshUserKeyID(owner.Username, src.Name, dstT.Name, dst.Name, reqID, touch, windowed, approver.CredentialID),
		ValidPrincipals: certPrincipals,
		ValidAfter:      uint64(now.Add(-time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(SSHUserCertLifetime).Unix()),
		CriticalOptions: map[string]string{sshcert.OptionSourceAddress: sourceAddress(src)},
		Extensions:      ext,
	}
	if cert.CriticalOptions[sshcert.OptionSourceAddress] == "" {
		apiErr(w, http.StatusConflict, errors.New("calling node has no mesh address"))
		return
	}
	if err := sshcert.Sign(cert, ca); err != nil {
		apiErr(w, http.StatusInternalServerError, err)
		return
	}
	line, _ := cert.Marshal()
	hostCA, _ := c.CA.SSHCA("host", dst.TrancheID)
	zone := dstT.Name + "." + c.Deploy.MeshDomain
	kh, _ := sshcert.KnownHostsCALine("*."+zone+","+dst.MeshIP4.String(), hostCA.Public().(ed25519.PublicKey))
	// The record's actor is whoever asked for this certificate: the
	// approver for a touched one, the node for one that a touch window
	// covered (its key ID and touch_window name the touch it rode on).
	actor := nodeActor(an)
	if touch && !windowed {
		actor = approver
	}
	c.recordSSH(actor, "ssh.cert", db.SSHLogRow{ID: reqID, Kind: "user", NodeID: src.ID, TargetID: dst.ID,
		Principals: certPrincipals, KeyID: cert.KeyID, Touch: touch, TouchWindow: windowed, Issued: now, Expires: now.Add(SSHUserCertLifetime)},
		func(tx *store.Tx) error {
			if touch && !windowed && approver.CredentialID != "" {
				if n, ok := store.Get(tx, db.Nodes, src.ID); ok {
					n.LastCredentialID, n.LastCredentialAt = approver.CredentialID, tx.Now()
					return store.Put(tx, db.Nodes, n)
				}
			}
			return nil
		})
	resp := SSHCertResponse{Certificate: strings.TrimSpace(string(line)), KnownHosts: kh,
		FQDN: fqdn, Address: dst.MeshIP4.String(), ValidBefore: now.Add(SSHUserCertLifetime), WindowToken: windowToken}
	if haveState {
		resp.Port = ds.SSHPort
	}
	writeJSON(w, http.StatusOK, resp)
}

// sshUserKeyID is a user certificate's key ID: who logs in, from which node,
// to which, the request, and for a touch login the credential whose touch
// approved it (with window=1 when a touch window covered it). Hosts log the
// key ID with every login.
func sshUserKeyID(user, src, tranche, dst, reqID string, touch, windowed bool, cred string) string {
	id := fmt.Sprintf("user=%s node=%s tranche=%s target=%s req=%s", user, src, tranche, dst, reqID)
	if touch && cred != "" {
		id += " cred=" + cred
		if windowed {
			id += " window=1"
		}
	}
	return id
}

// recordSSH writes the record of an SSH certificate that has just been
// signed (spec §7: every issuance is logged), with whatever else belongs
// in the same commit. No certificate leaves without a durable record: when
// the store can't take it (a full disk, an I/O error; until v0.5.7 the
// result was dropped and certificates went out unrecorded), the whole
// record goes to the process log at error level, which the host's journal
// keeps, and the coordinator reports itself unhealthy until it is
// restarted. The certificate is still issued: mesh SSH is how the hosts
// are repaired while the store is down.
func (c *Coordinator) recordSSH(actor store.Actor, action string, row db.SSHLogRow, also func(tx *store.Tx) error) {
	err := c.sshRecordErr
	if err == nil {
		err = c.Store.Update(actor, action, func(tx *store.Tx) error {
			if also != nil {
				if err := also(tx); err != nil {
					return err
				}
			}
			return store.Insert(tx, db.SSHLogs, row)
		})
	}
	var snapErr *store.SnapshotError
	if err == nil || errors.As(err, &snapErr) {
		return // committed (a snapshot that failed after it is another matter)
	}
	c.Log.Error("SSH CERTIFICATE ISSUED WITHOUT A STORE RECORD: this line is its record", "err", err,
		"action", action, "id", row.ID, "kind", row.Kind, "node", row.NodeID, "target", row.TargetID, "principals", row.Principals,
		"key_id", row.KeyID, "touch", row.Touch, "touch_window", row.TouchWindow, "issued", row.Issued, "expires", row.Expires,
		"actor_user", actor.UserID, "actor_credential", actor.CredentialID, "actor_auth", actor.AuthClass, "actor_host", actor.Host)
	c.raise("ssh-log", "SSH certificates are being issued without a store record (their records are in the process log): "+err.Error())
}

// sourceAddress is the source-address critical option for certificates
// requested by n: its mesh addresses, the only ones its SSH connections to
// other nodes come from.
func sourceAddress(n model.Node) string {
	var a []string
	for _, ip := range []netip.Addr{n.MeshIP4, n.MeshIP6} {
		if ip.IsValid() {
			a = append(a, netip.PrefixFrom(ip, ip.BitLen()).String())
		}
	}
	return strings.Join(a, ",")
}

// handleSSHHostCert issues a host certificate for the caller's own sshd key
// (principals: its FQDN and mesh address) and returns its tranche's user CA.
func (c *Coordinator) handleSSHHostCert(w http.ResponseWriter, r *http.Request) {
	an := callerNode(r)
	if !an.strict {
		apiErr(w, http.StatusConflict, errors.New("node identity changed; renew first"))
		return
	}
	var req SSHHostRequest
	if err := readJSON(w, r, &req); err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("malformed request"))
		return
	}
	pub, _, err := sshcert.ParseAuthorizedKey([]byte(req.PublicKey))
	if err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("bad SSH host key"))
		return
	}
	var n model.Node
	var t model.Tranche
	var active bool
	c.Store.View(func(v *store.View) error {
		var ok bool
		n, t, ok = nodeAndTranche(v, an.id.NodeID)
		active = ok && nodeActive(v, &n, c.Now())
		return nil
	})
	if !active {
		apiErr(w, http.StatusForbidden, errors.New("node is not active"))
		return
	}
	hostCA, ok1 := c.CA.SSHCA("host", n.TrancheID)
	userCA, ok2 := c.CA.SSHCA("user", n.TrancheID)
	if !ok1 || !ok2 {
		apiErr(w, http.StatusInternalServerError, errors.New("tranche SSH CAs missing"))
		return
	}
	if !c.allow(w, limitHostCertOwner, n.OwnerUserID) { // as in handleSSHCert: only what is issued counts
		return
	}
	now := c.Now()
	fqdn := c.FQDN(n, t)
	cert := &sshcert.Certificate{Key: pub, Serial: randSerial(), Type: sshcert.HostCert,
		KeyID:           "host=" + fqdn,
		ValidPrincipals: []string{fqdn, n.MeshIP4.String()},
		ValidAfter:      uint64(now.Add(-time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(SSHHostCertLifetime).Unix())}
	if err := sshcert.Sign(cert, hostCA); err != nil {
		apiErr(w, http.StatusInternalServerError, err)
		return
	}
	line, _ := cert.Marshal()
	ua, _ := sshcert.TrustedUserCAKeysLine(userCA.Public().(ed25519.PublicKey), "subspace "+t.Name+" user CA")
	c.recordSSH(nodeActor(an), "ssh.host-cert", db.SSHLogRow{ID: randID(), Kind: "host", NodeID: n.ID, Principals: cert.ValidPrincipals,
		KeyID: cert.KeyID, Issued: now, Expires: now.Add(SSHHostCertLifetime)}, nil)
	writeJSON(w, http.StatusOK, SSHHostResponse{Certificate: strings.TrimSpace(string(line)), UserCA: ua, ValidBefore: now.Add(SSHHostCertLifetime), FQDN: fqdn})
}

// SSHApprovalInfo is shown on the touch-approval page.
type SSHApprovalInfo struct {
	ID, Source, Target, Principal string
	Expires                       time.Time
}

// LookupSSHApproval returns a pending touch request owned by user.
func (c *Coordinator) LookupSSHApproval(id string, user model.User) (SSHApprovalInfo, bool) {
	c.ssh.mu.Lock()
	t, ok := c.ssh.m[id]
	c.ssh.mu.Unlock()
	if !ok || t.owner != user.ID || c.Now().After(t.expires) || t.approved {
		return SSHApprovalInfo{}, false
	}
	var src, dst model.Node
	c.Store.View(func(v *store.View) error {
		src, _ = store.Get(v, db.Nodes, t.srcNode)
		dst, _ = store.Get(v, db.Nodes, t.dstNode)
		return nil
	})
	return SSHApprovalInfo{ID: id, Source: src.Name, Target: dst.Name, Principal: t.principal, Expires: t.expires}, true
}

// sshApprovePurpose names the key ceremony that approves a touch request
// (auth.BeginBound).
const sshApprovePurpose = "ssh-approve"

var errNoSSHApproval = errors.New("unknown or expired SSH approval")

// binding is what a key assertion must commit to in order to approve this
// request: its id and everything it would allow (who logs in from where to
// where). Each part is preceded by its length, so no two requests encode
// alike.
func (t *sshTouch) binding(id string) []byte {
	var b []byte
	for _, part := range []string{id, t.srcNode, t.dstNode, t.principal} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(part)))
		b = append(b, part...)
	}
	return b
}

// pendingSSH returns owner's pending touch request id and its binding.
func (c *Coordinator) pendingSSH(id string, owner model.User) (*sshTouch, []byte, bool) {
	c.ssh.mu.Lock()
	defer c.ssh.mu.Unlock()
	t, ok := c.ssh.m[id]
	if !ok || t.owner != owner.ID || c.Now().After(t.expires) {
		return nil, nil, false
	}
	return t, t.binding(id), true
}

// BeginSSHApproval starts the key ceremony that approves touch request id.
// Its challenge commits to that request, so the assertion it yields
// approves this login and nothing else.
func (c *Coordinator) BeginSSHApproval(sess model.Session, user model.User, id string) (string, auth.RequestOptions, error) {
	_, binding, ok := c.pendingSSH(id, user)
	if !ok {
		return "", auth.RequestOptions{}, errNoSSHApproval
	}
	return c.Auth.BeginBound(sess, user, sshApprovePurpose, binding)
}

// ApproveSSH approves a touch request on a key assertion by the source
// node's owner, made for this request (BeginSSHApproval).
//
// Until v0.5.7 any session from the last five minutes approved any pending
// request, and "one touch per approval" was the page's own doing: a touch
// that the user meant for a sign-in, or for another login, approved
// whatever a compromised node of theirs had asked for (finding #51). The
// touch now signs a challenge that names the request.
func (c *Coordinator) ApproveSSH(sess model.Session, user model.User, id, ceremony string, resp auth.AssertionResponse) error {
	t, binding, ok := c.pendingSSH(id, user)
	if !ok {
		return errNoSSHApproval
	}
	// Verified without the lock: it reads the store and commits the use.
	approver, err := c.Auth.FinishBound(sess, ceremony, resp, sshApprovePurpose, binding)
	if err != nil {
		return err
	}
	c.ssh.mu.Lock()
	defer c.ssh.mu.Unlock()
	if cur, ok := c.ssh.m[id]; !ok || cur != t || c.Now().After(t.expires) {
		return errNoSSHApproval
	}
	t.approved = true
	t.approvedBy = approver
	t.approvedAt = c.Now()
	return nil
}
