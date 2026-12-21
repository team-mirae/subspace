// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"crypto/x509"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// rename renames n over the node API.
func (w *world) rename(n *node, body any) (api.RenameResponse, int) {
	w.t.Helper()
	var res api.RenameResponse
	return res, post(w.t, n.client, w.srv.URL+api.PathRename, body, &res)
}

// renameAsAdmin renames node id with coord.RenameNode, the function
// hostctl's "node rename" and the owners' renames share.
func (w *world) renameAsAdmin(id, name string) (model.Node, error) {
	var old model.Node
	err := w.c.Store.Update(host, "node.rename", func(tx *store.Tx) error {
		var err error
		old, err = coord.RenameNode(tx, id, name)
		return err
	})
	return old, err
}

// coord.RenameNode refuses what the store refuses, with the reason, and
// revokes the node's certificates when the name changes, not otherwise.
func TestRenameNode(t *testing.T) {
	w := setup(t)
	mac, pi := w.enroll("mac", "core"), w.enroll("pi", "core")
	id := mac.result.NodeID
	for _, c := range []struct {
		name string
		want error
	}{
		{"wpad", coord.ErrNameInvalid},
		{"localhost", coord.ErrNameInvalid},
		{"com", coord.ErrNameInvalid},
		{"Mac", coord.ErrNameInvalid},
		{"a.b", coord.ErrNameInvalid},
		{"pi", coord.ErrNameTaken},
		{"edge", coord.ErrNameTaken}, // a tranche's name
	} {
		if _, err := w.renameAsAdmin(id, c.name); !errors.Is(err, c.want) {
			t.Errorf("rename to %q: %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := w.renameAsAdmin("no-such-id", "desk-1"); !errors.Is(err, coord.ErrNoSuchNode) {
		t.Errorf("rename of a node that doesn't exist: %v", err)
	}
	// The same name: nothing changes, and the certificate stays good.
	seq := w.c.Store.Seq()
	if old, err := w.renameAsAdmin(id, "mac"); err != nil || old.Name != "mac" {
		t.Fatalf("rename to the same name: %v %v", old.Name, err)
	}
	if _, code := w.sync(mac, 0); code != http.StatusOK {
		t.Fatalf("sync after a rename to the same name: %d", code)
	}
	if w.nodeRow(id).Name != "mac" || w.c.Store.Seq() != seq {
		t.Fatalf("a rename to the same name changed the node: %+v", w.nodeRow(id))
	}
	// A new name: the certificate naming the old one is revoked at once.
	old, err := w.renameAsAdmin(id, "desk-1")
	if err != nil || old.Name != "mac" {
		t.Fatalf("rename: %q %v", old.Name, err)
	}
	if _, code := w.sync(mac, 0); code != http.StatusConflict {
		t.Fatalf("sync with the old name's certificate: %d, want 409", code)
	}
	// The old name is free for the next node at once.
	if _, err := w.renameAsAdmin(pi.result.NodeID, "mac"); err != nil {
		t.Fatalf("pi takes the old name: %v", err)
	}
}

// A node renames itself, and only itself: which node is the certificate's
// to say. It then renews into the new name.
func TestRenameOverNodeAPI(t *testing.T) {
	w := setup(t)
	mac, vps := w.enroll("mac", "core"), w.enroll("vps", "cloud")
	res, code := w.rename(mac, map[string]string{"name": "desk-1", "node_id": vps.result.NodeID})
	if code != http.StatusOK {
		t.Fatalf("rename: %d", code)
	}
	if res.OldName != "mac" || res.Name != "desk-1" || !strings.HasPrefix(res.FQDN, "desk-1.core.") {
		t.Fatalf("rename answered %+v", res)
	}
	if got := w.nodeRow(mac.result.NodeID).Name; got != "desk-1" {
		t.Fatalf("mac is named %q", got)
	}
	if got := w.nodeRow(vps.result.NodeID).Name; got != "vps" {
		t.Fatalf("the node named in the body was renamed: %q", got)
	}
	// The old certificate renews, and nothing else.
	if _, code := w.sync(mac, 0); code != http.StatusConflict {
		t.Fatalf("sync after the rename: %d, want 409", code)
	}
	cr, code := w.renew(mac)
	if code != http.StatusOK {
		t.Fatalf("renewal after the rename: %d", code)
	}
	leaf, _ := x509.ParseCertificate(cr.CertChain[0])
	if len(leaf.DNSNames) == 0 || leaf.DNSNames[0] != res.FQDN {
		t.Fatalf("the renewed certificate names %v, want %s", leaf.DNSNames, res.FQDN)
	}
	if _, code := w.sync(w.with(mac, cr), 0); code != http.StatusOK {
		t.Fatalf("sync with the renewed certificate: %d", code)
	}

	// Refusals: a bad name is 400, a taken one 403 (not 409, which tells
	// a node to renew).
	if _, code := w.rename(vps, api.RenameRequest{Name: "wpad"}); code != http.StatusBadRequest {
		t.Errorf("reserved name: %d, want 400", code)
	}
	if _, code := w.rename(vps, api.RenameRequest{Name: "desk-1"}); code != http.StatusForbidden {
		t.Errorf("taken name: %d, want 403", code)
	}
	// Two renames per node in two hours, refusals included.
	if _, code := w.rename(vps, api.RenameRequest{Name: "vps-2"}); code != http.StatusTooManyRequests {
		t.Errorf("third rename call: %d, want 429", code)
	}
	if got := w.nodeRow(vps.result.NodeID).Name; got != "vps" {
		t.Fatalf("vps is named %q", got)
	}

	// Relays are renamed by an admin only.
	r := w.enrollRelay("relay-1")
	if _, code := w.rename(r, api.RenameRequest{Name: "relay-2"}); code != http.StatusForbidden {
		t.Errorf("relay rename: %d, want 403", code)
	}
	// No certificate, no rename.
	resp, err := w.srv.Client().Post(w.srv.URL+api.PathRename, "application/json", strings.NewReader(`{"name":"x-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("rename without a certificate: %d, want 401", resp.StatusCode)
	}
}

// renameApproval is a key assertion by sess's key for the ceremony with
// these options.
func (w *world) renameApproval(sess model.Session, id string, opts auth.RequestOptions) auth.Approval {
	k, _ := w.keyOf.Load(sess.ID)
	key := k.(*webauthntest.Key)
	cd, ad, sig := key.Get(unb64(opts.Challenge))
	var ap auth.Approval
	ap.Ceremony = id
	ap.Assertion.RawID, ap.Assertion.Type = b64(key.CredentialID), "public-key"
	ap.Assertion.Response.ClientDataJSON, ap.Assertion.Response.AuthenticatorData, ap.Assertion.Response.Signature = b64(cd), b64(ad), b64(sig)
	return ap
}

// Owners rename their nodes on the account page with a touch made for that
// node and that name; nobody else's, and no relay.
func TestRenameOwnNode(t *testing.T) {
	w := setup(t)
	mac, pi := w.enroll("mac", "core"), w.enroll("pi", "core")
	sess, u := w.session()
	id := mac.result.NodeID

	// Refusals come before any touch.
	for _, c := range []struct {
		name string
		want error
	}{
		{"wpad", coord.ErrNameInvalid},
		{"com", coord.ErrNameInvalid},
		{"pi", coord.ErrNameTaken},
		{"edge", coord.ErrNameTaken},
	} {
		if _, _, err := w.c.BeginRenameNode(sess, u, id, c.name); !errors.Is(err, c.want) {
			t.Errorf("begin rename to %q: %v, want %v", c.name, err, c.want)
		}
	}

	// Another user can't rename alice's node, and learns nothing of it.
	bob := model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser}, CreatedAt: time.Now()}
	w.c.Store.Update(host, "user.add", func(tx *store.Tx) error { return store.Insert(tx, db.Users, bob) })
	bobKey := w.registerKey("bob")
	bsess, bu := w.sessionAs("bob", bobKey)
	if _, _, err := w.c.BeginRenameNode(bsess, bu, id, "desk-1"); !errors.Is(err, coord.ErrNoSuchNode) {
		t.Fatalf("bob begins renaming alice's node: %v", err)
	}
	// Even with an approval of his own for it.
	bid, bopts, err := w.c.BeginRenameNode(bsess, bu, "no-such-node", "desk-1")
	if err == nil {
		if _, err := w.c.RenameOwnNode(bsess, bu, id, "desk-1", w.renameApproval(bsess, bid, bopts)); err == nil {
			t.Fatal("bob renamed alice's node")
		}
	}
	// A session that isn't the user's.
	if _, _, err := w.c.BeginRenameNode(bsess, u, id, "desk-1"); !errors.Is(err, auth.ErrNoSession) {
		t.Fatalf("begin with another user's session: %v", err)
	}

	// No assertion, no rename.
	if _, err := w.c.RenameOwnNode(sess, u, id, "desk-1", auth.Approval{}); err == nil {
		t.Fatal("renamed without an assertion")
	}
	// An assertion made for one name doesn't rename to another, nor
	// another node.
	cid, opts, err := w.c.BeginRenameNode(sess, u, id, "desk-1")
	if err != nil {
		t.Fatal(err)
	}
	ap := w.renameApproval(sess, cid, opts)
	if _, err := w.c.RenameOwnNode(sess, u, id, "desk-2", ap); err == nil {
		t.Fatal("an approval for desk-1 renamed to desk-2")
	}
	cid, opts, _ = w.c.BeginRenameNode(sess, u, id, "desk-1")
	ap = w.renameApproval(sess, cid, opts)
	if _, err := w.c.RenameOwnNode(sess, u, pi.result.NodeID, "desk-1", ap); err == nil {
		t.Fatal("an approval for mac renamed pi")
	}
	// An approval of another purpose (an enrollment's) doesn't rename.
	if eid, eopts, err := w.c.Auth.BeginBound(sess, u, auth.PurposeEnroll, []byte("x")); err == nil {
		if _, err := w.c.RenameOwnNode(sess, u, id, "desk-1", w.renameApproval(sess, eid, eopts)); err == nil {
			t.Fatal("an approval of another purpose renamed")
		}
	}

	// The real thing, once.
	cid, opts, _ = w.c.BeginRenameNode(sess, u, id, "desk-1")
	ap = w.renameApproval(sess, cid, opts)
	old, err := w.c.RenameOwnNode(sess, u, id, "desk-1", ap)
	if err != nil || old != "mac" {
		t.Fatalf("rename: %q %v", old, err)
	}
	if got := w.nodeRow(id).Name; got != "desk-1" {
		t.Fatalf("mac is named %q", got)
	}
	if _, code := w.sync(mac, 0); code != http.StatusConflict {
		t.Fatalf("sync with the old name's certificate: %d, want 409", code)
	}
	// Replayed, the same assertion does nothing more.
	if _, err := w.c.RenameOwnNode(sess, u, id, "desk-1", ap); err == nil {
		t.Fatal("a replayed approval was taken")
	}
	// Renames of one node share its limit with the node's own: one more
	// over the API, then none.
	if _, code := w.rename(pi, api.RenameRequest{Name: "pi-2"}); code != http.StatusOK {
		t.Fatalf("pi's own rename: %d", code)
	}
	cid, opts, _ = w.c.BeginRenameNode(sess, u, id, "desk-2")
	if _, err := w.c.RenameOwnNode(sess, u, id, "desk-2", w.renameApproval(sess, cid, opts)); err != nil {
		t.Fatalf("second rename: %v", err)
	}
	cid, opts, _ = w.c.BeginRenameNode(sess, u, id, "desk-3")
	if _, err := w.c.RenameOwnNode(sess, u, id, "desk-3", w.renameApproval(sess, cid, opts)); !errors.Is(err, coord.ErrRenameTooOften) {
		t.Fatalf("third rename: %v, want too often", err)
	}

	// Midway hosts are renamed by an admin only, even when they are the
	// user's.
	gw, _ := w.enrollGate("midway-1")
	if _, _, err := w.c.BeginRenameNode(sess, u, gw.result.NodeID, "midway-2"); !errors.Is(err, coord.ErrRenameRefused) {
		t.Fatalf("begin rename of a midway host: %v", err)
	}
}

// Round 11: a name a rename freed could be taken at once by any other
// node, over the node API and with no touch, and whoever held it then was
// issued certificates for <login>@<the old FQDN>, which the renamed host's
// sshd goes on accepting until its daemon has heard of the rename. A freed
// name is kept from other owners' nodes for a map lease, after a rename
// and after a deletion; the same owner takes it back at once.
func TestFreedNameIsKeptFromOtherOwners(t *testing.T) {
	w := setup(t)
	web, spare := w.enroll("build-1", "cloud"), w.enroll("spare", "cloud") // alice's
	bob := model.User{ID: db.NewID(), Username: "bob", Status: model.UserActive, Roles: []string{model.RoleUser},
		EnrollTranches: []string{w.cloud.ID}, CreatedAt: time.Now()}
	w.c.Store.Update(host, "user.add", func(tx *store.Tx) error { return store.Insert(tx, db.Users, bob) })
	bobKey := w.registerKey("bob")
	asBob := func(code string) error {
		sess, u := w.sessionAs("bob", bobKey)
		_, err := w.approve(sess, u, code)
		return err
	}
	bobbox := w.enrollWith("bobbox", "cloud", asBob)

	if _, err := w.renameAsAdmin(web.result.NodeID, "build-old"); err != nil {
		t.Fatal(err)
	}
	// Bob's node can't take the name, from the node or by an admin's hand,
	// and gets the answer any taken name gets.
	_, code := w.rename(bobbox, api.RenameRequest{Name: "build-1"})
	if code != http.StatusForbidden {
		t.Fatalf("another owner's node takes a name freed a moment ago: %d, want 403", code)
	}
	if _, err := w.renameAsAdmin(bobbox.result.NodeID, "build-1"); !errors.Is(err, coord.ErrNameTaken) {
		t.Fatalf("an admin gives another owner's node the freed name: %v", err)
	}
	// Nor can a node bob enrolls now.
	if err := w.approveNew("build-1", "cloud", asBob); err == nil || !strings.Contains(err.Error(), "is taken") {
		t.Fatalf("another owner enrolls a node under the freed name: %v", err)
	}
	// Alice's other node can, and the renamed node itself can take it back.
	if _, code := w.rename(spare, api.RenameRequest{Name: "build-1"}); code != http.StatusOK {
		t.Fatalf("the same owner's node takes the freed name: %d", code)
	}
	if _, err := w.renameAsAdmin(spare.result.NodeID, "spare"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.renameAsAdmin(web.result.NodeID, "build-1"); err != nil {
		t.Fatalf("the node takes its own old name back: %v", err)
	}

	// A deleted node's name is kept the same way.
	err := w.c.Store.Update(host, "node.delete", func(tx *store.Tx) error {
		n, _ := store.Get(tx, db.Nodes, web.result.NodeID)
		if err := coord.RetireNode(tx, n); err != nil {
			return err
		}
		return store.Delete(tx, db.Nodes, n.ID)
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"build-1", "build-old"} { // its last name, and the one it gave up before
		if _, err := w.renameAsAdmin(bobbox.result.NodeID, name); !errors.Is(err, coord.ErrNameTaken) {
			t.Fatalf("another owner's node takes the deleted node's name %q: %v", name, err)
		}
	}
	held := func(name string) bool {
		var is bool
		w.c.Store.View(func(v *store.View) error {
			_, is = db.NameHeld(v, bobbox.result.NodeID, bob.ID, name)
			return nil
		})
		return is
	}
	if !held("build-1") {
		t.Fatal("the deleted node's name is not held")
	}
	// A map lease later the names are free.
	later := time.Now().Add(coord.NameHold + time.Minute)
	w.setClock(func() time.Time { return later })
	if held("build-1") || held("build-old") {
		t.Fatal("a name is still held after the hold ran out")
	}
	if _, err := w.renameAsAdmin(bobbox.result.NodeID, "build-1"); err != nil {
		t.Fatalf("the name after the hold: %v", err)
	}
}
