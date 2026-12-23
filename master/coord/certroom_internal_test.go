// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// certMesh is a benchMesh whose clock the test moves, and whose nodes call
// the handlers for service certificates and renames under their limits.
type certMesh struct {
	*benchMesh
	t   *testing.T
	now time.Time
	pub []byte
}

func newCertMesh(t *testing.T, nodes, users int) *certMesh {
	t.Helper()
	w := &certMesh{t: t, now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	w.benchMesh = newBenchMeshAt(t, nodes, users, func() time.Time { return w.now })
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	w.pub, _ = x509.MarshalPKIXPublicKey(&key.PublicKey)
	return w
}

// restart puts a new coordinator on the same store, as a restart of the
// master does: every limit kept in memory starts over.
func (w *certMesh) restart() {
	c := New(w.c.Store, w.c.Auth, w.c.CA, w.c.KEK, w.c.Deploy, w.c.Origin, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c.Now, c.StartHold, c.ResendEvery = w.c.Now, 0, 0
	w.c = c
}

func (w *certMesh) call(class limitClass, h http.HandlerFunc, n model.Node, v any) *httptest.ResponseRecorder {
	body, _ := json.Marshal(v)
	r := httptest.NewRequest("POST", "/", bytes.NewReader(body))
	r = r.WithContext(context.WithValue(r.Context(), nodeCtxKey{}, &authedNode{id: api.NodeIdentity{NodeID: n.ID, OwnerID: n.OwnerUserID, TrancheID: n.TrancheID}, strict: true}))
	rec := httptest.NewRecorder()
	w.c.limited(class, h)(rec, r)
	return rec
}

func (w *certMesh) serviceCert(n model.Node, name string) *httptest.ResponseRecorder {
	return w.call(limitServiceCert, w.c.handleServiceCert, n, api.ServiceCertRequest{Name: name, PublicKey: w.pub})
}

func (w *certMesh) rename(n model.Node, name string) *httptest.ResponseRecorder {
	return w.call(limitRename, w.c.handleRename, n, api.RenameRequest{Name: name})
}

// renew does to a node's row what handleRenew does (which needs the node's
// TLS certificate), under its limit and its bound.
func (w *certMesh) renew(n model.Node) bool {
	w.t.Helper()
	if ok, _ := w.c.take(limitRenew, n.ID); !ok {
		return false
	}
	return w.edit(n.ID, func(n *model.Node) error {
		n.PruneCerts(w.now)
		if len(n.NodeCerts) >= maxNodeCerts {
			return errors.New("full")
		}
		n.PrevCertSerial, n.PrevCertNotAfter, n.PrevCertUntil = n.CertSerial, n.CertNotAfter, time.Time{}
		crt := w.cert(ca.LeafLifetime)
		n.CertSerial, n.CertNotAfter = crt.Serial, crt.NotAfter
		n.NodeCerts = append(n.NodeCerts, crt)
		return nil
	}) == nil
}

func (w *certMesh) cert(life time.Duration) model.IssuedCert {
	b := make([]byte, 16)
	rand.Read(b)
	return model.IssuedCert{Serial: hex.EncodeToString(b), NotAfter: w.now.Add(life)}
}

func (w *certMesh) certs(count int, life time.Duration) (out []model.IssuedCert) {
	for range count {
		out = append(out, w.cert(life))
	}
	return out
}

func (w *certMesh) edit(id string, f func(*model.Node) error) error {
	return w.c.Store.Update(store.Actor{Host: "host:test"}, "test", func(tx *store.Tx) error {
		n, _ := store.Get(tx, db.Nodes, id)
		if err := f(&n); err != nil {
			return err
		}
		return store.Put(tx, db.Nodes, n)
	})
}

// owned are the nodes of the owner of w.nodes[i].
func (w *certMesh) owned(i int) (out []model.Node) {
	for _, n := range w.nodes {
		if n.OwnerUserID == w.nodes[i].OwnerUserID {
			out = append(out, n)
		}
	}
	return out
}

func (w *certMesh) row(id string) (n model.Node) {
	w.c.Store.View(func(v *store.View) error { n, _ = store.Get(v, db.Nodes, id); return nil })
	return n
}

// sizes returns the length of the list of revoked certificates, and the
// sizes of the map of a node and of a relay's configuration, which hold it.
func (w *certMesh) sizes(viewer model.Node) (revoked, netmap, relay int) {
	w.t.Helper()
	mv := w.c.mesh()
	m, _, err := w.c.buildNetMap(mv, viewer.ID, 1, w.now)
	if err != nil {
		w.t.Fatal(err)
	}
	sm, err := w.c.CA.SignNetMap(m)
	if err != nil {
		w.t.Fatal(err)
	}
	cfg, ok := w.c.relayConfig(mv, mv.relays[0].NodeID)
	if !ok {
		w.t.Fatal("no relay configuration")
	}
	b, _ := json.Marshal(cfg)
	return len(m.RevokedSerials), len(sm.Payload), len(b)
}

// wantLater checks that a call was refused as one to make again later: 429
// with a Retry-After and the reason, which is what a client shows. (On 409 it
// would renew its certificate and call again at once.)
func wantLater(t *testing.T, what string, rec *httptest.ResponseRecorder, reason string) {
	t.Helper()
	var e api.Error
	json.Unmarshal(rec.Body.Bytes(), &e)
	if secs, _ := strconv.Atoi(rec.Header().Get("Retry-After")); rec.Code != http.StatusTooManyRequests || secs < 1 || !strings.Contains(e.Error, reason) {
		t.Fatalf("%s: HTTP %d, Retry-After %q, %q; want 429 with a wait, and %q", what, rec.Code, rec.Header().Get("Retry-After"), e.Error, reason)
	}
}

// What one node can put on the list of revoked certificates, which is in
// every map and every relay and gate configuration, is bounded by the
// certificates on record, however often it asks for service certificates and
// renames itself, and also when the coordinator starts again in between.
func TestCertificatesOnRecordOfANode(t *testing.T) {
	w := newCertMesh(t, 6, 2)
	viewer, n := w.nodes[0], w.nodes[1] // of two owners
	const most = maxCertsPerNode + maxNodeCerts
	renew, issued, refused := false, 0, 0
	var peak int
	for step := range 3 * 288 {
		w.now = w.now.Add(5 * time.Minute)
		if step%96 == 0 {
			w.restart()
		}
		if renew && !w.renew(n) {
			continue
		}
		renew = false
		switch rec := w.serviceCert(n, fmt.Sprintf("s%d", step%60)); rec.Code {
		case http.StatusOK:
			issued++
		case http.StatusForbidden, http.StatusTooManyRequests:
			refused++
			rec := w.rename(n, fmt.Sprintf("a%d", step))
			if renew = rec.Code == http.StatusOK; !renew && rec.Code != http.StatusTooManyRequests {
				t.Fatalf("step %d: rename: %d %s", step, rec.Code, rec.Body)
			}
		default:
			t.Fatalf("step %d: service certificate: %d %s", step, rec.Code, rec.Body)
		}
		if step%48 == 0 {
			got, _, _ := w.sizes(viewer)
			if peak = max(peak, got); got > most {
				t.Fatalf("step %d: one node has %d certificates on the list of revoked ones; want at most %d", step, got, most)
			}
		}
	}
	if issued < maxCertsPerNode/2 || refused == 0 || peak == 0 {
		t.Fatalf("%d issued, %d refused, at most %d revoked: the test doesn't reach the bound", issued, refused, peak)
	}
}

// The certificates of one owner's nodes have a bound together. The refusal
// says when to ask again, and holds up nobody else.
func TestCertificatesOnRecordOfAnOwner(t *testing.T) {
	w := newCertMesh(t, 2*model.MaxNodesPerUser, 2)
	other, mine := w.nodes[0], w.owned(1)
	if len(mine) != model.MaxNodesPerUser {
		t.Fatalf("%d nodes", len(mine))
	}
	// Two short of the bound: each node has its node certificate on record,
	// and some valid and some revoked service certificates. The first of
	// them expire in an hour.
	left := maxCertsPerOwner - 2 - len(mine)
	for i, n := range mine {
		k := left / (len(mine) - i)
		left -= k
		if err := w.edit(n.ID, func(n *model.Node) error {
			n.ServiceCerts, n.RevokedCerts = w.certs(k/2, 5*24*time.Hour), w.certs(k-k/2, 6*24*time.Hour)
			if i == 0 {
				n.RevokedCerts[0].NotAfter = w.now.Add(time.Hour)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 2 {
		if rec := w.serviceCert(mine[i], "web"); rec.Code != http.StatusOK {
			t.Fatalf("certificate %d below the bound: %d %s", i, rec.Code, rec.Body)
		}
	}
	seq := w.c.Store.Seq()
	rec := w.serviceCert(mine[50], "web")
	wantLater(t, "at the owner's bound", rec, "2048 unexpired certificates on record")
	if got := rec.Header().Get("Retry-After"); got != "3600" {
		t.Fatalf("Retry-After %s; the first certificate expires in an hour", got)
	}
	w.restart()
	wantLater(t, "after a restart", w.serviceCert(mine[51], "web"), "2048 unexpired certificates on record")
	if w.c.Store.Seq() != seq {
		t.Fatal("a refusal was committed")
	}
	if rec := w.serviceCert(other, "web"); rec.Code != http.StatusOK {
		t.Fatalf("another owner's node: %d %s", rec.Code, rec.Body)
	}
	// Nothing else is refused: a node renews, and one without services is
	// renamed.
	if !w.renew(mine[3]) {
		t.Fatal("a renewal was refused")
	}
	if err := w.edit(mine[4].ID, func(n *model.Node) error { n.ServiceCerts = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	if rec := w.rename(mine[4], "renamed"); rec.Code != http.StatusOK {
		t.Fatalf("rename of a node without services: %d %s", rec.Code, rec.Body)
	}
	w.now = w.now.Add(6*24*time.Hour + time.Minute)
	if rec := w.serviceCert(mine[50], "web"); rec.Code != http.StatusOK {
		t.Fatalf("once certificates expired: %d %s", rec.Code, rec.Body)
	}
}

// The most that one owner can add to every map and every relay
// configuration: with a hundred nodes, service certificates up to the bound
// while each node has one node certificate, then as many node certificates
// as a node may have, and everything revoked. This is the figure in the
// comment on maxCertsPerOwner.
func TestMostOneOwnerAddsToTheRevokedList(t *testing.T) {
	w := newCertMesh(t, 2*model.MaxNodesPerUser, 2)
	viewer, mine := w.nodes[0], w.owned(1)
	_, map0, relay0 := w.sizes(viewer)
	left := maxCertsPerOwner - len(mine)
	for i, n := range mine {
		k := left / (len(mine) - i)
		left -= k
		if err := w.edit(n.ID, func(n *model.Node) error {
			n.RevokedCerts = w.certs(k, ca.LeafLifetime)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	wantLater(t, "at the bound", w.serviceCert(mine[0], "web"), "certificates on record")
	for _, n := range mine {
		if err := w.edit(n.ID, func(n *model.Node) error {
			n.NodeCerts = append(w.certs(maxNodeCerts-1, ca.LeafLifetime), model.IssuedCert{Serial: n.CertSerial, NotAfter: n.CertNotAfter})
			n.RetireCerts(w.now, w.now.Add(ca.LeafLifetime))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	got, map1, relay1 := w.sizes(viewer)
	t.Logf("one owner's %d nodes: %d revoked certificates, %d kB in every map and %d kB in every relay's configuration", len(mine), got, (map1-map0)/1000, (relay1-relay0)/1000)
	if want := maxCertsPerOwner + len(mine)*(maxNodeCerts-1); got != want {
		t.Errorf("%d revoked certificates, want %d", got, want)
	}
	if most := 112_000; map1-map0 > most || relay1-relay0 > most {
		t.Errorf("%d bytes more in a map, %d in a relay's configuration; want at most %d", map1-map0, relay1-relay0, most)
	}
	if owners := (maxConfig - relay0) / (relay1 - relay0); owners < 30 {
		t.Errorf("%d such owners fill what a relay reads", owners)
	}
}

// Honest use at its largest is refused nothing: a node with as many services
// as a node may have, each with a new certificate every week when the last
// one ends, for three weeks, renamed twice in between with everything issued
// again, while the node renews as it does.
func TestFullNodeIsRefusedNothing(t *testing.T) {
	w := newCertMesh(t, 6, 2)
	n := w.nodes[1]
	ends := make([]time.Time, maxServiceCerts) // of each service's certificate
	names, issued, renewed := 0, 0, w.now
	for step := range 21 * 288 {
		w.now = w.now.Add(5 * time.Minute)
		if step == 8*288 || step == 9*288 {
			names++
			if rec := w.rename(n, fmt.Sprintf("desk-%d", names)); rec.Code != http.StatusOK {
				t.Fatalf("day %d: rename: %d %s", step/288, rec.Code, rec.Body)
			}
			clear(ends)
			renewed = time.Time{}
		}
		if w.now.Sub(renewed) > 4*24*time.Hour {
			if !w.renew(n) {
				t.Fatalf("day %d: the node could not renew", step/288)
			}
			renewed = w.now
		}
		for i := range ends {
			if w.now.After(ends[i]) { // one in five minutes, the limit's own pace
				if rec := w.serviceCert(n, fmt.Sprintf("s%d", i)); rec.Code != http.StatusOK {
					t.Fatalf("day %d: certificate %d, for service %d: %d %s", step/288, issued, i, rec.Code, rec.Body)
				}
				issued++
				ends[i] = w.now.Add(ca.LeafLifetime)
				break
			}
		}
	}
	if issued < 4*maxServiceCerts || names != 2 {
		t.Fatalf("%d certificates and %d renames", issued, names)
	}
}

// A user with as many nodes as a user may have renames each of them once,
// one after the other, and a few of them again; then renames wait. Other
// users and admins are not held up.
func TestRenameLimitOfAnOwner(t *testing.T) {
	w := newCertMesh(t, 2*model.MaxNodesPerUser, 2)
	other, mine := w.nodes[0], w.owned(1)
	for i, n := range mine {
		if rec := w.rename(n, fmt.Sprintf("new-%d", i)); rec.Code != http.StatusOK {
			t.Fatalf("node %d of %d: %d %s", i, len(mine), rec.Code, rec.Body)
		}
	}
	again := 0
	var last *httptest.ResponseRecorder
	for i, n := range mine {
		if last = w.rename(n, fmt.Sprintf("newer-%d", i)); last.Code != http.StatusOK {
			break
		}
		again++
	}
	if again != 20 {
		t.Fatalf("%d renamed a second time, want 20", again)
	}
	wantLater(t, "past the owner's limit", last, "the nodes of this owner were renamed too often")
	if rec := w.rename(other, "elsewhere"); rec.Code != http.StatusOK {
		t.Fatalf("another owner's node: %d %s", rec.Code, rec.Body)
	}
	if err := w.c.Store.Update(store.Actor{Host: "host:test"}, "node.rename", func(tx *store.Tx) error {
		_, err := RenameNode(tx, mine[30].ID, "by-admin")
		return err
	}); err != nil {
		t.Fatalf("an admin's rename: %v", err)
	}
	w.now = w.now.Add(2 * time.Hour)
	if rec := w.rename(mine[40], "later"); rec.Code != http.StatusOK {
		t.Fatalf("two hours later: %d %s", rec.Code, rec.Body)
	}
}

// One node is renamed twice at once and then once a day. What is refused for
// its name, or changes nothing, is no rename.
func TestRenameLimitOfANode(t *testing.T) {
	w := newCertMesh(t, 6, 2)
	n, taken := w.nodes[1], w.nodes[0].Name
	later := func() { w.now = w.now.Add(4 * time.Hour) }
	for i, c := range []struct {
		name string
		want int
	}{
		{taken, http.StatusForbidden},
		{"desk-1", http.StatusOK},
		{"wpad", http.StatusBadRequest},
		{"desk-1", http.StatusOK}, // has it already
		{"desk-2", http.StatusOK},
	} {
		if rec := w.rename(n, c.name); rec.Code != c.want {
			t.Fatalf("call %d, to %q: %d %s; want %d", i, c.name, rec.Code, rec.Body, c.want)
		}
		later()
	}
	rec := w.rename(n, "desk-3")
	wantLater(t, "a third rename", rec, "renamed too often lately")
	if secs, _ := strconv.Atoi(rec.Header().Get("Retry-After")); secs < 7*3600 {
		t.Fatalf("Retry-After %d s", secs)
	}
	w.now = w.now.Add(24 * time.Hour)
	if rec := w.rename(n, "desk-3"); rec.Code != http.StatusOK {
		t.Fatalf("a day later: %d %s", rec.Code, rec.Body)
	}
}

// A rename by the node or its owner that would leave the node without room
// for the certificates it needs is refused, whatever the limits in memory
// have forgotten; one by an admin is not.
func TestRenameLeavesRoomForCertificates(t *testing.T) {
	const day = 24 * time.Hour
	for _, c := range []struct {
		name                         string
		node, service, revoked, more int // more: revoked certificates on another node of the owner
		ok                           bool
	}{
		{"a full node", 2, maxServiceCerts, 0, 0, true},
		{"a full node, renamed twice this week", 4, maxServiceCerts, 2 * maxServiceCerts, 0, false},
		{"full of revoked certificates, and no services", 2, 0, maxCertsPerNode, 0, true},
		{"room at the node but not at the owner", 2, 10, 0, maxCertsPerOwner - 20, false},
		{"node certificates of ten renewals", maxNodeCerts - 2, 0, 0, 0, true},
		{"node certificates of eleven renewals", maxNodeCerts - 1, 0, 0, 0, false},
	} {
		w := newCertMesh(t, 6, 2)
		mine := w.owned(1)
		n := mine[0]
		w.edit(mine[1].ID, func(n *model.Node) error { n.RevokedCerts = w.certs(c.more, 5*day); return nil })
		if err := w.edit(n.ID, func(n *model.Node) error {
			n.NodeCerts = append(w.certs(c.node-1, 6*day), model.IssuedCert{Serial: n.CertSerial, NotAfter: n.CertNotAfter})
			n.ServiceCerts, n.RevokedCerts = w.certs(c.service, 6*day), w.certs(c.revoked, 5*day)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if rec := w.rename(n, "desk"); !c.ok {
			wantLater(t, c.name, rec, "too")
		} else if rec.Code != http.StatusOK {
			t.Errorf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
		if err := w.c.Store.Update(store.Actor{Host: "host:test"}, "node.rename", func(tx *store.Tx) error {
			_, err := RenameNode(tx, n.ID, "by-admin")
			return err
		}); err != nil {
			t.Errorf("%s: an admin's rename: %v", c.name, err)
		}
		if r := w.row(n.ID); len(r.ServiceCerts) != 0 || len(r.RevokedCerts) != c.node+c.service+c.revoked {
			t.Errorf("%s: after an admin's rename %d service certificates are valid and %d certificates revoked, want 0 and %d", c.name, len(r.ServiceCerts), len(r.RevokedCerts), c.node+c.service+c.revoked)
		}
	}
}

// The log says once an hour that a relay's or a gate's configuration comes
// near the size a relay reads, and names it an error once it is over.
func TestLargeConfigurationsAreLogged(t *testing.T) {
	w := newCertMesh(t, 6, 2)
	var logged bytes.Buffer
	w.c.Log = slog.New(slog.NewTextHandler(&logged, nil))
	lines := func() (out []string) {
		for l := range strings.Lines(logged.String()) {
			if strings.Contains(l, "size a relay reads") || strings.Contains(l, "larger than a relay reads") {
				out = append(out, l)
			}
		}
		logged.Reset()
		return out
	}
	var relay model.Node
	w.c.Store.View(func(v *store.View) error {
		relay, _ = store.Get(v, db.Nodes, store.List(v, db.Relays)[0].NodeID)
		return nil
	})
	sync := func() {
		t.Helper()
		if rec := w.call(limitRelaySync, w.c.handleRelaySync, relay, api.RelaySyncRequest{}); rec.Code != http.StatusOK {
			t.Fatalf("relay sync: %d %s", rec.Code, rec.Body)
		}
	}
	revoke := func(count int) {
		t.Helper()
		if err := w.edit(w.nodes[1].ID, func(n *model.Node) error { n.RevokedCerts = w.certs(count, ca.LeafLifetime); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	revoke(80_000)
	sync()
	if l := lines(); len(l) != 0 {
		t.Fatalf("logged for a configuration of 2.8 MB: %q", l)
	}
	revoke(100_000)
	sync()
	sync()
	if l := lines(); len(l) != 1 || !strings.Contains(l[0], "level=WARN") || !strings.Contains(l[0], relay.ID) || !strings.Contains(l[0], "revoked_certificates=100000") {
		t.Fatalf("two syncs near the limit logged %q", l)
	}
	revoke(125_000)
	w.now = w.now.Add(time.Hour)
	sync()
	if l := lines(); len(l) != 1 || !strings.Contains(l[0], "level=ERROR") || !strings.Contains(l[0], "keeps the one it has") {
		t.Fatalf("a sync over the limit an hour later logged %q", l)
	}
}
