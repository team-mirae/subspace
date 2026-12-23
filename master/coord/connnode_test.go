// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/ratelimit"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/routes"
	"github.com/team-mirae/subspace/master/store"
)

// connState is what the server's TLS handshake with n leaves.
func connState(t *testing.T, n *node) tls.ConnectionState {
	t.Helper()
	var chain []*x509.Certificate
	for _, der := range n.result.CertChain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, c)
	}
	return tls.ConnectionState{HandshakeComplete: true, PeerCertificates: chain}
}

// Only a node's current certificate takes a node-pool slot: not one of a
// deleted node, a retired one, or one past its end that is still good for
// renewing (round-6 #183).
func TestConnNodeCurrentOnly(t *testing.T) {
	w := setup(t)
	mac, old, retired := w.enroll("mac", "core"), w.enroll("old", "core"), w.enroll("retired", "core")
	if id, owner, ok := w.c.ConnNode(connState(t, mac)); !ok || id != mac.result.NodeID || owner == "" {
		t.Fatalf("current certificate: %q (owner %q) %v", id, owner, ok)
	}
	if _, _, ok := w.c.ConnNode(tls.ConnectionState{}); ok {
		t.Fatal("no certificate took a node slot")
	}

	w.c.Store.Update(host, "node.delete", func(tx *store.Tx) error {
		return store.Delete(tx, db.Nodes, old.result.NodeID)
	})
	if _, _, ok := w.c.ConnNode(connState(t, old)); ok {
		t.Fatal("a deleted node's certificate took a node slot")
	}

	cs := connState(t, retired)
	w.c.Store.Update(host, "node.retire", func(tx *store.Tx) error {
		n, _ := store.Get(tx, db.Nodes, retired.result.NodeID)
		n.RevokedCerts = append(n.RevokedCerts, model.IssuedCert{Serial: cs.PeerCertificates[0].SerialNumber.Text(16), NotAfter: cs.PeerCertificates[0].NotAfter})
		return store.Put(tx, db.Nodes, n)
	})
	if _, _, ok := w.c.ConnNode(cs); ok {
		t.Fatal("a retired certificate took a node slot")
	}

	end := connState(t, mac).PeerCertificates[0].NotAfter
	w.setClock(func() time.Time { return end.Add(time.Hour) })
	if _, _, ok := w.c.ConnNode(connState(t, mac)); ok {
		t.Fatal("a certificate in its renewal grace took a node slot")
	}
}

// The same through a listener: a deleted node's certificate still
// completes the handshake (so a node can renew), but its connection is
// served as an anonymous one.
func TestConnNodeListener(t *testing.T) {
	w := setup(t)
	mac, old := w.enroll("mac", "core"), w.enroll("old", "core")
	w.c.Store.Update(host, "node.delete", func(tx *store.Tx) error {
		return store.Delete(tx, db.Nodes, old.result.NodeID)
	})

	mux := routes.New()
	w.c.Register(mux)
	srv := httptest.NewUnstartedServer(mux)
	lim := ratelimit.Limits{Pending: 16, Total: 16, PerClient: 16, NodeTotal: 16, NodePerClient: 16, NodePerNode: 4, Node: w.c.ConnNode}
	pools := ratelimit.NewListener(srv.Listener, lim)
	srv.Listener = pools
	srv.Config.ConnState = pools.ConnState
	srv.TLS = &tls.Config{}
	w.c.TLSClientAuth(srv.TLS)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	if code := post(t, old.client, srv.URL+api.PathSync, api.SyncRequest{}, nil); code != http.StatusUnauthorized {
		t.Fatalf("deleted node: %d", code)
	}
	if st := pools.Stats(); st.Nodes != 0 || st.Anonymous != 1 {
		t.Fatalf("a deleted node's connection: %+v", st)
	}
	if code := post(t, mac.client, srv.URL+api.PathSync, api.SyncRequest{}, nil); code != http.StatusOK {
		t.Fatalf("current node: %d", code)
	}
	if st := pools.Stats(); st.Nodes != 1 {
		t.Fatalf("a current node's connection: %+v", st)
	}
}
