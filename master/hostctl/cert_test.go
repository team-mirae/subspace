// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// A rename revokes the certificates that name the old FQDN at once
// (finding #49), not when the node gets round to renewing.
func TestNodeRenameRetiresCertificates(t *testing.T) {
	c := meshWorld(t)
	end := time.Now().Add(5 * 24 * time.Hour)
	if err := c.Store.Update(hostActor, "test", func(tx *store.Tx) error {
		n, _ := nodeByName(tx, "web1")
		n.CertSerial, n.CertNotAfter = "aa01", end
		n.NodeCerts = []model.IssuedCert{{Serial: "aa01", NotAfter: end}, {Serial: "aa00", NotAfter: end.Add(-3 * 24 * time.Hour)}}
		n.ServiceCerts = []model.IssuedCert{{Serial: "bb01", NotAfter: end}}
		return store.Put(tx, db.Nodes, n)
	}); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, c, "top-level domain", "node rename", "web1", "dev")
	mustRun(t, c, "node rename", "web1", "www2")
	var n model.Node
	c.Store.View(func(v *store.View) error { n, _ = nodeByName(v, "www2"); return nil })
	var revoked []string
	for _, rc := range n.RevokedCerts {
		revoked = append(revoked, rc.Serial)
	}
	if got := strings.Join(revoked, ","); got != "aa01,aa00,bb01" {
		t.Fatalf("revoked by the rename: %s, want the current certificate, the superseded one and the service certificate", got)
	}
	if n.CertSerial != "aa01" {
		t.Fatal("the node lost the certificate it renews with")
	}
}
