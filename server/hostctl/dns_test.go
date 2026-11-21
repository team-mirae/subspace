// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/coord"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

func TestDNSCommands(t *testing.T) {
	c, relay := relayWorld(t)
	var mac model.Node
	err := c.Store.Update(hostActor, "node.add", func(tx *store.Tx) error {
		core, _ := trancheByName(tx, "core")
		admin, _ := userByName(tx, "admin")
		admin.EnrollTranches = append(admin.EnrollTranches, core.ID)
		if err := store.Put(tx, db.Users, admin); err != nil {
			return err
		}
		ip, err := coord.AllocIP4(tx, core)
		if err != nil {
			return err
		}
		mac = model.Node{ID: db.NewID(), OwnerUserID: admin.ID, TrancheID: core.ID, Name: "mac", MeshIP4: ip, WGPublicKey: append(make([]byte, 31), 1),
			MLKEMStatic: make([]byte, model.MLKEM768PublicKeySize), KeyExpiresAt: tx.Now().Add(90 * 24 * time.Hour), Status: model.NodeActive, CreatedAt: tx.Now()}
		return store.Insert(tx, db.Nodes, mac)
	})
	if err != nil {
		t.Fatal(err)
	}
	md := "subspace.teammirae.dev"

	if out := mustRun(t, c, "dns list"); !strings.Contains(out, "no dns records") {
		t.Fatalf("empty list: %q", out)
	}
	out := mustRun(t, c, "dns set", "grafana", "mac,192.168.1.20", "-comment", "dashboards; LAN copy as backup")
	if !strings.Contains(out, "created grafana."+md) || !strings.Contains(out, "mac ("+mac.MeshIP4.String()+")") {
		t.Fatalf("set: %q", out)
	}
	out = mustRun(t, c, "dns get", "grafana."+md+".")
	for _, want := range []string{"targets:  mac (", "192.168.1.20", "tranches: all", "comment:  dashboards; LAN copy as backup", "by host:test"} {
		if !strings.Contains(out, want) {
			t.Errorf("get lacks %q:\n%s", want, out)
		}
	}
	// set without -comment keeps the comment; -tranches limits recipients.
	mustRun(t, c, "dns set", "grafana", "mac", "-tranches", "core")
	var v dnsView
	if err := json.Unmarshal([]byte(mustRun(t, c, "dns get", "grafana", "-json")), &v); err != nil {
		t.Fatal(err)
	}
	if v.Comment != "dashboards; LAN copy as backup" || len(v.Addrs) != 0 || strings.Join(v.Tranches, ",") != "core" || strings.Join(v.Nodes, ",") != "mac" {
		t.Fatalf("after second set: %+v", v)
	}
	mustRun(t, c, "dns add", "grafana", "10.0.0.0", "192.168.1.21") // 10.0.0.0 is outside mesh_cidr 10.96.0.0/12
	mustRefuse(t, c, "does not point at", "dns remove", "grafana", "192.168.9.9")
	mustRun(t, c, "dns remove", "grafana", "10.0.0.0")
	mustRefuse(t, c, "no target", "dns remove", "grafana", "mac,192.168.1.21")
	mustRun(t, c, "dns comment", "grafana", "moved", "to", "the", "mac")
	if out := mustRun(t, c, "dns list"); !strings.Contains(out, "moved to the mac") || !strings.Contains(out, "core") {
		t.Fatalf("list: %q", out)
	}
	if out := mustRun(t, c, "dns preview", "mac"); !strings.Contains(out, "grafana."+md) || !strings.Contains(out, "8.8.8.8:53") {
		t.Fatalf("preview: %q", out)
	}

	// Outside names are taken as given; 0.0.0.0 and :: block them. A name
	// ending in a tranche name stays relative to the mesh domain.
	if out := mustRun(t, c, "dns set", "AD.daum.net", "0.0.0.0,::", "-comment", "kakaotalk ads"); !strings.Contains(out, "created ad.daum.net -> 0.0.0.0, ::") {
		t.Fatalf("override: %q", out)
	}
	if out := mustRun(t, c, "dns set", "nas.core", "192.168.1.9"); !strings.Contains(out, "created nas.core."+md) {
		t.Fatalf("tranche-relative: %q", out)
	}
	if out := mustRun(t, c, "dns set", "nas.core.", "192.168.1.9"); !strings.Contains(out, "created nas.core ->") {
		t.Fatalf("trailing dot: %q", out)
	}
	if out := mustRun(t, c, "dns preview", "mac"); !strings.Contains(out, "ad.daum.net") || !strings.Contains(out, "0.0.0.0, ::") {
		t.Fatalf("preview override: %q", out)
	}
	mustRefuse(t, c, "contains the mesh domain", "dns set", "teammirae.dev", "0.0.0.0")
	mustRun(t, c, "dns delete", "ad.daum.net")
	mustRun(t, c, "dns delete", "nas.core")  // the mesh name
	mustRun(t, c, "dns delete", "nas.core.") // the outside one

	mustRefuse(t, c, "neither an IP address nor a node", "dns set", "x", "nosuchnode")
	mustRefuse(t, c, "node mac's name", "dns set", "mac.core", "192.168.1.1")
	mustRefuse(t, c, "inside the mesh range", "dns set", "x", "10.96.0.40")
	mustRefuse(t, c, "relays can't be dns targets", "dns set", "x", relay.Name)
	mustRefuse(t, c, "referenced by dnsrecord \"grafana."+md, "node delete", "mac")

	// Upstreams: default, set, off, default.
	if out := mustRun(t, c, "dns upstream"); !strings.Contains(out, "8.8.8.8:53, 8.8.4.4:53, 1.1.1.1:53, 1.0.0.1:53 (default)") {
		t.Fatalf("upstream default: %q", out)
	}
	mustRun(t, c, "dns upstream", "set", "9.9.9.9,149.112.112.112:5353", "-comment", "try quad9")
	if out := mustRun(t, c, "dns upstream"); !strings.Contains(out, "9.9.9.9:53, 149.112.112.112:5353 (set)") || !strings.Contains(out, "comment: try quad9") {
		t.Fatalf("upstream set: %q", out)
	}
	mustRefuse(t, c, "not usable", "dns upstream", "set", "127.0.0.1")
	mustRun(t, c, "dns upstream", "off")
	if out := mustRun(t, c, "dns upstream"); !strings.HasPrefix(out, "off") {
		t.Fatalf("upstream off: %q", out)
	}
	mustRun(t, c, "dns upstream", "default")
	if out := mustRun(t, c, "dns upstream"); !strings.Contains(out, "(default)") {
		t.Fatalf("upstream back to default: %q", out)
	}

	mustRun(t, c, "dns delete", "grafana")
	mustRefuse(t, c, "no dns record", "dns get", "grafana")
	mustRun(t, c, "node delete", "mac") // nothing points at it now

	// Every change is audited with its command.
	out = mustRun(t, c, "audit")
	for _, a := range []string{"dns.set", "dns.add", "dns.remove", "dns.comment", "dns.delete", "dns.upstream"} {
		if !strings.Contains(out, a) {
			t.Errorf("audit lacks %s", a)
		}
	}
}
