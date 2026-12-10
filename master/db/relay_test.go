// SPDX-License-Identifier: BSD-2-Clause

package db

import (
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/store"
)

// Tranche rows written before milestone 8 carry may_relay_for; they keep
// loading, and the next write drops the field.
func TestLegacyMayRelayFor(t *testing.T) {
	dir := t.TempDir()
	s, _, err := store.Open(dir, Schema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Init(s, hostActor, spec(), "admin", HardwareKeysWarn); err != nil {
		t.Fatal(err)
	}
	seq := s.Seq()
	s.Close()
	// Append a log record as an old coordinator wrote it (framing as in
	// server/store/wal.go).
	id := NewID()
	row := `{"id":"` + id + `","name":"core","level":0,"exposed":false,"routable":false,"subnet4":"10.96.0.0/16","may_relay_for":["` + id + `"],"created_at":"2026-01-01T00:00:00Z"}`
	rec, _ := json.Marshal(map[string]any{"seq": seq + 1, "time": time.Now().UTC(), "ops": []map[string]any{{"t": "tranche", "id": id, "v": json.RawMessage(row)}}})
	tab := crc32.MakeTable(crc32.Castagnoli)
	var h [16]byte
	copy(h[:4], "SSR1")
	binary.LittleEndian.PutUint32(h[4:8], uint32(len(rec)))
	binary.LittleEndian.PutUint32(h[8:12], crc32.Checksum(h[:8], tab))
	binary.LittleEndian.PutUint32(h[12:16], crc32.Checksum(rec, tab))
	f, err := os.OpenFile(filepath.Join(dir, "log"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Write(append(h[:], rec...))
	f.Close()

	s, rep, err := store.Open(dir, Schema, store.Options{})
	if err != nil || rep.Replayed != 1 {
		t.Fatalf("reopen: %v %+v", err, rep)
	}
	defer s.Close()
	var tr model.Tranche
	s.View(func(v *store.View) error { tr, _ = store.Get(v, Tranches, id); return nil })
	if tr.Name != "core" || tr.Subnet4.String() != "10.96.0.0/16" {
		t.Fatalf("legacy tranche: %+v", tr)
	}
	tr.Description = "edited"
	if err := s.Update(hostActor, "tranche.edit", func(tx *store.Tx) error { return store.Put(tx, Tranches, tr) }); err != nil {
		t.Fatalf("writing a legacy tranche: %v", err)
	}
}

func TestRelayRules(t *testing.T) {
	f := newFixture(t)
	rt := model.Tranche{ID: NewID(), Name: model.RelayTrancheName, Level: 1000, Exposed: true, Relay: true, CreatedAt: t0}
	f.mustUpdate(t, func(tx *store.Tx) error { return store.Insert(tx, Tranches, rt) })
	f.mustFail(t, "second relay tranche", "already used", func(tx *store.Tx) error {
		x := rt
		x.ID = NewID()
		return store.Insert(tx, Tranches, x)
	})
	f.mustFail(t, "relay tranche with subnet", "no mesh subnet", func(tx *store.Tx) error {
		x := rt
		x.Subnet4 = netip.MustParsePrefix("10.100.0.0/16")
		return store.Put(tx, Tranches, x)
	})
	f.mustFail(t, "relay flag change", "must be named", func(tx *store.Tx) error {
		x := f.edge
		x.Relay, x.Subnet4 = true, netip.Prefix{}
		return store.Put(tx, Tranches, x)
	})

	svc := model.User{ID: NewID(), Username: RelayServiceUser, Status: model.UserActive, Roles: []string{model.RoleUser},
		EnrollTranches: []string{rt.ID}, CreatedAt: t0}
	f.mustFail(t, "admin svc-relay", "never admin", func(tx *store.Tx) error {
		x := svc
		x.Roles = []string{model.RoleAdmin}
		return store.Insert(tx, Users, x)
	})
	f.mustFail(t, "svc-relay in a mesh tranche", "relays only", func(tx *store.Tx) error {
		x := svc
		x.EnrollTranches = []string{rt.ID, f.core.ID}
		return store.Insert(tx, Users, x)
	})
	f.mustFail(t, "member enrolling relays", "only svc-relay", func(tx *store.Tx) error {
		x := f.alice
		x.EnrollTranches = append(x.EnrollTranches, rt.ID)
		return store.Put(tx, Users, x)
	})
	f.mustUpdate(t, func(tx *store.Tx) error { return store.Insert(tx, Users, svc) })
	f.mustFail(t, "svc-relay credential", "can't have credentials", func(tx *store.Tx) error {
		return store.Insert(tx, Credentials, model.Credential{ID: NewID(), UserID: svc.ID, RPID: "hyperspace.teammirae.dev", CredentialID: []byte{1},
			COSEAlg: model.COSEAlgES256, PublicKey: []byte{1}, Status: model.CredentialActive, CreatedAt: t0})
	})
	f.mustFail(t, "svc-relay registration link", "can't register", func(tx *store.Tx) error {
		return store.Insert(tx, RegLinks, RegistrationLink{ID: strings.Repeat("a", 64), UserID: svc.ID, CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)})
	})

	relayNode := func(name string, key byte) model.Node {
		n := node(name, svc, rt, "10.96.0.50", key)
		n.MeshIP4 = netip.Addr{}
		return n
	}
	aws, cafe := relayNode("aws", 20), relayNode("cafe24", 21)
	f.mustFail(t, "relay with a mesh address", "no mesh address", func(tx *store.Tx) error {
		n := relayNode("x", 22)
		n.MeshIP4 = netip.MustParseAddr("10.96.0.50")
		return store.Insert(tx, Nodes, n)
	})
	f.mustFail(t, "mesh node without address", "not a host address", func(tx *store.Tx) error {
		n := node("x", f.alice, f.core, "10.96.0.50", 22)
		n.MeshIP4 = netip.Addr{}
		return store.Insert(tx, Nodes, n)
	})
	f.mustFail(t, "svc-relay owning a mesh node", "svc-relay", func(tx *store.Tx) error {
		return store.Insert(tx, Nodes, node("x", svc, f.core, "10.96.0.50", 22))
	})
	// Two relays: no addresses, so no mesh_ip4 collision.
	f.mustUpdate(t, func(tx *store.Tx) error {
		if err := store.Insert(tx, Nodes, aws); err != nil {
			return err
		}
		return store.Insert(tx, Nodes, cafe)
	})
	f.mustFail(t, "relay demoted to edge", "svc-relay", func(tx *store.Tx) error {
		n := aws
		n.TrancheID, n.MeshIP4 = f.edge.ID, netip.MustParseAddr("10.98.0.9")
		return store.Put(tx, Nodes, n)
	})
	f.mustFail(t, "pinhole to a relay", "pinholes can't involve them", func(tx *store.Tx) error {
		return store.Insert(tx, Pinholes, model.Pinhole{ID: NewID(), FromNodeID: f.web.ID, ToNodeID: aws.ID, Reason: "test",
			Ports: []model.PortRange{{Proto: "tcp", From: 1, To: 1}}, CreatedBy: f.admin.ID, CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)})
	})

	rl := model.Relay{NodeID: aws.ID, Status: model.RelayDisabled, CreatedAt: t0}
	f.mustUpdate(t, func(tx *store.Tx) error { return store.Insert(tx, Relays, rl) }) // new: disabled, no endpoints
	f.mustFail(t, "active without endpoints", "at least one endpoint", func(tx *store.Tx) error {
		x := rl
		x.Status = model.RelayActive
		return store.Put(tx, Relays, x)
	})
	f.mustFail(t, "relay record for a mesh node", "not in the relay tranche", func(tx *store.Tx) error {
		return store.Insert(tx, Relays, model.Relay{NodeID: f.mac.ID, Status: model.RelayDisabled, CreatedAt: t0})
	})
	f.mustFail(t, "serving the relay tranche", "can't serve the relay tranche", func(tx *store.Tx) error {
		x := rl
		x.Serves = []string{rt.ID}
		return store.Put(tx, Relays, x)
	})
	f.mustFail(t, "serving a missing tranche", "missing tranche", func(tx *store.Tx) error {
		x := rl
		x.Serves = []string{"nope"}
		return store.Put(tx, Relays, x)
	})
	ep := func(host string) []model.RelayEndpoint {
		return []model.RelayEndpoint{{Transport: "udp", Host: host, Port: 41900}}
	}
	f.mustFail(t, "name without relay_domain", "relay_domain", func(tx *store.Tx) error {
		x := rl
		x.Status, x.Endpoints = model.RelayActive, ep("aws.relay.teammirae.dev")
		return store.Put(tx, Relays, x)
	})
	f.mustUpdate(t, func(tx *store.Tx) error {
		x := rl
		x.Status, x.Endpoints, x.Serves = model.RelayActive, ep("203.0.113.1"), []string{f.core.ID}
		return store.Put(tx, Relays, x)
	})

	// relay_domain is the one deployment variable that can change.
	setDomain := func(d string) func(tx *store.Tx) error {
		return func(tx *store.Tx) error {
			c, _ := store.Get(tx, Config, ConfigID)
			c.RelayDomain = d
			return store.Put(tx, Config, c)
		}
	}
	f.mustFail(t, "relay_domain inside mesh_domain", "overlap", setDomain("relay.subspace.teammirae.dev"))
	f.mustUpdate(t, setDomain("relay.teammirae.dev"))
	for host, ok := range map[string]bool{"aws.relay.teammirae.dev": true, "2001:db8::1": true, "aws.sjun.me": false, "relay.teammirae.dev": false, "aws.teammirae.dev": false} {
		err := f.update(t, func(tx *store.Tx) error {
			x := rl
			x.Status, x.Endpoints = model.RelayActive, ep(host)
			return store.Put(tx, Relays, x)
		})
		if (err == nil) != ok {
			t.Errorf("endpoint host %s: %v", host, err)
		}
	}
	f.mustFail(t, "relay deleted with record", "still referenced", func(tx *store.Tx) error { return store.Delete(tx, Nodes, aws.ID) })
}
