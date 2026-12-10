// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostenv"
	"github.com/team-mirae/subspace/master/store"
)

var hostActor = store.Actor{Host: "host:test"}

// relayWorld is an initialized coordinator with tranche core and one
// enrolled (still disabled) relay named aws.
func relayWorld(t *testing.T) (*coord.Coordinator, model.Node) {
	t.Helper()
	s, _, err := store.Open(t.TempDir(), db.Schema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	d := validate.Deployment{ControlHost: "hyperspace.teammirae.dev", RPID: "hyperspace.teammirae.dev", MeshDomain: "subspace.teammirae.dev",
		GateDomain: "midway.teammirae.dev", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	if _, err := db.Init(s, hostActor, d, "admin", db.HardwareKeysWarn); err != nil {
		t.Fatal(err)
	}
	kek, _ := ca.NewKEK(make([]byte, 32))
	if err := coord.InitPKI(s, hostActor, kek, d, time.Now()); err != nil {
		t.Fatal(err)
	}
	authority, err := coord.LoadAuthority(s, kek)
	if err != nil {
		t.Fatal(err)
	}
	he, _ := hostenv.FromVars(nil)
	a := auth.New(s, &webauthn.Config{RPID: d.RPID, Origin: "https://" + d.ControlHost, RequireUV: true}, he, "https://"+d.ControlHost)
	c := coord.New(s, a, authority, kek, d, "https://hyperspace.teammirae.dev", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := c.EnsureRelay(hostActor); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AddTranche(hostActor, coord.TrancheSpec{Name: "core", Level: 0}); err != nil {
		t.Fatal(err)
	}
	var n model.Node
	err = s.Update(hostActor, "relay.enroll", func(tx *store.Tx) error {
		rt, _ := db.RelayTranche(tx)
		svc := model.User{ID: db.NewID(), Username: db.RelayServiceUser, Status: model.UserActive, Roles: []string{model.RoleUser},
			EnrollTranches: []string{rt.ID}, CreatedAt: tx.Now()}
		if err := store.Insert(tx, db.Users, svc); err != nil {
			return err
		}
		n = model.Node{ID: db.NewID(), OwnerUserID: svc.ID, TrancheID: rt.ID, Name: "aws", WGPublicKey: make([]byte, 32),
			MLKEMStatic: make([]byte, model.KEMPublicKeySize), KeyExpiresAt: tx.Now().Add(90 * 24 * time.Hour), Status: model.NodeActive, CreatedAt: tx.Now()}
		if err := store.Insert(tx, db.Nodes, n); err != nil {
			return err
		}
		return store.Insert(tx, db.Relays, model.Relay{NodeID: n.ID, Status: model.RelayDisabled, CreatedAt: tx.Now()})
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, n
}

func run(t *testing.T, c *coord.Coordinator, cmd string, args ...string) (string, error) {
	t.Helper()
	r := Execute(c, Request{Cmd: cmd, Args: args, Caller: "test"})
	if r.Error != "" {
		return r.Output, &cmdError{r.Error}
	}
	return r.Output, nil
}

type cmdError struct{ s string }

func (e *cmdError) Error() string { return e.s }

func mustRun(t *testing.T, c *coord.Coordinator, cmd string, args ...string) string {
	t.Helper()
	out, err := run(t, c, cmd, args...)
	if err != nil {
		t.Fatalf("%s %v: %v", cmd, args, err)
	}
	return out
}

func mustRefuse(t *testing.T, c *coord.Coordinator, want, cmd string, args ...string) {
	t.Helper()
	_, err := run(t, c, cmd, args...)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("%s %v: got %v, want an error mentioning %q", cmd, args, err, want)
	}
}

func relayRow(t *testing.T, c *coord.Coordinator, id string) model.Relay {
	var r model.Relay
	c.Store.View(func(v *store.View) error { r, _ = store.Get(v, db.Relays, id); return nil })
	return r
}

func TestRelayCommands(t *testing.T) {
	c, aws := relayWorld(t)
	if out := mustRun(t, c, "relay list"); !strings.Contains(out, "aws") || !strings.Contains(out, "disabled") || !strings.Contains(out, "never") {
		t.Fatalf("relay list:\n%s", out)
	}
	// Names need relay_domain; IP literals don't.
	mustRefuse(t, c, "relay_domain", "relay set", "aws", "--priority", "10", "--endpoint", "udp:aws.relay.teammirae.dev:41900")
	mustRefuse(t, c, "no endpoints", "relay enable", "aws")
	out := mustRun(t, c, "relay set", "aws", "--priority", "10", "--endpoint", "udp:203.0.113.1:41900", "--endpoint", "tls:[2001:db8::1]:443")
	if r := relayRow(t, c, aws.ID); r.Status != model.RelayActive || r.Priority != 10 || len(r.Endpoints) != 2 || r.Endpoints[1].Host != "2001:db8::1" {
		t.Fatalf("after set (%s): %+v", out, r)
	}

	// relay_domain: validated with the deployment; nothing else may change.
	mustRefuse(t, c, "overlap", "config set", "relay_domain", "relay.subspace.teammirae.dev")
	mustRefuse(t, c, "only relay_domain, gate_domain and hardware_keys", "config set", "mesh_domain", "mesh.example.com")
	mustRun(t, c, "config set", "relay_domain", "relay.teammirae.dev")

	// gate_domain: validated with the deployment and against DNS overrides.
	mustRefuse(t, c, "overlap", "config set", "gate_domain", "gate.subspace.teammirae.dev")
	mustRefuse(t, c, "must be outside gate_domain", "config set", "gate_domain", "teammirae.dev")
	mustRun(t, c, "dns set", "gates.example.net", "203.0.113.5")
	mustRefuse(t, c, "would override the gate domain", "config set", "gate_domain", "midway.gates.example.net")
	mustRun(t, c, "dns delete", "gates.example.net")
	mustRun(t, c, "config set", "gate_domain", "midway.example.net.")
	if out := mustRun(t, c, "config show"); !strings.Contains(out, "gate_domain      midway.example.net\n") {
		t.Fatal(out)
	}
	if out := mustRun(t, c, "config show"); !strings.Contains(out, "relay.teammirae.dev") {
		t.Fatal(out)
	}
	mustRefuse(t, c, "not under relay_domain", "relay set", "aws", "--endpoint", "udp:aws.sjun.me:41900")
	mustRefuse(t, c, "not under relay_domain", "relay set", "aws", "--endpoint", "udp:relay.teammirae.dev:41900")
	mustRefuse(t, c, "udp:HOST:PORT", "relay set", "aws", "--endpoint", "quic:203.0.113.1:1")
	mustRefuse(t, c, "no tranche", "relay set", "aws", "--serves", "nope")
	mustRefuse(t, c, "relay tranche", "relay set", "aws", "--serves", "relay")
	mustRun(t, c, "relay set", "aws", "--endpoint", "udp:aws.relay.teammirae.dev:41900", "--endpoint", "tls:aws.relay.teammirae.dev:443", "--serves", "core")
	r := relayRow(t, c, aws.ID)
	if len(r.Endpoints) != 2 || r.Endpoints[0].Host != "aws.relay.teammirae.dev" || len(r.Serves) != 1 || r.Priority != 10 {
		t.Fatalf("after second set: %+v", r)
	}
	// Moving relay_domain away from configured names is refused.
	mustRefuse(t, c, "change its endpoints first", "config set", "relay_domain", "relays.example.com")

	// A relay an admin disabled stays disabled when reconfigured.
	mustRun(t, c, "relay disable", "aws")
	mustRun(t, c, "relay set", "aws", "--priority", "5")
	if r := relayRow(t, c, aws.ID); r.Status != model.RelayDisabled || r.Priority != 5 {
		t.Fatalf("disabled relay after set: %+v", r)
	}
	mustRun(t, c, "relay enable", "aws")

	// Usage shows in list and show (last persisted report).
	c.Store.Update(hostActor, "relay.usage", func(tx *store.Tx) error {
		return store.Put(tx, db.RelayUsage, db.RelayUsageRow{NodeID: aws.ID, At: tx.Now(),
			Report: api.RelaySyncRequest{Day: "2026-11-20", EgressBytes: 500_000_000, CapBytes: 1_000_000_000, Registrations: 3}})
	})
	out = mustRun(t, c, "relay list")
	for _, want := range []string{"aws", "active", "core", "udp:aws.relay.teammirae.dev:41900", "2026-11-20", "500.0MB/1.00GB", "50%", "3"} {
		if !strings.Contains(out, want) {
			t.Fatalf("relay list lacks %q:\n%s", want, out)
		}
	}
	if out := mustRun(t, c, "relay show", "aws"); !strings.Contains(out, "aws.relay.subspace.teammirae.dev") || !strings.Contains(out, "50%") {
		t.Fatalf("relay show:\n%s", out)
	}
	mustRefuse(t, c, "no relay", "relay show", "nope")

	// The relay tranche and relay nodes have no addresses.
	if out := mustRun(t, c, "tranche list"); !strings.Contains(out, "relay") {
		t.Fatal(out)
	}
	if out := mustRun(t, c, "node list"); !strings.Contains(out, "aws") || strings.Contains(out, "invalid") {
		t.Fatalf("node list:\n%s", out)
	}
	// Deleting the node removes its relay record and usage.
	mustRun(t, c, "node delete", "aws")
	if out := mustRun(t, c, "relay list"); strings.Contains(out, "aws") {
		t.Fatalf("relay list after delete:\n%s", out)
	}
}
