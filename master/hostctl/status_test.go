// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"io"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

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

// Finding #65: a failing snapshot is the store's own business now (commits
// go on), so `master status` is where an operator learns of it.
func TestStatusShowsStoreHealth(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes to read-only directories")
	}
	dir := t.TempDir()
	s, _, err := store.Open(dir, db.Schema, store.Options{SnapshotEvery: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700); s.Close() })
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
	c := coord.New(s, a, authority, kek, d, "https://"+d.ControlHost, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if out := mustRun(t, c, "status"); strings.Contains(out, "STORE") {
		t.Fatalf("a healthy store:\n%s", out)
	}
	// The directory takes no new files: the next snapshot fails, the
	// commits before and after it don't.
	os.Chmod(dir, 0o500)
	for _, name := range []string{"a", "b", "c", "d"} {
		if err := s.Update(hostActor, "user.add", func(tx *store.Tx) error {
			return store.Insert(tx, db.Users, model.User{ID: db.NewID(), Username: "user-" + name, Status: model.UserActive, Roles: []string{model.RoleUser}, CreatedAt: tx.Now()})
		}); err != nil {
			t.Fatalf("a commit next to a failing snapshot: %v", err)
		}
	}
	out := mustRun(t, c, "status")
	if !strings.Contains(out, "STORE snapshot failing") || !strings.Contains(out, "commits are still durable") {
		t.Fatalf("status with a failing snapshot:\n%s", out)
	}
	if !strings.Contains(out, "5 users") {
		t.Fatalf("the commits didn't happen:\n%s", out)
	}
}
