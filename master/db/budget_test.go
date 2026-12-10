// SPDX-License-Identifier: BSD-2-Clause

package db_test

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// A signed-in user replaying the key reorder,
// which rewrites all ten keys and so writes tens of kilobytes of audit row
// per request, filled the journal's 64 segments in about three weeks and
// pushed out history younger than 30 days. With the budget the same
// replay adds about 2 MiB a day and is then refused, while the user can
// still sign in, the operator and the user's nodes can still commit, and
// SSH certificates are still recorded.
func TestReorderReplayIsBudgeted(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	s, _, err := store.Open(dir, db.Schema, store.Options{Now: func() time.Time { return now }, JournalBudget: db.JournalBudget})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	host := store.Actor{Host: "host:test"}
	admin, err := db.Init(s, host, validate.Deployment{ControlHost: "c.example.com", RPID: "example.com", MeshDomain: "mesh.internal",
		GateDomain: "gate.example.org", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/16")}}, "alice", db.HardwareKeysWarn)
	if err != nil {
		t.Fatal(err)
	}
	var creds []model.Credential
	if err := s.Update(host, "seed", func(tx *store.Tx) error {
		for i := range 10 {
			c := model.Credential{ID: db.NewID(), UserID: admin.ID, RPID: "example.com",
				CredentialID: bytes.Repeat([]byte{byte(i + 1)}, 1023), COSEAlg: model.COSEAlgES256,
				PublicKey: bytes.Repeat([]byte{7}, 77), AAGUID: make([]byte, 16), Nickname: strings.Repeat("<", 64),
				Status: model.CredentialActive, Position: i + 1, CreatedAt: now}
			creds = append(creds, c)
			if err := store.Insert(tx, db.Credentials, c); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	session := store.Actor{UserID: admin.ID, CredentialID: creds[0].ID, AuthClass: "classical"}
	// Every call turns the stored order round, so each one is a change.
	reorder := func(a store.Actor, action string) error {
		return s.Update(a, action, func(tx *store.Tx) error {
			for _, c := range creds {
				cur, _ := store.Get(tx, db.Credentials, c.ID)
				cur.Position = 11 - cur.Position
				if err := store.Put(tx, db.Credentials, cur); err != nil {
					return err
				}
			}
			return nil
		})
	}
	jsize := func() int64 {
		var n int64
		files, _ := filepath.Glob(filepath.Join(dir, "journal*"))
		for _, f := range files {
			if fi, err := os.Stat(f); err == nil {
				n += fi.Size()
			}
		}
		return n
	}

	// Three days of replaying, a request every two minutes (the web
	// limiter allows four times that; more requests are only more
	// refusals): about 2 MiB a day gets in, however many are sent.
	const journalCap = 64 * 16 << 20
	refused, accepted := 0, 0
	for day := range 3 {
		start := jsize()
		for range 720 {
			now = now.Add(2 * time.Minute)
			switch err := reorder(session, "credential.reorder"); {
			case err == nil:
				accepted++
			case errors.Is(err, store.ErrBudget):
				refused++
			default:
				t.Fatal(err)
			}
		}
		grew := jsize() - start
		t.Logf("day %d: %d reorders accepted and %d refused so far, %.2f MiB of journal today", day+1, accepted, refused, float64(grew)/(1<<20))
		limit := int64(journalCap / 30 / 16)
		most := limit + limit/10
		if day == 0 {
			most += limit // what the budget held at the start
		}
		if grew > most {
			t.Fatalf("day %d: one user wrote %d journal bytes; the budget is %d a day", day+1, grew, limit)
		}
		// Thirty such days stay far below what the journal keeps.
		if day > 0 && 30*grew > journalCap/8 {
			t.Fatalf("day %d: %d bytes a day fills an eighth of the journal within its 30 days", day+1, grew)
		}
	}
	if refused == 0 || accepted == 0 {
		t.Fatalf("%d accepted, %d refused", accepted, refused)
	}

	// With the change budget used up: the key-backed budget, the host, the
	// user's nodes and SSH records are not held up.
	if err := reorder(session, "credential.reorder"); !errors.Is(err, store.ErrBudget) {
		t.Fatalf("budget not used up: %v", err)
	}
	for _, c := range []struct {
		a      store.Actor
		action string
	}{
		{session, "auth.login"},
		{session, "session.create"},
		{session, "session.logout"},
		{session, "credential.remove"},
		{session, "credential.flag"},
		{session, "ssh.cert"},
		{host, "credential.reorder"},
		{store.Actor{UserID: admin.ID, Host: "node:n1"}, "node.renew"},
	} {
		if err := reorder(c.a, c.action); err != nil {
			t.Errorf("%s by %+v: %v", c.action, c.a, err)
		}
	}
}

func TestJournalBudgetKeys(t *testing.T) {
	u := store.Actor{UserID: "u1", CredentialID: "c1"}
	for _, c := range []struct {
		a      store.Actor
		action string
		want   string
	}{
		{u, "credential.reorder", "u1"},
		{u, "credential.rename", "u1"},
		{u, "credential.add", "u1"},
		{u, "node.enroll", "u1"},
		{u, "something.new", "u1"},
		{u, "auth.login", "u1 key"},
		{u, "auth.enroll", "u1 key"},
		{u, "session.create", "u1 key"},
		{u, "session.logout", "u1 key"},
		{u, "credential.remove", "u1 key"},
		{u, "credential.flag", ""},
		{u, "ssh.cert", ""},
		{store.Actor{UserID: "u1", Host: "node:n1"}, "node.renew", ""},
		{store.Actor{Host: "host:root@c"}, "user.add", ""},
		{store.Actor{Host: "master:maintenance"}, "auth.prune", ""},
	} {
		if got := db.JournalBudget(c.a, c.action); got != c.want {
			t.Errorf("%s by %+v: budget %q, want %q", c.action, c.a, got, c.want)
		}
	}
}
