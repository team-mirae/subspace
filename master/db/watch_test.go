// SPDX-License-Identifier: BSD-2-Clause

package db

import (
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/store"
)

// What each table feeds. A commit to a table wakes everything that waits
// on store.Watch (every node's map long-poll, every relay's and gate's
// configuration poll) unless the table is Unwatched, and each waiter then
// rebuilds what it serves. So a table that feeds none of them must be
// Unwatched (findings #43, #104), and a table that feeds any of them must
// not be: its changes would reach nodes only with the next unrelated one.
//
// Every table of the schema is listed here on purpose. When you add a
// table, add it too, after checking what reads it:
//
//	feedsMaps  read while building a network map (coord.Snapshot,
//	           BuildNetMap), a relay's configuration, a gate's
//	           configuration, or what expires next (RunExpiries)
//	quiet      read by none of those: store.Table.Unwatched must be set
//	journal    a journal table (never wakes anything)
type tableClass int

const (
	feedsMaps tableClass = iota + 1
	quiet
	journal
)

var tableClasses = map[string]tableClass{
	"audit":  journal,
	"sshlog": journal,

	// Deployment variables, host settings and CA keys change rarely and
	// from the host; maps carry the mesh domain and ranges and are signed
	// with these keys, so they stay watched.
	"config":    feedsMaps,
	"hoststate": feedsMaps,
	"key":       feedsMaps,

	"tranche":      feedsMaps, // peers' tranches, the ceiling
	"user":         feedsMaps, // a suspended owner takes its nodes out of every map
	"group":        feedsMaps, // policy subjects
	"node":         feedsMaps,
	"pinhole":      feedsMaps,
	"policy":       feedsMaps,
	"route":        feedsMaps, // route grants; the gate's configuration
	"relay":        feedsMaps, // the relays in a map; a relay's own configuration
	"retiredcerts": feedsMaps, // revoked serials in maps, relay and gate configuration
	"dnsrecord":    feedsMaps,
	"dnssettings":  feedsMaps,

	"credential": quiet, // sign-in only; a node names its approving key by id
	"session":    quiet,
	"reglink":    quiet,
	"relayusage": quiet, // shown by relay list

	"tombstone": feedsMaps, // deleted nodes' keys in every relay's denylist
	"renewal":   quiet,     // the chain a repeated renewal is answered with
	"restore":   quiet,     // the stamp that lets renewals adopt newer certificates
}

func TestEveryTableIsClassified(t *testing.T) {
	seen := map[string]bool{}
	for _, ti := range Schema.Tables() {
		seen[ti.Name] = true
		class, ok := tableClasses[ti.Name]
		if !ok {
			t.Errorf("table %q is not classified: decide whether it feeds network maps, relay or gate configuration, set store.Table.Unwatched if it feeds none, and list it in tableClasses", ti.Name)
			continue
		}
		switch class {
		case journal:
			if !ti.Journal {
				t.Errorf("table %q is listed as a journal table and isn't one", ti.Name)
			}
		case quiet:
			if ti.Journal || !ti.Unwatched {
				t.Errorf("table %q feeds no map: it must be Unwatched, or its commits wake every waiting node", ti.Name)
			}
		case feedsMaps:
			if ti.Journal || ti.Unwatched {
				t.Errorf("table %q feeds maps or relay/gate configuration: it must not be Unwatched, or its changes don't reach nodes", ti.Name)
			}
		}
	}
	for name := range tableClasses {
		if !seen[name] {
			t.Errorf("tableClasses lists %q, which is not in the schema", name)
		}
	}
}

// The classification at work on the real schema: a sign-in's commits (a
// session, a credential's counter, a spent link) move Seq and not Watch;
// a suspended user moves both.
func TestQuietTablesDoNotWakeWatch(t *testing.T) {
	f := newFixture(t)
	watch, ch := f.s.Watch()
	seq := f.s.Seq()
	cred := model.Credential{ID: NewID(), UserID: f.alice.ID, RPID: "hyperspace.teammirae.dev", CredentialID: []byte("cred-id-0123456789"),
		COSEAlg: model.COSEAlgES256, PublicKey: []byte{1}, Status: model.CredentialActive, CreatedAt: f.now}
	f.mustUpdate(t, func(tx *store.Tx) error { return store.Insert(tx, Credentials, cred) })
	f.mustUpdate(t, func(tx *store.Tx) error {
		return store.Insert(tx, Sessions, model.Session{ID: "s1", UserID: f.alice.ID, CredentialID: cred.ID, AuthClass: model.AuthClassical,
			IssuedAt: f.now, ExpiresAt: f.now.Add(1)})
	})
	f.mustUpdate(t, func(tx *store.Tx) error {
		return store.Insert(tx, RegLinks, RegistrationLink{ID: strings.Repeat("a", 64), UserID: f.alice.ID, CreatedAt: f.now, ExpiresAt: f.now.Add(1)})
	})
	f.mustUpdate(t, func(tx *store.Tx) error {
		return store.Put(tx, RelayUsage, RelayUsageRow{NodeID: "some-relay", At: f.now})
	})
	if f.s.Seq() != seq+4 {
		t.Fatalf("seq %d after four commits from %d", f.s.Seq(), seq)
	}
	select {
	case <-ch:
		t.Fatal("a commit to credentials, sessions, links or relay usage woke Watch")
	default:
	}
	if w, _ := f.s.Watch(); w != watch {
		t.Fatalf("Watch moved %d -> %d", watch, w)
	}
	f.mustUpdate(t, func(tx *store.Tx) error {
		u := f.alice
		u.Status = model.UserSuspended
		return store.Put(tx, Users, u)
	})
	select {
	case <-ch:
	default:
		t.Fatal("suspending a user did not wake Watch")
	}
}
