// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The stored certificate and key of a name leave the disk once the name
// has been out of the route table for a day: not sooner, not while its
// route is back, and never the ACME account key or a routed name's.
func TestStoredCertificatesOfEndedRoutesAreRemoved(t *testing.T) {
	dir := t.TempDir()
	certs := newCertManager(t.Context(), "http://127.0.0.1:1/directory", dir, slog.New(slog.NewTextHandler(&syncBuf{}, nil)))
	files := func() string {
		es, _ := os.ReadDir(dir)
		var out []string
		for _, e := range es {
			out = append(out, e.Name())
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	now := time.Now()
	certs.prune([]string{"a.gate.test"}, now) // nothing stored: nothing to do
	for _, f := range []string{"a.gate.test.pem", "b.gate.test.pem", "c.old.test.pem", "old.test.pem", "acme-account.key"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const all = "a.gate.test.pem acme-account.key b.gate.test.pem c.old.test.pem old.test.pem"
	table := []string{"A.gate.test", "b.gate.test", "gate.test", ""}

	// The gate domain changed: the names under the old one have no route.
	certs.prune(table, now)
	if got, want := files(), all+" c.old.test.pem.gone old.test.pem.gone"; got != strings.Join(sorted(strings.Fields(want)), " ") {
		t.Fatalf("after the first look:\n got %s\nwant %s", got, want)
	}
	// Within the day nothing is removed, however often the table arrives.
	certs.prune(table, now.Add(goneGrace-time.Minute))
	if got := files(); !strings.Contains(got, "c.old.test.pem ") || !strings.Contains(got, " old.test.pem ") {
		t.Fatalf("removed within the day: %s", got)
	}
	// A route that comes back keeps its certificate, and its day starts
	// again should it leave once more.
	certs.prune(append(table, "c.old.test"), now.Add(goneGrace-time.Minute))
	if got := files(); strings.Contains(got, "c.old.test.pem.gone") || !strings.Contains(got, "c.old.test.pem") {
		t.Fatalf("a route that came back: %s", got)
	}
	certs.prune(table, now.Add(goneGrace+time.Minute))
	if got, want := files(), "a.gate.test.pem acme-account.key b.gate.test.pem c.old.test.pem c.old.test.pem.gone"; got != want {
		t.Fatalf("a day after the names left:\n got %s\nwant %s", got, want)
	}
	// A route that ends later goes the same way; what is routed stays.
	certs.prune([]string{"a.gate.test", "gate.test"}, now.Add(goneGrace+2*time.Minute))
	if got, want := files(), "a.gate.test.pem acme-account.key b.gate.test.pem b.gate.test.pem.gone c.old.test.pem c.old.test.pem.gone"; got != want {
		t.Fatalf("a minute later:\n got %s\nwant %s", got, want)
	}
	certs.prune([]string{"a.gate.test", "gate.test"}, now.Add(3*goneGrace))
	if got, want := files(), "a.gate.test.pem acme-account.key"; got != want {
		t.Fatalf("at the end:\n got %s\nwant %s", got, want)
	}
}

func sorted(s []string) []string {
	slices.Sort(s)
	return s
}
