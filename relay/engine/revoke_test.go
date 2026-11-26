// SPDX-License-Identifier: BSD-2-Clause

package engine

import (
	"crypto/ed25519"
	"crypto/x509"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/relay/state"
)

// Revoked node certificates (from the coordinator's RevokedSerials) are
// refused at registration, and live registrations using one are dropped.
func TestRevokedCertificates(t *testing.T) {
	h := newHarness(t, hopt{cap: 1e9})
	a, b := h.node("node-a"), h.node("node-b")
	h.register(a, b.key)
	h.register(b, a.key)
	leaf, err := x509.ParseCertificate(a.cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	serial := strings.ToUpper(leaf.SerialNumber.Text(16)) // case doesn't matter
	cfg, changed := h.r.Apply(api.RelaySyncResponse{TicketKey: h.ticketKey.Public().(ed25519.PublicKey), Enabled: true,
		RevokedSerials: []string{serial}})
	if !changed || !slices.Equal(cfg.RevokedSerials, []string{strings.ToLower(serial)}) {
		t.Fatalf("cached config %+v changed=%v", cfg, changed)
	}
	a.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := readFrame(a.conn, relayproto.MaxStreamFrame, nil); err == nil {
		t.Fatal("revoked node's connection still open")
	}
	var s state.Status
	h.r.Snapshot(&s)
	if len(s.Registrations) != 1 || s.Registrations[0].NodeID != "node-b" {
		t.Fatalf("registrations after revocation: %+v", s.Registrations)
	}
	if _, _, err := h.dial(a.cert, h.tickets(a.id, a.key, t0.Add(48*time.Hour), b.key)); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked certificate registered: %v", err)
	}
	// A new certificate for the same node is fine.
	a.cert = h.ca.issue(t, a.id, nil, nil)
	h.register(a, b.key)

	// The cached config applies after a restart.
	r2 := New(Options{Config: cfg})
	r2.mu.Lock()
	ok := r2.revoked.Has(leaf)
	r2.mu.Unlock()
	if !ok {
		t.Fatal("revocations not restored from the cached config")
	}
}
