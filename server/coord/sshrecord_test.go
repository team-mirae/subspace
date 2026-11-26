// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/sshcert"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/hostctl"
	"github.com/team-mirae/subspace/server/store"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// No SSH certificate is issued without a durable record (finding #107).
// The record's commit could fail (a full disk, an I/O error) and its result
// was dropped: certificates kept going out with nothing logged. Now the
// whole record goes to the process log at error level instead, and the
// coordinator says it is unhealthy.
func TestSSHCertNeedsARecord(t *testing.T) {
	w := setup(t)
	logs := &lockedBuffer{}
	w.c.Log = slog.New(slog.NewTextHandler(logs, nil))
	mac := w.enroll("mac", "core")
	vps := w.enroll("vps", "cloud")
	w.c.Store.Update(host, "policy.set", func(tx *store.Tx) error {
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{
			{From: "user:" + w.alice.ID, To: "tranche:" + w.cloud.ID, Ports: []model.PortRange{{Proto: "tcp", From: 22, To: 22}}, SSHAs: []string{"alice"}},
		}}})
	})
	userCert := func() *sshcert.Certificate {
		t.Helper()
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		line, _ := sshcert.MarshalAuthorizedKey(pub, "test")
		var r api.SSHCertResponse
		if code := post(t, mac.client, w.srv.URL+api.PathSSHCert, api.SSHCertRequest{Target: "vps", Principal: "alice", PublicKey: line}, &r); code != 200 {
			t.Fatalf("ssh cert: %d", code)
		}
		c, err := sshcert.Parse([]byte(r.Certificate))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	hostCert := func() {
		t.Helper()
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		line, _ := sshcert.MarshalAuthorizedKey(priv.Public(), "host")
		if code := post(t, vps.client, w.srv.URL+api.PathSSHHostCert, api.SSHHostRequest{PublicKey: line}, nil); code != 200 {
			t.Fatalf("host cert: %d", code)
		}
	}
	stored := func() map[string]bool {
		rows, err := store.ListJournal(w.c.Store, db.SSHLogs)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, r := range rows {
			m[r.KeyID] = true
		}
		return m
	}

	// The store takes the record: nothing else to say.
	c1 := userCert()
	if !stored()[c1.KeyID] || len(w.c.Health()) != 0 || strings.Contains(logs.String(), "level=ERROR") {
		t.Fatalf("an issuance the store recorded: in the store %v, health %v, log %q", stored()[c1.KeyID], w.c.Health(), logs.String())
	}

	// The store can't commit.
	w.c.FailSSHRecords(errors.New("write log: no space left on device"))
	c2 := userCert()
	hostCert()
	if stored()[c2.KeyID] {
		t.Fatal("the test's store took the record")
	}
	out := logs.String()
	for _, want := range []string{"level=ERROR", "WITHOUT A STORE RECORD", "no space left on device", c2.KeyID, c2.ValidPrincipals[0],
		"node=" + mac.result.NodeID, "target=" + vps.result.NodeID, "kind=user", "kind=host", "host=vps.cloud.subspace.teammirae.dev"} {
		if !strings.Contains(out, want) {
			t.Errorf("the process log doesn't hold %q of the unrecorded certificates:\n%s", want, out)
		}
	}
	h := w.c.Health()
	if len(h) != 1 || !strings.Contains(h[0], "without a store record") || !strings.Contains(h[0], "2 times") {
		t.Fatalf("health after two unrecorded certificates: %q", h)
	}
	if st := hostctl.Execute(w.c, hostctl.Request{Cmd: "status", Caller: "test"}); !strings.Contains(st.Output, "UNHEALTHY: SSH certificates are being issued without a store record") {
		t.Fatalf("hyperspace status doesn't say so:\n%s", st.Output)
	}

	// The store writes again: records go there, and what was missed stays
	// reported until someone has looked (a restart).
	w.c.FailSSHRecords(nil)
	c3 := userCert()
	if !stored()[c3.KeyID] || len(w.c.Health()) != 1 {
		t.Fatalf("after the store recovered: in the store %v, health %v", stored()[c3.KeyID], w.c.Health())
	}
}
