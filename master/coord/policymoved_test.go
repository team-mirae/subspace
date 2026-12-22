// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostctl"
	"github.com/team-mirae/subspace/master/store"
)

// Round 12: a policy file names nodes, the stored policy means them. A
// node's owner (or root on it) can rename it and another node can take the
// name, and the same file set again then moved the rule to that node
// without a word. It is refused, unless the operator says the rule is to
// follow the name.
func TestPolicySetRefusesANameThatMoved(t *testing.T) {
	w := setup(t)
	dbn, box := w.enroll("db1", "cloud"), w.enroll("box1", "edge")
	const file = `{"rules":[{"from":"*","to":"self","ports":["*"]},{"from":"user:alice","to":"node:db1","ports":["tcp/5432"]}]}`
	set := func(args ...string) (string, string) {
		out := hostctl.Execute(w.c, hostctl.Request{Cmd: "policy set", Args: args, Caller: "test"})
		return out.Output, out.Error
	}
	target := func() string {
		var to string
		w.c.Store.View(func(v *store.View) error {
			row, _ := store.Get(v, db.Policies, db.PolicyID)
			to = row.Policy.Rules[len(row.Policy.Rules)-1].To
			return nil
		})
		return to
	}
	out, errs := set(file)
	if errs != "" || !strings.Contains(out, "node:db1 is new in it: alice's, in cloud") {
		t.Fatalf("the first set: %q %q", out, errs)
	}
	if out, errs = set(file); errs != "" || strings.Contains(out, "is new") {
		t.Fatalf("the same file again: %q %q", out, errs)
	}

	// A rename alone: the stored policy goes on meaning the node, and the
	// file no longer names anything.
	if _, err := w.renameAsAdmin(dbn.result.NodeID, "db-old"); err != nil {
		t.Fatal(err)
	}
	if _, errs = set(file); !strings.Contains(errs, `no node "db1"`) {
		t.Fatalf("a file with a name nobody has: %q", errs)
	}
	// Another node takes the name, by itself.
	if _, code := w.rename(box, api.RenameRequest{Name: "db1"}); code != 200 {
		t.Fatalf("rename: %d", code)
	}
	seq := w.c.Store.Seq()
	_, errs = set(file)
	for _, want := range []string{"node:db1 is another node", "db-old (alice's, in cloud)", "now it is alice's, in edge", "node:db-old", "-moved"} {
		if !strings.Contains(errs, want) {
			t.Errorf("the refusal lacks %q: %q", want, errs)
		}
	}
	if w.c.Store.Seq() != seq || target() != "node:"+dbn.result.NodeID {
		t.Fatalf("a refused set changed the policy: rule to %s", target())
	}
	// The file corrected, or the move meant: both work, and the next set
	// goes by what was meant last.
	if out, errs = set(strings.ReplaceAll(file, "db1", "db-old")); errs != "" || strings.Contains(out, "is new") {
		t.Fatalf("the node by its name now: %q %q", out, errs)
	}
	if out, errs = set(file); errs != "" || !strings.Contains(out, "node:db1 is new in it: alice's, in edge") {
		t.Fatalf("a rule moved by the operator, to a node the policy didn't name: %q %q", out, errs)
	}

	// A policy stored before names were recorded: the names its nodes have
	// given up stand in for them, and -moved lets the rule follow.
	w.c.Store.Update(host, "policy.set", func(tx *store.Tx) error {
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{
			{From: "user:" + w.alice.ID, To: "node:" + dbn.result.NodeID, Ports: policy.AllPorts}}}})
	})
	if _, errs = set(file); !strings.Contains(errs, "node:db1 is another node") {
		t.Fatalf("a policy from before: %q", errs)
	}
	if _, errs = set(file, "-moved"); errs != "" || target() != "node:"+box.result.NodeID {
		t.Fatalf("with -moved: %q, rule to %s", errs, target())
	}
	if _, errs = set(file); errs != "" {
		t.Fatalf("the same file after that: %q", errs)
	}
}
