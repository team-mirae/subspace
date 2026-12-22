// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/master/coord"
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
	for _, want := range []string{"node:db1 is another node", "now called db-old (alice's, in cloud)", "has it now is alice's, in edge", "write node:db-old", "-moved"} {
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

// What policy show prints means the policy that is stored: it can be set
// again as it is, also when a node in the policy has taken the name another
// node in it had. The file from before the renames can't, whatever rules
// the two nodes have.
func TestPolicyShowCanBeSetAfterRenames(t *testing.T) {
	const both = `{"rules":[{"from":"user:alice","to":"node:db1","ports":["tcp/5432"]},{"from":"user:alice","to":"node:box1","ports":["tcp/80"],"ssh_as":null}]}`
	for _, tc := range []struct {
		name string
		row  bool // the row records the names, as it does since round 12
	}{{"names recorded", true}, {"a row from before", false}} {
		t.Run(tc.name, func(t *testing.T) {
			w := setup(t)
			dbn, box := w.enroll("db1", "cloud"), w.enroll("box1", "edge")
			run := func(args ...string) (string, string) {
				out := hostctl.Execute(w.c, hostctl.Request{Cmd: "policy " + args[0], Args: args[1:], Caller: "test"})
				return out.Output, out.Error
			}
			stored := func() (row db.PolicyRow) {
				w.c.Store.View(func(v *store.View) error {
					row, _ = store.Get(v, db.Policies, db.PolicyID)
					return nil
				})
				return row
			}
			if _, errs := run("set", both); errs != "" {
				t.Fatal(errs)
			}
			if !tc.row {
				w.c.Store.Update(host, "policy.set", func(tx *store.Tx) error {
					return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: stored().Policy})
				})
			}
			if _, err := w.renameAsAdmin(dbn.result.NodeID, "db-old"); err != nil {
				t.Fatal(err)
			}
			if _, code := w.rename(box, api.RenameRequest{Name: "db1"}); code != 200 {
				t.Fatalf("rename: %d", code)
			}
			was, _ := json.Marshal(stored().Policy)
			file, _ := run("show")

			// A file from before: its rule for db1 would move to the node
			// that was box1, also with the very rule that node has already.
			for _, old := range []string{
				`{"rules":[{"from":"user:alice","to":"node:db1","ports":["tcp/5432"]}]}`,
				`{"rules":[{"from":"user:alice","to":"node:db1","ports":["tcp/80"]}]}`,
			} {
				if _, errs := run("set", old); !strings.Contains(errs, "rule 1: node:db1 is another node") || !strings.Contains(errs, "write node:db-old") {
					t.Fatalf("a file from before the renames, %s: %q", old, errs)
				}
			}
			// The file of now with another port for the node that has the
			// name now: it could be either, and the answer says what to do
			// in both cases.
			_, errs := run("set", strings.Replace(file, "tcp/80", "tcp/8080", 1))
			for _, want := range []string{"rule 2: node:db1 is another node", "now called db-old (alice's, in cloud)", "If the rule is for the first of them, write node:db-old",
				"If every name in the file is the one its node has now, as policy show prints them, run it again with -moved"} {
				if !strings.Contains(errs, want) {
					t.Errorf("the refusal lacks %q: %q", want, errs)
				}
			}

			if out, errs := run("set", file); errs != "" || strings.Contains(out, "is new") {
				t.Fatalf("what policy show printed: %q %q\n%s", out, errs, file)
			}
			if now, _ := json.Marshal(stored().Policy); string(now) != string(was) {
				t.Fatalf("the policy changed:\n%s\n%s", was, now)
			}
			if got := stored().NodeNames; got[dbn.result.NodeID] != "db-old" || got[box.result.NodeID] != "db1" {
				t.Fatalf("names recorded: %v", got)
			}
		})
	}
}

// Whatever names three nodes come to have, and whatever the rules: the file
// that the stored policy came from is either refused or means exactly that
// policy still, and what policy show prints is always taken.
func TestNoRuleMovesWithAName(t *testing.T) {
	w := setup(t)
	names := []string{"node-1", "node-2", "node-3", "node-4"} // the last is free
	var ids []string
	for _, n := range names[:3] {
		ids = append(ids, w.enroll(n, "edge").result.NodeID)
	}
	// Every policy of three different rules, each for one of the nodes and one
	// of two ports.
	var files []coord.NamedPolicy
	for set := range 1 << 6 {
		if bits.OnesCount(uint(set)) != 3 {
			continue
		}
		var np coord.NamedPolicy
		for k := range 6 {
			if set&(1<<k) != 0 {
				np.Rules = append(np.Rules, coord.NamedRule{From: "*", To: "node:" + names[k/2], Ports: []string{fmt.Sprintf("tcp/%d", 80+k%2)}})
			}
		}
		files = append(files, np)
	}
	rows, before := make([]db.PolicyRow, len(files)), make([]db.PolicyRow, len(files))
	w.c.Store.View(func(v *store.View) error {
		for i, np := range files {
			p, err := coord.PolicyFromNamed(v, np)
			if err != nil {
				t.Fatal(err)
			}
			rows[i], before[i] = db.NewPolicyRow(v, p), db.PolicyRow{ID: db.PolicyID, Policy: p}
		}
		return nil
	})
	rules := func(p policy.Policy) (out []string) {
		for _, r := range p.Rules {
			out = append(out, fmt.Sprint(r.To, r.Ports))
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	refused, same := 0, 0
	for a := range names {
		for b := range names {
			for c := range names {
				if a == b || b == c || a == c {
					continue
				}
				for i, id := range ids { // out of each other's way first
					if _, err := w.renameAsAdmin(id, fmt.Sprintf("aside-%d", i)); err != nil {
						t.Fatal(err)
					}
				}
				for i, k := range []int{a, b, c} {
					if _, err := w.renameAsAdmin(ids[i], names[k]); err != nil {
						t.Fatal(err)
					}
				}
				w.c.Store.View(func(v *store.View) error {
					for i, np := range files {
						for _, old := range []db.PolicyRow{rows[i], before[i]} {
							p, err := coord.PolicyFromNamed(v, np)
							if err == nil {
								err = coord.CheckNamesNotMoved(v, old, p)
							}
							switch {
							case err != nil:
								refused++
							case !slices.Equal(rules(p), rules(old.Policy)):
								t.Fatalf("nodes named %s, %s, %s (names recorded: %v): the file %v was taken and moves a rule: %v, before %v",
									names[a], names[b], names[c], old.NodeNames != nil, np.Rules, rules(p), rules(old.Policy))
							default:
								same++
							}
							p, err = coord.PolicyFromNamed(v, coord.PolicyToNamed(v, old.Policy))
							if err = errors.Join(err, coord.CheckNamesNotMoved(v, old, p)); err != nil {
								t.Fatalf("nodes named %s, %s, %s (names recorded: %v): what policy show prints is refused: %v", names[a], names[b], names[c], old.NodeNames != nil, err)
							}
						}
					}
					return nil
				})
			}
		}
	}
	if refused == 0 || same == 0 {
		t.Fatalf("%d refused and %d taken: the test shows nothing", refused, same)
	}
	t.Logf("%d refused, %d taken", refused, same)
}
