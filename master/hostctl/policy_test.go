// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// `policy set` takes the policy a reader of the file sees: one JSON value,
// keys spelled as documented, none given twice. encoding/json alone lets a
// later "RULES" replace "rules" and ignores whatever follows the first
// value.
func TestPolicySetStrictJSON(t *testing.T) {
	c, _ := relayWorld(t)
	before := mustRun(t, c, "policy show")
	for in, want := range map[string]string{
		`{"rules":[{"from":"user:admin","to":"self","ports":["tcp/22"]}],
		  "RULES":[{"from":"*","to":"*","ports":["*"]}]}`: `unknown key "RULES"`,
		`{"rules":[{"from":"user:admin","to":"self","ports":["tcp/22"]}],
		  "rules":[{"from":"*","to":"*","ports":["*"]}]}`: `"rules" given twice`,
		`{"rules":[{"from":"user:admin","to":"self","ports":["tcp/22"],"Ports":["*"]}]}`:    `unknown key "Ports"`,
		`{"rules":[{"from":"user:admin","to":"self","ports":["tcp/22"],"to":"*"}]}`:         `"to" given twice`,
		`{"rules":[{"from":"user:admin","to":"self","ports":["tcp/22"]}]} {"rules":[]}`:     "data after",
		`{"rules":[{"from":"user:admin","to":"self","ports":["tcp/22"]}]} trailing garbage`: "data after",
		`{"rules":[{"from":"user:admin","to":"self","ports":["tcp/22"]}]`:                   "policy JSON",
		`{"rules":[{"from":"user:admin","to":"self","ports":["tcp/22"],"extra":1}]}`:        `unknown key "extra"`,
		`{"rules":[{"from":"user:admin","to":"self","ports":["tcp/22"],"rules":[]}]}`:       "unknown field",
		`{"rules":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + "}":             "nested too deep",
	} {
		mustRefuse(t, c, want, "policy set", in)
	}
	if after := mustRun(t, c, "policy show"); after != before {
		t.Fatalf("policy changed by refused sets:\n%s", after)
	}
	mustRun(t, c, "policy set", "{\"rules\":[{\"from\":\"*\",\"to\":\"self\",\"ports\":[\"*\"]},\n"+
		"{\"from\":\"user:admin\",\"to\":\"*\",\"ports\":[\"tcp/22\"],\"ssh_as\":[\"root\"],\"require_touch\":true,\"ssh_forwarding\":true}]}\n")
	if out := mustRun(t, c, "policy show"); !strings.Contains(out, `"ssh_forwarding": true`) {
		t.Fatalf("policy not set:\n%s", out)
	}
}

// A rule grants SSH logins only on tcp/22: `policy set` refuses ssh_as or
// ssh_forwarding on a rule whose ports leave it out. A policy stored before
// that still loads and is used (its logins from such rules count for
// nothing), and the master says what is wrong with it.
func TestPolicySetSSHAsNeedsPort22(t *testing.T) {
	c, _ := relayWorld(t)
	mustRefuse(t, c, "need tcp/22", "policy set",
		`{"rules":[{"from":"*","to":"self","ports":["tcp/22"]},{"from":"user:admin","to":"*","ports":["tcp/8443"],"ssh_as":["root"]}]}`)
	mustRefuse(t, c, "need tcp/22", "policy set",
		`{"rules":[{"from":"user:admin","to":"*","ports":["udp/22"],"ssh_as":["root"],"ssh_forwarding":true}]}`)
	if err := c.StoredPolicyProblem(); err != nil {
		t.Fatalf("default policy: %v", err)
	}

	var adminID string
	if err := c.Store.Update(hostActor, "test", func(tx *store.Tx) error {
		admin, err := userByName(tx, "admin")
		if err != nil {
			return err
		}
		adminID = admin.ID
		return store.Put(tx, db.Policies, db.PolicyRow{ID: db.PolicyID, Policy: policy.Policy{Rules: []policy.Rule{
			{From: "*", To: "self", Ports: policy.AllPorts},
			{From: "user:" + adminID, To: "*", Ports: []model.PortRange{{Proto: "tcp", From: 8443, To: 8443}}, SSHAs: []string{"root"}},
		}}})
	}); err != nil {
		t.Fatalf("a stored policy with ssh_as on a rule without tcp/22 no longer loads: %v", err)
	}
	if err := c.StoredPolicyProblem(); err == nil || !strings.Contains(err.Error(), "rule 2") {
		t.Fatalf("stored policy problem: %v", err)
	}
	if out := mustRun(t, c, "policy show"); !strings.Contains(out, `"tcp/8443"`) {
		t.Fatalf("stored policy not shown:\n%s", out)
	}
}
