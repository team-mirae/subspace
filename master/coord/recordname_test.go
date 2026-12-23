// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostctl"
	"github.com/team-mirae/subspace/master/store"
)

// shortName resolves a short name as a node that holds m does: in each
// search domain in order, the first that has the name answers.
func shortName(m *api.NetMap, name string) string {
	for _, z := range m.SearchDomains {
		if a := answers(m, name+"."+z); a != nil {
			return a[0]
		}
	}
	return ""
}

func (w *world) putRecord(name string, nodes []string, addrs ...string) {
	w.t.Helper()
	now := time.Now()
	r := model.DNSRecord{Name: name, Nodes: nodes, CreatedBy: "host:test", CreatedAt: now, UpdatedBy: "host:test", UpdatedAt: now}
	for _, a := range addrs {
		r.Addrs = append(r.Addrs, netip.MustParseAddr(a))
	}
	if err := w.c.Store.Update(host, "dns.set", func(tx *store.Tx) error { return store.Put(tx, db.DNSRecords, r) }); err != nil {
		w.t.Fatalf("%s: %v", name, err)
	}
}

// Round 12: short names are tried in the tranche zones before the mesh
// domain, and a node could take the name of a record the operator keeps
// right under the mesh domain, by enrolling with it or by renaming itself
// (no touch): "git" then led to that node on every node that reaches it.
// The short names of the operator's records are theirs.
func TestNodeCantTakeARecordsShortName(t *testing.T) {
	w := setup(t)
	md := "subspace.example.com"
	mac, box, vps := w.enroll("mac", "core"), w.enroll("box1", "edge"), w.enroll("vps", "cloud")
	w.putRecord("git."+md, nil, "192.168.1.9")
	w.putRecord("wiki1.team-1."+md, nil, "192.168.1.10")
	w.putRecord("nas.cloud."+md, nil, "192.168.1.11")
	w.putRecord("ads1.example.net", nil, "0.0.0.0")

	for _, name := range []string{
		"git",    // git.edge.<mesh> before git.<mesh>
		"team-1", // wiki1.team-1.edge.<mesh>, a service of the node, before wiki1.team-1.<mesh>
		"nas",    // nas.edge.<mesh> before nas.cloud.<mesh>, for the edge's own nodes
	} {
		if _, err := w.renameAsAdmin(box.result.NodeID, name); !errors.Is(err, coord.ErrNameTaken) || !strings.Contains(err.Error(), "dns record") {
			t.Errorf("an admin renames a node to a record's short name %q: %v", name, err)
		}
		if err := w.approveNew(name, "edge", func(code string) error {
			sess, u := w.session()
			_, err := w.approve(sess, u, code)
			return err
		}); err == nil || !strings.Contains(err.Error(), "is taken") || strings.Contains(err.Error(), "dns") {
			t.Errorf("enrolling a node as %q: %v, want the answer any taken name gets", name, err)
		}
	}
	// From the node itself: the answer says no more than that it is taken.
	if _, code := w.rename(box, api.RenameRequest{Name: "git"}); code != http.StatusForbidden {
		t.Errorf("a node renames itself to a record's short name: %d, want 403", code)
	}
	if m, _ := w.sync(mac, 0); shortName(m, "git") != "192.168.1.9" {
		t.Errorf("git leads to %s, not to the operator's record", shortName(m, "git"))
	}
	// Names that hide nothing are as free as before: part of a record's
	// name, a name under an override of an outside one, and the name of a
	// record that sits in the node's own zone below that name.
	w.putRecord("printer.lab.cloud."+md, nil, "192.168.1.12")
	for id, names := range map[string][]string{box.result.NodeID: {"wiki1", "ads1"}, vps.result.NodeID: {"lab"}} {
		for _, name := range names {
			if _, err := w.renameAsAdmin(id, name); err != nil {
				t.Errorf("rename to %q, which hides no record: %v", name, err)
			}
		}
	}
	// A record that leads to the node alone may share its name.
	w.putRecord("web1."+md, []string{mac.result.NodeID})
	w.putRecord("build1."+md, []string{mac.result.NodeID})
	if _, err := w.renameAsAdmin(mac.result.NodeID, "build1"); err != nil {
		t.Errorf("the node takes the short name of the record that is about it: %v", err)
	}
	if _, err := w.renameAsAdmin(box.result.NodeID, "web1"); err == nil {
		t.Error("another node takes the short name of a record about mac")
	}
}

// A node that had its name before the record keeps it, and everything else
// about it can change, a demotion included; the operator is told that the
// record is hidden, when it is made and in master status.
func TestRecordBehindANodesNameIsReported(t *testing.T) {
	w := setup(t)
	w.enroll("mac", "core")
	git := w.enroll("git", "cloud")
	run := func(cmd string, args ...string) string {
		t.Helper()
		out := hostctl.Execute(w.c, hostctl.Request{Cmd: cmd, Args: args, Caller: "test"})
		if out.Error != "" {
			t.Fatalf("%s %v: %s", cmd, args, out.Error)
		}
		return out.Output
	}
	const said = "node git (alice's, in cloud) answers for this record's short name"
	if out := run("dns set", "git", "192.168.1.9"); !strings.Contains(out, said) {
		t.Errorf("dns set says nothing of the node that hides the record:\n%s", out)
	}
	if out := run("status"); !strings.Contains(out, "dns record git.subspace.example.com: "+said) {
		t.Errorf("status says nothing of it:\n%s", out)
	}
	for _, args := range [][]string{{"dns add", "git", "192.168.1.8"}, {"dns remove", "git", "192.168.1.8"}} {
		if out := run(args[0], args[1:]...); !strings.Contains(out, said) {
			t.Errorf("%s says nothing of it:\n%s", args[0], out)
		}
	}
	if out := run("dns set", "docs", "192.168.1.9"); strings.Contains(out, "note:") {
		t.Errorf("a record no node hides is reported:\n%s", out)
	}
	run("node demote", "git", "edge")
	if got := w.nodeRow(git.result.NodeID); got.Name != "git" || got.TrancheID != w.edge.ID {
		t.Fatalf("after the demotion: %s in %s", got.Name, got.TrancheID)
	}
	// Pointed at that node alone, the record is not hidden.
	if out := run("dns set", "git", "git"); strings.Contains(out, "note:") {
		t.Errorf("a record that leads to the node of its name is reported:\n%s", out)
	}
	if out := run("status"); strings.Contains(out, "dns record") {
		t.Errorf("status reports it:\n%s", out)
	}
}

// A record under a node's name in the node's own zone is found as such. From
// another zone the node would answer for the record's short name: a demotion
// there is refused, unless the operator says that it is to go ahead.
func TestDemotionThatHidesARecord(t *testing.T) {
	w := setup(t)
	const md = "subspace.example.com"
	nas, git := w.enroll("nas", "cloud"), w.enroll("git", "cloud")
	w.putRecord("photos.nas.cloud."+md, nil, "192.168.1.9")
	w.putRecord("git."+md, nil, "192.168.1.10") // hidden by git already, wherever it is
	run := func(args ...string) hostctl.Response {
		return hostctl.Execute(w.c, hostctl.Request{Cmd: "node demote", Args: args, Caller: "test"})
	}
	before := w.nodeRow(nas.result.NodeID)
	out := run("nas", "edge")
	for _, want := range []string{"photos.nas.cloud." + md, "-force", "node rename"} {
		if !strings.Contains(out.Error, want) {
			t.Errorf("a demotion that hides a record: %q, want it to name %s", out.Error, want)
		}
	}
	if strings.Contains(out.Error, "git."+md) {
		t.Errorf("a record that another node hides is held against this one: %q", out.Error)
	}
	if got := w.nodeRow(nas.result.NodeID); got.TrancheID != before.TrancheID || got.MeshIP4 != before.MeshIP4 || got.CertSerial != before.CertSerial {
		t.Fatalf("the refused demotion changed the node: %+v", got)
	}
	// What it hid before is no reason.
	if out := run("git", "edge"); out.Error != "" || strings.Contains(out.Output, "note:") {
		t.Fatalf("a node that hides the record from where it is: %q %q", out.Error, out.Output)
	}
	if got := w.nodeRow(git.result.NodeID); got.TrancheID != w.edge.ID {
		t.Fatal("git was not moved")
	}
	out = run("nas", "edge", "-force")
	if out.Error != "" || !strings.Contains(out.Output, "photos.nas.cloud."+md) {
		t.Fatalf("with -force: %q %q", out.Error, out.Output)
	}
	if got := w.nodeRow(nas.result.NodeID); got.TrancheID != w.edge.ID {
		t.Fatal("nas was not moved")
	}
	if out := hostctl.Execute(w.c, hostctl.Request{Cmd: "status", Caller: "test"}); !strings.Contains(out.Output, "dns record photos.nas.cloud."+md+": node nas") {
		t.Errorf("status says nothing of it:\n%s", out.Output)
	}
}
