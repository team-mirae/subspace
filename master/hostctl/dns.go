// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Mesh DNS records and settings (master dns ...). Every change is a
// store commit, so it is in the audit log with who made it.
func init() {
	targetsUsage := "<name> <node|address>[,<node|address>...] [-comment TEXT] [-tranches t1,t2|all]"
	for name, c := range map[string]command{
		"dns list": {usage: "[-json]   operator-defined DNS records (mesh names and overridden outside names)", flags: jsonFlag, run: cmdDNSList},
		"dns get":  {usage: "<name> [-json]", flags: jsonFlag, run: cmdDNSGet},
		"dns set": {usage: targetsUsage + "   create, or replace the targets of, a record", flags: func(fs *flag.FlagSet) {
			fs.String("comment", "", "why the record exists")
			fs.String("tranches", "", "only nodes in these tranches get it (all: every node)")
		}, run: cmdDNSSet},
		"dns add":     {usage: "<name> <node|address>...   add targets to an existing record", run: func(e *env, _ *flag.FlagSet, a []string) error { return dnsEditTargets(e, a, true) }},
		"dns remove":  {usage: "<name> <node|address>...   remove targets (the last one deletes nothing: use dns delete)", run: func(e *env, _ *flag.FlagSet, a []string) error { return dnsEditTargets(e, a, false) }},
		"dns comment": {usage: "<name> <text...>   set the comment (\"\" clears it)", run: cmdDNSComment},
		"dns delete":  {usage: "<name>", run: cmdDNSDelete},
		"dns preview": {usage: "<node>   the operator-defined records that node receives, as it sees them", run: cmdDNSPreview},
		"dns upstream": {usage: "[set <ip[:port]>[,...] [-comment TEXT] | default | off]   resolvers every node uses before its own", flags: func(fs *flag.FlagSet) {
			fs.String("comment", "", "why")
		}, run: cmdDNSUpstream},
	} {
		commands[name] = c
	}
}

func jsonFlag(fs *flag.FlagSet) { fs.Bool("json", false, "JSON output") }

func flagSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

// dnsName turns user input into a record name: lowercase, no trailing dot.
// A name is taken as relative to the mesh domain (which is appended) when
// it is a single label or ends in a tranche name ("nas", "nas.core");
// anything else, and any name written with a trailing dot, is taken as
// given, so outside names ("ad.daum.net") can be overridden too.
func (e *env) dnsName(in string) string {
	in = strings.ToLower(strings.TrimSpace(in))
	n := strings.TrimSuffix(in, ".")
	md := e.c.Deploy.MeshDomain
	if strings.HasSuffix(in, ".") || validate.Within(n, md) {
		return n
	}
	relative := !strings.Contains(n, ".")
	if !relative {
		last := n[strings.LastIndexByte(n, '.')+1:]
		_ = e.c.Store.View(func(v *store.View) error {
			_, err := trancheByName(v, last)
			relative = err == nil
			return nil
		})
	}
	if relative {
		n += "." + md
	}
	return n
}

// dnsTargets parses targets: an IP literal is an address, anything else a
// node name.
func dnsTargets(r store.Reader, args []string) (nodes []string, addrs []netip.Addr, err error) {
	for _, arg := range args {
		for _, t := range strings.Split(arg, ",") {
			if t = strings.TrimSpace(t); t == "" {
				continue
			}
			if a, perr := netip.ParseAddr(t); perr == nil {
				addrs = append(addrs, a.Unmap())
				continue
			}
			n, err := nodeByName(r, t)
			if err != nil {
				return nil, nil, fmt.Errorf("%q is neither an IP address nor a node", t)
			}
			nodes = append(nodes, n.ID)
		}
	}
	return nodes, addrs, nil
}

func dnsTranches(r store.Reader, v string) ([]string, error) {
	if v == "all" || v == "" {
		return nil, nil
	}
	var ids []string
	for _, name := range strings.Split(v, ",") {
		t, err := trancheByName(r, strings.TrimSpace(name))
		if err != nil {
			return nil, err
		}
		if !slices.Contains(ids, t.ID) {
			ids = append(ids, t.ID)
		}
	}
	return ids, nil
}

func cmdDNSSet(e *env, fs *flag.FlagSet, a []string) error {
	if len(a) < 2 {
		return errors.New("usage: dns set <name> <node|address>[,...] [-comment TEXT] [-tranches t1,t2|all]")
	}
	name := e.dnsName(a[0])
	return e.update("dns.set", func(tx *store.Tx) error {
		nodes, addrs, err := dnsTargets(tx, a[1:])
		if err != nil {
			return err
		}
		r, exists := store.Get(tx, db.DNSRecords, name)
		if !exists {
			r = model.DNSRecord{Name: name, CreatedBy: e.actor().Host, CreatedAt: tx.Now()}
		}
		r.Nodes, r.Addrs = nodes, addrs
		if flagSet(fs, "comment") {
			r.Comment = strings.TrimSpace(fs.Lookup("comment").Value.String())
		}
		if flagSet(fs, "tranches") {
			if r.Tranches, err = dnsTranches(tx, fs.Lookup("tranches").Value.String()); err != nil {
				return err
			}
		}
		r.UpdatedBy, r.UpdatedAt = e.actor().Host, tx.Now()
		verb := "updated"
		if !exists {
			verb = "created"
		}
		e.printf("%s %s -> %s\n", verb, name, dnsTargetText(tx, r))
		e.dnsHiddenNote(tx, &r)
		return store.Put(tx, db.DNSRecords, r)
	})
}

func dnsEditTargets(e *env, a []string, add bool) error {
	if len(a) < 2 {
		return errors.New("usage: dns add|remove <name> <node|address>...")
	}
	name := e.dnsName(a[0])
	action := map[bool]string{true: "dns.add", false: "dns.remove"}[add]
	return e.update(action, func(tx *store.Tx) error {
		r, ok := store.Get(tx, db.DNSRecords, name)
		if !ok {
			return fmt.Errorf("no dns record %s (create it with dns set)", name)
		}
		nodes, addrs, err := dnsTargets(tx, a[1:])
		if err != nil {
			return err
		}
		if add {
			for _, n := range nodes {
				if !slices.Contains(r.Nodes, n) {
					r.Nodes = append(r.Nodes, n)
				}
			}
			for _, x := range addrs {
				if !slices.Contains(r.Addrs, x) {
					r.Addrs = append(r.Addrs, x)
				}
			}
		} else {
			for _, n := range nodes {
				if !slices.Contains(r.Nodes, n) {
					return fmt.Errorf("%s does not point at that node", name)
				}
			}
			for _, x := range addrs {
				if !slices.Contains(r.Addrs, x) {
					return fmt.Errorf("%s does not point at %v", name, x)
				}
			}
			r.Nodes = slices.DeleteFunc(r.Nodes, func(id string) bool { return slices.Contains(nodes, id) })
			r.Addrs = slices.DeleteFunc(r.Addrs, func(x netip.Addr) bool { return slices.Contains(addrs, x) })
			if len(r.Nodes)+len(r.Addrs) == 0 {
				return fmt.Errorf("that would leave %s with no target; use dns delete %s", name, name)
			}
		}
		r.UpdatedBy, r.UpdatedAt = e.actor().Host, tx.Now()
		e.printf("%s -> %s\n", name, dnsTargetText(tx, r))
		e.dnsHiddenNote(tx, &r)
		return store.Put(tx, db.DNSRecords, r)
	})
}

// dnsHiddenNote says which nodes answer for a record's short name before it
// does. Only a node that had its name first can, or one demoted with -force:
// a new name that would hide a record is refused (db.HiddenRecords).
func (e *env) dnsHiddenNote(r store.Reader, rec *model.DNSRecord) {
	for _, n := range db.NodesHidingRecord(r, rec) {
		e.printf("  note: %s\n", hiddenText(r, rec, n))
	}
}

func hiddenText(r store.Reader, rec *model.DNSRecord, n model.Node) string {
	return fmt.Sprintf("node %s (%s) answers for this record's short name on the nodes that reach it: rename the node, or use the full name %s", n.Name, coord.NodeWhose(r, n), rec.Name)
}

func cmdDNSComment(e *env, _ *flag.FlagSet, a []string) error {
	if len(a) < 1 {
		return errors.New("usage: dns comment <name> <text...>")
	}
	name := e.dnsName(a[0])
	return e.update("dns.comment", func(tx *store.Tx) error {
		r, ok := store.Get(tx, db.DNSRecords, name)
		if !ok {
			return fmt.Errorf("no dns record %s", name)
		}
		r.Comment = strings.TrimSpace(strings.Join(a[1:], " "))
		r.UpdatedBy, r.UpdatedAt = e.actor().Host, tx.Now()
		if r.Comment == "" {
			e.printf("%s: comment cleared\n", name)
		} else {
			e.printf("%s: %s\n", name, r.Comment)
		}
		return store.Put(tx, db.DNSRecords, r)
	})
}

func cmdDNSDelete(e *env, _ *flag.FlagSet, a []string) error {
	if err := need(a, 1, "dns delete <name>"); err != nil {
		return err
	}
	name := e.dnsName(a[0])
	return e.update("dns.delete", func(tx *store.Tx) error {
		if _, ok := store.Get(tx, db.DNSRecords, name); !ok {
			return fmt.Errorf("no dns record %s", name)
		}
		e.printf("deleted %s\n", name)
		return store.Delete(tx, db.DNSRecords, name)
	})
}

// dnsTargetText shows targets as "mac (10.96.0.5), 192.168.1.10".
func dnsTargetText(r store.Reader, rec model.DNSRecord) string {
	var parts []string
	for _, id := range rec.Nodes {
		if n, ok := store.Get(r, db.Nodes, id); ok {
			parts = append(parts, fmt.Sprintf("%s (%v)", n.Name, n.MeshIP4))
		} else {
			parts = append(parts, id)
		}
	}
	for _, x := range rec.Addrs {
		parts = append(parts, x.String())
	}
	return strings.Join(parts, ", ")
}

func dnsTrancheText(r store.Reader, rec model.DNSRecord) string {
	if len(rec.Tranches) == 0 {
		return "all"
	}
	var names []string
	for _, id := range rec.Tranches {
		if t, ok := store.Get(r, db.Tranches, id); ok {
			names = append(names, t.Name)
		}
	}
	return strings.Join(names, ",")
}

// dnsView is a record as the commands show it (names instead of ids).
type dnsView struct {
	Name      string    `json:"name"`
	Nodes     []string  `json:"nodes,omitempty"`
	Addrs     []string  `json:"addrs,omitempty"`
	Tranches  []string  `json:"tranches,omitempty"` // empty: all
	Comment   string    `json:"comment,omitempty"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

func toDNSView(r store.Reader, rec model.DNSRecord) dnsView {
	v := dnsView{Name: rec.Name, Comment: rec.Comment, CreatedBy: rec.CreatedBy, CreatedAt: rec.CreatedAt, UpdatedBy: rec.UpdatedBy, UpdatedAt: rec.UpdatedAt}
	for _, id := range rec.Nodes {
		if n, ok := store.Get(r, db.Nodes, id); ok {
			v.Nodes = append(v.Nodes, n.Name)
		}
	}
	for _, x := range rec.Addrs {
		v.Addrs = append(v.Addrs, x.String())
	}
	if len(rec.Tranches) > 0 {
		v.Tranches = strings.Split(dnsTrancheText(r, rec), ",")
	}
	return v
}

func (e *env) printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	e.printf("%s\n", b)
	return nil
}

func cmdDNSList(e *env, fs *flag.FlagSet, a []string) error {
	if err := need(a, 0, "dns list [-json]"); err != nil {
		return err
	}
	asJSON := fs.Lookup("json").Value.String() == "true"
	var rows [][]string
	views := []dnsView{}
	now := e.c.Now()
	e.c.Store.View(func(v *store.View) error {
		for _, r := range store.List(v, db.DNSRecords) {
			views = append(views, toDNSView(v, r))
			rows = append(rows, []string{r.Name, dnsTargetText(v, r), dnsTrancheText(v, r), ago(r.UpdatedAt, now), r.Comment})
		}
		return nil
	})
	if asJSON {
		return e.printJSON(views)
	}
	if len(rows) == 0 {
		e.printf("no dns records (add one with: master dns set <name> <node|address> -comment \"why\")\n")
		return nil
	}
	e.table("NAME\tTARGETS\tTRANCHES\tUPDATED\tCOMMENT", rows)
	return nil
}

func cmdDNSGet(e *env, fs *flag.FlagSet, a []string) error {
	if err := need(a, 1, "dns get <name> [-json]"); err != nil {
		return err
	}
	name := e.dnsName(a[0])
	return e.c.Store.View(func(v *store.View) error {
		r, ok := store.Get(v, db.DNSRecords, name)
		if !ok {
			return fmt.Errorf("no dns record %s", name)
		}
		if fs.Lookup("json").Value.String() == "true" {
			return e.printJSON(toDNSView(v, r))
		}
		comment := r.Comment
		if comment == "" {
			comment = "-"
		}
		e.printf("name:     %s\ntargets:  %s\ntranches: %s\ncomment:  %s\ncreated:  %s by %s\nupdated:  %s by %s\n",
			r.Name, dnsTargetText(v, r), dnsTrancheText(v, r), comment,
			r.CreatedAt.Format(time.RFC3339), r.CreatedBy, r.UpdatedAt.Format(time.RFC3339), r.UpdatedBy)
		return nil
	})
}

func cmdDNSPreview(e *env, _ *flag.FlagSet, a []string) error {
	if err := need(a, 1, "dns preview <node>"); err != nil {
		return err
	}
	return e.c.Store.View(func(v *store.View) error {
		n, err := nodeByName(v, a[0])
		if err != nil {
			return err
		}
		m, err := e.c.BuildNetMap(v, n.ID, 0)
		if err != nil {
			return err
		}
		custom := map[string]bool{}
		for _, r := range store.List(v, db.DNSRecords) {
			custom[r.Name] = true
		}
		answers := map[string][]string{}
		var names []string
		for _, r := range m.DNS {
			if !custom[r.Name] {
				continue
			}
			if _, seen := answers[r.Name]; !seen {
				names = append(names, r.Name)
			}
			answers[r.Name] = append(answers[r.Name], r.Addr.String())
		}
		var rows [][]string
		for _, name := range names {
			rows = append(rows, []string{name, strings.Join(answers[name], ", ")})
		}
		if len(rows) == 0 {
			e.printf("%s receives no operator-defined records\n", n.Name)
		} else {
			e.table("NAME\tANSWERS", rows)
		}
		if len(m.DNSUpstreams) > 0 {
			var ups []string
			for _, u := range m.DNSUpstreams {
				ups = append(ups, u.String())
			}
			e.printf("other names: %s, then the node's own resolvers\n", strings.Join(ups, ", "))
		} else {
			e.printf("other names: the node's own resolvers (dns upstream is off)\n")
		}
		return nil
	})
}

func cmdDNSUpstream(e *env, fs *flag.FlagSet, a []string) error {
	if len(a) == 0 {
		return e.c.Store.View(func(v *store.View) error {
			row, configured := store.Get(v, db.DNSSettings, db.DNSSettingsID)
			ups := db.DNSUpstreams(v)
			switch {
			case len(ups) == 0:
				e.printf("off: nodes use their own resolvers only\n")
			default:
				var s []string
				for _, u := range ups {
					s = append(s, u.String())
				}
				src := "default"
				if configured {
					src = "set"
				}
				e.printf("%s (%s), then each node's own resolvers\n", strings.Join(s, ", "), src)
			}
			if configured {
				if row.Comment != "" {
					e.printf("comment: %s\n", row.Comment)
				}
				e.printf("updated: %s by %s\n", row.UpdatedAt.Format(time.RFC3339), row.UpdatedBy)
			}
			return nil
		})
	}
	comment := strings.TrimSpace(fs.Lookup("comment").Value.String())
	switch a[0] {
	case "default":
		return e.update("dns.upstream", func(tx *store.Tx) error {
			if _, ok := store.Get(tx, db.DNSSettings, db.DNSSettingsID); !ok {
				e.printf("already the default\n")
				return nil
			}
			e.printf("dns upstreams back to the default (Google, then Cloudflare)\n")
			return store.Delete(tx, db.DNSSettings, db.DNSSettingsID)
		})
	case "off":
		return e.update("dns.upstream", func(tx *store.Tx) error {
			e.printf("dns upstreams off: nodes use their own resolvers only\n")
			return store.Put(tx, db.DNSSettings, db.DNSSettingsRow{ID: db.DNSSettingsID, Off: true, Comment: comment, UpdatedBy: e.actor().Host, UpdatedAt: tx.Now()})
		})
	case "set":
		if len(a) < 2 {
			return errors.New("usage: dns upstream set <ip[:port]>[,...] [-comment TEXT]")
		}
		var ups []netip.AddrPort
		for _, arg := range a[1:] {
			for _, s := range strings.Split(arg, ",") {
				if s = strings.TrimSpace(s); s == "" {
					continue
				}
				u, err := netip.ParseAddrPort(s)
				if err != nil {
					a, aerr := netip.ParseAddr(s)
					if aerr != nil {
						return fmt.Errorf("%q is not an IP address (optionally with :port)", s)
					}
					u = netip.AddrPortFrom(a, 53)
				}
				ups = append(ups, netip.AddrPortFrom(u.Addr().Unmap(), u.Port()))
			}
		}
		return e.update("dns.upstream", func(tx *store.Tx) error {
			var s []string
			for _, u := range ups {
				s = append(s, u.String())
			}
			e.printf("dns upstreams: %s, then each node's own resolvers\n", strings.Join(s, ", "))
			return store.Put(tx, db.DNSSettings, db.DNSSettingsRow{ID: db.DNSSettingsID, Upstreams: ups, Comment: comment, UpdatedBy: e.actor().Host, UpdatedAt: tx.Now()})
		})
	}
	return errors.New("usage: dns upstream [set <ip[:port]>[,...] | default | off]")
}
