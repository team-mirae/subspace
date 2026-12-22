// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// NamedRule is a policy rule as admins write it: entities by name, ports as
// "tcp/22", "udp/53-54", "tcp/*" or "*".
type NamedRule struct {
	From         string   `json:"from"`
	To           string   `json:"to"`
	Ports        []string `json:"ports"`
	SSHAs        []string `json:"ssh_as,omitempty"`
	RequireTouch bool     `json:"require_touch,omitempty"`
	// SSHForwarding grants agent, X11 and port forwarding on certificates
	// for this rule's ssh_as principals (default: a terminal only).
	SSHForwarding bool `json:"ssh_forwarding,omitempty"`
}

// NamedPolicy is the editable form of the policy.
type NamedPolicy struct {
	Rules []NamedRule `json:"rules"`
}

// ParsePorts parses "tcp/22", "udp/53-54", "tcp/*" or "*".
func ParsePorts(specs []string) ([]model.PortRange, error) {
	var out []model.PortRange
	for _, s := range specs {
		for _, part := range strings.Split(s, ",") {
			part = strings.TrimSpace(part)
			if part == "*" {
				out = append(out, policy.AllPorts...)
				continue
			}
			proto, rng, ok := strings.Cut(part, "/")
			if !ok || (proto != "tcp" && proto != "udp") {
				return nil, fmt.Errorf("port %q: want tcp/N, udp/N-M, tcp/* or *", part)
			}
			if rng == "*" {
				out = append(out, model.PortRange{Proto: proto, From: 1, To: 65535})
				continue
			}
			lo, hi, _ := strings.Cut(rng, "-")
			if hi == "" {
				hi = lo
			}
			a, err1 := strconv.ParseUint(lo, 10, 16)
			b, err2 := strconv.ParseUint(hi, 10, 16)
			r := model.PortRange{Proto: proto, From: uint16(a), To: uint16(b)}
			if err1 != nil || err2 != nil || r.Validate() != nil {
				return nil, fmt.Errorf("port %q is invalid", part)
			}
			out = append(out, r)
		}
	}
	return out, nil
}

// FormatPorts renders port ranges compactly.
func FormatPorts(rs []model.PortRange) string {
	var out []string
	for _, r := range rs {
		switch {
		case r.From == 1 && r.To == 65535:
			out = append(out, r.Proto+"/*")
		case r.From == r.To:
			out = append(out, fmt.Sprintf("%s/%d", r.Proto, r.From))
		default:
			out = append(out, fmt.Sprintf("%s/%d-%d", r.Proto, r.From, r.To))
		}
	}
	return strings.Join(out, ",")
}

// resolveRef turns "user:alice" into "user:<id>" (and back with reverse).
func resolveRef(r store.Reader, ref string, reverse bool) (string, error) {
	if ref == "*" || ref == "self" {
		return ref, nil
	}
	kind, val, ok := strings.Cut(ref, ":")
	if !ok {
		return "", fmt.Errorf("%q: want *, self, or kind:name", ref)
	}
	var id string
	var found bool
	switch kind {
	case "user":
		for _, u := range store.List(r, db.Users) {
			if (!reverse && u.Username == val) || (reverse && u.ID == val) {
				id, found = map[bool]string{false: u.ID, true: u.Username}[reverse], true
			}
		}
	case "group":
		for _, g := range store.List(r, db.Groups) {
			if (!reverse && g.Name == val) || (reverse && g.ID == val) {
				id, found = map[bool]string{false: g.ID, true: g.Name}[reverse], true
			}
		}
	case "node":
		for _, n := range store.List(r, db.Nodes) {
			if (!reverse && n.Name == val) || (reverse && n.ID == val) {
				id, found = map[bool]string{false: n.ID, true: n.Name}[reverse], true
			}
		}
	case "tranche":
		for _, t := range store.List(r, db.Tranches) {
			if (!reverse && t.Name == val) || (reverse && t.ID == val) {
				id, found = map[bool]string{false: t.ID, true: t.Name}[reverse], true
			}
		}
	default:
		return "", fmt.Errorf("%q: unknown kind %q", ref, kind)
	}
	if !found {
		return "", fmt.Errorf("no %s %q", kind, val)
	}
	return kind + ":" + id, nil
}

// PolicyFromNamed converts the editable form into the stored form.
func PolicyFromNamed(r store.Reader, np NamedPolicy) (policy.Policy, error) {
	var p policy.Policy
	for i, nr := range np.Rules {
		from, err := resolveRef(r, nr.From, false)
		if err != nil {
			return p, fmt.Errorf("rule %d from: %w", i+1, err)
		}
		to, err := resolveRef(r, nr.To, false)
		if err != nil {
			return p, fmt.Errorf("rule %d to: %w", i+1, err)
		}
		ports, err := ParsePorts(nr.Ports)
		if err != nil {
			return p, fmt.Errorf("rule %d: %w", i+1, err)
		}
		p.Rules = append(p.Rules, policy.Rule{From: from, To: to, Ports: ports, SSHAs: nr.SSHAs, RequireTouch: nr.RequireTouch, SSHForwarding: nr.SSHForwarding})
	}
	if err := p.Validate(); err != nil {
		return p, err
	}
	return p, p.CheckNew()
}

// policyNodes lists the nodes p names, each once, in the order of its rules.
func policyNodes(r store.Reader, p policy.Policy) []model.Node {
	var out []model.Node
	for _, ref := range p.Refs() {
		id, ok := strings.CutPrefix(ref, "node:")
		if !ok || slices.ContainsFunc(out, func(n model.Node) bool { return n.ID == id }) {
			continue
		}
		if n, ok := store.Get(r, db.Nodes, id); ok {
			out = append(out, n)
		}
	}
	return out
}

// CheckNamesNotMoved refuses a policy p, read from names, in which a rule's
// node:NAME stands for another node than it did in the stored policy old.
// Nodes are renamed by their owners and by whoever has root on them, and a
// freed name can be taken by a node of someone else: the same file set
// again would then move a rule from the node it was written for to that one
// (round 10).
//
// What a name stood for is what the row recorded when it was set. A row
// from before names were recorded has the names its nodes are known to have
// given up. (A node the policy names can't be deleted, so the one that had
// the name is there to be named.)
//
// A rule that old has as it is moves nothing, as long as the node that had
// the name before keeps all of its own: so what policy show prints can be
// set. If that node loses one, the two nodes may only have had the same
// rule, and the file be from before the name changed hands.
func CheckNamesNotMoved(r store.Reader, old db.PolicyRow, p policy.Policy) error {
	before := policyNodes(r, old.Policy)
	for i, rule := range p.Rules {
		id, _ := strings.CutPrefix(rule.To, "node:") // no From is a node
		n, ok := store.Get(r, db.Nodes, id)
		if !ok {
			continue
		}
		for _, b := range before {
			if b.ID == n.ID || !hadName(old, b, n.Name) || hasRule(old.Policy, rule) && keepsRules(old.Policy, p, "node:"+b.ID) {
				continue
			}
			return fmt.Errorf("rule %d: node:%s is another node than before. The one that had the name is now called %s (%s); the one that has it now is %s. "+
				"If the rule is for the first of them, write node:%s", i+1, n.Name, b.Name, NodeWhose(r, b), NodeWhose(r, n), b.Name)
		}
	}
	return nil
}

// hadName reports whether name stood for b when old was set, as far as is
// known (see CheckNamesNotMoved).
func hadName(old db.PolicyRow, b model.Node, name string) bool {
	if was, ok := old.NodeNames[b.ID]; ok {
		return was == name
	}
	return slices.ContainsFunc(b.HeldNames, func(h model.HeldName) bool { return h.Name == name })
}

// hasRule reports whether p has rule in the same form: as it is stored, so
// that no field is left out.
func hasRule(p policy.Policy, rule policy.Rule) bool {
	form := func(x policy.Rule) string { b, _ := json.Marshal(x); return string(b) }
	want := form(rule)
	return slices.ContainsFunc(p.Rules, func(x policy.Rule) bool { return form(x) == want })
}

// keepsRules reports whether p has every rule to target that old has.
func keepsRules(old, p policy.Policy, target string) bool {
	return !slices.ContainsFunc(old.Rules, func(x policy.Rule) bool { return x.To == target && !hasRule(p, x) })
}

// NodeWhose says whose node n is and in which tranche: "alice's, in cloud".
func NodeWhose(r store.Reader, n model.Node) string {
	u, _ := store.Get(r, db.Users, n.OwnerUserID)
	t, _ := store.Get(r, db.Tranches, n.TrancheID)
	return u.Username + "'s, in " + t.Name
}

// NodesNewInPolicy lists the nodes p names that the policy before it didn't.
func NodesNewInPolicy(r store.Reader, before, p policy.Policy) []model.Node {
	had := policyNodes(r, before)
	return slices.DeleteFunc(policyNodes(r, p), func(n model.Node) bool {
		return slices.ContainsFunc(had, func(o model.Node) bool { return o.ID == n.ID })
	})
}

// StoredPolicyProblem says what in the stored policy a new one may not
// have, nil when nothing: the master still uses it, and warns at start.
func (c *Coordinator) StoredPolicyProblem() error {
	var p policy.Policy
	c.Store.View(func(v *store.View) error {
		row, _ := store.Get(v, db.Policies, db.PolicyID)
		p = row.Policy
		return nil
	})
	return p.CheckNew()
}

// PolicyToNamed renders the stored policy with names.
func PolicyToNamed(r store.Reader, p policy.Policy) NamedPolicy {
	np := NamedPolicy{Rules: []NamedRule{}}
	for _, rule := range p.Rules {
		from, err := resolveRef(r, rule.From, true)
		if err != nil {
			from = rule.From + " (missing)"
		}
		to, err := resolveRef(r, rule.To, true)
		if err != nil {
			to = rule.To + " (missing)"
		}
		np.Rules = append(np.Rules, NamedRule{From: from, To: to, Ports: strings.Split(FormatPorts(rule.Ports), ","),
			SSHAs: rule.SSHAs, RequireTouch: rule.RequireTouch, SSHForwarding: rule.SSHForwarding})
	}
	return np
}

// RestrictScopeFromNames turns restriction targets as admins write them
// (self, user:alice, group:ops, node:web, tranche:edge) into a node's
// restrict_scope, which names them by id.
func RestrictScopeFromNames(r store.Reader, targets []string) (string, error) {
	var ids []string
	for _, t := range targets {
		if t = strings.TrimSpace(t); t == "*" {
			return "", errors.New(`"*" restricts nothing; use "none" to remove the restriction`)
		}
		ref, err := resolveRef(r, t, false)
		if err != nil {
			return "", err
		}
		if !slices.Contains(ids, ref) {
			ids = append(ids, ref)
		}
	}
	return strings.Join(ids, ","), nil
}

// RestrictScopeNames renders a node's restrict_scope with names.
func RestrictScopeNames(r store.Reader, scope string) []string {
	var out []string
	for _, ref := range model.RestrictScopeTargets(scope) {
		name, err := resolveRef(r, ref, true)
		if err != nil {
			name = ref + " (missing)"
		}
		out = append(out, name)
	}
	return out
}

// ParseNamedPolicy decodes JSON strictly: one JSON value and nothing after
// it, every key spelled exactly as a field (encoding/json alone matches
// keys whatever their case) and none given twice in an object, so the
// policy set is the one a reader of the file sees.
func ParseNamedPolicy(b []byte) (NamedPolicy, error) {
	var np NamedPolicy
	if err := strictJSON(b, namedPolicyKeys); err != nil {
		return np, fmt.Errorf("policy JSON: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&np); err != nil {
		return np, fmt.Errorf("policy JSON: %w", err)
	}
	return np, nil
}

// namedPolicyKeys are the JSON keys of NamedPolicy and NamedRule.
var namedPolicyKeys = func() []string {
	var out []string
	for _, t := range []reflect.Type{reflect.TypeFor[NamedPolicy](), reflect.TypeFor[NamedRule]()} {
		for i := range t.NumField() {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			out = append(out, name)
		}
	}
	return out
}()

// strictJSON checks that b holds one JSON value with nothing but space
// after it, whose objects use only keys from names, exactly as spelled,
// each at most once. Where a key may appear is left to the decoder.
func strictJSON(b []byte, names []string) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := strictValue(dec, names, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the first JSON value")
	}
	return nil
}

func strictValue(dec *json.Decoder, names []string, depth int) error {
	if depth > 16 {
		return errors.New("nested too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := tok.(string)
			if !slices.Contains(names, key) {
				return fmt.Errorf("unknown key %q", key)
			}
			if seen[key] {
				return fmt.Errorf("key %q given twice", key)
			}
			seen[key] = true
			if err := strictValue(dec, names, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for dec.More() {
			if err := strictValue(dec, names, depth+1); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = dec.Token() // the closing delimiter
	return err
}
