// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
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
	return p, p.Validate()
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

// ParseNamedPolicy decodes JSON strictly.
func ParseNamedPolicy(b []byte) (NamedPolicy, error) {
	var np NamedPolicy
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&np); err != nil {
		return np, fmt.Errorf("policy JSON: %w", err)
	}
	return np, nil
}
