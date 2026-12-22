// SPDX-License-Identifier: BSD-2-Clause

package policy

import (
	"cmp"
	"slices"
	"strings"

	"github.com/team-mirae/subspace/core/model"
)

// PortSet is a normalized set of port ranges per protocol. It is a value:
// a copy shares its ranges with the original, and no method ever writes to
// ranges another set may share.
type PortSet struct {
	// Sorted by protocol, then first port; those of one protocol neither
	// overlap nor touch.
	ranges []model.PortRange
}

// Add adds ranges to the set.
func (p *PortSet) Add(rs ...model.PortRange) {
	if p.covers(rs) {
		return // the usual case: two rules, or a rule and an exception, that say the same
	}
	all := make([]model.PortRange, 0, len(p.ranges)+len(rs))
	p.ranges = normalize(append(append(all, p.ranges...), rs...))
}

// covers reports whether each of rs lies within one range of the set.
func (p PortSet) covers(rs []model.PortRange) bool {
	for _, r := range rs {
		if !slices.ContainsFunc(p.ranges, func(have model.PortRange) bool {
			return have.Proto == r.Proto && have.From <= r.From && r.To <= have.To
		}) {
			return false
		}
	}
	return true
}

// normalize sorts rs and merges what overlaps or touches, in place.
func normalize(rs []model.PortRange) []model.PortRange {
	slices.SortFunc(rs, func(a, b model.PortRange) int {
		return cmp.Or(strings.Compare(a.Proto, b.Proto), cmp.Compare(a.From, b.From))
	})
	out := rs[:0]
	for _, r := range rs {
		if n := len(out); n > 0 && r.Proto == out[n-1].Proto && uint32(r.From) <= uint32(out[n-1].To)+1 {
			out[n-1].To = max(out[n-1].To, r.To)
			continue
		}
		out = append(out, r)
	}
	return out
}

// Empty reports whether the set has no ports.
func (p PortSet) Empty() bool { return len(p.ranges) == 0 }

// Contains reports whether proto/port is in the set.
func (p PortSet) Contains(proto string, port uint16) bool {
	return slices.ContainsFunc(p.ranges, func(r model.PortRange) bool {
		return r.Proto == proto && r.From <= port && port <= r.To
	})
}

// Union returns p ∪ q.
func (p PortSet) Union(q PortSet) PortSet {
	if p.covers(q.ranges) {
		return p
	}
	if q.covers(p.ranges) {
		return q
	}
	p.Add(q.ranges...) // p is this function's copy, and Add makes new ranges
	return p
}

// Intersect returns p ∩ q.
func (p PortSet) Intersect(q PortSet) PortSet {
	var out PortSet
	for _, x := range p.ranges {
		for _, y := range q.ranges {
			if lo, hi := max(x.From, y.From), min(x.To, y.To); x.Proto == y.Proto && lo <= hi {
				out.Add(model.PortRange{Proto: x.Proto, From: lo, To: hi})
			}
		}
	}
	return out
}

// Ranges returns the set as port ranges, ordered by protocol then port, in
// a slice of the caller's own.
func (p PortSet) Ranges() []model.PortRange { return slices.Clone(p.ranges) }
