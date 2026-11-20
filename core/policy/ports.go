// SPDX-License-Identifier: BSD-2-Clause

package policy

import (
	"sort"

	"github.com/team-mirae/subspace/core/model"
)

// PortSet is a normalized set of port ranges per protocol.
type PortSet struct {
	ranges map[string][][2]uint16 // proto -> sorted, merged [from, to]
}

// Add adds ranges to the set.
func (p *PortSet) Add(rs ...model.PortRange) {
	if p.ranges == nil {
		p.ranges = map[string][][2]uint16{}
	}
	for _, r := range rs {
		p.ranges[r.Proto] = merge(append(p.ranges[r.Proto], [2]uint16{r.From, r.To}))
	}
}

func merge(rs [][2]uint16) [][2]uint16 {
	sort.Slice(rs, func(i, j int) bool { return rs[i][0] < rs[j][0] })
	var out [][2]uint16
	for _, r := range rs {
		if n := len(out); n > 0 && uint32(r[0]) <= uint32(out[n-1][1])+1 {
			if r[1] > out[n-1][1] {
				out[n-1][1] = r[1]
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

// Empty reports whether the set has no ports.
func (p PortSet) Empty() bool {
	for _, rs := range p.ranges {
		if len(rs) > 0 {
			return false
		}
	}
	return true
}

// Contains reports whether proto/port is in the set.
func (p PortSet) Contains(proto string, port uint16) bool {
	for _, r := range p.ranges[proto] {
		if port >= r[0] && port <= r[1] {
			return true
		}
	}
	return false
}

// Union returns p ∪ q.
func (p PortSet) Union(q PortSet) PortSet {
	var out PortSet
	out.Add(p.Ranges()...)
	out.Add(q.Ranges()...)
	return out
}

// Intersect returns p ∩ q.
func (p PortSet) Intersect(q PortSet) PortSet {
	var out PortSet
	for proto, a := range p.ranges {
		for _, x := range a {
			for _, y := range q.ranges[proto] {
				lo, hi := max(x[0], y[0]), min(x[1], y[1])
				if lo <= hi {
					out.Add(model.PortRange{Proto: proto, From: lo, To: hi})
				}
			}
		}
	}
	return out
}

// Ranges returns the set as port ranges, ordered by protocol then port.
func (p PortSet) Ranges() []model.PortRange {
	var protos []string
	for proto := range p.ranges {
		protos = append(protos, proto)
	}
	sort.Strings(protos)
	var out []model.PortRange
	for _, proto := range protos {
		for _, r := range p.ranges[proto] {
			out = append(out, model.PortRange{Proto: proto, From: r[0], To: r[1]})
		}
	}
	return out
}
