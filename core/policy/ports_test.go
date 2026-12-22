// SPDX-License-Identifier: BSD-2-Clause

package policy

import (
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/team-mirae/subspace/core/model"
)

// bits is a port set told in the plainest way there is: one bool for every
// port. It is what PortSet is held against.
type bits map[string]*[65536]bool

func bitsOf(sets ...[]model.PortRange) bits {
	b := bits{"tcp": new([65536]bool), "udp": new([65536]bool)}
	for _, rs := range sets {
		for _, r := range rs {
			for p := int(r.From); p <= int(r.To); p++ {
				b[r.Proto][p] = true
			}
		}
	}
	return b
}

// ranges lists the runs of ports, by protocol then port: what
// PortSet.Ranges is to return.
func (b bits) ranges() (out []model.PortRange) {
	for _, proto := range []string{"tcp", "udp"} {
		for p := 1; p < 65536; p++ {
			if !b[proto][p] {
				continue
			}
			first := p
			for p < 65535 && b[proto][p+1] {
				p++
			}
			out = append(out, model.PortRange{Proto: proto, From: uint16(first), To: uint16(p)})
		}
	}
	return out
}

func randomRanges(rng *rand.Rand) (rs []model.PortRange) {
	for range rng.IntN(5) {
		if rng.IntN(8) == 0 {
			rs = append(rs, AllPorts[rng.IntN(2)])
			continue
		}
		// Few ports close together, at either end: most ranges overlap,
		// touch, or miss each other by one.
		from := 1 + rng.IntN(12)
		if rng.IntN(3) == 0 {
			from = 65535 - rng.IntN(12)
		}
		rs = append(rs, model.PortRange{Proto: []string{"tcp", "udp"}[rng.IntN(2)], From: uint16(from), To: uint16(min(from+rng.IntN(5), 65535))})
	}
	return rs
}

// PortSet decides who may reach what. Everything it answers is what a
// table with one entry for each port answers, and no operation changes a
// set it was only given, or one that shares ranges with its result.
func TestPortSetAgreesWithATableOfPorts(t *testing.T) {
	seed := rand.Uint64()
	t.Logf("seed %d", seed)
	rng := rand.New(rand.NewPCG(seed, 1))
	for range 60 {
		ra, rb, rc := randomRanges(rng), randomRanges(rng), randomRanges(rng)
		var a, b PortSet
		for _, r := range ra {
			a.Add(r) // one by one
		}
		b.Add(rb...) // at once
		ba, bb := bitsOf(ra), bitsOf(rb)
		same := func(what string, got PortSet, want bits) {
			t.Helper()
			if g, w := got.Ranges(), want.ranges(); !slices.Equal(g, w) || (g == nil) != (w == nil) {
				t.Fatalf("%s of %v and %v: %v, want %v", what, ra, rb, g, w)
			}
			if got.Empty() != (len(want.ranges()) == 0) {
				t.Fatalf("%s of %v and %v: Empty is %v", what, ra, rb, got.Empty())
			}
			for _, proto := range []string{"tcp", "udp"} {
				for _, p := range []int{0, 1, 2, 5, 9, 13, 16, 22, 1000, 65520, 65525, 65530, 65534, 65535} {
					if got.Contains(proto, uint16(p)) != want[proto][p] {
						t.Fatalf("%s of %v and %v: Contains %s/%d is %v", what, ra, rb, proto, p, !want[proto][p])
					}
				}
			}
			if got.Contains("sctp", 5) {
				t.Fatal("a protocol nobody added is in the set")
			}
		}
		both := bits{}
		for proto := range ba {
			both[proto] = new([65536]bool)
			for p := range both[proto] {
				both[proto][p] = ba[proto][p] && bb[proto][p]
			}
		}
		same("the first set", a, ba)
		same("the second set", b, bb)
		union, inter := a.Union(b), a.Intersect(b)
		same("the union", union, bitsOf(ra, rb))
		same("the intersection", inter, both)
		same("the union the other way", b.Union(a), bitsOf(ra, rb))
		same("the intersection the other way", b.Intersect(a), both)

		// Adding to a copy, or to a result, or writing to what Ranges
		// returned, leaves the sets it came from as they were.
		copied := a
		copied.Add(rc...)
		same("the first set, once more was added to a copy", a, ba)
		more := union
		more.Add(rc...)
		same("the union, once more was added to a copy", union, bitsOf(ra, rb))
		for _, set := range []PortSet{a, b, union, inter} {
			rs := set.Ranges()
			for i := range rs {
				rs[i] = model.PortRange{Proto: "udp", From: 7, To: 7}
			}
		}
		same("the first set after all of it", a, ba)
		same("the second set after all of it", b, bb)
		same("the union after all of it", union, bitsOf(ra, rb))
	}
}
