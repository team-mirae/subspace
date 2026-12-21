// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
)

// What is kept of the maps nodes were sent: per node the one it says it
// holds and the ones sent since, all together within a bound, and nothing of
// nodes that are gone.
func TestHeldMaps(t *testing.T) {
	now := time.Now()
	mk := func(b byte, size int, at time.Time) heldMap {
		p := bytes.Repeat([]byte{b}, size)
		return heldMap{hash: sha256.Sum256(p), payload: p, sent: at}
	}
	var h heldMaps
	h.max = 1000
	a, b, c := mk('a', 300, now), mk('b', 200, now), mk('c', 100, now)
	check := func(what string, bytes int, nodes ...string) {
		t.Helper()
		if h.bytes != bytes || len(h.m) != len(nodes) {
			t.Fatalf("%s: %d bytes of %d nodes, want %d of %d", what, h.bytes, len(h.m), bytes, len(nodes))
		}
		sum := 0
		for _, n := range nodes {
			if len(h.m[n]) == 0 {
				t.Fatalf("%s: nothing of %s", what, n)
			}
			for _, m := range h.m[n] {
				sum += len(m.payload)
			}
		}
		if sum != bytes {
			t.Fatalf("%s: counts %d bytes, holds %d", what, bytes, sum)
		}
	}
	if h.named("n1", a.hash[:]) != nil || h.named("n1", nil) != nil {
		t.Fatal("a map out of nothing")
	}
	h.keep("n1", a)
	h.keep("n1", b)
	check("a map held and one sent", 500, "n1")
	// It never got b.
	if m := h.named("n1", a.hash[:]); m == nil || m.payload[0] != 'a' {
		t.Fatal("the map the node holds is gone")
	}
	check("it holds the first", 300, "n1")
	h.keep("n1", c)
	if m := h.named("n1", c.hash[:]); m == nil || m.payload[0] != 'c' {
		t.Fatal("the map the node took is gone")
	}
	check("it holds the next", 100, "n1")
	// Another node's map is not this one's, and asking for it says that this
	// node holds none of its own.
	h.keep("n2", b)
	if h.named("n1", b.hash[:]) != nil {
		t.Fatal("a node was found to hold another node's map")
	}
	check("a node that holds something else", 200, "n2")
	if h.named("n2", b.hash[:16]) != nil {
		t.Fatal("half a hash names a map")
	}
	check("nothing", 0)

	// The bound: a map there is no room for is not kept, unless there is
	// something of a node that has been away for a lease.
	h.keep("n1", mk('x', 600, now))
	h.keep("n2", mk('y', 500, now.Add(time.Hour)))
	check("no room", 600, "n1")
	h.keep("n2", mk('y', 500, now.Add(api.NetMapLeaseValid)))
	check("room made", 500, "n2")
	h.keep("n3", mk('z', 1001, now.Add(3*api.NetMapLeaseValid)))
	check("larger than the bound", 0)

	h.keep("n1", a)
	h.keep("n2", b)
	h.prune(map[string]model.Node{"n2": {}})
	check("a node deleted", 200, "n2")
}
