// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/policy"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/master/store"
)

func bareCoordinator(now time.Time) *Coordinator {
	return &Coordinator{Now: func() time.Time { return now }, dyn: map[string]*nodeState{}, dynChanged: make(chan struct{}),
		expired: make(chan struct{}), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func endpointState(i int) nodeState {
	return nodeState{Endpoints: []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 168, byte(i >> 8), byte(i)}), 51820)}}
}

// All nodes of one owner together change maps only so often.
func TestOwnerChangeBudget(t *testing.T) {
	c := bareCoordinator(time.Now())
	for i := range 300 {
		c.updateState(fmt.Sprint("n", i), "owner", endpointState(0), false)
	}
	before := c.dynVersion
	for i := range 300 {
		c.updateState(fmt.Sprint("n", i), "owner", endpointState(1), false)
	}
	if got := c.dynVersion - before; got != uint64(limitSpecs[limitSyncOwner].burst) {
		t.Fatalf("%d changes from one owner's 300 nodes went through, want %d", got, limitSpecs[limitSyncOwner].burst)
	}
	// Another owner's are their own.
	c.updateState("other", "owner2", endpointState(0), false)
	c.updateState("other", "owner2", endpointState(1), false)
	if c.dynVersion-before != uint64(limitSpecs[limitSyncOwner].burst)+2 { // its first state, and the change
		t.Fatal("another owner's change was held")
	}
}

// Changes made within ChangeDebounce wake the waiting syncs once, at its
// end; the version counts each at once.
func TestChangeDebounce(t *testing.T) {
	c := bareCoordinator(time.Now())
	c.ChangeDebounce = 50 * time.Millisecond
	c.updateState("a", "o", endpointState(0), false)
	_, _, ch := c.version0()
	v0 := c.dynVersion
	for i := range 5 {
		c.updateState("a", "o", endpointState(i+1), false)
	}
	if c.dynVersion != v0+5 {
		t.Fatalf("version moved by %d, want 5", c.dynVersion-v0)
	}
	select {
	case <-ch:
		t.Fatal("woken at once")
	default:
	}
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal("never woken")
	}
	_, _, ch2 := c.version0()
	select {
	case <-ch2:
		t.Fatal("woken twice for one burst")
	case <-time.After(150 * time.Millisecond):
	}
}

// version0 is version without a store.
func (c *Coordinator) version0() (uint64, <-chan struct{}, <-chan struct{}) {
	c.dynMu.Lock()
	defer c.dynMu.Unlock()
	return c.dynVersion, nil, c.dynChanged
}

// Store and CA errors don't reach callers; the coordinator's own answers do.
func TestPublicErr(t *testing.T) {
	c := bareCoordinator(time.Now())
	constraint := fmt.Errorf("%w: node \"x\": wg_pubkey \"\\x01\" already used by \"abc\"", store.ErrConstraint)
	for _, err := range []error{constraint, errors.New("store: unusable after earlier I/O failure: disk"), errors.New("ca: no valid intermediate for tranche t")} {
		if got := c.publicErr("test", err); got != errInternal {
			t.Errorf("%v passed as %v", err, got)
		}
	}
	for _, err := range []error{refusal("relays get no service certificates"), errors.New("a node named \"x\" already exists")} {
		if got := c.publicErr("test", err); got != err {
			t.Errorf("%v became %v", err, got)
		}
	}
	if !strings.Contains(c.publicErr("x", fmt.Errorf("wrapped: %w", refusal("mine"))).Error(), "mine") {
		t.Error("a wrapped refusal was hidden")
	}
}

// Search domains: own tranche, then by level (most trusted first) and name,
// the mesh domain last.
func TestOrderSearchDomains(t *testing.T) {
	c := &Coordinator{Deploy: validate.Deployment{MeshDomain: "m.example"}}
	snap := &policy.Snapshot{Tranches: map[string]model.Tranche{
		"1": {Name: "core", Level: 0}, "2": {Name: "cloud", Level: 1}, "3": {Name: "edge", Level: 2}, "4": {Name: "aaa", Level: 2},
	}}
	got := c.orderSearchDomains([]string{"m.example", "aaa.m.example", "core.m.example", "edge.m.example", "cloud.m.example"},
		model.Tranche{Name: "edge", Level: 2}, snap)
	want := []string{"edge.m.example", "core.m.example", "cloud.m.example", "aaa.m.example", "m.example"}
	if !slices.Equal(got, want) {
		t.Fatalf("%v, want %v", got, want)
	}
}

// Ports a node reports.
func TestCleanPorts(t *testing.T) {
	for _, c := range []struct{ pq, wg, want uint16 }{
		{51821, 51820, 51821}, {444, 443, 444}, {53, 51820, 0}, {51820, 51820, 0}, {0, 51820, 0}, {40000, 0, 40000}, {0, 65535, 0},
	} {
		if got := cleanPQPort(c.pq, c.wg); got != c.want {
			t.Errorf("pq %d wg %d: %d, want %d", c.pq, c.wg, got, c.want)
		}
	}
	for p, want := range map[uint16]uint16{0: 0, 7: 0, 22: 22, 821: 0, 822: 822, 823: 0, 1023: 0, 41822: 41822} {
		if got := cleanSSHPort(p); got != want {
			t.Errorf("ssh %d: %d, want %d", p, got, want)
		}
	}
}
