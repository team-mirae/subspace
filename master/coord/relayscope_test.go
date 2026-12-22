// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"crypto/ed25519"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/hostctl"
)

// A relay is sent the keys and certificate serials of inactive and deleted
// nodes only for the tranches it serves; a relay that serves every tranche
// gets them all.
func TestRelayConfigScopedToServedTranches(t *testing.T) {
	w := setup(t)
	mac, vps, web := w.enroll("mac", "core"), w.enroll("vps", "cloud"), w.enroll("web1", "edge")
	w.enroll("gone", "core")
	all, edge := w.enrollRelay("all"), w.enrollRelay("edgeonly")
	w.updateRelay(edge.result.NodeID, func(r *model.Relay) { r.Serves = []string{w.edge.ID} })
	for _, n := range []*node{mac, vps, web} {
		w.setNodeStatus(n.result.NodeID, model.NodeQuarantined)
	}
	if out := hostctl.Execute(w.c, hostctl.Request{Cmd: "node delete", Args: []string{"gone"}, Caller: "test"}); out.Error != "" {
		t.Fatal(out.Error)
	}
	key := func(n *node) []byte { return w.nodeRow(n.result.NodeID).WGPublicKey }
	serial := func(n *node) string { return w.nodeRow(n.result.NodeID).CertSerial }
	denied := func(r api.RelaySyncResponse, k []byte) bool {
		return slices.ContainsFunc(r.Denylist, func(d []byte) bool { return bytes.Equal(d, k) })
	}

	ra, code := w.relaySync(all, api.RelaySyncRequest{})
	if code != http.StatusOK {
		t.Fatalf("relay sync: %d", code)
	}
	re, _ := w.relaySync(edge, api.RelaySyncRequest{})
	for _, n := range []*node{mac, vps, web} {
		if !denied(ra, key(n)) || !slices.Contains(ra.RevokedSerials, serial(n)) {
			t.Fatalf("the relay serving all lacks %s", n.result.NodeID)
		}
	}
	if !denied(re, key(web)) || !slices.Contains(re.RevokedSerials, serial(web)) {
		t.Fatal("the edge relay lacks the quarantined edge node")
	}
	for _, n := range []*node{mac, vps} {
		if denied(re, key(n)) || slices.Contains(re.RevokedSerials, serial(n)) {
			t.Fatalf("the edge relay is sent a node of a tranche it doesn't serve (%s)", n.result.NodeID)
		}
	}
	if len(ra.Denylist) != 4 || len(re.Denylist) != 1 {
		t.Fatalf("denylists: %d for the relay serving all (want 3 nodes and the deleted one), %d for the edge relay", len(ra.Denylist), len(re.Denylist))
	}
}

// A relay has one waiting configuration poll: a newer one ends the one
// before with 429. And while nothing changes, a commit doesn't make every
// waiting poll compute its configuration again.
func TestRelaySyncOneSlotPerRelay(t *testing.T) {
	w := setup(t)
	w.enroll("mac", "core")
	aws := w.enrollRelay("aws")
	first, _ := w.relaySync(aws, api.RelaySyncRequest{})
	w.c.LongPoll = 2 * time.Second
	codes := make(chan int, 2)
	go func() {
		_, code := w.relaySync(aws, api.RelaySyncRequest{KnownVersion: first.Version})
		codes <- code
	}()
	time.Sleep(300 * time.Millisecond)
	go func() {
		_, code := w.relaySync(aws, api.RelaySyncRequest{KnownVersion: first.Version})
		codes <- code
	}()
	select {
	case code := <-codes:
		if code != http.StatusTooManyRequests {
			t.Fatalf("the replaced poll answered %d, want 429", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the older poll was not replaced")
	}
	if code := <-codes; code != http.StatusNoContent {
		t.Fatalf("the newer poll answered %d", code)
	}

	// Configurations are computed once per view and relay.
	before := w.c.RelayConfigBuilds()
	for range 5 {
		w.relaySync(aws, api.RelaySyncRequest{})
	}
	if n := w.c.RelayConfigBuilds() - before; n > 1 {
		t.Fatalf("%d configurations computed for five syncs against one view", n)
	}
}

// Rotating the ticket key: relays are told the new key and, during the
// overlap, the old one; every node is sent a map with tickets under the
// new key at once; once the overlap is over, or with none, the old key is
// no longer listed.
func TestRotateTicketKey(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	w.enroll("vps", "core")
	aws := w.enrollRelay("aws")
	w.updateRelay(aws.result.NodeID, func(r *model.Relay) {
		r.Status, r.Endpoints = model.RelayActive, []model.RelayEndpoint{{Transport: "udp", Host: "203.0.113.1", Port: 41900}}
	})
	var mu sync.Mutex
	now := time.Now()
	w.setClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now })
	step := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	oldKey := w.c.CA.TicketKey().Public().(ed25519.PublicKey)
	r1, _ := w.relaySync(aws, api.RelaySyncRequest{})
	if len(r1.PreviousTicketKeys) != 0 {
		t.Fatal("a previous key before any rotation")
	}
	m1, _ := w.sync(mac, 0)
	if _, err := m1.Tickets.Verify(oldKey); err != nil {
		t.Fatal(err)
	}

	// A node holding its map is sent a new one at once.
	w.c.LongPoll = 30 * time.Second
	maps := make(chan *api.NetMap, 1)
	go func() { m, _ := w.sync(mac, m1.Version); maps <- m }()
	time.Sleep(300 * time.Millisecond)
	if out := hostctl.Execute(w.c, hostctl.Request{Cmd: "relay rotate-ticket-key", Caller: "test"}); out.Error != "" {
		t.Fatal(out.Error)
	}
	newKey := w.c.CA.TicketKey().Public().(ed25519.PublicKey)
	if bytes.Equal(newKey, oldKey) {
		t.Fatal("the key didn't change")
	}
	select {
	case m2 := <-maps:
		if m2 == nil {
			t.Fatal("no map after the rotation")
		}
		if _, err := m2.Tickets.Verify(newKey); err != nil {
			t.Fatalf("tickets after the rotation: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no new map after the rotation")
	}
	r2, _ := w.relaySync(aws, api.RelaySyncRequest{KnownVersion: r1.Version})
	if !bytes.Equal(r2.TicketKey, newKey) || len(r2.PreviousTicketKeys) != 1 || !bytes.Equal(r2.PreviousTicketKeys[0], oldKey) || r2.Version == r1.Version {
		t.Fatalf("relay config during the overlap: %+v", r2)
	}
	// The overlap ends after a map lease.
	step(api.NetMapLeaseValid + time.Second)
	w.c.LongPoll = 300 * time.Millisecond
	r3, code := w.relaySync(aws, api.RelaySyncRequest{KnownVersion: r2.Version})
	if code != http.StatusOK || !bytes.Equal(r3.TicketKey, newKey) || len(r3.PreviousTicketKeys) != 0 {
		t.Fatalf("relay config after the overlap: %d %+v", code, r3)
	}
	// Without an overlap, the key before is never listed.
	if out := hostctl.Execute(w.c, hostctl.Request{Cmd: "relay rotate-ticket-key", Args: []string{"--overlap", "0"}, Caller: "test"}); out.Error != "" {
		t.Fatal(out.Error)
	}
	r4, _ := w.relaySync(aws, api.RelaySyncRequest{})
	if bytes.Equal(r4.TicketKey, newKey) || len(r4.PreviousTicketKeys) != 0 {
		t.Fatalf("relay config after a rotation without overlap: %+v", r4)
	}
}

// The key a rotation makes signs, and one rotated away without an overlap
// is not listed again, whatever the clock did in between: a key made while
// the clock ran ahead doesn't stay the newest, also after a restart.
func TestRotateTicketKeyClockSetBack(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	w.enroll("vps", "core")
	aws := w.enrollRelay("aws")
	w.updateRelay(aws.result.NodeID, func(r *model.Relay) {
		r.Status, r.Endpoints = model.RelayActive, []model.RelayEndpoint{{Transport: "udp", Host: "203.0.113.1", Port: 41900}}
	})
	start := time.Now()
	at := func(d time.Duration) { w.setClock(func() time.Time { return start.Add(d) }) }
	signer := func() ed25519.PublicKey { return w.c.CA.TicketKey().Public().(ed25519.PublicKey) }
	rotate := func(overlap string) {
		t.Helper()
		if out := hostctl.Execute(w.c, hostctl.Request{Cmd: "relay rotate-ticket-key", Args: []string{"--overlap", overlap}, Caller: "test"}); out.Error != "" {
			t.Fatal(out.Error)
		}
	}

	// Rotated while the clock runs three hours ahead, which is then set
	// right: the first key stays out.
	first := signer()
	at(3 * time.Hour)
	rotate("0")
	ahead := signer()
	at(0)
	if r, _ := w.relaySync(aws, api.RelaySyncRequest{}); bytes.Equal(ahead, first) || !bytes.Equal(r.TicketKey, ahead) || len(r.PreviousTicketKeys) != 0 {
		t.Fatalf("relay config once the clock was set back: %+v", r)
	}
	// Rotated again before the clock gets to where it was: the new key signs.
	rotate("0")
	second := signer()
	if bytes.Equal(second, ahead) {
		t.Fatal("the key from before the rotation still signs")
	}
	if r, _ := w.relaySync(aws, api.RelaySyncRequest{}); !bytes.Equal(r.TicketKey, second) || len(r.PreviousTicketKeys) != 0 {
		t.Fatalf("relay config after the rotation: %+v", r)
	}
	if m, _ := w.sync(mac, 0); m == nil {
		t.Fatal("no map")
	} else if _, err := m.Tickets.Verify(second); err != nil {
		t.Fatalf("tickets after the rotation: %v", err)
	}
	// With an overlap the key before is listed for exactly that long.
	rotate("1h")
	third := signer()
	if r, _ := w.relaySync(aws, api.RelaySyncRequest{}); bytes.Equal(third, second) || !bytes.Equal(r.TicketKey, third) ||
		len(r.PreviousTicketKeys) != 1 || !bytes.Equal(r.PreviousTicketKeys[0], second) {
		t.Fatalf("relay config during the overlap: %+v", r)
	}
	at(time.Hour)
	if r, _ := w.relaySync(aws, api.RelaySyncRequest{}); !bytes.Equal(r.TicketKey, third) || len(r.PreviousTicketKeys) != 0 {
		t.Fatalf("relay config after the overlap: %+v", r)
	}
	// A restart reads the same order from the store.
	kek, _ := ca.NewKEK(make([]byte, 32))
	again, err := coord.LoadAuthority(w.c.Store, kek)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.TicketKey().Public().(ed25519.PublicKey), third) {
		t.Fatal("another key signs after a restart")
	}
}
