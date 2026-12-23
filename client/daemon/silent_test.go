// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

// exchanges is a key exchange whose last completion the test says.
type exchanges struct {
	pqExchange
	at map[wireguard.PublicKey]time.Time
}

func (e *exchanges) Established(k wireguard.PublicKey) time.Time { return e.at[k] }

// A peer of the kernel's whose handshakes stopped while its key exchanges
// complete is configured again, once, when no session of it can be left; one
// that handshakes, is away, or was never heard is not.
func TestSilentPeers(t *testing.T) {
	const pace = pathSlowKernel
	key := wireguard.PublicKey{1}
	type at struct {
		st        datapath.Stats
		exchanged time.Duration // since the last exchange
	}
	run := func(length time.Duration, peer func(el time.Duration) at) (again []time.Duration) {
		p := silentPeers{}
		start := time.Now()
		for el := time.Duration(0); el <= length; el += pace {
			a := peer(el)
			now := start.Add(el)
			for _, k := range p.look(now, map[wireguard.PublicKey]datapath.Stats{key: a.st}, func(wireguard.PublicKey) time.Time { return now.Add(-a.exchanged) }) {
				if k != key {
					t.Fatalf("peer %v", k)
				}
				again = append(again, el)
			}
		}
		return again
	}
	wall := time.Now().Round(0)
	// handshakes every two minutes until some time, nothing afterwards.
	until := func(end time.Duration) func(time.Duration) datapath.Stats {
		return func(el time.Duration) datapath.Stats {
			n := min(el, end) / (2 * time.Minute)
			return datapath.Stats{LastHandshake: wall.Add(n * 2 * time.Minute), RxBytes: 180 * uint64(1+n)}
		}
	}
	for _, c := range []struct {
		what string
		peer func(el time.Duration) at
		want bool
	}{
		{"handshakes go on", func(el time.Duration) at { return at{until(time.Hour)(el), 10 * time.Second} }, false},
		{"they stop", func(el time.Duration) at { return at{until(6 * time.Minute)(el), 10 * time.Second} }, true},
		{"and so do the exchanges", func(el time.Duration) at { return at{until(6 * time.Minute)(el), max(0, el-6*time.Minute)} }, false},
		{"never heard", func(el time.Duration) at { return at{datapath.Stats{TxBytes: uint64(el)}, 10 * time.Second} }, false},
		{"heard, and no handshake", func(el time.Duration) at { return at{datapath.Stats{RxBytes: 148}, 10 * time.Second} }, true},
		{"no exchange yet", func(el time.Duration) at { return at{until(6 * time.Minute)(el), 1e6 * time.Hour} }, false},
		{"something arrives", func(el time.Duration) at {
			st := until(6 * time.Minute)(el)
			st.RxBytes += uint64(el)
			return at{st, 10 * time.Second}
		}, false},
	} {
		got := run(15*time.Minute, c.peer)
		if (len(got) > 0) != c.want {
			t.Errorf("%s: configured again after %v", c.what, got)
		}
		if first := 6*time.Minute + wireguard.RejectAfterTime; c.what == "they stop" && len(got) > 0 && (got[0] <= first || got[0] > first+20*time.Second) {
			t.Errorf("%s: configured again after %v, want a little over three minutes after the last handshake", c.what, got[0])
		}
	}
	if silentAfter <= wireguard.RejectAfterTime || silentAfter+pace > wireguard.RejectAfterTime+keyx.Rotate {
		t.Errorf("a peer counts as silent after %v", silentAfter)
	}
	// Many at once are spread over looks, and one that left is forgotten.
	p, start, many := silentPeers{}, time.Now(), map[wireguard.PublicKey]datapath.Stats{}
	for i := range 10 {
		many[wireguard.PublicKey{byte(i)}] = datapath.Stats{RxBytes: 1}
	}
	fresh := func(wireguard.PublicKey) time.Time { return start.Add(silentAfter) }
	p.look(start, many, fresh)
	for i := 0; len(many) > 0; i++ {
		again := p.look(start.Add(silentAfter+time.Duration(i)*pace), many, fresh)
		if len(again) > silentAtOnce || len(again) == 0 {
			t.Fatalf("look %d: %d of %d peers", i, len(again), len(many))
		}
		for _, k := range again {
			delete(many, k)
		}
	}
	if p.look(start.Add(time.Hour), many, fresh); len(p) != 0 {
		t.Fatalf("%d peers kept that are no more", len(p))
	}
}

// The path loop does it on the kernel datapath only; the status and the
// report to the coordinator show the peer as it was.
func TestSilentPeerIsConfiguredAgain(t *testing.T) {
	for _, kind := range []string{"kernel", "userspace"} {
		d, _ := enrolledSession(t)
		ts := newTestSessionOn(t, d, kind)
		peer := testPeer(t, "a", "10.96.0.1")
		key, ep := wgKey(peer), netip.MustParseAddrPort("192.0.2.10:41820")
		peer.Endpoints = []netip.AddrPort{ep}
		ts.apply(testMap(1, peer))
		ex := &exchanges{pqExchange: ts.session.pq, at: map[wireguard.PublicKey]time.Time{}}
		ts.session.pq = ex
		last := time.Now().Add(-silentAfter).Round(0)
		ts.dp.setStats(key, datapath.Stats{Endpoint: ep, LastHandshake: last, RxBytes: 1000, TxBytes: 2000})

		now := time.Now()
		pace := newPathPace(pathTimes{}.orDefault(kind == "kernel"), now)
		ts.pathLook(pace, now)
		now = now.Add(silentAfter)
		ex.at[key] = now.Add(-keyx.Rotate)
		ts.pathLook(pace, now)
		if kind == "userspace" {
			if len(ts.dp.dropped) != 0 {
				t.Fatal("the userspace datapath, which keeps its own rule, dropped a peer's sessions")
			}
			continue
		}
		if !slices.Equal(ts.dp.dropped, []wireguard.PublicKey{key}) {
			t.Fatalf("configured again: %v, want the one peer", ts.dp.dropped)
		}
		// As the kernel has it then: nothing sent, nothing heard.
		for i, st := range []datapath.Stats{{Endpoint: ep}, {Endpoint: ep, LastHandshake: last.Add(time.Hour), RxBytes: 30, TxBytes: 40}} {
			ts.dp.setStats(key, st)
			stats := ts.dp.Stats()
			ts.mu.Lock()
			ts.addRemadeLocked(stats)
			ts.mu.Unlock()
			want := datapath.Stats{Endpoint: ep, LastHandshake: last.Add(time.Duration(i) * time.Hour), RxBytes: 1000 + st.RxBytes, TxBytes: 2000 + st.TxBytes}
			if got := stats[key]; got != want {
				t.Errorf("shown: %+v, want %+v", got, want)
			}
			if o := ts.observed(); len(o) != 1 || o[0].Addr != ep {
				t.Errorf("reported to the coordinator: %v", o)
			}
			for range 100 {
				now = now.Add(pathSlowKernel)
				ex.at[key] = now
				ts.pathLook(pace, now)
				if i == 0 && len(ts.dp.dropped) != 1 {
					t.Fatal("configured again, and nothing heard since: once more")
				}
			}
		}
		if len(ts.dp.dropped) < 2 {
			t.Fatal("not configured again after another handshake was the last")
		}
		// A failure leaves the peer to the next map.
		ts.dp.setFail("drop", errTest)
		ts.dp.setStats(key, datapath.Stats{Endpoint: ep, LastHandshake: last.Add(2 * time.Hour), RxBytes: 31})
		ts.pathLook(pace, now)
		now = now.Add(silentAfter)
		ex.at[key] = now
		ts.pathLook(pace, now)
		ts.mu.Lock()
		retry := ts.applyRetryAt
		ts.mu.Unlock()
		if retry.IsZero() {
			t.Fatal("the peer could not be configured again, and the map is not applied again")
		}
	}
}
