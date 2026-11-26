// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"net/netip"
	"regexp"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/wireguard"
)

// withToken is p as the map lists it while its daemon's session has the
// given token.
func withToken(p api.Peer, token string) api.Peer {
	p.Instance = token
	return p
}

// A peer whose session token changes from one value to another has
// restarted its daemon: its PSK is replaced at once, once. A token seen for
// the first time, none at all, or the same one again, does nothing.
func TestPeerRestartRenewsPSK(t *testing.T) {
	for _, kind := range []string{"userspace", "kernel"} {
		t.Run(kind, func(t *testing.T) {
			d := testDaemon(t)
			newMeshPKI(t).enroll(d, "https://hyperspace.example", "laptop", time.Now().Add(week))
			ts := newTestSessionOn(t, d, kind)
			a, b, c := testPeer(t, "a", "10.96.0.1"), testPeer(t, "b", "10.96.0.2"), testPeer(t, "c", "10.96.0.3")
			renewed := func() []wireguard.PublicKey { return ts.pq.renewals() }
			dropped := func() []wireguard.PublicKey {
				ts.dp.mu.Lock()
				defer ts.dp.mu.Unlock()
				return slices.Clone(ts.dp.dropped)
			}
			var psk wireguard.PresharedKey
			var nmu sync.Mutex
			var nudged []netip.Addr
			nudgedOnce := make(chan struct{}, 8)
			ts.mu.Lock()
			ts.nudge = func(a netip.Addr) { nmu.Lock(); nudged = append(nudged, a); nmu.Unlock(); nudgedOnce <- struct{}{} }
			ts.mu.Unlock()
			rekeyed := func() []wireguard.PublicKey {
				ts.dp.mu.Lock()
				defer ts.dp.mu.Unlock()
				return slices.Clone(ts.dp.rekeyed)
			}

			// The first map: every token is new to this node.
			ts.apply(testMap(1, withToken(a, "1111111111111111"), b, withToken(c, "cccccccccccccccc")))
			if got := renewed(); len(got) != 0 {
				t.Fatalf("%d PSKs renewed for tokens seen for the first time", len(got))
			}
			// An ordinary rotation's install drops nothing.
			psk[0] = 1
			ts.installPSK(wgKey(a), psk, false)
			if got := dropped(); len(got) != 0 {
				t.Fatalf("an ordinary PSK install dropped the sessions of %d peers", len(got))
			}
			if got := rekeyed(); len(got) != 0 {
				t.Fatalf("an install that asked for no handshake started %d", len(got))
			}

			// a's token changes; b reports one for the first time; c's stays.
			ts.apply(testMap(2, withToken(a, "2222222222222222"), withToken(b, "bbbbbbbbbbbbbbbb"), withToken(c, "cccccccccccccccc")))
			if got := renewed(); len(got) != 1 || got[0] != wgKey(a) {
				t.Fatalf("after a's token changed, PSKs renewed for %d peers; want one renewal, a's", len(got))
			}
			// The same tokens again, in a new map and in the same one applied
			// again: nothing more.
			ts.apply(testMap(3, withToken(a, "2222222222222222"), withToken(b, "bbbbbbbbbbbbbbbb"), withToken(c, "cccccccccccccccc")))
			ts.reapply()
			if got := renewed(); len(got) != 1 {
				t.Fatalf("%d renewals after maps with unchanged tokens, want still 1", len(got))
			}

			// The new PSK for a arrives. On the kernel datapath the session
			// with a, dead on a's side, goes with it, once; the userspace
			// device replaces it by the handshake the install starts.
			if got := dropped(); len(got) != 0 {
				t.Fatalf("sessions dropped before the new PSK was installed: %d", len(got))
			}
			psk[0] = 2
			// The PSK may be the peer's making (this node answered): the
			// handshake still starts here, and a datagram goes to a's mesh
			// address to carry it, once.
			ts.installPSK(wgKey(a), psk, false)
			if got := rekeyed(); len(got) != 1 || got[0] != wgKey(a) {
				t.Fatalf("the install after a's restart asked for %d handshakes, want one, with a", len(got))
			}
			select {
			case <-nudgedOnce:
			case <-time.After(2 * time.Second):
				t.Fatal("no datagram sent to a after its restart: only a's side could start the handshake, and it has no address for this node")
			}
			psk[0] = 3
			ts.installPSK(wgKey(a), psk, true) // the rotation after it
			ts.installPSK(wgKey(c), psk, true) // another peer's
			want := 0
			if kind == "kernel" {
				want = 1
			}
			if got := dropped(); len(got) != want || (want == 1 && got[0] != wgKey(a)) {
				t.Fatalf("on the %s datapath, sessions dropped for %d peers after the installs; want %d (a's, once)", kind, len(got), want)
			}
			time.Sleep(50 * time.Millisecond)
			nmu.Lock()
			if len(nudged) != 1 || nudged[0] != a.MeshIP4 {
				t.Fatalf("datagrams sent to start handshakes: %v, want one, to a (%s)", nudged, a.MeshIP4)
			}
			nmu.Unlock()

			// The coordinator restarted and has no token for a for a while:
			// nothing. The same one back: nothing. Another: a restart.
			ts.apply(testMap(4, a, withToken(b, "bbbbbbbbbbbbbbbb"), withToken(c, "cccccccccccccccc")))
			ts.apply(testMap(5, withToken(a, "2222222222222222"), withToken(b, "bbbbbbbbbbbbbbbb"), withToken(c, "cccccccccccccccc")))
			if got := renewed(); len(got) != 1 {
				t.Fatalf("%d renewals after a's token went away and came back the same, want still 1", len(got))
			}
			ts.apply(testMap(6, withToken(a, "3333333333333333"), withToken(b, "bbbbbbbbbbbbbbbb"), withToken(c, "dddddddddddddddd")))
			if got := renewed(); len(got) != 3 || !slices.Contains(got[1:], wgKey(a)) || !slices.Contains(got[1:], wgKey(c)) {
				t.Fatalf("after a's and c's tokens changed: %d renewals in all, want 3 (a's first, then a's and c's)", len(got))
			}

			// A peer that leaves the map is forgotten: back with another
			// token, it is new.
			ts.apply(testMap(7, withToken(a, "3333333333333333"), withToken(c, "dddddddddddddddd")))
			ts.apply(testMap(8, withToken(a, "3333333333333333"), withToken(b, "eeeeeeeeeeeeeeee"), withToken(c, "dddddddddddddddd")))
			if got := renewed(); len(got) != 3 {
				t.Fatalf("%d renewals after b left and came back with another token, want still 3", len(got))
			}
			// And one that left while marked is not dropped for later.
			if kind == "kernel" {
				before := len(dropped())
				ts.apply(testMap(9, withToken(a, "4444444444444444"), withToken(b, "eeeeeeeeeeeeeeee")))                                    // a restarts, c leaves (it was marked at map 6)
				ts.apply(testMap(10, withToken(a, "4444444444444444"), withToken(b, "eeeeeeeeeeeeeeee"), withToken(c, "dddddddddddddddd"))) // c is back
				ts.installPSK(wgKey(c), psk, true)
				if got := dropped(); len(got) != before {
					t.Fatalf("the sessions of a peer that had left and come back were dropped on its next install")
				}
				ts.installPSK(wgKey(a), psk, true)
				if got := dropped(); len(got) != before+1 || got[len(got)-1] != wgKey(a) {
					t.Fatalf("a's session was not dropped once with the PSK installed after its second restart")
				}
			}
		})
	}
}

// withVersion is p as the map lists it while it runs the given client.
func withVersion(p api.Peer, version string) api.Peer {
	p.ClientVersion = version
	return p
}

// A client from before v0.5.8 sends no token, and the first one a peer
// sends says nothing; but an update starts the daemon over as well, and the
// peer's version in the map shows it.
func TestPeerUpdateRenewsPSK(t *testing.T) {
	d := testDaemon(t)
	newMeshPKI(t).enroll(d, "https://hyperspace.example", "laptop", time.Now().Add(week))
	ts := newTestSessionOn(t, d, "kernel")
	ts.mu.Lock()
	ts.nudge = func(netip.Addr) {}
	ts.mu.Unlock()
	a, b, c := testPeer(t, "a", "10.96.0.1"), testPeer(t, "b", "10.96.0.2"), testPeer(t, "c", "10.96.0.3")
	renewed := func() []wireguard.PublicKey { return ts.pq.renewals() }

	// a and b run v0.5.7 (no tokens); c's version isn't known yet.
	ts.apply(testMap(1, a, b, withVersion(c, "")))
	ts.apply(testMap(2, a, b, withVersion(c, "v0.5.8")))
	if got := renewed(); len(got) != 0 {
		t.Fatalf("%d PSKs renewed for versions seen for the first time", len(got))
	}
	// a is updated: another version, and its first token.
	ts.apply(testMap(3, withToken(withVersion(a, "v0.5.8"), "aaaaaaaaaaaaaaaa"), b, withVersion(c, "v0.5.8")))
	if got := renewed(); len(got) != 1 || got[0] != wgKey(a) {
		t.Fatalf("after a's update, PSKs renewed for %d peers; want one renewal, a's", len(got))
	}
	// The same again; then the coordinator restarts and knows neither a's
	// version nor its token for a while; then both are back.
	ts.apply(testMap(4, withToken(withVersion(a, "v0.5.8"), "aaaaaaaaaaaaaaaa"), b, withVersion(c, "v0.5.8")))
	ts.apply(testMap(5, withVersion(a, ""), withVersion(b, ""), withVersion(c, "")))
	ts.apply(testMap(6, withToken(withVersion(a, "v0.5.8"), "aaaaaaaaaaaaaaaa"), b, withVersion(c, "v0.5.8")))
	if got := renewed(); len(got) != 1 {
		t.Fatalf("%d renewals after maps that said nothing new, want still 1", len(got))
	}
	// An update that changes both counts once; a's PSK is installed and its
	// old session dropped once.
	ts.apply(testMap(7, withToken(withVersion(a, "v0.5.9"), "bbbbbbbbbbbbbbbb"), b, withVersion(c, "v0.5.8")))
	if got := renewed(); len(got) != 2 || got[1] != wgKey(a) {
		t.Fatalf("after a's second update: %d renewals in all, want 2", len(got))
	}
	var psk wireguard.PresharedKey
	ts.installPSK(wgKey(a), psk, false)
	ts.installPSK(wgKey(a), psk, false)
	ts.dp.mu.Lock()
	dropped := slices.Clone(ts.dp.dropped)
	ts.dp.mu.Unlock()
	if len(dropped) != 1 || dropped[0] != wgKey(a) {
		t.Fatalf("sessions dropped for %d peers after a's update, want a's, once", len(dropped))
	}
}

// Each session has a token of its own, sent with every report.
func TestSessionToken(t *testing.T) {
	d, ts := enrolledSession(t)
	tok := ts.syncRequest(false).Instance
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(tok) {
		t.Fatalf("session token %q, want 16 lowercase hex digits", tok)
	}
	if again := ts.syncRequest(true).Instance; again != tok {
		t.Fatalf("the token changed within a session: %q, then %q", tok, again)
	}
	other := newTestSession(t, d)
	if next := other.syncRequest(false).Instance; next == tok || next == "" {
		t.Fatalf("another session of the same daemon has the token %q (the first had %q)", next, tok)
	}
	// It is part of the report, so the report's hash covers it.
	r1, r2 := ts.syncRequest(false), ts.syncRequest(false)
	r2.Instance = "0000000000000000"
	if string(api.ReportDigest(r1)) == string(api.ReportDigest(r2)) {
		t.Fatal("two reports that differ in the session token have the same digest")
	}
}
