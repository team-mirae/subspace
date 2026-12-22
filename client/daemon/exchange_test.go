// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"net"
	"slices"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/client/pq"
	"github.com/team-mirae/subspace/core/api"
)

// A client says that it takes the key exchange at its WireGuard port only
// where that port is its own: kernel WireGuard drops such a frame.
func TestReportsWGPortExchangeOnlyWithItsOwnSocket(t *testing.T) {
	for kind, want := range map[string]bool{"userspace": true, "kernel": false} {
		d := testDaemon(t)
		newMeshPKI(t).enroll(d, "https://hyperspace.example", "laptop", time.Now().Add(7*24*time.Hour))
		ts := newTestSessionOn(t, d, kind)
		if got := slices.Contains(ts.syncRequest(false).Caps, api.SyncCapPQWGPort); got != want {
			t.Errorf("%s datapath: listed %v, want %v", kind, got, want)
		}
	}
}

// Two sessions as the daemon wires them, with no way between their exchange
// ports and no relay: WireGuard's direct path is enough for the key
// exchange. With a peer whose client doesn't list the capability nothing is
// sent there.
func TestExchangeOnWireGuardsPath(t *testing.T) {
	for _, lists := range []bool{true, false} {
		var ts [2]*testSession
		var entry [2]api.Peer
		for i, name := range []string{"laptop", "desk"} {
			d := testDaemon(t)
			newMeshPKI(t).enroll(d, "https://hyperspace.example", name, time.Now().Add(7*24*time.Hour))
			ts[i] = newTestSession(t, d)
			d.mu.Lock()
			priv := d.st.WGKey()
			static, err := d.st.Static()
			d.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if err := ts[i].pq.SetIdentity(priv); err != nil {
				t.Fatal(err)
			}
			pub := priv.Public()
			// (No addresses: the peer is where its WireGuard is, or behind
			// a relay, and there is none.)
			entry[i] = api.Peer{NodeID: name, Name: name, WGPublicKey: pub[:], MLKEMStatic: static.Public(),
				MeshIP4: testPeer(t, name, []string{"10.96.0.5", "10.96.0.6"}[i]).MeshIP4, PQPort: 41821, MayOpen: true,
				Caps: []string{api.PeerCapPunch2, api.PeerCapPQLargeFragments, api.PeerCapPQRespTag}}
			if lists {
				entry[i].Caps = append(entry[i].Caps, api.PeerCapPQWGPort)
			}
		}
		pace := newPathPace(pathTimes{}, time.Now())
		for i, s := range ts {
			peer := entry[1-i]
			m := testMap(1, peer)
			m.Self.MeshIP4 = entry[i].MeshIP4
			at := ts[1-i].sock.LocalAddr().(*net.UDPAddr).AddrPort()
			now := time.Now()
			s.dp.setStats(wgKey(peer), datapath.Stats{Endpoint: at, LastHandshake: now, RxBytes: 32, TxBytes: 32})
			s.apply(m)
			s.pathLook(pace, now)
			if a, ok := s.paths.Direct([32]byte(wgKey(peer))); !ok || a != at {
				t.Fatalf("WireGuard's direct path is %v (%v), want %v", a, ok, at)
			}
			s.pq.KickAll()
		}
		done := func() bool {
			for i, s := range ts {
				if s.pq.Path(wgKey(entry[1-i])) != pq.PathWireGuard {
					return false
				}
			}
			return true
		}
		if lists {
			eventually(t, 30*time.Second, "a PSK agreed on WireGuard's path", done)
			for i, s := range ts {
				if s.pq.Established(wgKey(entry[1-i])).IsZero() {
					t.Fatal("no PSK")
				}
			}
		} else {
			never(t, 500*time.Millisecond, "the exchange went to the WireGuard port of a client that doesn't list it", done)
		}
	}
}
