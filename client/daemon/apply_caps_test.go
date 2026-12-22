// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"testing"

	"github.com/team-mirae/subspace/core/api"
)

// Wire forms come from the coordinator's per-peer Caps when the map has
// them; a peer without them then gets the old forms whatever version it
// reports. A map from an older coordinator falls back to the version.
func TestPeerCapsChooseForms(t *testing.T) {
	newer := api.Peer{ClientVersion: "v0.5.10", Caps: []string{api.PeerCapPunch2, api.PeerCapPQLargeFragments}}
	liar := api.Peer{ClientVersion: "v0.5.10"}
	old := api.Peer{ClientVersion: "v0.5.7"}
	aware := capsAware(&api.NetMap{Peers: []api.Peer{liar, newer}})
	if !aware {
		t.Fatal("a map with Caps on a peer is caps-aware")
	}
	if !peerHas(&newer, aware, api.PeerCapPunch2) || !peerHas(&newer, aware, api.PeerCapPQLargeFragments) {
		t.Fatal("peer with the caps")
	}
	if peerHas(&liar, aware, api.PeerCapPunch2) || peerHas(&liar, aware, api.PeerCapPQLargeFragments) {
		t.Fatal("a reported version alone must not choose the newer forms in a caps-aware map")
	}
	if capsAware(&api.NetMap{Peers: []api.Peer{liar, old}}) {
		t.Fatal("no Caps anywhere: not aware")
	}
	if !peerHas(&liar, false, api.PeerCapPunch2) || peerHas(&old, false, api.PeerCapPunch2) {
		t.Fatal("fallback to the reported version")
	}
}

// The key exchange's response tag and its sealed frames are used with a peer
// only if the map lists them for that peer: a version says nothing of them,
// with or without Caps in the map.
func TestPeerListsRespTagAndSealed(t *testing.T) {
	for _, own := range []string{api.PeerCapPQRespTag, api.PeerCapPQSealed} {
		with := api.Peer{ClientVersion: "v0.5.14", Caps: []string{api.PeerCapPunch2, api.PeerCapPQLargeFragments, own}}
		without := api.Peer{ClientVersion: "v9.9.9", Caps: []string{api.PeerCapPunch2, api.PeerCapPQLargeFragments}}
		none := api.Peer{ClientVersion: "v9.9.9"}
		if !peerLists(&with, own) {
			t.Fatalf("a peer that lists %s", own)
		}
		if peerLists(&without, own) || peerLists(&none, own) {
			t.Fatalf("a peer that doesn't list %s has it by its version", own)
		}
	}
}
