// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"

	"github.com/team-mirae/subspace/core/crypto/suite"
	"github.com/team-mirae/subspace/core/delta"
)

// A map sent as what changed in the one before it is, once made, the map
// the coordinator signed: same bytes, same signature. Whatever is wrong
// with the answer or with the map it is applied to is an ErrMapDelta, never
// another map.
func TestMapDelta(t *testing.T) {
	sx1, err := suite.Lookup(suite.SX1)
	if err != nil {
		t.Fatal(err)
	}
	key, err := sx1.Signature().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := suite.Tag(suite.SX1, key.Public().Bytes())
	sign := func(version uint64, names ...string) SignedNetMap {
		m := &NetMap{Version: version, MeshDomain: "subspace.example.com"}
		for _, n := range names {
			m.Peers = append(m.Peers, Peer{NodeID: n, Name: n, FQDN: n + ".core.subspace.example.com", WGPublicKey: bytes.Repeat([]byte(n[:1]), 32)})
		}
		sm, err := SignNetMap(key, m)
		if err != nil {
			t.Fatal(err)
		}
		return sm
	}
	a, b, c := sign(1, "ada", "bob", "cyd", "dan"), sign(2, "ada", "bob", "cyd", "dan"), sign(3, "ada", "bob", "dan", "eve")
	const max = 1 << 20

	// An answer ends in a random number of zero bytes; body is one with none.
	size := 2*32 + len(binary.AppendUvarint(nil, uint64(len(b.Sig)))) + len(b.Sig) + len(delta.Make(a.Payload, b.Payload))
	body := b.Delta(a.Payload)[:size]
	sizes := map[int]bool{}
	for range 100 {
		d := b.Delta(a.Payload)
		if !bytes.Equal(d[:size], body) || len(d) > size+255 || !bytes.Equal(d[size:], make([]byte, len(d)-size)) {
			t.Fatalf("an answer of %d bytes: want the same %d, and up to 255 zero bytes", len(d), size)
		}
		sizes[len(d)] = true
	}
	if len(sizes) < 10 {
		t.Errorf("100 answers with the same change have %d lengths", len(sizes))
	}
	for n := range 256 {
		if got, err := ApplyMapDelta(a.Payload, append(bytes.Clone(body), make([]byte, n)...), max); err != nil || !bytes.Equal(got.Payload, b.Payload) || !bytes.Equal(got.Sig, b.Sig) {
			t.Fatalf("an answer with %d zero bytes at its end: %v", n, err)
		}
	}

	got, err := ApplyMapDelta(a.Payload, body, max)
	if err != nil || !bytes.Equal(got.Payload, b.Payload) || !bytes.Equal(got.Sig, b.Sig) {
		t.Fatalf("the map made of the one before it is not the one that was signed: %v", err)
	}
	if m, err := got.Verify(pub); err != nil || m.Version != 2 {
		t.Fatalf("the map made of the one before it: %+v, %v", m, err)
	}
	if change := len(body) - len(b.Sig); change > len(b.Payload)/4 {
		t.Errorf("a new version number takes %d bytes besides the signature, of a map of %d", change, len(b.Payload))
	}
	// A chain of them.
	if got, err = ApplyMapDelta(got.Payload, c.Delta(b.Payload), max); err != nil {
		t.Fatal(err)
	}
	if m, err := got.Verify(pub); err != nil || m.Version != 3 || len(m.Peers) != 4 || m.Peers[3].Name != "eve" {
		t.Fatalf("two changes in a row: %+v, %v", m, err)
	}

	refused := func(what string, base, body []byte, max int) {
		t.Helper()
		if sm, err := ApplyMapDelta(base, body, max); !errors.Is(err, ErrMapDelta) || sm != nil {
			t.Errorf("%s: %v, want ErrMapDelta", what, err)
		}
	}
	refused("applied to another map", c.Payload, body, max)
	refused("applied to no map", nil, body, max)
	refused("larger than allowed", a.Payload, body, len(b.Payload)-1)
	for _, n := range []int{0, 31, 63, 64, 65, 66, 100, len(body) - 1} {
		refused("cut short", a.Payload, body[:n], max)
	}
	for _, i := range []int{0, 32, 64, 64 + 2 + len(b.Sig), len(body) - 1} { // both hashes, the signature's length, the change
		bad := bytes.Clone(body)
		bad[i] ^= 1
		refused("altered", a.Payload, bad, max)
	}
	long := binary.AppendUvarint(bytes.Clone(body[:64]), 1<<63)
	refused("a signature longer than the answer", a.Payload, append(long, body[66:]...), max)

	// The signature is carried, not checked: that is Verify's.
	bad := bytes.Clone(body)
	bad[100] ^= 1
	if got, err = ApplyMapDelta(a.Payload, bad, max); err != nil {
		t.Fatal(err)
	}
	if _, err := got.Verify(pub); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("a map with an altered signature: %v", err)
	}
}

// The map a request names is no part of the report, and an older
// coordinator, which drops the field when it reads the request, comes to
// the same digest as the client that sent it.
func TestReportDigestLeavesMapHashOut(t *testing.T) {
	r := SyncRequest{KnownVersion: 7, WGPort: 41820, ClientVersion: "v0.5.18", Caps: []string{SyncCapKEMHash, SyncCapReportHash, SyncCapMapDelta}}
	want := ReportDigest(r)
	r.MapHash = MapHash([]byte("a map"))
	if !bytes.Equal(ReportDigest(r), want) {
		t.Fatal("the digest of a report depends on the map the node holds")
	}
	b, _ := json.Marshal(r)
	var fields map[string]json.RawMessage
	json.Unmarshal(b, &fields)
	if _, ok := fields["map_hash"]; !ok {
		t.Fatalf("the request doesn't carry map_hash: %s", b)
	}
	delete(fields, "map_hash")
	b, _ = json.Marshal(fields)
	var old SyncRequest
	if err := json.Unmarshal(b, &old); err != nil || !bytes.Equal(ReportDigest(old), want) {
		t.Fatalf("the digest an older coordinator comes to is another one (%v)", err)
	}
}
