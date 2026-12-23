// SPDX-License-Identifier: BSD-2-Clause

package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/crypto/suite"
	"github.com/team-mirae/subspace/core/delta"
)

// twoAnswers is a coordinator that answers a sync with what the test hands
// it: the first request with one answer, the second with another. A third
// request is an error (SyncReport asks at most twice on a new Client).
type twoAnswers struct {
	reqs  []api.SyncRequest
	ctype [2]string
	body  [2][]byte
}

func (a *twoAnswers) RoundTrip(r *http.Request) (*http.Response, error) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	var req api.SyncRequest
	if err := json.Unmarshal(b, &req); err != nil {
		return nil, err
	}
	if len(a.reqs) == 2 {
		return nil, errors.New("a third request")
	}
	i := len(a.reqs)
	a.reqs = append(a.reqs, req)
	h := http.Header{}
	h.Set("Content-Type", a.ctype[i])
	h.Set(api.HeaderSyncCaps, api.SyncCapKEMHash+", "+api.SyncCapReportHash+", "+api.SyncCapMapDelta)
	return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Proto: "HTTP/2.0", ProtoMajor: 2, Header: h,
		Body: io.NopCloser(bytes.NewReader(a.body[i])), ContentLength: int64(len(a.body[i])), Request: r}, nil
}

// refApply is core/delta's Apply written from the format's description
// (core/delta/delta.go, package comment), with no thought for speed: the
// steps of a patch, each new bytes and then a copy from old.
func refApply(old, patch []byte, max int) ([]byte, bool) {
	out := []byte{}
	for len(patch) > 0 {
		n, l := binary.Uvarint(patch)
		if l <= 0 {
			return nil, false
		}
		patch = patch[l:]
		if n > uint64(len(patch)) {
			return nil, false
		}
		out = append(out, patch[:n]...)
		patch = patch[n:]
		if len(out) > max {
			return nil, false
		}
		if len(patch) == 0 {
			break
		}
		m, l := binary.Uvarint(patch)
		if l <= 0 {
			return nil, false
		}
		patch = patch[l:]
		if m == 0 {
			continue
		}
		off, l := binary.Uvarint(patch)
		if l <= 0 {
			return nil, false
		}
		patch = patch[l:]
		if off > uint64(len(old)) || m > uint64(len(old))-off {
			return nil, false
		}
		out = append(out, old[off:off+m]...)
		if len(out) > max {
			return nil, false
		}
	}
	return out, true
}

// fuzzMaps are maps a coordinator signed, each the one before it with a
// change, and the key they verify with. The payloads are the same in every
// run (so that the corpus keeps its worth); the key and signatures are not.
func fuzzMaps(tb testing.TB) (signed []api.SignedNetMap, pub []byte) {
	sx1, err := suite.Lookup(suite.SX1)
	if err != nil {
		tb.Fatal(err)
	}
	key, err := sx1.Signature().GenerateKey()
	if err != nil {
		tb.Fatal(err)
	}
	issued := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	mk := func(version uint64, names ...string) api.SignedNetMap {
		m := &api.NetMap{Version: version, Issued: issued.Add(time.Duration(version) * time.Minute), LeaseExpires: issued.Add(24 * time.Hour),
			MeshDomain: "subspace.example.com", Self: api.Self{NodeID: "self"}}
		for _, n := range names {
			m.Peers = append(m.Peers, api.Peer{NodeID: n, Name: n, FQDN: n + ".core.subspace.example.com", WGPublicKey: bytes.Repeat([]byte(n[:1]), 32)})
		}
		sm, err := api.SignNetMap(key, m)
		if err != nil {
			tb.Fatal(err)
		}
		return sm
	}
	return []api.SignedNetMap{
		mk(1, "ada", "bob", "cyd", "dan"),
		mk(2, "ada", "bob", "cyd", "dan"),
		mk(3, "ada", "bob", "dan", "eve"),
		mk(4, "ada", "bob", "dan", "eve", "fay", "gus", "hal", "ivy", "jon", "kim", "lea", "max"),
	}, suite.Tag(suite.SX1, key.Public().Bytes())
}

// deltaBody is the body of an answer of type api.ContentTypeMapDelta, put
// together by hand.
func deltaBody(from, to, sig, change []byte) []byte {
	out := append(bytes.Clone(from), to...)
	out = binary.AppendUvarint(out, uint64(len(sig)))
	return append(append(out, sig...), change...)
}

// FuzzSyncMapDelta is a coordinator, or whoever stands where it should be,
// that answers a node's sync with a map "as what changed" made of any bytes.
// The node holds a signed map and asks through the real client
// (Client.SyncReport, with the HTTP exchange played by twoAnswers).
//
// What must hold, whatever comes:
//   - no panic, and at most two requests: the second, after changes that
//     don't fit, names no map and none are offered for deltaRetry;
//   - changes are taken only if they are to the map held (its hash) and
//     make the map they name (its hash), which is then exactly what the
//     format says the changes make (refApply), and no longer than maxAnswer;
//   - whatever is returned verifies with the coordinator's key only if it is,
//     byte for byte, a payload that key signed;
//   - api.ApplyMapDelta with any bound never returns more than the bound, and
//     takes exactly what refApply takes;
//   - any two payloads have a delta that makes the one of the other, with the
//     signature carried.
//
// An answer is put together from the input's parts, so that inputs stay
// small (a real signature alone is 3 kB): hashes (two of 32 bytes), the signature and the
// changes. flags say what the harness fills in:
//
//	bit 0  the hash of the map held, in place of the first hash
//	bit 1  the hash of what the changes really make, in place of the second
//	bit 2  the node holds no map
//	bit 3  the coordinator's own signature of the map the changes make, if
//	       it signed that one, in place of sig
//	bit 4  the answer is hashes and change as they are, nothing put between
//	bit 5  what the client asks for next is answered with one of the signed
//	       maps whole (bits 8-9), in place of second
//	bits 6-7  the map held
func FuzzSyncMapDelta(f *testing.F) {
	signed, pub := fuzzMaps(f)
	bySum := map[[sha256.Size]byte]int{}
	for i, sm := range signed {
		bySum[sha256.Sum256(sm.Payload)] = i
	}
	whole := make([][]byte, len(signed))
	for i := range signed {
		whole[i], _ = json.Marshal(signed[i])
	}
	change := func(from, to int) []byte {
		c := delta.Make(signed[from].Payload, signed[to].Payload)
		if got, ok := refApply(signed[from].Payload, c, maxAnswer); !ok || !bytes.Equal(got, signed[to].Payload) {
			f.Fatal("refApply doesn't make the map of real changes")
		}
		return c
	}
	const held = 6 // where flags name the map held
	f.Add(change(0, 1), []byte{}, []byte{}, []byte{}, uint16(1|2|8), uint16(4096))
	f.Add(change(1, 2), []byte{}, []byte("sig"), []byte("{}"), uint16(1|2|8|1<<held), uint16(700))
	f.Add(change(2, 3), []byte{}, []byte("sig"), []byte("{}"), uint16(1|2|8|2<<held), uint16(65535))
	f.Add(change(3, 0), []byte{}, []byte("sig"), []byte("{}"), uint16(1|2|8|3<<held), uint16(65535))
	f.Add(change(0, 1), []byte{}, []byte("sig"), []byte("{}"), uint16(1|2), uint16(100))
	f.Add(change(0, 1), []byte{}, []byte("sig"), []byte("{}"), uint16(1|32|1<<8), uint16(4096))
	f.Add(change(0, 1), bytes.Repeat([]byte{1}, 64), []byte("sig"), []byte(`{"payload":"e30=","sig":"AA=="}`), uint16(2), uint16(4096))
	f.Add(change(0, 1), []byte{}, []byte("sig"), []byte("{}"), uint16(1|2|4|8), uint16(4096))
	// Copies only: the held map three times over.
	f.Add([]byte{0, 0x80, 2, 0, 0, 0x80, 2, 0, 0, 0x80, 2, 0}, []byte{}, []byte("sig"), []byte("{}"), uint16(1|2), uint16(1000))
	// The answer as it is: hashes, a signature of 3 bytes, changes.
	f.Add(append([]byte{3, 's', 'i', 'g'}, change(0, 1)...), make([]byte, 64), []byte{}, []byte("{}"), uint16(1|2|16), uint16(4096))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1}, make([]byte, 64), []byte{}, []byte("{}"), uint16(1|16), uint16(0))
	f.Add([]byte{}, []byte{}, []byte{}, []byte{}, uint16(0), uint16(0))
	for i, sm := range signed {
		if m, err := sm.Verify(pub); err != nil || m.Version != uint64(i+1) {
			f.Fatalf("signed map %d doesn't verify: %v", i, err)
		}
	}
	ctx := context.Background()
	zeros := make([]byte, 256)
	f.Fuzz(func(t *testing.T, change, hashes, sig, second []byte, flags, max uint16) {
		if len(change) > 512 || len(hashes) > 96 || len(sig) > 64 || len(second) > 512 {
			return // long inputs say nothing more, and take longer
		}
		holding := &signed[int(flags>>held)%len(signed)]
		base := holding.Payload
		if flags&32 != 0 {
			second = whole[int(flags>>8)%len(whole)]
		}
		// The answer. What it makes is told with refApply first: the hash
		// and the signature the harness fills in depend on it.
		var body []byte
		var want []byte
		parsed, fits := false, false
		if flags&16 != 0 {
			body = append(bytes.Clone(hashes), change...)
			if len(body) >= 2*sha256.Size {
				if n, l := binary.Uvarint(body[2*sha256.Size:]); l > 0 && n <= uint64(len(body)-2*sha256.Size-l) {
					at := 2*sha256.Size + l
					sig, change, parsed = body[at:at+int(n)], body[at+int(n):], true
				}
			}
		} else {
			parsed = true
		}
		if parsed {
			want, fits = refApply(base, change, maxAnswer)
		}
		if i, ok := bySum[sha256.Sum256(want)]; parsed && fits && ok && flags&8 != 0 && flags&16 == 0 {
			sig = signed[i].Sig
		}
		if flags&16 == 0 {
			var h [2 * sha256.Size]byte
			copy(h[:], hashes)
			body = deltaBody(h[:sha256.Size], h[sha256.Size:], sig, change)
		}
		if len(body) >= 2*sha256.Size {
			if flags&1 != 0 {
				copy(body, api.MapHash(base))
			}
			if flags&2 != 0 && fits {
				copy(body[sha256.Size:], api.MapHash(want))
			}
		}
		// Whether the answer is one a client may take: to the map held, and
		// making the map it names.
		good := parsed && fits && bytes.Equal(body[:sha256.Size], api.MapHash(base)) && bytes.Equal(body[sha256.Size:2*sha256.Size], api.MapHash(want))

		// 1. api.ApplyMapDelta with a bound of its own.
		bound := int(max)
		sm, err := api.ApplyMapDelta(base, body, bound)
		switch {
		case err != nil && (sm != nil || !errors.Is(err, api.ErrMapDelta)):
			t.Fatalf("ApplyMapDelta: %v, %v: want nothing and an ErrMapDelta", sm, err)
		case err == nil && len(sm.Payload) > bound:
			t.Fatalf("ApplyMapDelta made %d bytes with a bound of %d", len(sm.Payload), bound)
		case (err == nil) != (good && len(want) <= bound):
			t.Fatalf("ApplyMapDelta: %v; by the format the answer is good: %v, and makes %d bytes (bound %d)", err, good, len(want), bound)
		case err == nil && (!bytes.Equal(sm.Payload, want) || !bytes.Equal(sm.Sig, sig)):
			t.Fatalf("ApplyMapDelta made another payload or signature than the answer says")
		}

		// 2. The client: SyncReport with the answer, and "second" for the
		// answer to what it asks next.
		rt := &twoAnswers{ctype: [2]string{api.ContentTypeMapDelta, "application/json"}, body: [2][]byte{body, second}}
		c := &Client{Server: "https://master.invalid", http: &http.Client{Transport: rt}}
		holds := holding
		if flags&4 != 0 {
			holds = nil
		}
		got, err := c.SyncReport(ctx, api.SyncRequest{KnownVersion: 1, WGPort: 51820, PQPort: 51821, Caps: []string{api.SyncCapKEMHash}}, holds)
		if len(rt.reqs) == 0 || len(rt.reqs) > 2 {
			t.Fatalf("%d requests", len(rt.reqs))
		}
		first := rt.reqs[0]
		if !api.HasCap(first.Caps, api.SyncCapMapDelta) || !api.HasCap(first.Caps, api.SyncCapReportHash) {
			t.Fatalf("the request lists %v", first.Caps)
		}
		if holds == nil && len(first.MapHash) != 0 || holds != nil && !bytes.Equal(first.MapHash, api.MapHash(base)) {
			t.Fatalf("the request names the map %x", first.MapHash)
		}
		taken := good && holds != nil // the changes are taken
		c.mu.Lock()
		wholeUntil := c.wholeUntil
		c.mu.Unlock()
		if taken {
			if err != nil || len(rt.reqs) != 1 || !bytes.Equal(got.Payload, want) || !bytes.Equal(got.Sig, sig) || len(got.Payload) > maxAnswer {
				t.Fatalf("good changes: %v after %d requests", err, len(rt.reqs))
			}
			if !wholeUntil.IsZero() {
				t.Fatal("good changes, and maps are asked for whole afterwards")
			}
		} else {
			// The changes don't fit: the map is asked for whole, at once and
			// for a while, and what comes then is JSON or nothing.
			if len(rt.reqs) != 2 || len(rt.reqs[1].MapHash) != 0 {
				t.Fatalf("changes that don't fit: %d requests, the last naming %x (%v)", len(rt.reqs), rt.reqs[len(rt.reqs)-1].MapHash, err)
			}
			if d := time.Until(wholeUntil); d < deltaRetry/2 || d > deltaRetry {
				t.Fatalf("changes that don't fit: maps are asked for whole for %v", d)
			}
			var js api.SignedNetMap
			if jerr := json.Unmarshal(second, &js); (jerr == nil) != (err == nil) {
				t.Fatalf("the map sent whole: %v, as JSON: %v", err, jerr)
			} else if err == nil && (!bytes.Equal(got.Payload, js.Payload) || !bytes.Equal(got.Sig, js.Sig)) {
				t.Fatal("the map sent whole is not the one returned")
			}
			if errors.Is(err, api.ErrMapDelta) {
				t.Fatalf("SyncReport: %v", err)
			}
		}
		// 3. Nothing passes for the coordinator's that it didn't sign.
		if err == nil {
			if got == nil {
				t.Fatal("neither a map nor an error")
			}
			// (A signed map with its own signature verifies: that was seen
			// before the fuzzing began, and verifying it every time is most
			// of what an execution would cost.)
			if i, isSigned := bySum[sha256.Sum256(got.Payload)]; !isSigned || !bytes.Equal(got.Sig, signed[i].Sig) {
				if _, verr := got.Verify(pub); verr == nil && !isSigned {
					t.Fatalf("a payload the coordinator never signed verifies: %q", got.Payload)
				}
			}
		}

		// 4. There and back: the changes from any payload to any other, as
		// the coordinator makes them. Its answer ends in a random number of
		// zero bytes; they are checked and cut off here, so that the same
		// input always runs the same code (the fuzzer tells inputs apart by
		// the code they run).
		made := api.SignedNetMap{Payload: second, Sig: hashes}
		d := made.Delta(change)
		n := 2*sha256.Size + len(binary.AppendUvarint(nil, uint64(len(hashes)))) + len(hashes) + len(delta.Make(change, second))
		if n > len(d) || len(d)-n > 255 || !bytes.Equal(d[n:], zeros[:len(d)-n]) {
			t.Fatalf("an answer of %d bytes for changes of %d", len(d), n)
		}
		back, err := api.ApplyMapDelta(change, d[:n], len(second))
		if err != nil || !bytes.Equal(back.Payload, second) || !bytes.Equal(back.Sig, hashes) {
			t.Fatalf("there and back: %v", err)
		}
		if len(second) > 0 {
			if sm, err := api.ApplyMapDelta(change, d[:n], len(second)-1); err == nil || sm != nil {
				t.Fatal("there and back with a bound one byte short: taken")
			}
		}
	})
}

// The client's own bound: changes that would make more than maxAnswer are
// refused without making it. (No fuzzing reaches 64 MiB.)
func TestMapDeltaBoundAtTheClientsLimit(t *testing.T) {
	base := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
	var change []byte
	step := binary.AppendUvarint(binary.AppendUvarint([]byte{0}, uint64(len(base))), 0)
	for range maxAnswer/len(base) + 1 {
		change = append(change, step...)
	}
	fill := func(n int) []byte {
		c := bytes.Clone(change[:n*len(step)])
		want, ok := refApply(base, c, 1<<40)
		if !ok || len(want) != n*len(base) {
			t.Fatalf("the test's own changes: %d bytes", len(want))
		}
		return deltaBody(api.MapHash(base), api.MapHash(want), []byte("sig"), c)
	}
	a := syncAnswer{held: &api.SignedNetMap{Payload: base}}
	if err := a.read(api.ContentTypeMapDelta, fill(maxAnswer/len(base))); err != nil || len(a.sm.Payload) != maxAnswer {
		t.Fatalf("changes that make exactly the bound: %d bytes, %v", len(a.sm.Payload), err)
	}
	a = syncAnswer{held: &api.SignedNetMap{Payload: base}}
	if err := a.read(api.ContentTypeMapDelta, fill(maxAnswer/len(base)+1)); !errors.Is(err, api.ErrMapDelta) || a.sm.Payload != nil {
		t.Fatalf("changes that make one copy more: %d bytes, %v", len(a.sm.Payload), err)
	}
}
