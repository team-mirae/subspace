// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"
)

// The Diffie-Hellman results of a handshake are not left on the heap, where
// crypto/ecdh puts them, and of an ephemeral key only the copy inside
// crypto/ecdh's own key is, which can't be cleared. The garbage collector is
// off here, so every buffer the handshake used is in the heap dump. What to
// look for is computed after the dump.
func TestHandshakeLeavesNoDHResultsOnTheHeap(t *testing.T) {
	p := newPair(t)
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	init, err := p.pa.CreateInitiation(1)
	if err != nil {
		t.Fatal(err)
	}
	eph := p.pa.ephemeral
	peer, err := p.b.ConsumeInitiation(init, p.lookupB)
	if err != nil {
		t.Fatal(err)
	}
	resp, _, err := peer.CreateResponse(2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.pa.ConsumeResponse(resp); err != nil {
		t.Fatal(err)
	}

	f, err := os.Create(filepath.Join(t.TempDir(), "heap"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	debug.WriteHeapDump(f.Fd())
	dump, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(dump, resp) {
		t.Fatal("the response is not in the dump, so this test sees nothing")
	}

	epub := resp[respEphemeral:respEmpty]
	for name, ss := range map[string]func() ([KeySize]byte, error){
		"es": func() ([KeySize]byte, error) { return dh(eph, p.b.public[:]) },
		"ee": func() ([KeySize]byte, error) { return dh(eph, epub) },
		"se": func() ([KeySize]byte, error) { return dh(p.a.static, epub) },
	} {
		s, err := ss()
		if err != nil {
			t.Fatal(err)
		}
		if n := bytes.Count(dump, s[:]); n != 0 {
			t.Errorf("the DH result %s is on the heap %d times", name, n)
		}
	}
	if n := bytes.Count(dump, eph.Bytes()); n != 1 {
		t.Errorf("the initiator's ephemeral private key is on the heap %d times, want once", n)
	}
}
