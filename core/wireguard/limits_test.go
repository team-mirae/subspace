// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
)

// forge makes a transport message for kp with counter n under key.
func forge(kp *Keypair, key *chacha20poly1305.Key, n uint64, body []byte) []byte {
	msg := make([]byte, MessageTransportHeaderSize, MessageTransportMinSize+len(body))
	msg[0] = MessageTransportType
	binary.LittleEndian.PutUint32(msg[4:], kp.LocalIndex)
	binary.LittleEndian.PutUint64(msg[8:], n)
	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], n)
	return key.Seal(msg, &nonce, body, nil)
}

// A session's counter is its nonce: it is 64 bits wide in the message and
// in the cipher, stops for good at RejectAfterMessages, and a message past
// that is not taken either (WireGuard whitepaper §6.1, §6.2).
func TestCounterLimits(t *testing.T) {
	ka, kb := newPair(t).handshake(t)
	pass := func(want uint64) {
		t.Helper()
		msg, err := ka.Seal(nil, []byte("packet"))
		if err != nil {
			t.Fatalf("counter %d: %v", want, err)
		}
		if n := binary.LittleEndian.Uint64(msg[8:16]); n != want {
			t.Fatalf("sent counter %d, want %d", n, want)
		}
		if _, err := kb.Open(nil, msg); err != nil {
			t.Fatalf("counter %d: %v", want, err)
		}
	}
	pass(0)
	ka.sendCounter.Store(1<<32 - 1)
	pass(1<<32 - 1)
	pass(1 << 32)
	pass(1<<32 + 1)
	ka.sendCounter.Store(RejectAfterMessages - 1)
	pass(RejectAfterMessages - 1)
	for range 3 {
		if _, err := ka.Seal(nil, []byte("packet")); !errors.Is(err, ErrExhausted) {
			t.Fatalf("past the limit: %v", err)
		}
		if n := ka.SendCounter(); n != RejectAfterMessages {
			t.Fatalf("the counter went on to %d", n)
		}
	}
	for _, n := range []uint64{RejectAfterMessages, 1<<64 - 1} {
		if _, err := kb.Open(nil, forge(kb, &ka.send, n, nil)); !errors.Is(err, ErrReplay) {
			t.Fatalf("a message with counter %d: %v", n, err)
		}
	}
}

// Goroutines sealing on one session never get the same counter.
func TestCountersAreUsedOnce(t *testing.T) {
	ka, _ := newPair(t).handshake(t)
	const workers, each = 8, 2000
	var got [workers][each]uint64
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 0, 64)
			for i := range each {
				msg, err := ka.Seal(buf, nil)
				if err != nil {
					t.Error(err)
					return
				}
				got[w][i] = binary.LittleEndian.Uint64(msg[8:16])
			}
		}()
	}
	wg.Wait()
	seen := make(map[uint64]bool, workers*each)
	for w := range got {
		for _, n := range got[w] {
			if seen[n] {
				t.Fatalf("counter %d was used twice", n)
			}
			seen[n] = true
		}
	}
}

// A message that is not authentic, a keepalive included, changes nothing:
// it does not confirm the session, and its counter does not move the replay
// window.
func TestForgedMessageChangesNothing(t *testing.T) {
	ka, kb := newPair(t).handshake(t)
	first, _ := ka.Seal(nil, nil)
	var other chacha20poly1305.Key
	other.SetKey(&[32]byte{1})
	for _, body := range [][]byte{nil, make([]byte, 16)} {
		if _, err := kb.Open(nil, forge(kb, &other, 1<<40, body)); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("forged message of %d bytes: %v", len(body), err)
		}
	}
	if kb.Confirmed() || kb.replay != (ReplayFilter{}) {
		t.Fatal("a forged message changed the session")
	}
	if _, err := kb.Open(nil, first); err != nil || !kb.Confirmed() {
		t.Fatalf("the real one after it: %v", err)
	}
}

// One initiation gives its sender one session. A second session from the
// same response would have the same keys with the counter at zero again,
// so of several goroutines given it only one gets a session, and the
// response to an initiation that was replaced gives none.
func TestOneSessionPerInitiation(t *testing.T) {
	p := newPair(t)
	for range 20 {
		p.now = p.now.Add(RekeyTimeout)
		init, err := p.pa.CreateInitiation(5)
		if err != nil {
			t.Fatal(err)
		}
		peer, err := p.b.ConsumeInitiation(init, p.lookupB)
		if err != nil {
			t.Fatal(err)
		}
		resp, _, err := peer.CreateResponse(6)
		if err != nil {
			t.Fatal(err)
		}
		const workers = 8
		var kps [workers]*Keypair
		var wg sync.WaitGroup
		for w := range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				kps[w], _ = p.pa.ConsumeResponse(resp)
			}()
		}
		wg.Wait()
		sessions := 0
		for _, kp := range kps {
			if kp != nil {
				sessions++
			}
		}
		if sessions != 1 {
			t.Fatalf("%d sessions from one response", sessions)
		}
	}
	for _, next := range []uint32{8, 7} { // under another index, and under the same
		p.now = p.now.Add(RekeyTimeout)
		init, _ := p.pa.CreateInitiation(7)
		peer, err := p.b.ConsumeInitiation(init, p.lookupB)
		if err != nil {
			t.Fatal(err)
		}
		resp, _, err := peer.CreateResponse(9)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.pa.CreateInitiation(next); err != nil {
			t.Fatal(err)
		}
		if kp, err := p.pa.ConsumeResponse(resp); err == nil || kp != nil {
			t.Fatalf("a response to a replaced initiation gave a session (next index %d)", next)
		}
	}
}
