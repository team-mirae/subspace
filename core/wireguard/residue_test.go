// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"bytes"
	"fmt"
	"testing"
	"unsafe"
)

const residueSize = 16 << 10 // deeper than any call of a handshake reaches

// stackBelow copies the memory below its caller's frame: where the frames
// of the function that the caller called right before were. Go has no way to
// ask for it.
//
//go:norace
//go:nocheckptr
//go:noinline
func stackBelow(dst *[residueSize]byte) {
	var here byte
	for i := range dst {
		dst[i] = *(*byte)(unsafe.Add(unsafe.Pointer(&here), i-residueSize))
	}
}

// clearStack makes sure the stack is that deep, and overwrites it.
//
//go:noinline
func clearStack() {
	var b [2 * residueSize]byte
	overwrite(b[:])
}

//go:noinline
func overwrite(b []byte) { clear(b) }

// A handshake leaves nothing that its KDF made in the stack frames it is done
// with: not the transport keys, which are to be gone when the session is
// wiped, nor what they were made from. The outputs of the KDF used to be
// returned by value, and each frame they went through kept a copy.
func TestHandshakeLeavesNoKeysOnTheStack(t *testing.T) {
	const tries = 5
	look := new([residueSize]byte)
	found := map[string]int{}
	for range tries {
		p := newPair(t)
		psk := PresharedKey(hashOf(p.a.private[:], []byte("psk")))
		p.pa.SetPresharedKey(psk)
		p.pb.SetPresharedKey(psk)

		// What each step left is looked at once its secrets are known.
		left := map[string][]byte{}
		step := func(name string, f func()) {
			clearStack()
			f()
			stackBelow(look)
			left[name] = bytes.Clone(look[:])
		}
		var init, resp []byte
		var peer *Peer
		var ka *Keypair
		var err error
		step("CreateInitiation", func() { init, err = p.pa.CreateInitiation(1) })
		if err != nil {
			t.Fatal(err)
		}
		eph := p.pa.ephemeral
		step("ConsumeInitiation", func() { peer, err = p.b.ConsumeInitiation(init, p.lookupB) })
		if err != nil {
			t.Fatal(err)
		}
		step("CreateResponse", func() { resp, _, err = peer.CreateResponse(2) })
		if err != nil {
			t.Fatal(err)
		}
		step("ConsumeResponse", func() { ka, err = p.pa.ConsumeResponse(resp) })
		if err != nil {
			t.Fatal(err)
		}
		step("a refused initiation", func() { _, err = p.b.ConsumeInitiation(init, p.lookupB) })
		if err != ErrReplayedHS {
			t.Fatal(err)
		}

		// The same handshake once more, by the whitepaper, to know them.
		secrets := map[string][]byte{"the PSK": psk[:], "the static DH result": p.pa.ss[:]}
		c, n := initialChainKey, 0
		mix := func(input []byte, names ...string) {
			n++
			var t0 [32]byte
			hmacOf(&t0, c[:], input)
			secrets[fmt.Sprintf("the key of KDF %d", n)] = bytes.Clone(t0[:])
			var out [3][32]byte
			kdf(c[:], input, &out[0], &out[1], &out[2])
			for i, name := range names {
				secrets[fmt.Sprintf("%s of KDF %d", name, n)] = bytes.Clone(out[i][:])
			}
			c = out[0]
		}
		mixDH := func(private func(pub []byte) ([KeySize]byte, error), pub []byte, names ...string) {
			ss, err := private(pub)
			if err != nil {
				t.Fatal(err)
			}
			mix(ss[:], names...)
		}
		ephemeral := func(pub []byte) ([KeySize]byte, error) { return dh(eph, pub) }
		static := func(pub []byte) ([KeySize]byte, error) { return dh(p.a.static, pub) }
		remote, epub := p.b.public[:], resp[respEphemeral:respEmpty]
		c = initialChainKey
		var first [32]byte // public: made from the ephemeral key on the wire
		kdf(c[:], init[initEphemeral:initStatic], &first)
		c = first
		mixDH(ephemeral, remote, "the chaining key", "the AEAD key")
		mix(p.pa.ss[:], "the chaining key", "the AEAD key")
		mix(epub, "the chaining key")
		mixDH(ephemeral, epub, "the chaining key")
		mixDH(static, epub, "the chaining key")
		mix(psk[:], "the chaining key", "tau", "the AEAD key")
		mix(nil, "a transport key", "the other transport key")
		msg, err := ka.Seal(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		// (c is now the first of the two, the initiator's to send with.)
		if err := aeadOpen(nil, &c, msg[MessageTransportHeaderSize:], nil); err != nil {
			t.Fatal("this test derives other keys than the handshake:", err)
		}

		for name, stack := range left {
			for what, s := range secrets {
				// Half of one is enough to be found: a later call may have
				// written over the rest.
				if bytes.Contains(stack, s[:16]) || bytes.Contains(stack, s[16:]) {
					found[name+" left "+what]++
				}
			}
		}
	}
	// The runtime may write over the stack between a step and the look at
	// it, and so hide something, but what a step leaves is there again the
	// next time.
	for what, times := range found {
		t.Errorf("%s on the stack (%d of %d handshakes)", what, times, tries)
	}
}
