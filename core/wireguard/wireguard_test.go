// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

type pair struct {
	a, b   *Local
	pa, pb *Peer // pa: a's view of b; pb: b's view of a
	now    time.Time
}

func newPair(t *testing.T) *pair {
	t.Helper()
	ka, _ := GeneratePrivateKey(nil)
	kb, _ := GeneratePrivateKey(nil)
	a, err := NewLocal(ka)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewLocal(kb)
	p := &pair{a: a, b: b, now: time.Unix(1_800_000_000, 0)}
	clock := func() time.Time { return p.now }
	a.Now, b.Now = clock, clock
	p.pa = a.NewPeer(b.Public())
	p.pb = b.NewPeer(a.Public())
	return p
}

func (p *pair) lookupB(k PublicKey) *Peer {
	if k.Equal(p.pb.Remote()) {
		return p.pb
	}
	return nil
}

func (p *pair) handshake(t *testing.T) (ka, kb *Keypair) {
	t.Helper()
	init, err := p.pa.CreateInitiation(11)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := p.b.ConsumeInitiation(init, p.lookupB)
	if err != nil {
		t.Fatal(err)
	}
	resp, kb, err := peer.CreateResponse(22)
	if err != nil {
		t.Fatal(err)
	}
	ka, err = p.pa.ConsumeResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	return ka, kb
}

func TestHandshakeAndTransport(t *testing.T) {
	for _, withPSK := range []bool{false, true} {
		p := newPair(t)
		if withPSK {
			psk := PresharedKey{1, 2, 3}
			p.pa.SetPresharedKey(psk)
			p.pb.SetPresharedKey(psk)
		}
		ka, kb := p.handshake(t)
		if ka.LocalIndex != 11 || ka.RemoteIndex != 22 || kb.LocalIndex != 22 || kb.RemoteIndex != 11 {
			t.Fatalf("indices: a=%d/%d b=%d/%d", ka.LocalIndex, ka.RemoteIndex, kb.LocalIndex, kb.RemoteIndex)
		}
		// Responder must not send before hearing from the initiator.
		if _, err := kb.Seal(nil, []byte("early")); !errors.Is(err, ErrNotConfirmed) {
			t.Fatalf("responder sent before confirmation: %v", err)
		}
		msg, err := ka.Seal(nil, []byte("hello from a"))
		if err != nil {
			t.Fatal(err)
		}
		if len(msg) != MessageTransportHeaderSize+16+16 {
			t.Fatalf("padding: len %d", len(msg))
		}
		pt, err := kb.Open(nil, msg)
		if err != nil || !bytes.HasPrefix(pt, []byte("hello from a")) || len(pt) != 16 {
			t.Fatalf("open: %v %q", err, pt)
		}
		back, err := kb.Seal(nil, []byte("hi a"))
		if err != nil {
			t.Fatal(err)
		}
		if pt, err := ka.Open(nil, back); err != nil || !bytes.HasPrefix(pt, []byte("hi a")) {
			t.Fatalf("reverse: %v", err)
		}
		// Keepalive.
		ke, _ := ka.Seal(nil, nil)
		if pt, err := kb.Open(nil, ke); err != nil || len(pt) != 0 {
			t.Fatalf("keepalive: %v len %d", err, len(pt))
		}
		// Replay of an accepted packet.
		if _, err := kb.Open(nil, msg); !errors.Is(err, ErrReplay) {
			t.Fatalf("replay accepted: %v", err)
		}
		// Tampering.
		bad := bytes.Clone(back)
		bad[len(bad)-1] ^= 1
		if _, err := ka.Open(nil, bad); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("tamper: %v", err)
		}
	}
}

func TestPSKMismatchFails(t *testing.T) {
	p := newPair(t)
	p.pa.SetPresharedKey(PresharedKey{1})
	p.pb.SetPresharedKey(PresharedKey{2})
	init, _ := p.pa.CreateInitiation(1)
	peer, err := p.b.ConsumeInitiation(init, p.lookupB)
	if err != nil {
		t.Fatal(err) // the initiation itself does not depend on the PSK
	}
	resp, _, _ := peer.CreateResponse(2)
	if _, err := p.pa.ConsumeResponse(resp); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("PSK mismatch not detected: %v", err)
	}
}

func TestInitiationChecks(t *testing.T) {
	p := newPair(t)
	init, _ := p.pa.CreateInitiation(1)

	bad := bytes.Clone(init)
	bad[initMAC1] ^= 1
	if _, err := p.b.ConsumeInitiation(bad, p.lookupB); !errors.Is(err, ErrBadMAC1) {
		t.Fatalf("bad mac1: %v", err)
	}
	if _, err := p.b.ConsumeInitiation(init, func(PublicKey) *Peer { return nil }); !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("unknown peer: %v", err)
	}
	if _, err := p.b.ConsumeInitiation(init, p.lookupB); err != nil {
		t.Fatal(err)
	}
	// The exact same initiation again: stale timestamp.
	p.now = p.now.Add(time.Second)
	if _, err := p.b.ConsumeInitiation(init, p.lookupB); !errors.Is(err, ErrReplayedHS) {
		t.Fatalf("replayed initiation: %v", err)
	}
	// A fresh initiation too soon after the last accepted one.
	p.now = p.now.Add(time.Second)
	init2, _ := p.pa.CreateInitiation(2)
	if _, err := p.b.ConsumeInitiation(init2, p.lookupB); err != nil {
		t.Fatal(err)
	}
	// 17 ms later: past the ~16.8 ms timestamp whitening bucket, so the
	// timestamp is newer, but inside the 20 ms flood interval.
	p.now = p.now.Add(17 * time.Millisecond)
	init3, _ := p.pa.CreateInitiation(3)
	if _, err := p.b.ConsumeInitiation(init3, p.lookupB); !errors.Is(err, ErrFlood) {
		t.Fatalf("initiation within the flood interval: %v", err)
	}
	// After the interval it is accepted.
	p.now = p.now.Add(HandshakeInitiationRate)
	init4, _ := p.pa.CreateInitiation(4)
	if _, err := p.b.ConsumeInitiation(init4, p.lookupB); err != nil {
		t.Fatal(err)
	}
}

func TestResponseChecks(t *testing.T) {
	p := newPair(t)
	init, _ := p.pa.CreateInitiation(5)
	peer, _ := p.b.ConsumeInitiation(init, p.lookupB)
	resp, _, _ := peer.CreateResponse(6)

	wrong := bytes.Clone(resp)
	wrong[8] ^= 1 // receiver index
	// Fix mac1 so we test the index check, not mac1.
	m := macOf(p.pa.local.mac1Key[:], wrong[:respMAC1])
	copy(wrong[respMAC1:], m[:])
	if _, err := p.pa.ConsumeResponse(wrong); !errors.Is(err, ErrWrongReceiver) {
		t.Fatalf("wrong receiver: %v", err)
	}
	if _, err := p.pa.ConsumeResponse(resp); err != nil {
		t.Fatal(err)
	}
	// State is reset: the same response cannot be consumed twice.
	if _, err := p.pa.ConsumeResponse(resp); !errors.Is(err, ErrUnexpectedState) {
		t.Fatalf("double consume: %v", err)
	}
}

func TestLowOrderEphemeralRejected(t *testing.T) {
	p := newPair(t)
	init, _ := p.pa.CreateInitiation(1)
	clear(init[initEphemeral:initStatic]) // all-zero point: X25519 output is zero
	m := macOf(p.b.mac1Key[:], init[:initMAC1])
	copy(init[initMAC1:], m[:])
	if _, err := p.b.ConsumeInitiation(init, p.lookupB); !errors.Is(err, errBadPoint) {
		t.Fatalf("low-order ephemeral: %v", err)
	}
}

func TestCookieFlow(t *testing.T) {
	p := newPair(t)
	src := []byte{192, 0, 2, 1, 0xca, 0x6c}
	init, _ := p.pa.CreateInitiation(9)
	ok, need := p.b.CheckMACs(init, src, false)
	if !ok || need {
		t.Fatal("mac1 should pass when not under load")
	}
	ok, need = p.b.CheckMACs(init, src, true)
	if ok || !need {
		t.Fatal("under load without cookie must ask for one")
	}
	reply, err := p.b.CreateCookieReply(init, src)
	if err != nil {
		t.Fatal(err)
	}
	if idx, _ := ReceiverIndex(reply); idx != 9 {
		t.Fatalf("cookie reply receiver %d", idx)
	}
	if err := p.pa.ConsumeCookieReply(reply); err != nil {
		t.Fatal(err)
	}
	p.now = p.now.Add(time.Second)
	init2, _ := p.pa.CreateInitiation(10)
	if ok, _ := p.b.CheckMACs(init2, src, true); !ok {
		t.Fatal("mac2 with cookie rejected")
	}
	if ok, _ := p.b.CheckMACs(init2, []byte{192, 0, 2, 2, 0xca, 0x6c}, true); ok {
		t.Fatal("cookie accepted from another address")
	}
	// A cookie reply not bound to our last mac1 is rejected.
	reply[40] ^= 1
	if err := p.pa.ConsumeCookieReply(reply); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("tampered cookie reply: %v", err)
	}
}

func TestReplayFilter(t *testing.T) {
	var f ReplayFilter
	for _, n := range []uint64{0, 1, 2, 5, 4, 3} {
		if !f.Check(n) {
			t.Fatalf("%d rejected", n)
		}
	}
	if f.Check(3) {
		t.Fatal("duplicate accepted")
	}
	if !f.Check(replayWindowSize + 5) {
		t.Fatal("jump rejected")
	}
	if f.Check(4) {
		t.Fatal("counter outside window accepted")
	}
	if !f.Check(6) {
		t.Fatal("counter at window edge rejected")
	}
	if !f.Check(1 << 40) {
		t.Fatal("large jump rejected")
	}
	if !f.Check(1<<40 - 100) {
		t.Fatal("in-window counter after big jump rejected")
	}
	if f.Check(replayWindowSize + 5) {
		t.Fatal("old counter accepted after big jump")
	}
}

func TestKeyEncoding(t *testing.T) {
	k, _ := GeneratePrivateKey(nil)
	k2, err := ParsePrivateKey(k.Base64())
	if err != nil || k2 != k {
		t.Fatal("private key round trip")
	}
	pub, err := ParsePublicKey(k.Public().String())
	if err != nil || pub != k.Public() {
		t.Fatal("public key round trip")
	}
	if _, err := ParsePublicKey("short"); err == nil {
		t.Fatal("bad key accepted")
	}
	if k.String() == k.Base64() {
		t.Fatal("String must not reveal the private key")
	}
}

// Known answer: X25519 of the RFC 7748 §6.1 Alice key, so key derivation
// matches wg(8) (which also clamps).
func TestPublicKeyRFC7748(t *testing.T) {
	priv, _ := ParsePrivateKey("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=")
	want := "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
	if got := priv.Public().String(); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}
