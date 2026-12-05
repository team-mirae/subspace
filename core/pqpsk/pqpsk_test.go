// SPDX-License-Identifier: BSD-2-Clause

package pqpsk

import (
	"bytes"
	"sync"
	"testing"

	"github.com/team-mirae/subspace/core/wireguard"
)

func node(t *testing.T) *Static {
	k, _ := wireguard.GeneratePrivateKey(nil)
	s, err := GenerateStatic(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func lookupOf(peers ...*Static) func(wireguard.PublicKey) ([]byte, bool) {
	return func(k wireguard.PublicKey) ([]byte, bool) {
		for _, p := range peers {
			if p.WG == k {
				return p.Public(), true
			}
		}
		return nil, false
	}
}

// exchange runs Init and Resp2 and returns both sides' view.
func exchange(t *testing.T, a, b *Static, lookup func(wireguard.PublicKey) ([]byte, bool)) (init, resp []byte, ia, rb *Confirmed) {
	t.Helper()
	init, pend, err := a.Initiate2(b.WG, b.Public())
	if err != nil {
		t.Fatal(err)
	}
	resp, rb, err = b.Respond2(init, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if ia, err = a.Finish2(pend, resp); err != nil {
		t.Fatal(err)
	}
	return init, resp, ia, rb
}

func TestExchange(t *testing.T) {
	a, b := node(t), node(t)
	init, resp, ia, rb := exchange(t, a, b, lookupOf(a))
	if len(init) != InitSize || len(resp) != RespSize {
		t.Fatalf("sizes %d, %d", len(init), len(resp))
	}
	// The initiator's identity is not visible in the clear.
	if bytes.Contains(init, a.WG[:]) {
		t.Fatal("initiator WireGuard key appears in cleartext")
	}
	if rb.Peer != a.WG {
		t.Fatal("wrong identity")
	}
	if ia.PSK != rb.PSK || ia.PSK.IsZero() {
		t.Fatal("PSKs differ or are zero")
	}
	// Every exchange gives a fresh PSK (ephemeral keys).
	_, _, ia2, rb2 := exchange(t, a, b, lookupOf(a))
	if ia2.PSK != rb2.PSK || ia2.PSK == ia.PSK {
		t.Fatal("second exchange did not produce a new shared PSK")
	}
}

func TestPersistedStatic(t *testing.T) {
	a, b := node(t), node(t)
	a2, err := LoadStatic(a.WG, a.Seed())
	if err != nil || !bytes.Equal(a2.Public(), a.Public()) {
		t.Fatal("static key did not round-trip")
	}
	if _, _, ia, rb := exchange(t, a2, b, lookupOf(a)); ia.PSK != rb.PSK {
		t.Fatal("exchange with restored key failed")
	}
}

func TestAuthentication(t *testing.T) {
	a, b, mallory := node(t), node(t), node(t)

	// Unknown initiator.
	init, _, _ := mallory.Initiate2(b.WG, b.Public())
	if _, _, err := b.Respond2(init, lookupOf(a)); err != ErrUnknownPeer {
		t.Fatalf("unknown initiator: %v", err)
	}
	// Mallory claims to be a: she can't, because she can't decapsulate ct_I
	// for a's static key, so her check of the confirm tag fails.
	// Model it: mallory encrypts a's WG key as her identity.
	m2 := &Static{WG: a.WG, dk: mallory.dk}
	init, pend, _ := m2.Initiate2(b.WG, b.Public())
	resp, rb, err := b.Respond2(init, lookupOf(a))
	if err != nil || rb.Peer != a.WG {
		t.Fatal(err)
	}
	if c, err := m2.Finish2(pend, resp); err == nil && c.PSK == rb.PSK {
		t.Fatal("impersonator derived the PSK without a's static key")
	}
	// Wrong responder key: the responder can't decapsulate ct_R correctly.
	init, _, _ = a.Initiate2(b.WG, mallory.Public())
	if _, _, err := b.Respond2(init, lookupOf(a)); err == nil {
		t.Fatal("init for another key accepted")
	}
	// Tampering with any byte of init or resp fails.
	init, pend, _ = a.Initiate2(b.WG, b.Public())
	for _, i := range []int{0, 5, 100, 1500, InitSize - 1} {
		bad := bytes.Clone(init)
		bad[i] ^= 1
		// ML-KEM decapsulation of a tampered ct yields a pseudorandom key,
		// so the identity AEAD must fail.
		if _, _, err := b.Respond2(bad, lookupOf(a)); err == nil {
			t.Fatalf("tampered init byte %d accepted", i)
		}
	}
	resp, _, _ = b.Respond2(init, lookupOf(a))
	for _, i := range []int{0, 20, 1200, RespSize - 1} {
		bad := bytes.Clone(resp)
		bad[i] ^= 1
		// (A refused response leaves the pending state as it was.)
		if _, err := a.Finish2(pend, bad); err == nil {
			t.Fatalf("tampered resp byte %d accepted", i)
		}
	}
	// A response for another session is refused.
	_, other, _ := a.Initiate2(b.WG, b.Public())
	if _, err := a.Finish2(other, resp); err != ErrSession {
		t.Fatalf("cross-session response: %v", err)
	}
}

func TestMalformed(t *testing.T) {
	a := node(t)
	for _, m := range [][]byte{nil, {TypeInit2}, make([]byte, InitSize), make([]byte, InitSize+1)} {
		if _, _, err := a.Respond2(m, lookupOf()); err == nil {
			t.Fatal("malformed init accepted")
		}
	}
}

func TestV2Confirmation(t *testing.T) {
	ki, _ := wireguard.GeneratePrivateKey(nil)
	kr, _ := wireguard.GeneratePrivateKey(nil)
	si, _ := GenerateStatic(ki.Public())
	sr, _ := GenerateStatic(kr.Public())
	lookup := func(k wireguard.PublicKey) ([]byte, bool) { return si.Public(), k == si.WG }

	init, pend, err := si.Initiate2(sr.WG, sr.Public())
	if err != nil || init[0] != TypeInit2 {
		t.Fatal(err)
	}
	resp, rc, err := sr.Respond2(init, lookup)
	if err != nil || resp[0] != TypeResp2 || rc.Peer != si.WG {
		t.Fatal("respond2", err)
	}
	// A forged Resp2 is rejected and leaves the pending state usable.
	bad := append([]byte(nil), resp...)
	bad[len(bad)-1] ^= 1
	if _, err := si.Finish2(pend, bad); err == nil {
		t.Fatal("forged Resp2 accepted")
	}
	ic, err := si.Finish2(pend, resp)
	if err != nil {
		t.Fatal("finish2 after a forged attempt", err)
	}
	if ic.PSK != rc.PSK {
		t.Fatal("PSKs differ")
	}
	if !rc.CheckInitConf(ic.InitConf()) || !ic.CheckAck(rc.Ack()) {
		t.Fatal("confirmations don't verify")
	}
	if rc.CheckInitConf(rc.Ack()) || ic.CheckAck(ic.InitConf()) {
		t.Fatal("InitConf and Ack are interchangeable")
	}
	// Another exchange's InitConf doesn't confirm this one.
	init2, pend2, _ := si.Initiate2(sr.WG, sr.Public())
	resp2, rc2, _ := sr.Respond2(init2, lookup)
	ic2, _ := si.Finish2(pend2, resp2)
	if rc.CheckInitConf(ic2.InitConf()) || rc2.CheckInitConf(ic.InitConf()) {
		t.Fatal("cross-session InitConf accepted")
	}
	// The removed v1 message types (1: Init, 2: Resp) are not accepted.
	v1 := append([]byte(nil), init...)
	v1[0] = 1
	if _, _, err := sr.Respond2(v1, lookup); err == nil {
		t.Fatal("a v1 Init was accepted")
	}
	v1 = append([]byte(nil), resp2...)
	v1[0] = 2
	_, pend3, _ := si.Initiate2(sr.WG, sr.Public())
	if _, err := si.Finish2(pend3, v1); err == nil {
		t.Fatal("a v1 Resp was accepted")
	}
	if _, ok := SessionOf(v1); ok {
		t.Fatal("SessionOf read a v1 Resp")
	}
}

// Findings #126: the goroutine that times an exchange out wipes its pending
// state while a reader may be finishing it. Both now lock the state; the
// race detector reported the wipe before.
func TestFinishWhileWiping(t *testing.T) {
	a, b := node(t), node(t)
	for range 20 {
		init, pend, err := a.Initiate2(b.WG, b.Public())
		if err != nil {
			t.Fatal(err)
		}
		resp, _, err := b.Respond2(init, lookupOf(a))
		if err != nil {
			t.Fatal(err)
		}
		forged := bytes.Clone(resp)
		forged[len(forged)-1] ^= 1
		var wg sync.WaitGroup
		wg.Add(3)
		go func() { defer wg.Done(); a.Finish2(pend, forged) }()
		go func() { defer wg.Done(); a.Finish2(pend, resp) }()
		go func() { defer wg.Done(); pend.Wipe() }()
		wg.Wait()
		// Wiped, or finished once: either way it can't be finished again.
		if _, err := a.Finish2(pend, resp); err != ErrSession {
			t.Fatalf("an exchange was finished after its state was wiped: %v", err)
		}
	}
}

// Responses with the right session id and nothing else right are refused
// without ending the exchange; a response with another id, or of the wrong
// size or type, costs no ML-KEM work (it is refused before). What a
// forged response does cost, two decapsulations, is BenchmarkForgedResp2;
// the client budgets those checks (client/pq).
func TestForgedResponsesKeepPending(t *testing.T) {
	a, b := node(t), node(t)
	init, pend, err := a.Initiate2(b.WG, b.Public())
	if err != nil {
		t.Fatal(err)
	}
	forged := make([]byte, RespSize)
	forged[0] = TypeResp2
	copy(forged[1:9], pend.SessionID[:])
	for i := range 50 {
		forged[100] = byte(i)
		if _, err := a.Finish2(pend, forged); err != ErrDecrypt {
			t.Fatalf("forged response: %v", err)
		}
	}
	other := bytes.Clone(forged)
	other[1] ^= 1
	if _, err := a.Finish2(pend, other); err != ErrSession {
		t.Fatalf("another session's response: %v", err)
	}
	if _, err := a.Finish2(pend, forged[:RespSize-1]); err != ErrMalformed {
		t.Fatalf("short response: %v", err)
	}
	resp, _, err := b.Respond2(init, lookupOf(a))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Finish2(pend, resp); err != nil {
		t.Fatalf("the real response after forgeries: %v", err)
	}
}

func BenchmarkForgedResp2(b *testing.B) {
	k1, _ := wireguard.GeneratePrivateKey(nil)
	k2, _ := wireguard.GeneratePrivateKey(nil)
	v, _ := GenerateStatic(k1.Public())
	m, _ := GenerateStatic(k2.Public())
	_, p, err := v.Initiate2(m.WG, m.Public())
	if err != nil {
		b.Fatal(err)
	}
	forged := make([]byte, RespSize)
	forged[0] = TypeResp2
	copy(forged[1:9], p.SessionID[:])
	for b.Loop() {
		if _, err := v.Finish2(p, forged); err != ErrDecrypt {
			b.Fatal(err)
		}
	}
}
