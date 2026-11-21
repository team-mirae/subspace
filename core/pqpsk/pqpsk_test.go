// SPDX-License-Identifier: BSD-2-Clause

package pqpsk

import (
	"bytes"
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

func TestExchange(t *testing.T) {
	a, b := node(t), node(t)
	init, pend, err := a.Initiate(b.WG, b.Public())
	if err != nil {
		t.Fatal(err)
	}
	if len(init) != InitSize {
		t.Fatalf("init size %d", len(init))
	}
	// The initiator's identity is not visible in the clear.
	if bytes.Contains(init, a.WG[:]) {
		t.Fatal("initiator WireGuard key appears in cleartext")
	}
	resp, pskB, who, err := b.Respond(init, lookupOf(a))
	if err != nil {
		t.Fatal(err)
	}
	if who != a.WG || len(resp) != RespSize {
		t.Fatal("wrong identity or size")
	}
	pskA, err := a.Finish(pend, resp)
	if err != nil {
		t.Fatal(err)
	}
	if pskA != pskB || pskA.IsZero() {
		t.Fatal("PSKs differ or are zero")
	}
	// Every exchange gives a fresh PSK (ephemeral keys).
	init2, pend2, _ := a.Initiate(b.WG, b.Public())
	resp2, pskB2, _, _ := b.Respond(init2, lookupOf(a))
	pskA2, _ := a.Finish(pend2, resp2)
	if pskA2 != pskB2 || pskA2 == pskA {
		t.Fatal("second exchange did not produce a new shared PSK")
	}
}

func TestPersistedStatic(t *testing.T) {
	a, b := node(t), node(t)
	a2, err := LoadStatic(a.WG, a.Seed())
	if err != nil || !bytes.Equal(a2.Public(), a.Public()) {
		t.Fatal("static key did not round-trip")
	}
	init, pend, _ := a2.Initiate(b.WG, b.Public())
	resp, psk, _, err := b.Respond(init, lookupOf(a))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := a2.Finish(pend, resp); err != nil || got != psk {
		t.Fatal("exchange with restored key failed")
	}
}

func TestAuthentication(t *testing.T) {
	a, b, mallory := node(t), node(t), node(t)

	// Unknown initiator.
	init, _, _ := mallory.Initiate(b.WG, b.Public())
	if _, _, _, err := b.Respond(init, lookupOf(a)); err != ErrUnknownPeer {
		t.Fatalf("unknown initiator: %v", err)
	}
	// Mallory claims to be a: she can't, because she can't decapsulate ct_I
	// for a's static key, so a's confirm check (or a's own derivation) fails.
	// Model it: mallory encrypts a's WG key as her identity.
	m2 := &Static{WG: a.WG, dk: mallory.dk}
	init, pend, _ := m2.Initiate(b.WG, b.Public())
	resp, pskB, who, err := b.Respond(init, lookupOf(a))
	if err != nil || who != a.WG {
		t.Fatal(err)
	}
	if psk, err := m2.Finish(pend, resp); err == nil && psk == pskB {
		t.Fatal("impersonator derived the PSK without a's static key")
	}
	// Wrong responder key: the responder can't decapsulate ct_R correctly.
	init, _, _ = a.Initiate(b.WG, mallory.Public())
	if _, _, _, err := b.Respond(init, lookupOf(a)); err == nil {
		t.Fatal("init for another key accepted")
	}
	// Tampering with any byte of init or resp fails.
	init, pend, _ = a.Initiate(b.WG, b.Public())
	for _, i := range []int{0, 5, 100, 1500, InitSize - 1} {
		bad := bytes.Clone(init)
		bad[i] ^= 1
		if _, pk, _, err := b.Respond(bad, lookupOf(a)); err == nil {
			// ML-KEM decapsulation of a tampered ct yields a pseudorandom
			// key, so the identity AEAD (or later confirm) must fail.
			_ = pk
			t.Fatalf("tampered init byte %d accepted", i)
		}
	}
	resp, _, _, _ = b.Respond(init, lookupOf(a))
	for _, i := range []int{20, 1200, RespSize - 1} {
		bad := bytes.Clone(resp)
		bad[i] ^= 1
		p2 := *pend
		if _, err := a.Finish(&p2, bad); err == nil {
			t.Fatalf("tampered resp byte %d accepted", i)
		}
	}
	// A response for another session is refused.
	_, other, _ := a.Initiate(b.WG, b.Public())
	if _, err := a.Finish(other, resp); err != ErrSession {
		t.Fatalf("cross-session response: %v", err)
	}
}

func TestMalformed(t *testing.T) {
	a := node(t)
	for _, m := range [][]byte{nil, {TypeInit}, make([]byte, InitSize), make([]byte, InitSize+1)} {
		if _, _, _, err := a.Respond(m, lookupOf()); err == nil {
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
	// v1 and v2 can't be mixed.
	if _, _, err := sr.Respond2(must(si.Initiate(sr.WG, sr.Public())), lookup); err == nil {
		t.Fatal("v1 Init accepted by Respond2")
	}
	if _, _, _, err := sr.Respond(init, lookup); err == nil {
		t.Fatal("v2 Init accepted by Respond")
	}
}

func must(b []byte, _ *Pending, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
