// SPDX-License-Identifier: BSD-2-Clause

package keyx

import (
	"bytes"
	"errors"
	"testing"

	"github.com/team-mirae/subspace/core/crypto/suite"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/wireguard"
)

type node struct {
	st *Static
	ek []byte
}

func newNode(t *testing.T, b byte) node {
	t.Helper()
	s, _ := suite.Lookup(suite.SX1)
	dk, err := s.KEM().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var wg wireguard.PublicKey
	wg[0] = b
	st, err := NewStatic(wg, dk)
	if err != nil {
		t.Fatal(err)
	}
	return node{st, dk.EncapsulationKey().Bytes()}
}

func lookupOf(ns ...node) Lookup {
	return func(wg wireguard.PublicKey) ([]byte, bool) {
		for _, n := range ns {
			if n.st.WG == wg {
				return n.ek, true
			}
		}
		return nil, false
	}
}

func exchange(t *testing.T, i, r node) (*Confirmed, *Confirmed) {
	t.Helper()
	init, p, err := i.st.Initiate(r.st.WG, r.ek)
	if err != nil {
		t.Fatal(err)
	}
	resp, rc, err := r.st.Respond(init, lookupOf(i, r))
	if err != nil {
		t.Fatal(err)
	}
	ic, err := i.st.Finish(p, resp)
	if err != nil {
		t.Fatal(err)
	}
	if !rc.CheckConf(ic.Conf()) || !ic.CheckAck(rc.Ack()) {
		t.Fatal("confirmation failed")
	}
	return ic, rc
}

func TestExchange(t *testing.T) {
	a, b := newNode(t, 1), newNode(t, 2)
	ic, rc := exchange(t, a, b)
	if ic.PSK != rc.PSK || ic.PSK == (wireguard.PresharedKey{}) {
		t.Fatal("PSKs differ or are zero")
	}
	if rc.Peer != a.st.WG || ic.Peer != b.st.WG {
		t.Fatal("peers wrong")
	}
	ic2, _ := exchange(t, a, b)
	if ic2.PSK == ic.PSK {
		t.Fatal("two exchanges gave the same PSK")
	}
	s, _ := suite.Lookup(suite.SX1)
	initSize, respSize := Sizes(s)
	t.Logf("sx1: Init %d bytes, Resp %d, Conf/Ack %d", initSize, respSize, ConfSize)
	if Rotate.Seconds() != 30 {
		t.Fatal("rotation is 30 s")
	}
}

func TestRejects(t *testing.T) {
	a, b, c := newNode(t, 1), newNode(t, 2), newNode(t, 3)

	// Unknown initiator.
	init, _, _ := a.st.Initiate(b.st.WG, b.ek)
	if _, _, err := b.st.Respond(init, lookupOf(b)); !errors.Is(err, ErrUnknownPeer) {
		t.Errorf("unknown initiator: %v", err)
	}
	// Init for another responder: the identity doesn't decrypt.
	if _, _, err := c.st.Respond(init, lookupOf(a, b, c)); !errors.Is(err, ErrAuth) {
		t.Errorf("Init for someone else: %v", err)
	}
	// Tampering anywhere in the Init.
	for _, at := range []int{1, 5, 20, len(init) / 2, len(init) - 1} {
		bad := bytes.Clone(init)
		bad[at] ^= 1
		if _, _, err := b.st.Respond(bad, lookupOf(a, b)); err == nil {
			t.Errorf("Init with byte %d flipped accepted", at)
		}
	}
	// A Resp from someone else's exchange, or tampered, doesn't finish ours,
	// and doesn't cancel it either.
	init, p, _ := a.st.Initiate(b.st.WG, b.ek)
	resp, _, err := b.st.Respond(init, lookupOf(a, b))
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range []int{20, len(resp) / 2, len(resp) - 1} {
		bad := bytes.Clone(resp)
		bad[at] ^= 1
		if _, err := a.st.Finish(p, bad); err == nil {
			t.Errorf("Resp with byte %d flipped accepted", at)
		}
	}
	init2, _, _ := a.st.Initiate(b.st.WG, b.ek)
	resp2, _, _ := b.st.Respond(init2, lookupOf(a, b))
	if _, err := a.st.Finish(p, resp2); !errors.Is(err, ErrSession) {
		t.Errorf("Resp of another session: %v", err)
	}
	ic, err := a.st.Finish(p, resp)
	if err != nil {
		t.Fatalf("genuine Resp after forgeries: %v", err)
	}
	if _, err := a.st.Finish(p, resp); !errors.Is(err, ErrSession) {
		t.Errorf("finished twice: %v", err)
	}
	// Confirmations are bound to their session and direction.
	if ic.CheckAck(ic.Conf()) {
		t.Error("a Conf accepted as an Ack")
	}
	// Wiped exchanges can't finish.
	init3, p3, _ := a.st.Initiate(b.st.WG, b.ek)
	resp3, _, _ := b.st.Respond(init3, lookupOf(a, b))
	p3.Wipe()
	if _, err := a.st.Finish(p3, resp3); !errors.Is(err, ErrSession) {
		t.Errorf("wiped exchange finished: %v", err)
	}
	// Truncated messages.
	if _, _, err := b.st.Respond(init[:len(init)-1], lookupOf(a, b)); !errors.Is(err, ErrMalformed) {
		t.Errorf("short Init: %v", err)
	}
}

func FuzzRespond(f *testing.F) {
	a, b := newNodeF(f, 1), newNodeF(f, 2)
	init, _, _ := a.st.Initiate(b.st.WG, b.ek)
	f.Add(init)
	f.Add([]byte{TypeInit, 0, 1})
	f.Fuzz(func(t *testing.T, msg []byte) {
		b.st.Respond(msg, lookupOf(a, b))
		SessionOf(msg)
	})
}

func newNodeF(f *testing.F, b byte) node {
	s, _ := suite.Lookup(suite.SX1)
	dk, err := s.KEM().GenerateKey()
	if err != nil {
		f.Fatal(err)
	}
	var wg wireguard.PublicKey
	wg[0] = b
	st, err := NewStatic(wg, dk)
	if err != nil {
		f.Fatal(err)
	}
	return node{st, dk.EncapsulationKey().Bytes()}
}

func TestModelKeySize(t *testing.T) {
	st, err := GenerateStatic(wireguard.PublicKey{})
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Public()) != model.KEMPublicKeySize {
		t.Fatalf("model.KEMPublicKeySize %d, keys are %d bytes", model.KEMPublicKeySize, len(st.Public()))
	}
}
