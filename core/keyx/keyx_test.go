// SPDX-License-Identifier: BSD-2-Clause

package keyx

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/crypto/suite"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/wireguard"
)

var update = flag.Bool("update", false, "rewrite testdata vectors")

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

// keptKeys is a suite that remembers the keys of the AEADs it made, and the
// AEADs, to see what is left of them after an exchange.
type keptKeys struct {
	suite.Suite
	keys  [][]byte
	aeads []*wipeSeen
}

// wipeSeen is an AEAD that notes whether it was used and wiped.
type wipeSeen struct {
	cipher.AEAD
	used, wiped bool
}

func (w *wipeSeen) Wipe() { w.wiped = true; w.AEAD.(interface{ Wipe() }).Wipe() }

func (w *wipeSeen) Seal(dst, nonce, plaintext, ad []byte) []byte {
	w.used = true
	return w.AEAD.Seal(dst, nonce, plaintext, ad)
}

func (w *wipeSeen) Open(dst, nonce, ciphertext, ad []byte) ([]byte, error) {
	w.used = true
	return w.AEAD.Open(dst, nonce, ciphertext, ad)
}

func (k *keptKeys) NewAEAD(key []byte) (cipher.AEAD, error) {
	a, err := k.Suite.NewAEAD(key)
	if err != nil {
		return nil, err
	}
	k.keys = append(k.keys, key)
	w := &wipeSeen{AEAD: a}
	k.aeads = append(k.aeads, w)
	return w, nil
}

// The key that hides the initiator's identity in an Init was left in
// memory on both sides, and so was the AEAD made from it, unlike every
// other secret of an exchange.
func TestIdentityKeyIsWiped(t *testing.T) {
	a, b := newNode(t, 1), newNode(t, 2)
	ka, kb := &keptKeys{Suite: a.st.suite}, &keptKeys{Suite: b.st.suite}
	a.st.suite, b.st.suite = ka, kb
	exchange(t, a, b)
	for side, k := range map[string]*keptKeys{"initiator": ka, "responder": kb} {
		used := 0
		for n, key := range k.keys {
			if !bytes.Equal(key, make([]byte, len(key))) {
				t.Errorf("%s: a key an AEAD was made from is still in memory", side)
			}
			if a := k.aeads[n]; a.used {
				used++
				if !a.wiped {
					t.Errorf("%s: the identity AEAD was not wiped", side)
				}
			}
		}
		if used != 1 {
			t.Fatalf("%s: %d AEADs used, expected 1", side, used)
		}
	}
}

// keptInputs is a suite that remembers what each PSK was derived from.
type keptInputs struct {
	suite.Suite
	ikm [][]byte
}

func (k *keptInputs) KDF(secret, salt []byte, info string, n int) ([]byte, error) {
	if info == "keyx psk" {
		k.ikm = append(k.ikm, secret)
	}
	return k.Suite.KDF(secret, salt, info, n)
}

// The three shared secrets are joined in one buffer of just their size,
// which is cleared once the PSK is derived. One that grew as they were
// appended left the smaller ones it outgrew behind, with ss_E and ss_R in
// them; its size tells the two apart.
func TestJoinedSecretsAreWiped(t *testing.T) {
	a, b := newNode(t, 1), newNode(t, 2)
	size := 3 * a.st.suite.KEM().SharedKeySize()
	ka, kb := &keptInputs{Suite: a.st.suite}, &keptInputs{Suite: b.st.suite}
	a.st.suite, b.st.suite = ka, kb
	exchange(t, a, b)
	for side, k := range map[string]*keptInputs{"initiator": ka, "responder": kb} {
		if len(k.ikm) != 1 {
			t.Fatalf("%s: %d PSKs derived, expected 1", side, len(k.ikm))
		}
		if ikm := k.ikm[0]; !bytes.Equal(ikm, make([]byte, size)) {
			t.Errorf("%s: the shared secrets are still in memory", side)
		} else if cap(ikm) != size {
			t.Errorf("%s: %d bytes of secrets in a buffer of %d: it grew, and left copies behind", side, size, cap(ikm))
		}
	}
}

// Which two nodes an exchange is between is part of the PSK. A node that
// lists another's static key as its own can pass on the Inits it gets for
// it; the other answers, and the initiator, which meant the first, must not
// take that for an answer.
func TestStaticKeyOfAnotherNodeIsNoAnswer(t *testing.T) {
	a, b, c := newNode(t, 1), newNode(t, 2), newNode(t, 3)
	for _, initiate := range []func(wireguard.PublicKey, []byte) ([]byte, *Pending, error){a.st.Initiate, a.st.Initiate2} {
		init, p, err := initiate(c.st.WG, b.ek) // c, listed with b's static key
		if err != nil {
			t.Fatal(err)
		}
		resp, rc, err := b.st.Respond(init, lookupOf(a, b))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.st.Finish(p, resp); !errors.Is(err, ErrAuth) {
			t.Errorf("an answer from another node than the one meant: %v", err)
		}
		if rc.CheckConf((&Confirmed{SessionID: rc.SessionID, suite: rc.suite, conf: rc.ack}).Conf()) {
			t.Error("the tag of an Ack passed for that of a Conf")
		}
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
	init2, _, _ := a.st.Initiate2(b.st.WG, b.ek)
	f.Add(init2)
	f.Add([]byte{TypeInit, 0, 1})
	f.Add([]byte{TypeInit2, 0, 1})
	f.Fuzz(func(t *testing.T, msg []byte) {
		b.st.Respond(msg, lookupOf(a, b))
		SessionOf(msg)
	})
}

// A response of any content, to an exchange of either form: refused without
// a panic, and never accepted by Finish when PreCheck refused it.
func FuzzResponse(f *testing.F) {
	a, b := newNodeF(f, 1), newNodeF(f, 2)
	init, p, _ := a.st.Initiate(b.st.WG, b.ek)
	resp, _, _ := b.st.Respond(init, lookupOf(a, b))
	init2, p2, _ := a.st.Initiate2(b.st.WG, b.ek)
	resp2, _, _ := b.st.Respond(init2, lookupOf(a, b))
	f.Add(resp)
	f.Add(resp2)
	f.Add(resp2[:len(resp2)-1])
	f.Add([]byte{TypeResp2, 0, 1})
	f.Fuzz(func(t *testing.T, msg []byte) {
		SessionOf(msg)
		for _, x := range []*Pending{p, p2} {
			if bytes.Equal(msg, resp) || bytes.Equal(msg, resp2) {
				continue // the real ones would end the exchange
			}
			pre := a.st.PreCheck(x, msg)
			if x.Tagged() && pre {
				t.Fatalf("PreCheck took a Resp2 its peer did not make")
			}
			if _, err := a.st.Finish(x, msg); err == nil {
				t.Fatalf("Finish took a response its peer did not make (PreCheck: %v)", pre)
			}
		}
	})
}

func newNodeF(f testing.TB, b byte) node {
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

// An Init2 is answered with a Resp2, which carries a tag only the responder
// of that Init can have made, over every byte before it. PreCheck holds a
// response against it without any KEM work, and takes nothing else for such
// an exchange: not the form without the tag, not a Resp2 with one byte
// changed, not one made for another exchange.
func TestResponseTag(t *testing.T) {
	a, b, c := newNode(t, 1), newNode(t, 2), newNode(t, 3)
	init2, p, err := a.st.Initiate2(b.st.WG, b.ek)
	if err != nil {
		t.Fatal(err)
	}
	if init2[0] != TypeInit2 || len(init2) != InitSize || !p.Tagged() {
		t.Fatalf("Initiate2 made a message of type %#x and %d bytes", init2[0], len(init2))
	}
	resp2, rc, err := b.st.Respond(init2, lookupOf(a, b))
	if err != nil {
		t.Fatal(err)
	}
	if resp2[0] != TypeResp2 || len(resp2) != Resp2Size || Resp2Size != RespSize+32 {
		t.Fatalf("an Init2 was answered with a message of type %#x and %d bytes", resp2[0], len(resp2))
	}
	if sid, ok := SessionOf(resp2); !ok || sid != p.SessionID {
		t.Fatal("SessionOf does not read a Resp2")
	}
	// The form an exchange is answered in is the one its Init asked for.
	init, q, _ := a.st.Initiate(b.st.WG, b.ek)
	resp, _, err := b.st.Respond(init, lookupOf(a, b))
	if err != nil || resp[0] != TypeResp || len(resp) != RespSize || q.Tagged() {
		t.Fatalf("an Init was answered with a message of type %#x and %d bytes (%v)", resp[0], len(resp), err)
	}
	if !a.st.PreCheck(q, resp) {
		t.Error("PreCheck refused the Resp of an exchange begun with an Init")
	}

	refused := func(what string, x *Pending, msg []byte) {
		t.Helper()
		if a.st.PreCheck(x, msg) {
			t.Errorf("PreCheck took %s", what)
		}
		if _, err := a.st.Finish(x, msg); err == nil {
			t.Errorf("Finish took %s", what)
		}
	}
	// Either form for an exchange of the other.
	refused("a Resp for an Init2", p, resp)
	refused("a Resp2 for an Init", q, resp2)
	old := bytes.Clone(resp)
	copy(old[3:hdrSize], p.SessionID[:])
	refused("a Resp under the session id of an Init2", p, old)
	// A Resp2 without its tag, or with the tag of zeros.
	refused("a Resp2 cut short", p, resp2[:RespSize])
	zero := bytes.Clone(resp2)
	clear(zero[RespSize:])
	refused("a Resp2 with an empty tag", p, zero)
	// One bit changed anywhere: header, either ciphertext, confirm, the tag.
	ct := (RespSize - hdrSize - tagSize) / 2
	for _, at := range []int{0, 1, 2, 3, hdrSize - 1, hdrSize, hdrSize + ct - 1, hdrSize + ct, hdrSize + 2*ct - 1, hdrSize + 2*ct, RespSize - 1, RespSize, Resp2Size - 1} {
		bad := bytes.Clone(resp2)
		bad[at] ^= 0x80
		if a.st.PreCheck(p, bad) {
			t.Errorf("PreCheck took a Resp2 with byte %d changed", at)
		}
	}
	// The responder's Resp2 for another Init2 of the same initiator, as it
	// is and under this exchange's session id: the tag's key is new with
	// every Init.
	initB, pB, _ := a.st.Initiate2(b.st.WG, b.ek)
	respB, _, _ := b.st.Respond(initB, lookupOf(a, b))
	refused("the Resp2 of another exchange", p, respB)
	moved := bytes.Clone(respB)
	copy(moved[3:hdrSize], p.SessionID[:])
	refused("the Resp2 of another exchange under this one's session id", p, moved)
	if !a.st.PreCheck(pB, respB) {
		t.Error("PreCheck refused that exchange's own Resp2")
	}
	// A Resp2 by someone who is not the responder (and so has no ss_R): c
	// answers a copy of the Init2 it could not open, with a tag of its own
	// making.
	forged := bytes.Clone(resp2)
	copy(forged[RespSize:], c.st.respTag(c.st.respKey(make([]byte, 32), p.SessionID[:]), forged[:RespSize]))
	refused("a Resp2 tagged without ss_R", p, forged)

	// None of that ended the exchange; the responder's own Resp2 passes,
	// any number of times, and completes it once.
	if !a.st.PreCheck(p, resp2) || !a.st.PreCheck(p, resp2) {
		t.Fatal("PreCheck refused the responder's Resp2")
	}
	ic, err := a.st.Finish(p, resp2)
	if err != nil {
		t.Fatalf("the responder's Resp2 after the forged ones: %v", err)
	}
	if !rc.CheckConf(ic.Conf()) || !ic.CheckAck(rc.Ack()) || ic.PSK != rc.PSK {
		t.Fatal("confirmation failed")
	}
	// Once finished or wiped, nothing passes.
	if a.st.PreCheck(p, resp2) {
		t.Error("PreCheck took a Resp2 for a finished exchange")
	}
	pB.Wipe()
	if a.st.PreCheck(pB, respB) {
		t.Error("PreCheck took a Resp2 for a wiped exchange")
	}
	if _, err := a.st.Finish(pB, respB); !errors.Is(err, ErrSession) {
		t.Errorf("wiped exchange finished: %v", err)
	}
}

// Which form an initiator asked for is part of what the Init authenticates:
// the type byte can't be changed on the way, either way.
func TestInitFormIsBound(t *testing.T) {
	a, b := newNode(t, 1), newNode(t, 2)
	for _, initiate := range []func(wireguard.PublicKey, []byte) ([]byte, *Pending, error){a.st.Initiate, a.st.Initiate2} {
		init, _, err := initiate(b.st.WG, b.ek)
		if err != nil {
			t.Fatal(err)
		}
		other := bytes.Clone(init)
		other[0] ^= TypeInit ^ TypeInit2
		if _, _, err := b.st.Respond(other, lookupOf(a, b)); !errors.Is(err, ErrAuth) {
			t.Errorf("an Init of type %#x relabelled %#x: %v", init[0], other[0], err)
		}
		if _, _, err := b.st.Respond(init, lookupOf(a, b)); err != nil {
			t.Errorf("an Init of type %#x: %v", init[0], err)
		}
	}
}

// PreCheck does not wait for a Finish at work on the same exchange.
func TestPreCheckDoesNotWaitForFinish(t *testing.T) {
	a, b := newNode(t, 1), newNode(t, 2)
	init2, p, _ := a.st.Initiate2(b.st.WG, b.ek)
	resp2, _, _ := b.st.Respond(init2, lookupOf(a, b))
	p.mu.Lock() // as Finish holds it while it decapsulates
	done := make(chan bool, 1)
	go func() { done <- a.st.PreCheck(p, resp2) }()
	select {
	case ok := <-done:
		if !ok {
			t.Error("PreCheck refused the responder's Resp2")
		}
	case <-time.After(5 * time.Second):
		t.Error("PreCheck waited for the lock Finish holds")
	}
	p.mu.Unlock()
}

// pattern is the byte string the vectors are made of: n bytes, byte i being
// (a + i) mod 256.
func pattern(a byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = a + byte(i)
	}
	return b
}

// Known answers for an exchange begun with an Init2 under sx1, for another
// implementation to check itself against byte for byte
// (testdata/keyx_kat.txt). The KEM is left out (it has its own vectors,
// core/crypto/suite/testdata), so every input is a pattern, P(a, n) being
// the n bytes of which byte i is (a + i) mod 256:
//
//	initiator's WireGuard key  P(0x01, 32)     responder's      P(0x02, 32)
//	initiator's static key     P(0x10, 1701)   responder's      P(0x20, 1701)
//	session id                 P(0xa0, 8)
//	Init2                      15 0001 | session id | P(0x30, 3450)
//	ct_E                       P(0x40, 1701)   ct_I             P(0x50, 1701)
//	ss_E  P(0x60, 32)          ss_R  P(0x70, 32)                ss_I  P(0x80, 32)
//
// The outputs, in the file's order: SHA-256 of the Init2; the transcript
// hash; the PSK and the confirm, Conf and Ack tags; the key of the response
// tag; the hash of the Resp2 before its tag; the response tag; SHA-256 of
// the whole Resp2 (16 0001 | session id | ct_E | ct_I | confirm | tag); the
// Conf and the Ack as sent; and the PSK and confirm tag the same inputs give
// when the Init's type byte is 0x11.
func TestKnownAnswers(t *testing.T) {
	s := mustSuite(suite.SX1)
	k := s.KEM()
	st := &Static{suite: s}
	var wgI, wgR wireguard.PublicKey
	copy(wgI[:], pattern(0x01, 32))
	copy(wgR[:], pattern(0x02, 32))
	spkI, spkR := pattern(0x10, k.EncapsulationKeySize()), pattern(0x20, k.EncapsulationKeySize())
	sid := pattern(0xa0, sidSize)
	init2 := append(header(TypeInit2, s.ID(), sid), pattern(0x30, InitSize-hdrSize)...)
	ctE, ctI := pattern(0x40, k.CiphertextSize()), pattern(0x50, k.CiphertextSize())
	ssE, ssR, ssI := pattern(0x60, k.SharedKeySize()), pattern(0x70, k.SharedKeySize()), pattern(0x80, k.SharedKeySize())

	th := st.transcript(wgI, wgR, spkI, spkR, init2, ctE, ctI)
	psk, confirm, conf, ack := st.derive(ssE, ssR, ssI, th)
	body := append(append(append(header(TypeResp2, s.ID(), sid), ctE...), ctI...), confirm...)
	key := st.respKey(ssR, sid)
	tag := st.respTag(key, body)
	resp2 := append(bytes.Clone(body), tag...)
	if len(init2) != InitSize || len(resp2) != Resp2Size {
		t.Fatalf("Init2 %d bytes, Resp2 %d", len(init2), len(resp2))
	}
	// The same bytes pass the check an initiator makes.
	p := &Pending{tagged: true, rkey: bytes.Clone(key)}
	copy(p.SessionID[:], sid)
	if !st.PreCheck(p, resp2) {
		t.Fatal("PreCheck refused the vector's Resp2")
	}
	// And what an Init (no tag asked for) gives from the same inputs: only
	// the type byte differs, and with it everything derived.
	init1 := bytes.Clone(init2)
	init1[0] = TypeInit
	psk1, confirm1, _, _ := st.derive(ssE, ssR, ssI, st.transcript(wgI, wgR, spkI, spkR, init1, ctE, ctI))

	h := func(b []byte) string { x := sha256.Sum256(b); return hex.EncodeToString(x[:]) }
	x := hex.EncodeToString
	got := strings.Join([]string{
		"init2_sha256 " + h(init2),
		"transcript " + x(th),
		"psk " + x(psk[:]),
		"confirm " + x(confirm),
		"conf " + x(conf),
		"ack " + x(ack),
		"resp_key " + x(key),
		"resp_body_hash " + x(s.Hash("keyx resp tag", body)),
		"resp_tag " + x(tag),
		"resp2_sha256 " + h(resp2),
		"conf_msg " + x((&Confirmed{suite: s.ID(), SessionID: [sidSize]byte(sid), conf: conf}).Conf()),
		"ack_msg " + x((&Confirmed{suite: s.ID(), SessionID: [sidSize]byte(sid), ack: ack}).Ack()),
		"init1_psk " + x(psk1[:]),
		"init1_confirm " + x(confirm1),
	}, "\n") + "\n"
	const file = "testdata/keyx_kat.txt"
	if *update {
		if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("keyx known answers changed:\ngot:\n%swant:\n%s", got, want)
	}
}

// What a response nobody made costs an initiator that asked for the tag.
func BenchmarkPreCheckForged(b *testing.B) {
	x, y := newNodeF(b, 1), newNodeF(b, 2)
	init2, p, _ := x.st.Initiate2(y.st.WG, y.ek)
	resp2, _, _ := y.st.Respond(init2, lookupOf(x, y))
	resp2[len(resp2)-1] ^= 1
	b.SetBytes(int64(len(resp2)))
	for b.Loop() {
		if x.st.PreCheck(p, resp2) {
			b.Fatal("took a forged Resp2")
		}
	}
}
