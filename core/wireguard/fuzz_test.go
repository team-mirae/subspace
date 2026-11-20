// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"testing"
	"time"
)

// FuzzParse feeds arbitrary bytes to every message consumer. None may panic,
// and none may accept a message that wasn't produced with the right keys.
func FuzzParse(f *testing.F) {
	p := newPairForFuzz()
	init, _ := p.pa.CreateInitiation(1)
	f.Add(init)
	f.Add(make([]byte, MessageResponseSize))
	f.Add(make([]byte, MessageCookieReplySize))
	f.Add(append([]byte{4, 0, 0, 0}, make([]byte, 40)...))
	f.Fuzz(func(t *testing.T, msg []byte) {
		lookup := func(k PublicKey) *Peer {
			if k.Equal(p.pb.Remote()) {
				return p.pb
			}
			return nil
		}
		if len(msg) > 0 && msg[0] == MessageInitiationType && len(msg) == MessageInitiationSize {
			// Accepting is fine only for the genuine seed; mutations must fail.
			if _, err := p.b.ConsumeInitiation(msg, lookup); err == nil && string(msg) != string(init) {
				t.Fatal("forged initiation accepted")
			}
		} else {
			p.b.ConsumeInitiation(msg, lookup)
		}
		if _, err := p.pa.ConsumeResponse(msg); err == nil {
			t.Fatal("forged response accepted")
		}
		if _, err := p.kp.Open(nil, msg); err == nil {
			t.Fatal("forged transport message accepted")
		}
		p.pa.ConsumeCookieReply(msg)
		p.b.CheckMACs(msg, []byte{1, 2, 3, 4}, true)
		ReceiverIndex(msg)
	})
}

type fuzzPair struct {
	b      *Local
	pa, pb *Peer
	kp     *Keypair
}

func newPairForFuzz() *fuzzPair {
	ka, _ := GeneratePrivateKey(nil)
	kb, _ := GeneratePrivateKey(nil)
	a, _ := NewLocal(ka)
	b, _ := NewLocal(kb)
	now := time.Unix(1_800_000_000, 0)
	a.Now = func() time.Time { return now }
	b.Now = a.Now
	fp := &fuzzPair{b: b, pa: a.NewPeer(b.Public()), pb: b.NewPeer(a.Public())}
	// An established session for the transport-path check.
	x, _ := NewLocal(ka)
	y, _ := NewLocal(kb)
	px, py := x.NewPeer(y.Public()), y.NewPeer(x.Public())
	i, _ := px.CreateInitiation(7)
	y.ConsumeInitiation(i, func(PublicKey) *Peer { return py })
	r, kp, _ := py.CreateResponse(8)
	px.ConsumeResponse(r)
	fp.kp = kp
	return fp
}
