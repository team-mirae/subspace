// SPDX-License-Identifier: BSD-2-Clause

package pqpsk

import (
	"testing"

	"github.com/team-mirae/subspace/core/wireguard"
)

// FuzzRespond: arbitrary messages must never panic or be accepted.
func FuzzRespond(f *testing.F) {
	k, _ := wireguard.GeneratePrivateKey(nil)
	r, _ := GenerateStatic(k.Public())
	k2, _ := wireguard.GeneratePrivateKey(nil)
	i, _ := GenerateStatic(k2.Public())
	init, pend, _ := i.Initiate(r.WG, r.Public())
	f.Add(init)
	f.Add(make([]byte, RespSize))
	lookup := func(wireguard.PublicKey) ([]byte, bool) { return i.Public(), true }
	f.Fuzz(func(t *testing.T, msg []byte) {
		if _, _, _, err := r.Respond(msg, lookup); err == nil && string(msg) != string(init) {
			t.Fatal("forged init accepted")
		}
		p := *pend
		if _, err := i.Finish(&p, msg); err == nil {
			t.Fatal("forged response accepted")
		}
	})
}
