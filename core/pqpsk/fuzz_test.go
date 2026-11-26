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
	init, pend, _ := i.Initiate2(r.WG, r.Public())
	f.Add(init)
	f.Add(make([]byte, RespSize))
	lookup := func(wireguard.PublicKey) ([]byte, bool) { return i.Public(), true }
	f.Fuzz(func(t *testing.T, msg []byte) {
		if _, _, err := r.Respond2(msg, lookup); err == nil && string(msg) != string(init) {
			t.Fatal("forged init accepted")
		}
		// A refused response leaves the pending state as it was, so one
		// pending exchange serves every input.
		if _, err := i.Finish2(pend, msg); err == nil {
			t.Fatal("forged response accepted")
		}
	})
}
