// SPDX-License-Identifier: BSD-2-Clause

package poly1305

import "testing"

func mustPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s: no panic", what)
		}
	}()
	f()
}

// Findings #81: Sum erases the key, so a MAC used again computed the
// all-zero-key tag (zero) for any message, with no error: a tag anyone can
// forge. It panics instead, and so does a MAC that never had a key.
func TestUseAfterSumPanics(t *testing.T) {
	var key [KeySize]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	m := New(&key)
	m.Write([]byte("one message"))
	var tag [TagSize]byte
	m.Sum(&tag)
	if tag == ([TagSize]byte{}) {
		t.Fatal("zero tag from a keyed MAC")
	}
	mustPanic(t, "Write after Sum", func() { m.Write([]byte("another")) })
	mustPanic(t, "Sum after Sum", func() { m.Sum(&tag) })
	var zero MAC
	mustPanic(t, "Write on the zero value", func() { zero.Write([]byte("x")) })
	mustPanic(t, "Sum on the zero value", func() { zero.Sum(&tag) })
}
