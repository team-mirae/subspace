// SPDX-License-Identifier: BSD-2-Clause

package alias

import "testing"

func TestOverlap(t *testing.T) {
	a := make([]byte, 64)
	b := make([]byte, 64)
	cases := []struct {
		name         string
		x, y         []byte
		any, inexact bool
	}{
		{"same slice", a, a, true, false},
		{"same start, other length", a[:8], a[:32], true, false},
		{"shifted by one", a[1:], a[:63], true, true},
		{"output ahead of input", a[16:48], a[:32], true, true},
		{"adjacent", a[:32], a[32:], false, false},
		{"one byte shared", a[:33], a[32:], true, true},
		{"different arrays", a, b, false, false},
		{"empty", a[:0], a, false, false},
		{"nil", nil, a, false, false},
	}
	for _, c := range cases {
		if got := AnyOverlap(c.x, c.y); got != c.any {
			t.Errorf("%s: AnyOverlap = %v, want %v", c.name, got, c.any)
		}
		if got := AnyOverlap(c.y, c.x); got != c.any {
			t.Errorf("%s (swapped): AnyOverlap = %v, want %v", c.name, got, c.any)
		}
		if got := InexactOverlap(c.x, c.y); got != c.inexact {
			t.Errorf("%s: InexactOverlap = %v, want %v", c.name, got, c.inexact)
		}
		if got := InexactOverlap(c.y, c.x); got != c.inexact {
			t.Errorf("%s (swapped): InexactOverlap = %v, want %v", c.name, got, c.inexact)
		}
	}
}
