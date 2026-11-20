// SPDX-License-Identifier: BSD-2-Clause

package dotenv

import (
	"strings"
	"testing"
)

func FuzzParse(f *testing.F) {
	f.Add("A=1\n# c\nB='x'\n")
	f.Add("export A=1")
	f.Fuzz(func(t *testing.T, in string) {
		m, err := Parse(strings.NewReader(in))
		if err != nil {
			return
		}
		for k := range m {
			if checkKey(k) != nil {
				t.Fatalf("invalid key %q accepted", k)
			}
		}
	})
}
