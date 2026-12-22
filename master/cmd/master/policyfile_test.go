// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// "policy set" sends the file's content, wherever its flag stands.
func TestInlineFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ in, want []string }{
		{[]string{f}, []string{"{}"}},
		{[]string{f, "-moved"}, []string{"{}", "-moved"}},
		{[]string{"-moved", f}, []string{"-moved", "{}"}},
		{nil, nil},
		{[]string{"-moved"}, []string{"-moved"}},
	} {
		got := slices.Clone(c.in)
		if err := inlineFile(got); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%q: %q, %v; want %q", c.in, got, err, c.want)
		}
	}
	if err := inlineFile([]string{f + ".missing"}); err == nil {
		t.Error("a file that isn't there is no error")
	}
}
