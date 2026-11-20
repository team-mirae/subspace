// SPDX-License-Identifier: BSD-2-Clause

package dotenv

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	in := `# comment
HYPERSPACE_CLASSICAL_AUTH_SUNSET=2027-06-30

  SPACED = value with spaces  
QUOTED="a # not a comment"
SINGLE='$HOME stays literal'
DOLLAR=$(rm -rf /)
EMPTY=
CRLF=x` + "\r\n"
	m, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"HYPERSPACE_CLASSICAL_AUTH_SUNSET": "2027-06-30",
		"SPACED":                           "value with spaces",
		"QUOTED":                           "a # not a comment",
		"SINGLE":                           "$HOME stays literal",
		"DOLLAR":                           "$(rm -rf /)",
		"EMPTY":                            "",
		"CRLF":                             "x",
	}
	if len(m) != len(want) {
		t.Fatalf("got %v", m)
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %q, want %q", k, m[k], v)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{
		"NOEQUALS",
		"export A=1",
		"lower=1",
		"1A=1",
		"A=1\nA=2",
		"=x",
		strings.Repeat("A", MaxLine+1) + "=1",
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%.40q accepted", in)
		}
	}
	_, err := Parse(strings.NewReader("OK=1\nbad line"))
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("error should name line 2: %v", err)
	}
}
