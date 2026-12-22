// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"os"
	"strings"
	"testing"
)

func TestMascot(t *testing.T) {
	diff(t, plainLook.mascot(subArt, "awake"), `  ████████████
  ██  ████  ██
  ██▀██████▀██
  ██▄▄▄▄▄▄▄▄██
    ██    ██
`)
	diff(t, plainLook.mascot(subArt, "asleep"), `  ▄▄▄▄▄▄▄▄▄▄▄▄
  ████████████
  ██▄▄████▄▄██
  ████▀▀▀▀████
  ▀▀██▀▀▀▀██▀▀
`)
	diff(t, look{}.mascot(subArt, "asleep"), `  .--------.
  | -    - |
  |   __   |
  '--------'
     |  |
`)

	// Color fills the eyes and changes nothing else.
	for _, name := range []string{"awake", "asleep"} {
		colored := look{color: true, utf8: true}.mascot(subArt, name)
		if !strings.Contains(colored, "\x1b[36m█\x1b[0m") && !strings.Contains(colored, "\x1b[46m▄\x1b[0m") {
			t.Errorf("%s: the eyes have no color: %q", name, colored)
		}
		got, plain := strings.Split(sgr.ReplaceAllString(colored, ""), "\n"), strings.Split(plainLook.mascot(subArt, name), "\n")
		for i := range got {
			if len([]rune(got[i])) != len([]rune(plain[i])) {
				t.Errorf("%s: line %d is %q with color, %q without", name, i, got[i], plain[i])
			}
		}
	}

	// A build without the artwork (TRADEMARKS.md) draws nothing.
	for _, l := range []look{{}, plainLook, {color: true, utf8: true}} {
		if s := l.mascot("", "awake"); s != "" {
			t.Errorf("drawn from an empty file: %q", s)
		}
	}
}

// What isn't a terminal gets no mascot.
func TestGreetOnlyOnATerminal(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	greet(f, "awake")
	if fi, err := f.Stat(); err != nil || fi.Size() != 0 {
		t.Fatalf("%d bytes written to a file (%v)", fi.Size(), err)
	}
}
