// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"net/netip"
	"testing"
)

func TestParseLsof(t *testing.T) {
	out := "p100\nf3\nn*:22\nTST=LISTEN\nf4\nn*:22\nTST=LISTEN\np200\nf5\nn10.96.1.2:22->10.96.1.3:5000\nTST=ESTABLISHED\nTQR=0\nf6\nn[fd7a::2]:22->[fd7a::3]:5001\nTST=ESTABLISHED\nf7\nn10.96.1.2:22->10.96.1.4:5002\nTST=CLOSE_WAIT\n"
	got := parseLsof([]byte(out))
	if len(got) != 4 {
		t.Fatalf("%+v", got)
	}
	if got[0].pid != 100 || got[0].remote.IsValid() || got[0].local.Port() != 22 {
		t.Fatalf("%+v", got[0])
	}
	if got[2].pid != 200 || got[2].remote != netip.MustParseAddrPort("10.96.1.3:5000") {
		t.Fatalf("%+v", got[2])
	}
	if got[3].local != netip.MustParseAddrPort("[fd7a::2]:22") {
		t.Fatalf("%+v", got[3])
	}
	if a := ancestors(1); len(a) != 0 {
		t.Fatal(a)
	}
}
