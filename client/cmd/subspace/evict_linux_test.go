// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"net/netip"
	"testing"
)

func TestParseProcAddr(t *testing.T) {
	for in, want := range map[string]string{
		"0100007F:0016":                         "127.0.0.1:22",
		"0201600A:A2DE":                         "10.96.1.2:41694",
		"0000000000000000FFFF00000201600A:0016": "[::ffff:10.96.1.2]:22",
	} {
		got, err := parseProcAddr(in)
		if err != nil || got != netip.MustParseAddrPort(want) {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	if _, err := parseProcAddr("zz:1"); err == nil {
		t.Error("accepted junk")
	}
}
