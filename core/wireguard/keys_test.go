// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// Findings #83: the post-quantum PSK doesn't print, alone or inside a
// struct, with any verb or through log/slog. Neither does a private key.
func TestKeysDoNotPrint(t *testing.T) {
	psk := PresharedKey{0xde, 0xad, 0xbe, 0xef, 5, 6, 7, 8, 9}
	priv, _ := GeneratePrivateKey(nil)
	type holder struct { // as pqpsk.Confirmed and wgdev.PeerConfig hold one
		Name string
		PSK  PresharedKey
		Key  PrivateKey
	}
	h := holder{"peer", psk, priv}
	var logged bytes.Buffer
	for _, hd := range []slog.Handler{slog.NewTextHandler(&logged, nil), slog.NewJSONHandler(&logged, nil)} {
		slog.New(hd).Info("install", "psk", psk, "key", priv, "holder", fmt.Sprintf("%+v", h))
	}
	out := logged.String() + fmt.Sprintf("%v|%s|%x|%X|%d|%q|%+v|%#v|%v|%+v|%#v|%d", psk, psk, psk, psk, psk, psk, psk, psk, h, &h, priv, priv)
	leaks := []string{"deadbeef", "DEADBEEF", "222 173", "222, 173", "0xde, 0xad", "3q2+7w", priv.Base64(),
		fmt.Sprintf("%x", priv[:4]), fmt.Sprintf("%d %d %d %d", priv[0], priv[1], priv[2], priv[3])}
	for _, leak := range leaks {
		if strings.Contains(out, leak) {
			t.Fatalf("key material printed (%q found):\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "(preshared key)") || !strings.Contains(out, "(private key)") {
		t.Fatalf("no placeholder printed:\n%s", out)
	}
	// The encodings that are asked for by name still work.
	if k, err := ParsePrivateKey(priv.Base64()); err != nil || k != priv {
		t.Fatal("Base64 no longer round-trips")
	}
}
