// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"fmt"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"
)

// What this command prints comes largely from elsewhere: the coordinator's
// map (names, owners, endpoints), relays (their refusals), peers, and error
// texts that quote whatever a server on the path sent (an x509 error
// repeats a certificate's names). Printed as they are, such strings could
// carry terminal control sequences into the terminal of whoever runs
// `subspace status`, often root's: hide or forge an error, retitle the
// window, set the clipboard (finding #63). Everything from outside is
// therefore printed through clean.

// clean returns s with every character that could act on a terminal or
// reorder what is shown replaced by a visible escape: C0 controls (ESC,
// newline and tab included, so one value stays on one line), DEL, C1
// controls, bidirectional and other format characters, unassigned and
// private-use code points, non-ASCII spaces, and bytes that are not UTF-8.
// Printable text, in any script, is unchanged.
func clean(s string) string {
	plain := true
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c >= 0x7f {
			plain = false
			break
		}
	}
	if plain {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case unicode.IsPrint(r):
			b.WriteString(s[i : i+n])
		case r > 0xffff:
			fmt.Fprintf(&b, `\U%08x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
		i += n
	}
	return b.String()
}

// cleanStrings cleans, in place, every string reachable from v: fields of
// structs, elements of slices and arrays, map values, and what pointers
// lead to. v must be addressable (reflect.ValueOf(&x).Elem()). The daemon's
// status goes through it once when it arrives, so that no renderer has to
// remember which of its fields came from outside.
func cleanStrings(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString(clean(v.String()))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Field(i); f.CanSet() {
				cleanStrings(f)
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return // bytes are data (keys, certificates), not text to print
		}
		for i := range v.Len() {
			cleanStrings(v.Index(i))
		}
	case reflect.Pointer:
		if !v.IsNil() {
			cleanStrings(v.Elem())
		}
	case reflect.Map:
		if v.Type().Elem().Kind() != reflect.String || v.Type().Key().Kind() != reflect.String {
			return
		}
		for _, k := range v.MapKeys() {
			val := v.MapIndex(k)
			v.SetMapIndex(k, reflect.Value{})
			v.SetMapIndex(reflect.ValueOf(clean(k.String())).Convert(k.Type()), reflect.ValueOf(clean(val.String())).Convert(val.Type()))
		}
	}
}

// jsonSafe makes marshalled JSON safe to print without changing what it
// decodes to: every character clean would escape is written as a JSON
// \u escape instead (encoding/json already does that for C0 controls and
// leaves C1 and format characters as they are). Such characters only occur
// inside string literals, so they can be replaced wherever they stand.
func jsonSafe(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		switch {
		case r < 0x7f || unicode.IsPrint(r) && !(r == utf8.RuneError && n == 1):
			out = append(out, b[i:i+n]...)
		case r > 0xffff:
			r -= 0x10000
			out = fmt.Appendf(out, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			out = fmt.Appendf(out, `\u%04x`, r)
		}
		i += n
	}
	return out
}
