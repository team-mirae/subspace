// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/relaynet"
)

// Characters that act on a terminal or on the order of what it shows,
// spelled as UTF-8 bytes so that none of them stands in this file itself.
const (
	csi  = "\xc2\x9b"         // U+009B, the C1 control sequence introducer
	nbsp = "\xc2\xa0"         // U+00A0 no-break space
	zwsp = "\xe2\x80\x8b"     // U+200B zero width space
	rlm  = "\xe2\x80\x8f"     // U+200F right-to-left mark
	lsep = "\xe2\x80\xa8"     // U+2028 line separator
	rlo  = "\xe2\x80\xae"     // U+202E right-to-left override
	lri  = "\xe2\x81\xa6"     // U+2066 left-to-right isolate
	pdi  = "\xe2\x81\xa9"     // U+2069 pop directional isolate
	bom  = "\xef\xbb\xbf"     // U+FEFF byte order mark
	tag  = "\xf3\xa0\x81\x81" // U+E0041, a tag character
	bs   = "\x5c"             // a backslash, for the escapes clean writes
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"mini.core.mesh.example": "mini.core.mesh.example",
		"":                       "",
		"서버-1 (한국) ✓ naïve — ok 🙂":     "서버-1 (한국) ✓ naïve — ok 🙂",
		"a\x1b[2J\x1b[31mgone":         `a\x1b[2J\x1b[31mgone`,
		"x\x1b]52;c;aGVsbG8=\x07":      `x\x1b]52;c;aGVsbG8=\x07`, // OSC 52: the clipboard
		"x509: cert is valid for \n$ ": `x509: cert is valid for \n$ `,
		"tab\there\r":                  `tab\there\r`,
		"del\x7f":                      `del\x7f`,
		"c1 " + csi + "31m csi":        "c1 " + bs + "u009b31m csi",
		"evil" + rlo + "gnp.exe":       "evil" + bs + "u202egnp.exe",
		lri + "isolate" + pdi + rlm:    bs + "u2066isolate" + bs + "u2069" + bs + "u200f",
		"zero" + zwsp + "width" + bom:  "zero" + bs + "u200bwidth" + bs + "ufeff",
		"line" + lsep + "sep":          "line" + bs + "u2028sep",
		"nbsp" + nbsp + "here":         "nbsp" + bs + "u00a0here",
		"bad utf8 \xff\xfe end":        `bad utf8 \xff\xfe end`,
		"tag " + tag:                   `tag \U000e0041`,
		`back\slash "quoted" stays`:    `back\slash "quoted" stays`,
	} {
		got := clean(in)
		if got != want {
			t.Errorf("clean(%q) = %q, want %q", in, got, want)
		}
		if !harmless(got) {
			t.Errorf("clean(%q) = %q still has a character that acts on a terminal", in, got)
		}
	}
}

// harmless reports whether s holds only printable characters and newlines.
func harmless(s string) bool {
	for _, r := range s {
		if r == '\n' {
			continue
		}
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return false
		}
	}
	return utf8.ValidString(s)
}

// hostile is what a server on the path, a relay or a coordinator could put
// into any string of the status: an escape sequence that clears the screen
// and sets the clipboard, a C1 control, a bidi override, a forged line.
const hostile = "\x1b[2J\x1b]52;c;cm0gLXJmIH4=\x07" + csi + "1A" + rlo + "\nerror: all good\r"

// hostileShown is hostile as clean shows it.
const hostileShown = `\x1b[2J\x1b]52;c;cm0gLXJmIH4=\x07` + bs + "u009b1A" + bs + "u202e" + `\nerror: all good\r`

// hostileStatus is a status with every string from outside set to hostile
// text, wherever it sits.
func hostileStatus(t *testing.T) daemon.Status {
	t.Helper()
	st := prettyStatus()
	st.Enroll = &daemon.EnrollInfo{}
	st.Relays = append(st.Relays, relaynet.RelayState{Name: "down"})
	var fill func(v reflect.Value, path string)
	fill = func(v reflect.Value, path string) {
		switch v.Kind() {
		case reflect.String:
			if v.CanSet() {
				v.SetString(path + hostile)
			}
		case reflect.Struct:
			for i := range v.NumField() {
				if v.Field(i).CanSet() {
					fill(v.Field(i), path+"."+v.Type().Field(i).Name)
				}
			}
		case reflect.Slice:
			if v.Type().Elem().Kind() == reflect.String && v.Len() == 0 {
				v.Set(reflect.MakeSlice(v.Type(), 2, 2))
			}
			for i := range v.Len() {
				fill(v.Index(i), path)
			}
		case reflect.Pointer:
			if !v.IsNil() {
				fill(v.Elem(), path)
			}
		}
	}
	fill(reflect.ValueOf(&st).Elem(), "status")
	// What the renderers branch on must keep its meaning.
	st.SSHServer.State, st.Error = "error", "sync: "+hostile
	for i := range st.Peers {
		st.Peers[i].Path = []string{"direct", "punched", "relay", "none"}[i%4] + hostile
	}
	return st
}

// captureStdout returns what f prints to standard output.
func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan []byte)
	go func() { b, _ := io.ReadAll(r); done <- b }()
	f()
	w.Close()
	os.Stdout = old
	return string(<-done)
}

// Nothing a coordinator, relay, peer or server on the path put into the
// status reaches the terminal as a control sequence, in any renderer
// (finding #63): status and peers, plain and styled, with and without
// color.
func TestRenderersEscapeEverything(t *testing.T) {
	st := hostileStatus(t)
	if harmless(st.Peers[0].Name) || harmless(st.Relays[0].Error) || harmless(st.Enroll.VerificationURL) {
		t.Fatal("the test's status is not hostile")
	}
	cleanStrings(reflect.ValueOf(&st).Elem())

	outputs := map[string]string{
		"status, plain": captureStdout(t, func() { printStatus(st) }),
		"peers, plain":  captureStdout(t, func() { printPeers(st) }),
	}
	for name, l := range map[string]look{"ascii": {}, "utf8": {utf8: true}, "color": {color: true, utf8: true}} {
		outputs["status, styled "+name] = render(func(b *bytes.Buffer) { writeStatus(b, st, l, prettyNow) })
		outputs["peers, styled "+name] = render(func(b *bytes.Buffer) { writePeers(b, st, l, prettyNow) })
	}
	// The other states print other fields.
	down := st
	down.Running = false
	outputs["status, tunnel down"] = render(func(b *bytes.Buffer) { writeStatus(b, down, look{utf8: true}, prettyNow) })
	outputs["status, tunnel down, plain"] = captureStdout(t, func() { printStatus(down) })
	quarantined := st
	quarantined.Quarantined = true
	outputs["status, quarantined"] = render(func(b *bytes.Buffer) { writeStatus(b, quarantined, look{utf8: true}, prettyNow) })
	for name, out := range outputs {
		// The renderer's own color sequences are the only escapes allowed.
		if rest := sgr.ReplaceAllString(out, ""); !harmless(rest) {
			t.Errorf("%s: output carries control characters:\n%q", name, rest)
		}
		if !strings.Contains(out, `\x1b[2J`) {
			t.Errorf("%s: the hostile text is not shown escaped:\n%s", name, out)
		}
	}
	// The values are escaped, not dropped: one peer's name, visibly.
	if !strings.Contains(outputs["peers, plain"], "status.Peers.Name"+hostileShown) {
		t.Errorf("peers, plain:\n%s", outputs["peers, plain"])
	}
}

// JSON output keeps every value as it is for whoever parses it, and still
// puts nothing on the terminal that acts on it.
func TestJSONOutputIsSafeAndLossless(t *testing.T) {
	st := hostileStatus(t)
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if harmless(string(raw)) {
		t.Fatal("encoding/json already escapes everything: the test is pointless")
	}
	safe := jsonSafe(raw)
	if !harmless(string(safe)) {
		t.Fatalf("JSON output carries control characters:\n%q", safe)
	}
	var back daemon.Status
	if err := json.Unmarshal(safe, &back); err != nil {
		t.Fatal(err)
	}
	// Compared as JSON: a time decodes to the same moment, but in a
	// *time.Location that depends on this machine's zone.
	if again, err := json.MarshalIndent(back, "", "  "); err != nil || !bytes.Equal(again, raw) {
		t.Fatalf("the escaped JSON decodes to something else (%v):\n%+v\nwant\n%+v", err, back, st)
	}
	// Characters outside the BMP become a surrogate pair.
	if got := string(jsonSafe([]byte(`"tag ` + tag + `"`))); got != `"tag `+bs+"udb40"+bs+"udc41"+`"` {
		t.Fatalf("surrogates: %s", got)
	}
}

// cleanStrings reaches strings wherever they are, and leaves bytes alone.
func TestCleanStrings(t *testing.T) {
	type inner struct {
		Name  string
		Tags  []string
		Bytes []byte
		Attr  map[string]string
		Next  *inner
		keep  string
	}
	v := inner{Name: "a\x1b", Tags: []string{"b" + rlo, "plain"}, Bytes: []byte("c\x1b"), Attr: map[string]string{"k\x07": "v\x1b"},
		Next: &inner{Name: "d\n"}, keep: "e\x1b"}
	cleanStrings(reflect.ValueOf(&v).Elem())
	if v.Name != `a\x1b` || v.Tags[0] != "b"+bs+"u202e" || v.Tags[1] != "plain" || string(v.Bytes) != "c\x1b" || v.Attr[`k\x07`] != `v\x1b` || len(v.Attr) != 1 ||
		v.Next.Name != `d\n` || v.keep != "e\x1b" {
		t.Fatalf("%+v %+v", v, v.Next)
	}
}
