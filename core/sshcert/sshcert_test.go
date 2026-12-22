// SPDX-License-Identifier: BSD-2-Clause

package sshcert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func seededKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

var testNow = time.Unix(1_800_000_000, 0)

func testCert(t *testing.T) (*Certificate, ed25519.PrivateKey) {
	t.Helper()
	ca := seededKey(1)
	c := &Certificate{
		Key:             seededKey(2).Public(),
		Serial:          42,
		Type:            UserCert,
		KeyID:           "user=alice node=laptop tranche=core req=7",
		ValidPrincipals: []string{"alice", "root"},
		ValidAfter:      uint64(testNow.Unix() - 60),
		ValidBefore:     uint64(testNow.Unix() + 300),
		CriticalOptions: map[string]string{
			OptionSourceAddress: "10.96.0.0/16",
			OptionForceCommand:  "/bin/true",
		},
		Extensions: map[string]string{ExtPermitPTY: "", ExtPermitPortForwarding: ""},
	}
	if err := Sign(c, ca); err != nil {
		t.Fatal(err)
	}
	return c, ca
}

func TestRoundTrip(t *testing.T) {
	c, ca := testCert(t)
	if len(c.Nonce) != NonceSize {
		t.Fatalf("nonce length %d", len(c.Nonce))
	}
	line, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(line), CertTypeEd25519+" AAAA") || !strings.HasSuffix(string(line), "\n") {
		t.Fatalf("line: %q", line)
	}
	got, err := Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, c) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, c)
	}
	if err := got.Verify(ca.Public().(ed25519.PublicKey), testNow, "alice", UserCert); err != nil {
		t.Fatal(err)
	}
	// With a comment and tab separator, as ssh-keygen may write it.
	withComment := strings.Replace(strings.TrimSuffix(string(line), "\n"), " ", "\t", 1) + " alice@laptop\n"
	if _, err := Parse([]byte(withComment)); err != nil {
		t.Fatal(err)
	}
}

func TestOptionEncoding(t *testing.T) {
	// Exact bytes: sorted names; flag values have empty data; real values are
	// a nested string.
	b, err := appendOptions(nil, map[string]string{"permit-pty": "", "force-command": "ls"})
	if err != nil {
		t.Fatal(err)
	}
	var want []byte
	want = appendString(want, []byte("force-command"))
	want = appendString(want, appendString(nil, []byte("ls")))
	want = appendString(want, []byte("permit-pty"))
	want = appendString(want, nil)
	want = appendString(nil, want)
	if !bytes.Equal(b, want) {
		t.Fatalf("got %x\nwant %x", b, want)
	}
}

func TestVerifyFailures(t *testing.T) {
	c, ca := testCert(t)
	caPub := ca.Public().(ed25519.PublicKey)
	other := seededKey(9).Public().(ed25519.PublicKey)
	cases := []struct {
		name string
		mut  func(c *Certificate)
		ca   ed25519.PublicKey
		now  time.Time
		prin string
		typ  CertType
	}{
		{"wrong CA", nil, other, testNow, "alice", UserCert},
		{"expired", nil, caPub, time.Unix(int64(c.ValidBefore), 0), "alice", UserCert},
		{"not yet valid", nil, caPub, time.Unix(int64(c.ValidAfter)-1, 0), "alice", UserCert},
		{"wrong principal", nil, caPub, testNow, "bob", UserCert},
		{"empty principal", nil, caPub, testNow, "", UserCert},
		{"wrong type", nil, caPub, testNow, "alice", HostCert},
		{"tampered serial", func(c *Certificate) { c.Serial++ }, caPub, testNow, "alice", UserCert},
		{"tampered principals", func(c *Certificate) { c.ValidPrincipals = append(c.ValidPrincipals, "bob") }, caPub, testNow, "bob", UserCert},
		{"tampered extension", func(c *Certificate) { c.Extensions[ExtPermitAgentForwarding] = "" }, caPub, testNow, "alice", UserCert},
		{"tampered signature", func(c *Certificate) { c.Signature[0] ^= 1 }, caPub, testNow, "alice", UserCert},
		{"swapped sig key", func(c *Certificate) { c.SignatureKey = other }, other, testNow, "alice", UserCert},
		{"before epoch", nil, caPub, time.Unix(-5, 0), "alice", UserCert},
	}
	for _, tc := range cases {
		line, _ := c.Marshal()
		cc, err := Parse(line)
		if err != nil {
			t.Fatal(err)
		}
		if tc.mut != nil {
			tc.mut(cc)
		}
		if err := cc.Verify(tc.ca, tc.now, tc.prin, tc.typ); err == nil {
			t.Errorf("%s: verified", tc.name)
		}
	}
	// Last valid second and first valid second pass.
	if err := c.Verify(caPub, time.Unix(int64(c.ValidBefore)-1, 0), "alice", UserCert); err != nil {
		t.Error(err)
	}
	if err := c.Verify(caPub, time.Unix(int64(c.ValidAfter), 0), "root", UserCert); err != nil {
		t.Error(err)
	}
}

func TestVerifyUnknownCritical(t *testing.T) {
	ca := seededKey(1)
	c := &Certificate{Key: seededKey(2).Public(), Type: UserCert, ValidPrincipals: []string{"a"},
		ValidBefore: Forever, CriticalOptions: map[string]string{"no-such-option": "x"}}
	if err := Sign(c, ca); err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(ca.Public().(ed25519.PublicKey), testNow, "a", UserCert); err == nil {
		t.Fatal("unknown critical option accepted")
	}
	// Unknown extensions are fine.
	c.CriticalOptions = nil
	c.Extensions = map[string]string{"vendor@example.com": "v"}
	if err := Sign(c, ca); err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(ca.Public().(ed25519.PublicKey), testNow, "a", UserCert); err != nil {
		t.Fatal(err)
	}
}

func TestSignRefuses(t *testing.T) {
	ca := seededKey(1)
	base := func() *Certificate {
		return &Certificate{Key: seededKey(2).Public(), Type: HostCert,
			ValidPrincipals: []string{"web1.core.subspace.example.com"}, ValidBefore: Forever}
	}
	if err := Sign(base(), ca); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Certificate){
		"no principals":    func(c *Certificate) { c.ValidPrincipals = nil },
		"empty principal":  func(c *Certificate) { c.ValidPrincipals = []string{""} },
		"bad type":         func(c *Certificate) { c.Type = 3 },
		"empty window":     func(c *Certificate) { c.ValidAfter, c.ValidBefore = 5, 5 },
		"host critical":    func(c *Certificate) { c.CriticalOptions = map[string]string{OptionForceCommand: "x"} },
		"empty opt name":   func(c *Certificate) { c.Extensions = map[string]string{"": ""} },
		"short nonce":      func(c *Certificate) { c.Nonce = []byte{1, 2, 3} },
		"nil key":          func(c *Certificate) { c.Key = nil },
		"rsa-ish key type": func(c *Certificate) { c.Key = "not a key" },
	}
	// A principal is one login or host name, never a list or a pattern.
	for _, p := range []string{"*", "root@*", "web?.core.subspace.example.com", "!root", "alice,root", "alice root", "alice\nroot", "alice\x00", "alice\x7f"} {
		bad[fmt.Sprintf("principal %q", p)] = func(c *Certificate) { c.ValidPrincipals = append(c.ValidPrincipals, p) }
	}
	for name, mut := range bad {
		c := base()
		mut(c)
		if err := Sign(c, ca); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	if err := Sign(base(), ca[:10]); err == nil {
		t.Error("short CA key accepted")
	}
}

func TestECDSASubject(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := seededKey(1)
	c := &Certificate{Key: &k.PublicKey, Type: UserCert, ValidPrincipals: []string{"alice"}, ValidBefore: Forever}
	if err := Sign(c, ca); err != nil {
		t.Fatal(err)
	}
	line, _ := c.Marshal()
	if !strings.HasPrefix(string(line), CertTypeECDSAP256+" ") {
		t.Fatalf("line %q", line)
	}
	got, err := Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	if err := got.Verify(ca.Public().(ed25519.PublicKey), testNow, "alice", UserCert); err != nil {
		t.Fatal(err)
	}
	if !got.Key.(*ecdsa.PublicKey).Equal(&k.PublicKey) {
		t.Fatal("key mismatch")
	}
	if _, err := KeyType(&ecdsa.PublicKey{Curve: elliptic.P384()}); err == nil {
		t.Fatal("P-384 accepted")
	}
}

// rawCert encodes a test certificate field by field with fn applied to the fields
// before signing over them with a valid signature, so only the targeted
// strictness rule can reject it.
func rawCert(t *testing.T, fn func(f map[string][]byte)) []byte {
	t.Helper()
	ca := seededKey(1)
	str := func(s string) []byte { return appendString(nil, []byte(s)) }
	f := map[string][]byte{
		"type":     str(CertTypeEd25519),
		"nonce":    appendString(nil, make([]byte, 32)),
		"key":      appendString(nil, seededKey(2).Public().(ed25519.PublicKey)),
		"serial":   appendUint64(nil, 1),
		"ctype":    appendUint32(nil, 1),
		"keyid":    str("id"),
		"princ":    appendString(nil, str("alice")),
		"after":    appendUint64(nil, 0),
		"before":   appendUint64(nil, Forever),
		"crit":     appendString(nil, nil),
		"ext":      appendString(nil, nil),
		"reserved": appendString(nil, nil),
		"sigkey":   appendString(nil, mustBlob(ca.Public())),
	}
	fn(f)
	var b []byte
	for _, k := range []string{"type", "nonce", "key", "serial", "ctype", "keyid", "princ", "after", "before", "crit", "ext", "reserved", "sigkey"} {
		b = append(b, f[k]...)
	}
	if s, ok := f["sig"]; ok {
		return append(b, s...)
	}
	return appendString(b, signatureBlob(ed25519.Sign(ca, b)))
}

func mustBlob(k any) []byte {
	b, err := MarshalPublicKey(k)
	if err != nil {
		panic(err)
	}
	return b
}

func TestParseStrict(t *testing.T) {
	good := rawCert(t, func(map[string][]byte) {})
	c, err := ParseBlob(good)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Verify(seededKey(1).Public().(ed25519.PublicKey), testNow, "alice", UserCert); err != nil {
		t.Fatal(err)
	}
	opt := func(pairs ...string) []byte {
		var in []byte
		for _, p := range pairs {
			in = appendString(in, []byte(p))
		}
		return appendString(nil, in)
	}
	nested := string(appendString(nil, []byte("x")))
	bad := map[string]func(f map[string][]byte){
		"unknown type":      func(f map[string][]byte) { f["type"] = appendString(nil, []byte("ssh-rsa-cert-v01@openssh.com")) },
		"short nonce":       func(f map[string][]byte) { f["nonce"] = appendString(nil, make([]byte, 8)) },
		"short key":         func(f map[string][]byte) { f["key"] = appendString(nil, make([]byte, 31)) },
		"cert type 0":       func(f map[string][]byte) { f["ctype"] = appendUint32(nil, 0) },
		"cert type 3":       func(f map[string][]byte) { f["ctype"] = appendUint32(nil, 3) },
		"empty principal":   func(f map[string][]byte) { f["princ"] = appendString(nil, appendString(nil, nil)) },
		"trunc principal":   func(f map[string][]byte) { f["princ"] = appendString(nil, []byte{0, 0, 0, 9, 'a'}) },
		"unsorted ext":      func(f map[string][]byte) { f["ext"] = opt("permit-pty", "", "permit-X11-forwarding", "") },
		"duplicate ext":     func(f map[string][]byte) { f["ext"] = opt("permit-pty", "", "permit-pty", "") },
		"empty opt name":    func(f map[string][]byte) { f["ext"] = opt("", "") },
		"unnested value":    func(f map[string][]byte) { f["crit"] = opt("force-command", "ls") },
		"nested empty":      func(f map[string][]byte) { f["crit"] = opt("force-command", string(appendString(nil, nil))) },
		"nested trailing":   func(f map[string][]byte) { f["crit"] = opt("force-command", nested+"z") },
		"trunc option data": func(f map[string][]byte) { f["ext"] = appendString(nil, appendString(nil, []byte("a"))) },
		"ecdsa CA": func(f map[string][]byte) {
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			f["sigkey"] = appendString(nil, mustBlob(&k.PublicKey))
		},
		// A CA key is a plain key, never a certificate, not even one for the
		// key that made the signature.
		"certificate as CA": func(f map[string][]byte) {
			f["sigkey"] = appendString(nil, rawCert(t, func(in map[string][]byte) {
				in["key"] = appendString(nil, seededKey(1).Public().(ed25519.PublicKey))
			}))
		},
		"sigkey trailing": func(f map[string][]byte) { f["sigkey"] = appendString(nil, append(mustBlob(seededKey(1).Public()), 0)) },
		"sig wrong format": func(f map[string][]byte) {
			f["sig"] = appendString(nil, appendString(appendString(nil, []byte("ssh-rsa")), make([]byte, 64)))
		},
		"sig short": func(f map[string][]byte) {
			f["sig"] = appendString(nil, appendString(appendString(nil, []byte(KeyTypeEd25519)), make([]byte, 63)))
		},
		"sig inner trailing": func(f map[string][]byte) {
			f["sig"] = appendString(nil, append(signatureBlob(make([]byte, 64)), 0))
		},
		"trailing bytes": func(f map[string][]byte) {
			f["sig"] = append(appendString(nil, signatureBlob(make([]byte, 64))), 0)
		},
		"missing sig": func(f map[string][]byte) { f["sig"] = nil },
	}
	for name, fn := range bad {
		if _, err := ParseBlob(rawCert(t, fn)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// Every truncation fails.
	for i := range good {
		if _, err := ParseBlob(good[:i]); err == nil {
			t.Fatalf("truncation at %d parsed", i)
		}
	}
}

func TestParseLineStrict(t *testing.T) {
	c, _ := testCert(t)
	line, _ := c.Marshal()
	s := strings.TrimSuffix(string(line), "\n")
	typ, enc, _ := strings.Cut(s, " ")
	bad := []string{
		"",
		typ,
		CertTypeECDSAP256 + " " + enc, // outer type mismatch
		typ + " " + enc[:len(enc)-1],  // broken base64
		typ + " " + strings.TrimRight(enc, "=") + "\n", // missing padding
		s + "\n" + s,                                                    // two lines
		KeyTypeEd25519 + " " + enc,                                      // plain-key name on a cert blob
		"@cert-authority *.x " + s,                                      // marker
		typ + " " + enc + " comment\x00",                                // NUL
		`command="x" ` + s,                                              // authorized_keys options
		typ + " " + enc[:len(enc)-4] + "AAAA",                           // valid base64, bad blob
		strings.Replace(s, "AAAA", "AAA!", 1),                           // bad char
		typ + "  " + "AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t", // type only inside
	}
	for _, l := range bad {
		if _, err := Parse([]byte(l)); err == nil {
			t.Errorf("parsed %q", l)
		}
	}
}

func TestAuthorizedKey(t *testing.T) {
	pub := seededKey(3).Public()
	line, err := MarshalAuthorizedKey(pub, "ca for core")
	if err != nil {
		t.Fatal(err)
	}
	got, comment, err := ParseAuthorizedKey([]byte(line + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !got.(ed25519.PublicKey).Equal(pub) || comment != "ca for core" {
		t.Fatalf("got %v %q", got, comment)
	}
	if _, err := MarshalAuthorizedKey(pub, "a\nb"); err == nil {
		t.Fatal("newline in comment accepted")
	}
	c, _ := testCert(t)
	certLine, _ := c.Marshal()
	if _, _, err := ParseAuthorizedKey(certLine); err == nil {
		t.Fatal("certificate accepted as plain key")
	}
	// Fingerprints are checked against ssh-keygen in the interop tests.
	if fp := Fingerprint(mustBlob(pub)); !strings.HasPrefix(fp, "SHA256:") || len(fp) != 7+43 {
		t.Fatalf("fingerprint %q", fp)
	}
}

func TestPrivateKeyRoundTrip(t *testing.T) {
	k := seededKey(4)
	for _, comment := range []string{"", "x", "ephemeral subspace key", "1234567"} {
		pemBytes, err := MarshalPrivateKey(k, comment)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(pemBytes, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n")) {
			t.Fatalf("pem: %s", pemBytes)
		}
		got, gotComment, err := ParsePrivateKey(pemBytes)
		if err != nil {
			t.Fatal(err)
		}
		if !got.Equal(k) || gotComment != comment {
			t.Fatal("private key round trip mismatch")
		}
	}
	if _, _, err := ParsePrivateKey([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n")); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestKnownHostsLines(t *testing.T) {
	ca := seededKey(5).Public().(ed25519.PublicKey)
	line, err := KnownHostsCALine("*.core.subspace.example.com", ca)
	if err != nil {
		t.Fatal(err)
	}
	keyLine, _ := MarshalAuthorizedKey(ca, "")
	if line != "@cert-authority *.core.subspace.example.com "+keyLine {
		t.Fatalf("got %q", line)
	}
	for _, p := range []string{"", "a b", "a\nb", "#x"} {
		if _, err := KnownHostsCALine(p, ca); err == nil {
			t.Errorf("pattern %q accepted", p)
		}
	}
	tl, err := TrustedUserCAKeysLine(ca, "subspace core user CA")
	if err != nil || tl != keyLine+" subspace core user CA" {
		t.Fatalf("got %q %v", tl, err)
	}
}

// Finding: certificates used to carry ssh-keygen's defaults (agent, X11
// and port forwarding, user rc) whatever the policy said.
func TestUserExtensions(t *testing.T) {
	d := DefaultUserExtensions()
	if len(d) != 1 || !hasKey(d, ExtPermitPTY) {
		t.Fatalf("default extensions %v, want permit-pty only", d)
	}
	f := ForwardingExtensions()
	for _, e := range []string{ExtPermitPTY, ExtPermitAgentForwarding, ExtPermitPortForwarding, ExtPermitX11Forwarding} {
		if !hasKey(f, e) {
			t.Errorf("forwarding extensions lack %s: %v", e, f)
		}
	}
	if hasKey(f, ExtPermitUserRC) || len(f) != 4 {
		t.Errorf("forwarding extensions %v", f)
	}
	// Each call returns a fresh map: changing one must not change the next.
	d[ExtPermitX11Forwarding] = ""
	if hasKey(DefaultUserExtensions(), ExtPermitX11Forwarding) {
		t.Fatal("DefaultUserExtensions shares its map")
	}
	if p := TargetPrincipal("root", "web1.core.subspace.test"); p != "root@web1.core.subspace.test" {
		t.Fatalf("TargetPrincipal = %q", p)
	}
}

func hasKey(m map[string]string, k string) bool { _, ok := m[k]; return ok }
