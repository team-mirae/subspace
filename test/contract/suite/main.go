// SPDX-License-Identifier: BSD-2-Clause

// Command suite prints test vectors for the sx1 crypto suite (06 §2) and the
// signed network map (04 §10), computed by an independent implementation
// (Go standard library only) and checked against upstream core/crypto/suite
// and core/api at commit 70205de (tag v0.5.21).
//
//	go run .            print the vectors (compare with expected-output.txt)
//	go run . -fixtures  write new netmap.sig.hex and root.der (randomized
//	                    signatures: only for a deliberate change)
//
// ECDSA and ML-DSA signing are randomized (hedged), so signatures are
// verification vectors: sx1_sig.hex is upstream's own known-answer signature
// (core/crypto/suite/testdata/sx1_sig.hex), netmap.sig.hex one made here.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/crypto/slhdsa"
	"github.com/team-mirae/subspace/core/crypto/suite"
)

const (
	suiteID   = 1
	suiteName = "subspace-sx1"

	mlkemEK = 1568
	mlkemCT = 1568
	p521Pt  = 133
	p521Sc  = 66
	mldsaPK = 2592
	mldsaSG = 4627
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func hx(b []byte) string { return hex.EncodeToString(b) }
func sh(b []byte) string { s := sha256.Sum256(b); return hx(s[:]) }

// lpInput = u32be(len(label)) ‖ label ‖ for each part: u32be(len(part)) ‖ part.
func lpInput(label string, parts ...[]byte) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, uint32(len(label)))
	b = append(b, label...)
	for _, p := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return b
}

func sum512(b []byte) []byte { s := sha512.Sum512(b); return s[:] }

// Hash(label, parts) of the suite: the label is prefixed with the suite name.
func suiteHash(label string, parts ...[]byte) []byte {
	return sum512(lpInput(suiteName+" "+label, parts...))
}

func kdf(secret, salt []byte, info string, n int) []byte {
	k, err := hkdf.Key(sha512.New, secret, salt, suiteName+" "+info, n)
	must(err)
	return k
}

func tag(b []byte) []byte { return append([]byte{0, suiteID}, b...) }

// ---------------------------------------------------------------- KEM

type kemKey struct {
	pq *mlkem.DecapsulationKey1024
	dh *ecdh.PrivateKey
}

func kemFromBytes(b []byte) kemKey {
	if len(b) != 64+p521Sc {
		panic("dk size")
	}
	pq, err := mlkem.NewDecapsulationKey1024(b[:64])
	must(err)
	dh, err := ecdh.P521().NewPrivateKey(b[64:])
	must(err)
	return kemKey{pq, dh}
}

func (k kemKey) ek() []byte {
	return append(k.pq.EncapsulationKey().Bytes(), k.dh.PublicKey().Bytes()...)
}

// encaps: deterministic hybrid encapsulation to ek with ML-KEM randomness m
// and ephemeral P-521 scalar eph.
func encaps(ek, m, eph []byte) (ss, ct, ssPQ, ssDH []byte) {
	pqEK, err := mlkem.NewEncapsulationKey1024(ek[:mlkemEK])
	must(err)
	dhPub, err := ecdh.P521().NewPublicKey(ek[mlkemEK:])
	must(err)
	ssPQ, ctPQ, err := mlkemtest.Encapsulate1024(pqEK, m)
	must(err)
	e, err := ecdh.P521().NewPrivateKey(eph)
	must(err)
	ssDH, err = e.ECDH(dhPub)
	must(err)
	ctDH := e.PublicKey().Bytes()
	ss = combine(ssPQ, ssDH, ctPQ, ctDH, ek[mlkemEK:])
	return ss, append(append([]byte{}, ctPQ...), ctDH...), ssPQ, ssDH
}

// combine = first 32 bytes of Hash("kem", ss_pq, ss_dh, ct_pq, ct_dh, pk_dh).
func combine(ssPQ, ssDH, ctPQ, ctDH, pkDH []byte) []byte {
	return suiteHash("kem", ssPQ, ssDH, ctPQ, ctDH, pkDH)[:32]
}

func decaps(k kemKey, ct []byte) []byte {
	ctPQ, ctDH := ct[:mlkemCT], ct[mlkemCT:]
	ssPQ, err := k.pq.Decapsulate(ctPQ)
	must(err)
	e, err := ecdh.P521().NewPublicKey(ctDH)
	must(err)
	ssDH, err := k.dh.ECDH(e)
	must(err)
	return combine(ssPQ, ssDH, ctPQ, ctDH, k.dh.PublicKey().Bytes())
}

// ---------------------------------------------------------------- signature

// sigDigest = SHA-512(lp(name+" "+label) ‖ lp(context) ‖ lp(message)), label
// "sig" for everyday signatures, "rootsig" for root signatures.
func sigDigest(label, context string, msg []byte) []byte {
	return sum512(lpInput(suiteName+" "+label, []byte(context), msg))
}

// verify is an independent sx1 verifier for an untagged public key.
func verify(pub []byte, context string, msg, sig []byte) bool {
	if len(pub) != p521Pt+mldsaPK || len(context) > 255 || len(sig) < 2 {
		return false
	}
	n := int(binary.BigEndian.Uint16(sig))
	if len(sig) != 2+n+mldsaSG {
		return false
	}
	ec, err := ecdsa.ParseUncompressedPublicKey(elliptic.P521(), pub[:p521Pt])
	if err != nil {
		return false
	}
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pub[p521Pt:])
	if err != nil {
		return false
	}
	m := sigDigest("sig", context, msg)
	ecOK := ecdsa.VerifyASN1(ec, m, sig[2:2+n])
	pqOK := mldsa.Verify(pq, m, sig[2+n:], &mldsa.Options{Context: context}) == nil
	return ecOK && pqOK
}

// ---------------------------------------------------------------- fixtures

const netmapPayload = `{"version":7,"issued":"2026-12-09T00:00:00Z","lease_expires":"2026-12-09T01:00:00Z","mesh_domain":"mesh.example","self":{"node_id":"n-vector","name":"vector","fqdn":"vector.core.mesh.example","tranche":"core","tranche_level":0,"exposed":false,"owner":"alice","mesh_ip4":"10.20.0.2","prefix4":"10.20.0.0/24","key_expires_at":"2027-03-09T00:00:00Z","exit":true},"peers":[],"inbound":[],"dns":[],"search_domains":[],"mesh_ranges":["10.20.0.0/16"],"exit_clients":["10.20.0.3"]}`

func readHex(name string) []byte {
	b, err := os.ReadFile(name)
	must(err)
	out, err := hex.DecodeString(strings.TrimSpace(string(b)))
	must(err)
	return out
}

func writeFixtures(sk suite.PrivateKey) {
	sig, err := sk.Sign("subspace netmap", []byte(netmapPayload))
	must(err)
	must(os.WriteFile("netmap.sig.hex", []byte(hx(sig)+"\n"), 0o644))
	// A root CA shaped like the coordinator's (ECDSA P-256, name-constrained
	// to the mesh domain): only its DER bytes matter to the fingerprint.
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "subspace mesh root (test vector)"},
		NotBefore: now, NotAfter: now.Add(10 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, PermittedDNSDomainsCritical: true,
		PermittedDNSDomains: []string{"mesh.example"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	must(err)
	must(os.WriteFile("root.der", der, 0o644))
}

// ---------------------------------------------------------------- main

func main() {
	fixtures := flag.Bool("fixtures", false, "write new netmap.sig.hex and root.der")
	flag.Parse()
	sx1, err := suite.Lookup(suite.SX1)
	must(err)

	fmt.Println("=== suite")
	fmt.Println("id", suiteID, "name", suiteName)
	fmt.Println("kem ek", mlkemEK+p521Pt, "ct", mlkemCT+p521Pt, "dk", 64+p521Sc, "ss", 32)
	fmt.Println("sig pub", p521Pt+mldsaPK, "tagged", 2+p521Pt+mldsaPK, "priv", p521Sc+32, "max sig", sx1.Signature().MaxSignatureSize())
	fmt.Println("rootsig pub", p521Pt+mldsaPK+slhdsa.PublicKeySize, "slhdsa sig", slhdsa.SignatureSize)
	if sx1.KEM().EncapsulationKeySize() != mlkemEK+p521Pt || sx1.KEM().CiphertextSize() != mlkemCT+p521Pt ||
		sx1.Signature().PublicKeySize() != p521Pt+mldsaPK {
		panic("sizes differ from upstream")
	}

	// --- Hash and KDF.
	fmt.Println("=== hash")
	in := lpInput(suiteName+" kat", []byte("a"), []byte("b"))
	fmt.Println("hash_input", hx(in))
	h := suiteHash("kat", []byte("a"), []byte("b"))
	fmt.Println("hash", hx(h))
	if !bytes.Equal(h, sx1.Hash("kat", []byte("a"), []byte("b"))) {
		panic("Hash differs from upstream")
	}
	if bytes.Equal(suiteHash("x", []byte("ab"), []byte("c")), suiteHash("x", []byte("a"), []byte("bc"))) {
		panic("hash ambiguous")
	}
	fmt.Println("=== kdf")
	secret, salt := fill(32, 0x00), fill(16, 0x20)
	k := kdf(secret, salt, "keyx psk", 128)
	fmt.Println("secret", hx(secret), "salt", hx(salt), "info", `"subspace-sx1 keyx psk"`)
	fmt.Println("okm128", hx(k))
	if up, err := sx1.KDF(secret, salt, "keyx psk", 128); err != nil || !bytes.Equal(up, k) {
		panic("KDF differs from upstream")
	}

	// --- KEM known answer (the inputs of upstream TestSX1KnownAnswers).
	fmt.Println("=== kem")
	seed := fill(64+p521Sc, 0x00)
	seed[64] = 0
	dk := kemFromBytes(seed)
	ek := dk.ek()
	m := bytes.Repeat([]byte{0x42}, 32)
	eph := bytes.Repeat([]byte{0x01}, p521Sc)
	eph[0] = 0
	ss, ct, ssPQ, ssDH := encaps(ek, m, eph)
	fmt.Println("dk", hx(seed))
	fmt.Println("ek_sha256", sh(ek))
	fmt.Println("mlkem_m", hx(m))
	fmt.Println("eph_scalar", hx(eph))
	fmt.Println("ss_pq", hx(ssPQ))
	fmt.Println("ss_dh", hx(ssDH))
	fmt.Println("ct_sha256", sh(ct))
	fmt.Println("ss", hx(ss))
	// upstream: same encapsulation key, decapsulation of our ciphertext, and
	// the values in core/crypto/suite/testdata/sx1_kat.txt.
	udk, err := sx1.KEM().NewDecapsulationKey(seed)
	must(err)
	if !bytes.Equal(udk.EncapsulationKey().Bytes(), ek) {
		panic("ek differs from upstream")
	}
	if got, err := udk.Decapsulate(ct); err != nil || !bytes.Equal(got, ss) {
		panic("upstream decapsulation of our ciphertext differs")
	}
	if !bytes.Equal(decaps(dk, ct), ss) {
		panic("own decapsulation")
	}
	if sh(ek) != "3be9bf1feb7082500e398e453a420abaa6d6c504de97ef6c0282e7820d804a09" ||
		sh(ct) != "8f8b7ddf7aa3ed8cc826f52b4eefddbe3cfa3d4d1ebab0b987f45204ae66614e" ||
		hx(ss) != "17c428fcebc48155f5fc0983b9e172eb508caca2b069d6d9fb33ef49a4d0b89c" {
		panic("KEM known answers differ from upstream sx1_kat.txt")
	}
	// A random encapsulation by upstream decapsulates here.
	uek, err := sx1.KEM().NewEncapsulationKey(ek)
	must(err)
	uss, uct, err := uek.Encapsulate()
	must(err)
	if !bytes.Equal(decaps(dk, uct), uss) {
		panic("own decapsulation of an upstream ciphertext")
	}
	fmt.Println("EK_HEX", hx(ek))
	fmt.Println("CT_HEX", hx(ct))

	// --- Signature known answer.
	fmt.Println("=== sig")
	sigSeed := bytes.Repeat([]byte{0x07}, p521Sc+32)
	sigSeed[0] = 0
	sk, err := sx1.Signature().NewPrivateKey(sigSeed)
	must(err)
	pub := sk.Public().Bytes()
	ecPriv, err := ecdsa.ParseRawPrivateKey(elliptic.P521(), sigSeed[:p521Sc])
	must(err)
	ecPub, err := ecPriv.PublicKey.Bytes()
	must(err)
	pqPriv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), sigSeed[p521Sc:])
	must(err)
	if !bytes.Equal(pub, append(ecPub, pqPriv.PublicKey().Bytes()...)) {
		panic("public key encoding differs from upstream")
	}
	if sh(pub) != "fb262a14166bcd8685f2fac2478729952594f48a7ff5d1ce255f5c0a4c562b4c" {
		panic("sigpub differs from upstream sx1_kat.txt")
	}
	fmt.Println("priv", hx(sigSeed))
	fmt.Println("pub_sha256", sh(pub))
	msg := []byte("known answer")
	fmt.Println("context", `"kat"`, "message", `"known answer"`)
	fmt.Println("digest", hx(sigDigest("sig", "kat", msg)))
	sg := readHex("sx1_sig.hex")
	n := int(binary.BigEndian.Uint16(sg))
	fmt.Println("sig_len", len(sg), "ecdsa_len", n, "mldsa_len", len(sg)-2-n)
	upub := sk.Public()
	check := func(what string, ctx string, msg, sig []byte, want bool) {
		got := verify(pub, ctx, msg, sig)
		up := upub.Verify(ctx, msg, sig) == nil
		if got != want || up != want {
			panic(fmt.Sprintf("%s: own %v, upstream %v, want %v", what, got, up, want))
		}
		fmt.Printf("verify %-28s %v\n", what, want)
	}
	flip := func(i int) []byte { b := bytes.Clone(sg); b[i] ^= 1; return b }
	check("sx1_sig.hex", "kat", msg, sg, true)
	check("wrong context", "kat2", msg, sg, false)
	check("wrong message", "kat", []byte("known answe!"), sg, false)
	check("ecdsa bit flipped", "kat", msg, flip(2+n/2), false)
	check("mldsa bit flipped", "kat", msg, flip(2+n+100), false)
	check("length prefix off by one", "kat", msg, append([]byte{byte((n + 1) >> 8), byte(n + 1)}, sg[2:]...), false)
	check("truncated", "kat", msg, sg[:len(sg)-1], false)
	// The ECDSA half alone is ECDSA over the digest, the ML-DSA half alone
	// ML-DSA (FIPS 204, context = the context string) over the digest.
	if !ecdsa.VerifyASN1(&ecPriv.PublicKey, sigDigest("sig", "kat", msg), sg[2:2+n]) {
		panic("ecdsa half")
	}
	if mldsa.Verify(pqPriv.PublicKey(), sigDigest("sig", "kat", msg), sg[2+n:], &mldsa.Options{Context: "kat"}) != nil {
		panic("mldsa half")
	}
	fmt.Println("PUB_HEX", hx(pub))

	// --- Root signature key (not used on the wire at v0.5.21).
	fmt.Println("=== rootsig")
	slh, err := slhdsa.NewKeyFromSeeds(bytes.Repeat([]byte{0x09}, 32), bytes.Repeat([]byte{0x09}, 32), bytes.Repeat([]byte{0x09}, 32))
	must(err)
	rk, err := sx1.RootSignature().NewPrivateKey(append(bytes.Clone(sigSeed), slh.Bytes()...))
	must(err)
	rpub := rk.Public().Bytes()
	if !bytes.Equal(rpub, append(bytes.Clone(pub), slh.PublicKey().Bytes()...)) {
		panic("root public key layout")
	}
	if sh(rpub) != "b6b88d942143db616a09c058142d766d90c8207a79142bb5f965644c0c656373" {
		panic("rootpub differs from upstream sx1_kat.txt")
	}
	fmt.Println("slhdsa_seeds", "SK.seed = SK.prf = PK.seed = 09 x 32")
	fmt.Println("rootpub_len", len(rpub), "sha256", sh(rpub))
	fmt.Println("slhdsa_pub", hx(slh.PublicKey().Bytes()))

	// --- Signed network map and coordinator fingerprint.
	if *fixtures {
		writeFixtures(sk)
	}
	fmt.Println("=== netmap")
	tagged := tag(pub)
	if !bytes.Equal(tagged, suite.Tag(suite.SX1, pub)) {
		panic("tag")
	}
	fmt.Println("coordinator_key_len", len(tagged), "head", hx(tagged[:4]), "sha256", sh(tagged))
	payload := []byte(netmapPayload)
	nsig := readHex("netmap.sig.hex")
	fmt.Println("payload_sha256", sh(payload))
	fmt.Println("PAYLOAD", netmapPayload)
	fmt.Println("sig_len", len(nsig), "sha256", sh(nsig))
	ok := verify(pub, "subspace netmap", payload, nsig)
	nm, uerr := api.SignedNetMap{Payload: payload, Sig: nsig}.Verify(tagged)
	if !ok || uerr != nil || nm.Self.Name != "vector" {
		panic("netmap signature")
	}
	fmt.Println("verify netmap                        true")
	// The old network's form (context "subspace-netmap-v1\x00" prefixed to
	// the payload) and a key tagged with another suite id must fail.
	if verify(pub, "subspace-netmap-v1\x00", payload, nsig) {
		panic("old context")
	}
	if _, err := (api.SignedNetMap{Payload: payload, Sig: nsig}).Verify(append([]byte{0, 2}, pub...)); err == nil {
		panic("suite 2 accepted")
	}
	if _, err := (api.SignedNetMap{Payload: append(bytes.Clone(payload), ' '), Sig: nsig}).Verify(tagged); err == nil {
		panic("re-encoded payload accepted")
	}
	fmt.Println("verify netmap, payload + 1 space     false")
	fmt.Println("verify netmap, key tagged suite 2    false")
	root, err := os.ReadFile("root.der")
	must(err)
	fmt.Println("root_der_sha256", sh(root))
	fp := fingerprint(root, tagged)
	if fp != api.CoordinatorFingerprint(root, tagged) {
		panic("fingerprint differs from upstream")
	}
	fmt.Println("fingerprint", fp)
}

// fingerprint = first 16 bytes of SHA-256("subspace coordinator fingerprint
// v1\x00" ‖ u32be(len(root)) ‖ root ‖ u32be(len(key)) ‖ key), upper-case hex
// in groups of four joined by '-'.
func fingerprint(rootDER, key []byte) string {
	b := []byte("subspace coordinator fingerprint v1\x00")
	b = binary.BigEndian.AppendUint32(b, uint32(len(rootDER)))
	b = append(b, rootDER...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(key)))
	b = append(b, key...)
	s := sha256.Sum256(b)
	h := strings.ToUpper(hx(s[:16]))
	var parts []string
	for i := 0; i < len(h); i += 4 {
		parts = append(parts, h[i:i+4])
	}
	return strings.Join(parts, "-")
}

func fill(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}
