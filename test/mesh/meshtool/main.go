// SPDX-License-Identifier: BSD-2-Clause

// Command meshtool is test tooling for the Docker mesh test (test/mesh):
// it generates a self-signed coordinator certificate, and plays the admin's
// security key against the real web API to register it and approve device
// enrollments (typing the code shown on the device, as a user would), and
// starts an enrollment for the browser e2e test. Never shipped.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"

	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
)

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "meshtool: "+format+"\n", a...)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		die("usage: meshtool gencert HOST CERT KEY | meshtool approver ORIGIN CAFILE USERNAME REGLINK | meshtool enroll-start ORIGIN NAME TRANCHE")
	}
	switch os.Args[1] {
	case "gencert":
		gencert(os.Args[2], os.Args[3], os.Args[4])
	case "approver":
		approver(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
	case "enroll-start":
		enrollStart(os.Args[2], os.Args[3], os.Args[4])
	default:
		die("unknown command")
	}
}

func gencert(host, certPath, keyPath string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: host},
		DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		die("%v", err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600)
}

type client struct {
	origin string
	http   *http.Client
}

func (c *client) post(path string, in any) map[string]any {
	b, _ := json.Marshal(in)
	for try := 0; ; try++ {
		req, _ := http.NewRequest("POST", c.origin+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", c.origin)
		resp, err := c.http.Do(req)
		if err != nil {
			die("%s: %v", path, err)
		}
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		// The server limits what one user or address may ask; a test that
		// approves many devices in a row waits like anyone else.
		if resp.StatusCode == http.StatusTooManyRequests && try < 90 {
			time.Sleep(2 * time.Second)
			continue
		}
		if resp.StatusCode != 200 {
			die("%s: HTTP %d: %v", path, resp.StatusCode, out["error"])
		}
		return out
	}
}

// enrollStart starts a device-code enrollment as a node would and prints
// the user code (the browser e2e test approves it on the device page).
func enrollStart(origin, name, tranche string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pk, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	kem, err := keyx.GenerateStatic([32]byte{})
	if err != nil {
		die("KEM key: %v", err)
	}
	req := api.EnrollStart{Name: name, Tranche: tranche, OS: "linux", Arch: "amd64", WGPublicKey: make([]byte, 32),
		MLKEMStatic: kem.Public(), IdentityKey: pk}
	rand.Read(req.WGPublicKey)
	h := sha256.Sum256(req.SigningBytes())
	req.Sig, _ = ecdsa.SignASN1(rand.Reader, k, h[:])
	b, _ := json.Marshal(req)
	resp, err := http.Post(origin+api.PathEnrollStart, "application/json", bytes.NewReader(b))
	if err != nil {
		die("enroll start: %v", err)
	}
	defer resp.Body.Close()
	var out api.EnrollStartResponse
	if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&out) != nil {
		die("enroll start: HTTP %d", resp.StatusCode)
	}
	fmt.Println(out.UserCode)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func unb64(s string) []byte {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return b
}

// approver registers a software security key through link, then reads
// enrollment user codes from stdin and approves each with a fresh
// hardware-key sign-in, printing "approved CODE" or exiting on error.
func approver(origin, caFile, username, link string) {
	pemBytes, err := os.ReadFile(caFile)
	if err != nil {
		die("%v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemBytes)
	jar, _ := cookiejar.New(nil)
	c := &client{origin: origin, http: &http.Client{Jar: jar, Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}}}}
	host := strings.TrimPrefix(origin, "https://")
	key := webauthntest.New(host, origin, false)

	tok := link[strings.LastIndex(link, "/")+1:]
	begin := c.post("/api/register/begin", map[string]string{"token": tok})
	pk := begin["publicKey"].(map[string]any)
	cd, ao := key.Create(unb64(pk["challenge"].(string)), unb64(pk["user"].(map[string]any)["id"].(string)))
	c.post("/api/register/finish", map[string]any{"token": tok, "ceremony": begin["ceremony"], "nickname": "mesh test key",
		"credential": map[string]any{"id": b64(key.CredentialID), "rawId": b64(key.CredentialID), "type": "public-key",
			"response": map[string]string{"clientDataJSON": b64(cd), "attestationObject": b64(ao)}}})
	fmt.Println("registered")

	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		code := strings.TrimSpace(sc.Text())
		if code == "" {
			continue
		}
		// assert answers a ceremony the server began, as the key would.
		assert := func(begin map[string]any) map[string]any {
			cd, ad, sig := key.Get(unb64(begin["publicKey"].(map[string]any)["challenge"].(string)))
			return map[string]any{"id": b64(key.CredentialID), "rawId": b64(key.CredentialID), "type": "public-key",
				"response": map[string]string{"clientDataJSON": b64(cd), "authenticatorData": b64(ad), "signature": b64(sig)}}
		}
		lb := c.post("/api/login/begin", map[string]string{"username": username})
		c.post("/api/login/finish", map[string]any{"ceremony": lb["ceremony"], "credential": assert(lb)})
		if id, ok := strings.CutPrefix(code, "ssh:"); ok {
			// An SSH login is approved by a touch made for that login (the
			// sign-in above only gets the session the page needs).
			sb := c.post("/api/ssh/approve/begin", map[string]string{"id": id})
			c.post("/api/ssh/approve", map[string]any{"id": id, "ceremony": sb["ceremony"], "credential": assert(sb)})
			fmt.Printf("approved ssh %s\n", id)
			continue
		}
		// The approval page has the user type the code from the device
		// and shows what it would enroll before they approve.
		info := c.post("/api/device/lookup", map[string]string{"code": code})
		if info["code"] != code {
			die("lookup of %s returned %v", code, info["code"])
		}
		// The approval itself takes a touch made for this request (bound
		// to its code and the device's identity key); the session alone
		// approves nothing.
		ab := c.post("/api/device/approve/begin", map[string]string{"code": code})
		out := c.post("/api/device/approve", map[string]any{"code": code, "ceremony": ab["ceremony"], "credential": assert(ab)})
		fmt.Printf("approved %s (%v from %v) -> %v %v\n", code, info["name"], info["remote"], out["node"], out["ip"])
	}
}
