// SPDX-License-Identifier: BSD-2-Clause

package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Challenge type names (RFC 8555 §8.3, RFC 8737 §3).
const (
	ChallengeHTTP01    = "http-01"
	ChallengeTLSALPN01 = "tls-alpn-01"
)

// ALPNProto is the ALPN protocol of TLS-ALPN-01 validation (RFC 8737 §6.2).
// A listener answering the challenge must list it in tls.Config.NextProtos.
const ALPNProto = "acme-tls/1"

// oidACMEIdentifier is id-pe-acmeIdentifier (RFC 8737 §6.1).
var oidACMEIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

// TLSALPN01Solver answers TLS-ALPN-01 challenges (RFC 8737) on the caller's
// own TLS listener on port 443. Wire it in with:
//
//	cfg.NextProtos = append(cfg.NextProtos, acme.ALPNProto)
//	cfg.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
//		if acme.IsALPNChallenge(h) {
//			return solver.GetCertificate(h)
//		}
//		return normalCert(h)
//	}
//
// The zero value is ready to use and safe for concurrent use.
type TLSALPN01Solver struct {
	mu    sync.Mutex
	certs map[string]*tls.Certificate // by lower-case domain
}

// IsALPNChallenge reports whether hello is a TLS-ALPN-01 validation
// connection: the client offers exactly ALPNProto (RFC 8737 §3). With
// ALPNProto in NextProtos that is the protocol the server negotiates, and a
// normal client offering other protocols as well never matches.
func IsALPNChallenge(hello *tls.ClientHelloInfo) bool {
	return len(hello.SupportedProtos) == 1 && hello.SupportedProtos[0] == ALPNProto
}

// ChallengeType returns ChallengeTLSALPN01.
func (s *TLSALPN01Solver) ChallengeType() string { return ChallengeTLSALPN01 }

// Present makes a validation certificate for domain available.
func (s *TLSALPN01Solver) Present(_ context.Context, domain, _, keyAuth string) error {
	cert, err := tlsALPN01Cert(domain, keyAuth)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.certs == nil {
		s.certs = map[string]*tls.Certificate{}
	}
	s.certs[strings.ToLower(domain)] = cert
	return nil
}

// CleanUp removes the validation certificate for domain.
func (s *TLSALPN01Solver) CleanUp(domain, _ string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.certs, strings.ToLower(domain))
}

// GetCertificate returns the validation certificate for hello.ServerName if
// hello is a TLS-ALPN-01 connection (IsALPNChallenge). It returns an error
// otherwise, or when no challenge is pending for the name, so the handshake
// fails rather than serving a normal certificate under acme-tls/1.
func (s *TLSALPN01Solver) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if !IsALPNChallenge(hello) {
		return nil, errors.New("acme: not a tls-alpn-01 connection")
	}
	// The server name is whatever bytes the client sent, and this error
	// ends up in the server's log: a name with a newline in it used to
	// write lines of the sender's choosing there. Only a host name can have
	// a challenge pending, so nothing else is looked up, and the name is
	// quoted where it is mentioned.
	if !hostname(hello.ServerName) {
		return nil, errors.New("acme: tls-alpn-01 connection for a server name that is not a DNS name")
	}
	s.mu.Lock()
	cert := s.certs[strings.ToLower(hello.ServerName)]
	s.mu.Unlock()
	if cert == nil {
		return nil, fmt.Errorf("acme: no tls-alpn-01 challenge pending for %q", hello.ServerName)
	}
	return cert, nil
}

// hostname reports whether s is a DNS host name: at most 253 bytes of
// dot-separated labels of 1-63 letters, digits and inner hyphens.
func hostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// tlsALPN01Cert builds the self-signed validation certificate of RFC 8737
// §3: a single dNSName SAN and a critical id-pe-acmeIdentifier extension
// holding the SHA-256 digest of the key authorization as an OCTET STRING.
func tlsALPN01Cert(domain, keyAuth string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(keyAuth))
	ext, err := asn1.Marshal(sum[:])
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:    serial,
		Subject:         pkix.Name{CommonName: "ACME TLS-ALPN-01 challenge"},
		NotBefore:       now.Add(-time.Hour),
		NotAfter:        now.Add(24 * time.Hour),
		DNSNames:        []string{domain},
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{{Id: oidACMEIdentifier, Critical: true, Value: ext}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// HTTP01Path is the URL path prefix of HTTP-01 validation (RFC 8555 §8.3).
const HTTP01Path = "/.well-known/acme-challenge/"

// HTTP01Solver answers HTTP-01 challenges. It is an http.Handler for
// HTTP01Path on the caller's port-80 listener, e.g.
//
//	mux.Handle(acme.HTTP01Path, solver)
//
// Requests for unknown tokens get 404. The zero value is ready to use and
// safe for concurrent use.
type HTTP01Solver struct {
	mu     sync.Mutex
	tokens map[string]string // token → key authorization
}

// ChallengeType returns ChallengeHTTP01.
func (s *HTTP01Solver) ChallengeType() string { return ChallengeHTTP01 }

// Present starts serving keyAuth for token.
func (s *HTTP01Solver) Present(_ context.Context, _, token, keyAuth string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tokens == nil {
		s.tokens = map[string]string{}
	}
	s.tokens[token] = keyAuth
	return nil
}

// CleanUp stops serving token.
func (s *HTTP01Solver) CleanUp(_, token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, token)
}

// ServeHTTP answers GET and HEAD for HTTP01Path + token.
func (s *HTTP01Solver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.URL.Path, HTTP01Path)
	if !ok || token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	ka, found := s.tokens[token]
	s.mu.Unlock()
	if !found {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write([]byte(ka))
}
