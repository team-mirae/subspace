// SPDX-License-Identifier: BSD-2-Clause

// Package acme is an RFC 8555 ACME client (docs/spec.md §1, §3a, §3e) with
// the TLS-ALPN-01 (RFC 8737) and HTTP-01 challenges.
//
// The pieces, from low to high level:
//
//   - Client: directory discovery, account registration (ES256 with a P-256
//     account key) and ObtainCertificate, which runs one order end to end.
//   - TLSALPN01Solver and HTTP01Solver: challenge responders the caller wires
//     into its own listeners (tls.Config.GetCertificate, an http.Handler).
//   - Manager: keeps one certificate for a set of names in a Storage, renews
//     it in the background and serves it through GetCertificate.
//
// Errors returned by an ACME server are *Problem values.
package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LetsEncrypt is the production directory URL of Let's Encrypt.
const LetsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"

const (
	maxBody       = 1 << 20 // bound on any server response
	nonceRetries  = 5       // attempts after badNonce (RFC 8555 §6.5)
	maxNoncePool  = 16
	minPoll       = 1 * time.Second
	maxPoll       = 60 * time.Second
	defaultPoll   = 2 * time.Second
	defaultClient = 30 * time.Second
)

// Directory is the server's directory object (RFC 8555 §7.1.1).
type Directory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
	RevokeCert string `json:"revokeCert"`
	KeyChange  string `json:"keyChange"`
	Meta       struct {
		TermsOfService          string   `json:"termsOfService"`
		Website                 string   `json:"website"`
		CAAIdentities           []string `json:"caaIdentities"`
		ExternalAccountRequired bool     `json:"externalAccountRequired"`
	} `json:"meta"`
}

// Account is an ACME account (RFC 8555 §7.1.2). URL is the account's kid.
type Account struct {
	URL     string   `json:"-"`
	Status  string   `json:"status"`
	Contact []string `json:"contact"`
	Orders  string   `json:"orders"`
}

// Client talks to one ACME server with one account key. Set the exported
// fields before first use; a Client is safe for concurrent use afterwards.
type Client struct {
	// DirectoryURL is the server's directory, e.g. LetsEncrypt. It must be
	// https, except for a server on a loopback address.
	DirectoryURL string
	// Key is the account key. It must be ECDSA P-256 (JWS alg ES256).
	Key *ecdsa.PrivateKey
	// HTTPClient is used for every request; nil means a client with a
	// 30-second timeout. Deadlines beyond that come from the context.
	HTTPClient *http.Client
	// UserAgent is sent on every request (RFC 8555 §6.1).
	UserAgent string

	mu     sync.Mutex
	dir    *Directory
	kid    string
	nonces []string
}

// httpClient is HTTPClient (or the default), following redirects only to
// the directory's origin (checkURL).
func (c *Client) httpClient() *http.Client {
	hc := http.Client{Timeout: defaultClient}
	if c.HTTPClient != nil {
		hc = *c.HTTPClient
	}
	next := hc.CheckRedirect
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := c.checkURL(req.URL); err != nil {
			return err
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= 10 {
			return errors.New("acme: stopped after 10 redirects")
		}
		return nil
	}
	return &hc
}

// checkURL refuses a URL outside the directory's origin (scheme, host and
// port). Every URL but the directory's comes from the server (its
// directory, Location headers, orders and authorizations), and following
// them anywhere let whoever answered as the ACME server, or tampered with
// its answers, have the coordinator or a gate send requests to any
// address it can reach, internal ones included (round-8 #89). RFC 8555
// servers in use serve every resource from the directory's origin.
//
// That origin is https (RFC 8555 §6.1): requests are signed, but only TLS
// says who answers them. A server on this host (a test's) may do without.
func (c *Client) checkURL(u *url.URL) error {
	dir, err := url.Parse(c.DirectoryURL)
	if err != nil || dir.Host == "" {
		return fmt.Errorf("acme: bad directory URL %q", c.DirectoryURL)
	}
	if !strings.EqualFold(dir.Scheme, "https") && !loopback(dir.Hostname()) {
		return fmt.Errorf("acme: the directory URL must be https: %q", dir.Redacted())
	}
	if !strings.EqualFold(u.Scheme, dir.Scheme) || !strings.EqualFold(u.Host, dir.Host) || u.User != nil {
		return fmt.Errorf("acme: server sent a URL outside %s://%s: %q", dir.Scheme, dir.Host, u.Redacted())
	}
	return nil
}

// loopback reports whether host is a loopback address or localhost.
func loopback(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback() || strings.EqualFold(host, "localhost")
}

// Discover fetches and caches the directory.
func (c *Client) Discover(ctx context.Context) (*Directory, error) {
	c.mu.Lock()
	d := c.dir
	c.mu.Unlock()
	if d != nil {
		return d, nil
	}
	res, body, err := c.get(ctx, c.DirectoryURL)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, parseProblem(res.StatusCode, body)
	}
	d = &Directory{}
	if err := json.Unmarshal(body, d); err != nil {
		return nil, fmt.Errorf("acme: directory: %w", err)
	}
	if d.NewNonce == "" || d.NewAccount == "" || d.NewOrder == "" {
		return nil, errors.New("acme: directory lacks newNonce, newAccount or newOrder")
	}
	c.mu.Lock()
	c.dir = d
	c.mu.Unlock()
	return d, nil
}

// Register creates the account for c.Key, agreeing to the server's terms of
// service, or returns the existing one if the key is already registered.
// contact holds optional "mailto:" URLs. The account URL is remembered and
// used as kid for every later request.
func (c *Client) Register(ctx context.Context, contact ...string) (*Account, error) {
	req := map[string]any{"termsOfServiceAgreed": true}
	if len(contact) > 0 {
		req["contact"] = contact
	}
	return c.account(ctx, req)
}

// LookupAccount returns the existing account for c.Key without creating one
// (onlyReturnExisting, RFC 8555 §7.3.1). An unknown key yields a *Problem
// of type ErrTypeAccountDoesNotExist.
func (c *Client) LookupAccount(ctx context.Context) (*Account, error) {
	return c.account(ctx, map[string]any{"onlyReturnExisting": true})
}

func (c *Client) account(ctx context.Context, req map[string]any) (*Account, error) {
	d, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	res, body, err := c.post(ctx, d.NewAccount, req, true)
	if err != nil {
		return nil, err
	}
	a := &Account{URL: res.Header.Get("Location")}
	if err := json.Unmarshal(body, a); err != nil {
		return nil, fmt.Errorf("acme: account: %w", err)
	}
	if a.URL == "" {
		return nil, errors.New("acme: account response has no Location")
	}
	c.mu.Lock()
	c.kid = a.URL
	c.mu.Unlock()
	return a, nil
}

// Certificate is an issued certificate and its private key.
type Certificate struct {
	ChainPEM []byte // leaf first, then intermediates, as the CA sent them
	KeyPEM   []byte // PKCS #8 "PRIVATE KEY" (ECDSA P-256)
	URL      string // where the CA serves the chain
}

// TLSCertificate parses c for use in a tls.Config; Leaf is populated.
func (c *Certificate) TLSCertificate() (*tls.Certificate, error) {
	tc, err := tls.X509KeyPair(c.ChainPEM, c.KeyPEM)
	if err != nil {
		return nil, err
	}
	if tc.Leaf == nil {
		if tc.Leaf, err = x509.ParseCertificate(tc.Certificate[0]); err != nil {
			return nil, err
		}
	}
	return &tc, nil
}

// Solver answers one challenge type. Present makes keyAuth available to the
// CA for domain (and token), CleanUp withdraws it. ObtainCertificate calls
// CleanUp for every successful Present, whatever the outcome.
type Solver interface {
	ChallengeType() string
	Present(ctx context.Context, domain, token, keyAuth string) error
	CleanUp(domain, token string)
}

type order struct {
	Status         string   `json:"status"`
	Authorizations []string `json:"authorizations"`
	Finalize       string   `json:"finalize"`
	Certificate    string   `json:"certificate"`
	Error          *Problem `json:"error"`
}

type authorization struct {
	Identifier Identifier  `json:"identifier"`
	Status     string      `json:"status"`
	Challenges []challenge `json:"challenges"`
	Wildcard   bool        `json:"wildcard"`
}

type challenge struct {
	Type   string   `json:"type"`
	URL    string   `json:"url"`
	Status string   `json:"status"`
	Token  string   `json:"token"`
	Error  *Problem `json:"error"`
}

// ObtainCertificate orders a certificate for names (DNS identifiers, the
// first one also becomes the subject CN), satisfies each pending
// authorization with the first solver, in the order given, whose challenge
// type the server offers, finalizes with a fresh ECDSA P-256 key and
// downloads the chain. Register or LookupAccount must have succeeded first.
// The context bounds the whole order, including Retry-After waits.
func (c *Client) ObtainCertificate(ctx context.Context, names []string, solvers ...Solver) (*Certificate, error) {
	if len(names) == 0 {
		return nil, errors.New("acme: no names")
	}
	if len(solvers) == 0 {
		return nil, errors.New("acme: no solvers")
	}
	c.mu.Lock()
	kid := c.kid
	c.mu.Unlock()
	if kid == "" {
		return nil, errors.New("acme: no account; call Register first")
	}
	d, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}

	ids := make([]Identifier, len(names))
	for i, n := range names {
		ids[i] = Identifier{Type: "dns", Value: n}
	}
	res, body, err := c.post(ctx, d.NewOrder, map[string]any{"identifiers": ids}, false)
	if err != nil {
		return nil, err
	}
	orderURL := res.Header.Get("Location")
	var o order
	if err := json.Unmarshal(body, &o); err != nil {
		return nil, fmt.Errorf("acme: order: %w", err)
	}
	if orderURL == "" {
		return nil, errors.New("acme: order response has no Location")
	}

	if err := c.authorize(ctx, o.Authorizations, solvers); err != nil {
		return nil, err
	}
	if err := c.pollOrder(ctx, orderURL, &o, "ready", "valid"); err != nil {
		return nil, err
	}
	if o.Status != "ready" {
		// A reused, already valid order: its certificate isn't for a key we hold.
		return nil, fmt.Errorf("acme: order is %s, not ready", o.Status)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.CertificateRequest{DNSNames: names}
	if len(names[0]) <= 64 {
		tmpl.Subject = pkix.Name{CommonName: names[0]}
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return nil, err
	}
	if _, body, err = c.post(ctx, o.Finalize, map[string]string{"csr": b64(csr)}, false); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(body, &o); err != nil {
		return nil, fmt.Errorf("acme: finalize: %w", err)
	}
	if o.Status != "valid" {
		if err := c.pollOrder(ctx, orderURL, &o, "valid"); err != nil {
			return nil, err
		}
	}
	if o.Certificate == "" {
		return nil, errors.New("acme: valid order has no certificate URL")
	}

	res, body, err = c.postAccept(ctx, o.Certificate, nil, false, "application/pem-certificate-chain")
	if err != nil {
		return nil, err
	}
	if blk, _ := pem.Decode(body); blk == nil || blk.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("acme: certificate download is not a PEM chain (%s)", res.Header.Get("Content-Type"))
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &Certificate{
		ChainPEM: body,
		KeyPEM:   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}),
		URL:      o.Certificate,
	}, nil
}

// authorize presents a challenge for every pending authorization, tells the
// server to validate them all, then waits for each to become valid.
func (c *Client) authorize(ctx context.Context, urls []string, solvers []Solver) error {
	type pending struct {
		solver            Solver
		domain, token     string
		authzURL, chalURL string
	}
	var todo []pending
	defer func() {
		for _, p := range todo {
			p.solver.CleanUp(p.domain, p.token)
		}
	}()
	for _, u := range urls {
		var a authorization
		if _, err := c.fetch(ctx, u, &a); err != nil {
			return err
		}
		switch a.Status {
		case "valid":
			continue
		case "pending":
		default:
			return fmt.Errorf("acme: authorization for %s is %s", a.Identifier.Value, a.Status)
		}
		s, ch := pick(a.Challenges, solvers)
		if s == nil {
			var offered []string
			for _, ch := range a.Challenges {
				offered = append(offered, ch.Type)
			}
			return fmt.Errorf("acme: no solver for %s (server offers %s)", a.Identifier.Value, strings.Join(offered, ", "))
		}
		ka, err := keyAuthorization(&c.Key.PublicKey, ch.Token)
		if err != nil {
			return err
		}
		if err := s.Present(ctx, a.Identifier.Value, ch.Token, ka); err != nil {
			return fmt.Errorf("acme: %s for %s: %w", s.ChallengeType(), a.Identifier.Value, err)
		}
		todo = append(todo, pending{s, a.Identifier.Value, ch.Token, u, ch.URL})
	}
	for _, p := range todo {
		if _, _, err := c.post(ctx, p.chalURL, struct{}{}, false); err != nil {
			return err
		}
	}
	for _, p := range todo {
		var a authorization
		for {
			res, err := c.fetch(ctx, p.authzURL, &a)
			if err != nil {
				return err
			}
			if a.Status == "valid" {
				break
			}
			if a.Status != "pending" && a.Status != "processing" {
				for _, ch := range a.Challenges {
					if ch.Error != nil {
						return fmt.Errorf("acme: authorization for %s is %s: %w", p.domain, a.Status, ch.Error)
					}
				}
				return fmt.Errorf("acme: authorization for %s is %s", p.domain, a.Status)
			}
			if err := sleep(ctx, retryAfter(res)); err != nil {
				return err
			}
		}
	}
	return nil
}

func pick(chs []challenge, solvers []Solver) (Solver, challenge) {
	for _, s := range solvers {
		for _, ch := range chs {
			if ch.Type == s.ChallengeType() && ch.Status == "pending" && ch.Token != "" {
				return s, ch
			}
		}
	}
	return nil, challenge{}
}

// pollOrder refreshes o from url until its status is one of want, waiting
// Retry-After between requests and failing on "invalid" or any status
// outside the normal progression.
func (c *Client) pollOrder(ctx context.Context, url string, o *order, want ...string) error {
	var delay time.Duration
	for {
		if delay > 0 {
			if err := sleep(ctx, delay); err != nil {
				return err
			}
		}
		res, err := c.fetch(ctx, url, o)
		if err != nil {
			return err
		}
		if slices.Contains(want, o.Status) {
			return nil
		}
		switch o.Status {
		case "pending", "ready", "processing":
		default:
			if o.Error != nil {
				return fmt.Errorf("acme: order is %s: %w", o.Status, o.Error)
			}
			return fmt.Errorf("acme: order is %s", o.Status)
		}
		delay = retryAfter(res)
	}
}

// fetch is POST-as-GET (RFC 8555 §6.3) into v.
func (c *Client) fetch(ctx context.Context, url string, v any) (*http.Response, error) {
	res, body, err := c.post(ctx, url, nil, false)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return nil, fmt.Errorf("acme: %s: %w", url, err)
	}
	return res, nil
}

func (c *Client) post(ctx context.Context, url string, payload any, useJWK bool) (*http.Response, []byte, error) {
	return c.postAccept(ctx, url, payload, useJWK, "")
}

// postAccept sends a JWS-signed POST. A nil payload is POST-as-GET. It
// retries with a fresh nonce on badNonce and returns a *Problem for any
// error status. The returned response's body is already read and closed.
func (c *Client) postAccept(ctx context.Context, url string, payload any, useJWK bool, accept string) (*http.Response, []byte, error) {
	if err := checkKey(c.Key); err != nil {
		return nil, nil, err
	}
	var pb []byte
	if payload != nil {
		var err error
		if pb, err = json.Marshal(payload); err != nil {
			return nil, nil, err
		}
	}
	for attempt := 0; ; attempt++ {
		nonce, err := c.nonce(ctx)
		if err != nil {
			return nil, nil, err
		}
		kid := ""
		if !useJWK {
			c.mu.Lock()
			kid = c.kid
			c.mu.Unlock()
		}
		msg, err := signJWS(c.Key, kid, nonce, url, pb)
		if err != nil {
			return nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(msg))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		res, body, err := c.do(req)
		if err != nil {
			return nil, nil, err
		}
		if res.StatusCode < 400 {
			return res, body, nil
		}
		p := parseProblem(res.StatusCode, body)
		if p.Type == ErrTypeBadNonce && attempt < nonceRetries {
			continue
		}
		return res, body, p
	}
}

func (c *Client) get(ctx context.Context, url string) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	return c.do(req)
}

// do sends req, reads the bounded body and keeps any Replay-Nonce.
func (c *Client) do(req *http.Request) (*http.Response, []byte, error) {
	ua := "subspace-acme/1"
	if c.UserAgent != "" {
		ua = c.UserAgent + " " + ua
	}
	req.Header.Set("User-Agent", ua)
	if err := c.checkURL(req.URL); err != nil {
		return nil, nil, err
	}
	res, err := c.httpClient().Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > maxBody {
		return nil, nil, fmt.Errorf("acme: response from %s exceeds %d bytes", req.URL, maxBody)
	}
	if n := res.Header.Get("Replay-Nonce"); n != "" {
		c.mu.Lock()
		if len(c.nonces) < maxNoncePool {
			c.nonces = append(c.nonces, n)
		}
		c.mu.Unlock()
	}
	return res, body, nil
}

// nonce takes a saved nonce or asks newNonce for one (RFC 8555 §7.2).
func (c *Client) nonce(ctx context.Context) (string, error) {
	c.mu.Lock()
	if n := len(c.nonces); n > 0 {
		v := c.nonces[n-1]
		c.nonces = c.nonces[:n-1]
		c.mu.Unlock()
		return v, nil
	}
	c.mu.Unlock()
	d, err := c.Discover(ctx)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, d.NewNonce, nil)
	if err != nil {
		return "", err
	}
	res, _, err := c.do(req)
	if err != nil {
		return "", err
	}
	v := res.Header.Get("Replay-Nonce")
	if v == "" {
		return "", fmt.Errorf("acme: newNonce returned no Replay-Nonce (status %d)", res.StatusCode)
	}
	// do() pooled it; take it back out so it is used exactly once.
	c.mu.Lock()
	for i, n := range c.nonces {
		if n == v {
			c.nonces = append(c.nonces[:i], c.nonces[i+1:]...)
			break
		}
	}
	c.mu.Unlock()
	return v, nil
}

// retryAfter reads Retry-After (seconds or an HTTP date, RFC 9110 §10.2.3)
// and clamps it to [minPoll, maxPoll]; absent or malformed means defaultPoll.
func retryAfter(res *http.Response) time.Duration {
	if res == nil {
		return defaultPoll
	}
	return parseRetryAfter(res.Header.Get("Retry-After"), time.Now())
}

func parseRetryAfter(v string, now time.Time) time.Duration {
	d := defaultPoll
	if v = strings.TrimSpace(v); v != "" {
		if s, err := strconv.Atoi(v); err == nil {
			d = time.Duration(min(max(s, 0), int(maxPoll/time.Second))) * time.Second // (can't wrap around)
		} else if t, err := http.ParseTime(v); err == nil {
			d = t.Sub(now)
		}
	}
	return min(max(d, minPoll), maxPoll)
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
