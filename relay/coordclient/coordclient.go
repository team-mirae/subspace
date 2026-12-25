// SPDX-License-Identifier: BSD-2-Clause

// Package coordclient is the relay's client for the coordinator: device-code
// enrollment, relay sync and certificate renewal (core/api). It mirrors the
// node client's conventions without importing it (relays import core only).
package coordclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
)

// Client talks to one coordinator.
type Client struct {
	Server string

	mu   sync.Mutex
	http *http.Client
	dial func() *http.Client // a client with no connections yet
}

func (c *Client) client() *http.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.http
}

// Reconnect makes later requests use new connections, opened with the
// certificate current then. The coordinator accepts only the certificate
// it issued last, and an HTTP/2 connection keeps the one it was opened
// with for as long as it is busy, which a long-polling relay's always is:
// without this the relay was refused (401) from its first renewal on.
// Requests in flight finish on the old connection.
func (c *Client) Reconnect() {
	c.mu.Lock()
	old := c.http
	c.http = c.dial()
	c.mu.Unlock()
	old.CloseIdleConnections()
}

// New returns a client for first contact (relay enroll), before anything is
// pinned: the coordinator is authenticated by the public web PKI for
// control_host (server, https://control_host), over TLS 1.3, the only
// version it serves. caFile optionally adds a CA for that certificate;
// cert, if non-nil, returns the relay identity for mTLS (called per
// handshake, so renewals take effect). Enrolled relays use NewPinned.
func New(server, caFile string, cert func() *tls.Certificate) (*Client, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", caFile)
		}
		cfg.RootCAs = pool
	}
	return newClient(server, cfg, cert), nil
}

// NewPinned returns a client for an enrolled relay: it dials server but
// authenticates the coordinator only by the mesh root pinned at enrollment
// (rootDER), under the coordinator's mesh name, never by the system roots
// (core/api coordtls.go). The ticket key, denylist and renewed certificates
// all arrive over this channel.
func NewPinned(server string, rootDER []byte, cert func() *tls.Certificate) (*Client, error) {
	cfg, err := api.PinnedCoordinatorTLS(rootDER)
	if err != nil {
		return nil, err
	}
	return newClient(server, cfg, cert), nil
}

func newClient(server string, cfg *tls.Config, cert func() *tls.Certificate) *Client {
	if cert != nil {
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if c := cert(); c != nil {
				return c, nil
			}
			return &tls.Certificate{}, nil
		}
	}
	// The long-poll exchanges data every 55 s; one keep-alive probe in
	// between still finds a dead connection, where Go's default sends one
	// every 15 s for nothing (W4).
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAliveConfig: relayproto.TCPKeepAlive}
	dial := func() *http.Client {
		tr := &http.Transport{TLSClientConfig: cfg.Clone(), ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second,
			ResponseHeaderTimeout: api.DefaultLongPoll + 15*time.Second, DialContext: d.DialContext}
		return &http.Client{Transport: tr, Timeout: api.DefaultLongPoll + 20*time.Second, CheckRedirect: stay}
	}
	// (With a slash at the end of server a path has two at its start, which
	// the coordinator answers with a redirect to the path with one.)
	return &Client{Server: strings.TrimRight(server, "/"), http: dial(), dial: dial}
}

// stay has a redirect taken for the answer it is, an error, and not followed:
// the coordinator sends none, and a relay asks no other host.
func stay(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// maxAnswer is the largest answer read from the coordinator. (The coordinator
// warns in its log when a relay's configuration comes near it: master/coord,
// maxConfig.)
const maxAnswer = 4 << 20

// ErrTooLarge means the coordinator's answer is larger than this relay
// reads. Nothing of it was used.
var ErrTooLarge = fmt.Errorf("coordinator: the answer is larger than the %d MiB a relay reads", maxAnswer>>20)

// readAnswer reads a response body whole, up to limit bytes; one byte more
// is ErrTooLarge, not an answer cut off there that then fails to parse.
func readAnswer(r io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("coordinator: reading the answer: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, ErrTooLarge
	}
	return body, nil
}

// HTTPError is a non-success response.
type HTTPError struct {
	Status int
	Msg    string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("coordinator: %s (HTTP %d)", e.Msg, e.Status) }

func (c *Client) post(ctx context.Context, path string, in, out any) (int, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.Server+path, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, err := readAnswer(resp.Body, maxAnswer)
	if err != nil && resp.StatusCode == http.StatusOK {
		return resp.StatusCode, err // (the status of a refusal counts whatever its text is)
	}
	if resp.StatusCode == http.StatusNoContent {
		return resp.StatusCode, nil
	}
	if resp.StatusCode == http.StatusOK {
		if out != nil {
			return resp.StatusCode, json.Unmarshal(body, out)
		}
		return resp.StatusCode, nil
	}
	var e api.Error
	json.Unmarshal(body, &e)
	if e.Error == "" {
		e.Error = http.StatusText(resp.StatusCode)
	}
	return resp.StatusCode, &HTTPError{Status: resp.StatusCode, Msg: e.Error}
}

// SignEnroll fills in IdentityKey and Sig.
func SignEnroll(req *api.EnrollStart, key *ecdsa.PrivateKey) error {
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	req.IdentityKey, req.Sig = pub, nil
	h := sha256.Sum256(req.SigningBytes())
	req.Sig, err = ecdsa.SignASN1(rand.Reader, key, h[:])
	return err
}

// StartEnroll begins device-code enrollment.
func (c *Client) StartEnroll(ctx context.Context, req api.EnrollStart) (*api.EnrollStartResponse, error) {
	var out api.EnrollStartResponse
	if _, err := c.post(ctx, api.PathEnrollStart, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PollEnroll polls until approval, refusal, expiry or ctx cancellation
// (pending polls are answered 202).
func (c *Client) PollEnroll(ctx context.Context, device string, every time.Duration) (*api.EnrollResult, error) {
	t := time.NewTicker(max(every, 10*time.Millisecond)) // (NewTicker panics at zero)
	defer t.Stop()
	for {
		var out api.EnrollResult
		code, err := c.post(ctx, api.PathEnrollPoll, api.EnrollPoll{DeviceCode: device}, &out)
		if err == nil {
			return &out, nil
		}
		// 202: still pending. No HTTP status, 429 or 5xx: no answer about
		// this request yet. Keep polling until the code expires.
		again := code == http.StatusAccepted || code == 0 || code == http.StatusTooManyRequests || code >= 500
		if !again || ctx.Err() != nil {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

// ErrUnchanged means a relay sync long-poll ended with no new config.
var ErrUnchanged = errors.New("coordinator: relay configuration unchanged")

// RelaySync reports usage and fetches the relay configuration. The
// coordinator holds the request until the config differs from
// req.KnownVersion (or a deadline: ErrUnchanged).
func (c *Client) RelaySync(ctx context.Context, req api.RelaySyncRequest) (*api.RelaySyncResponse, error) {
	var out api.RelaySyncResponse
	status, err := c.post(ctx, api.PathRelaySync, req, &out)
	if status == http.StatusNoContent {
		return nil, ErrUnchanged
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// Renew gets a fresh certificate for the same identity key.
func (c *Client) Renew(ctx context.Context) (*api.CertResponse, error) {
	var out api.CertResponse
	if _, err := c.post(ctx, api.PathRenew, api.RenewRequest{}, &out); err != nil {
		return nil, err
	}
	if len(out.CertChain) == 0 {
		return nil, errors.New("coordinator: empty certificate chain")
	}
	return &out, nil
}
