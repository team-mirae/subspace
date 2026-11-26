// SPDX-License-Identifier: BSD-2-Clause

// Package control is the node's client for the hyperspace node API
// (docs/spec.md §5): enrollment, long-polled network maps, certificate
// renewal and service certificates.
package control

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
	"net/http"
	"os"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/release"
)

// Client talks to one coordinator.
type Client struct {
	Server string // https://control_host
	http   *http.Client
}

// ErrNoChange means a long-poll ended without a new map.
var ErrNoChange = errors.New("control: no change")

// New returns a client for first contact (enrollment), before anything is
// pinned: the coordinator is authenticated by the public web PKI for
// control_host. caFile optionally adds a CA for that certificate (tests and
// private deployments); cert, if non-nil, is the node identity for mTLS.
// Enrolled nodes use NewPinned.
func New(server, caFile string, cert *tls.Certificate) (*Client, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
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
			return nil, fmt.Errorf("control: no certificates in %s", caFile)
		}
		cfg.RootCAs = pool
	}
	return newClient(server, cfg, cert), nil
}

// NewPinned returns a client for an enrolled node: it dials server
// (https://control_host) but authenticates the coordinator only by the mesh
// root pinned at enrollment (rootDER), under the coordinator's mesh name,
// never by the system roots (core/api coordtls.go). cert is the node
// identity for mTLS.
func NewPinned(server string, rootDER []byte, cert *tls.Certificate) (*Client, error) {
	cfg, err := api.PinnedCoordinatorTLS(rootDER)
	if err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	return newClient(server, cfg, cert), nil
}

func newClient(server string, cfg *tls.Config, cert *tls.Certificate) *Client {
	if cert != nil {
		c := *cert
		cfg.Certificates = []tls.Certificate{c}
	}
	tr := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second,
		ResponseHeaderTimeout: api.DefaultLongPoll + 15*time.Second}
	return &Client{Server: server, http: &http.Client{Transport: tr, Timeout: api.DefaultLongPoll + 20*time.Second}}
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
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	switch {
	case resp.StatusCode == http.StatusOK:
		if out != nil {
			return resp.StatusCode, json.Unmarshal(body, out)
		}
		return resp.StatusCode, nil
	case resp.StatusCode == http.StatusNoContent:
		return resp.StatusCode, ErrNoChange
	}
	var e api.Error
	json.Unmarshal(body, &e)
	if e.Error == "" {
		e.Error = http.StatusText(resp.StatusCode)
	}
	return resp.StatusCode, &HTTPError{Status: resp.StatusCode, Msg: e.Error}
}

// SignEnroll fills in Sig using the identity key.
func SignEnroll(req *api.EnrollStart, key *ecdsa.PrivateKey) error {
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	req.IdentityKey = pub
	req.Sig = nil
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

// PollEnroll waits for the user to approve, polling at the given interval
// until approval, denial, expiry or ctx cancellation.
func (c *Client) PollEnroll(ctx context.Context, device string, every time.Duration) (*api.EnrollResult, error) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		var out api.EnrollResult
		code, err := c.post(ctx, api.PathEnrollPoll, api.EnrollPoll{DeviceCode: device}, &out)
		if err == nil {
			return &out, nil
		}
		if code != http.StatusAccepted {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

// Sync long-polls for a map newer than known.
func (c *Client) Sync(ctx context.Context, req api.SyncRequest) (*api.SignedNetMap, error) {
	var out api.SignedNetMap
	if _, err := c.post(ctx, api.PathSync, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Renew gets a new node certificate for the same identity key.
func (c *Client) Renew(ctx context.Context) (*api.CertResponse, error) {
	var out api.CertResponse
	if _, err := c.post(ctx, api.PathRenew, api.RenewRequest{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ServiceCert requests a certificate for <name>.<node fqdn>.
func (c *Client) ServiceCert(ctx context.Context, name string, pub []byte) (*api.CertResponse, error) {
	var out api.CertResponse
	if _, err := c.post(ctx, api.PathServiceCert, api.ServiceCertRequest{Name: name, PublicKey: pub}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SSHCert requests a user certificate. A 428 response carries an approval
// URL (the target requires a key touch); the call returns it with no error.
func (c *Client) SSHCert(ctx context.Context, req api.SSHCertRequest) (*api.SSHCertResponse, error) {
	var out api.SSHCertResponse
	b, _ := json.Marshal(req)
	hreq, err := http.NewRequestWithContext(ctx, "POST", c.Server+api.PathSSHCert, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(hreq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPreconditionRequired {
		return &out, json.Unmarshal(body, &out)
	}
	var e api.Error
	json.Unmarshal(body, &e)
	return nil, &HTTPError{Status: resp.StatusCode, Msg: e.Error}
}

// SSHHostCert requests a host certificate for this node's sshd key.
func (c *Client) SSHHostCert(ctx context.Context, pubLine string) (*api.SSHHostResponse, error) {
	var out api.SSHHostResponse
	if _, err := c.post(ctx, api.PathSSHHostCert, api.SSHHostRequest{PublicKey: pubLine}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GateConfig fetches the route table for a gate node (zeropoint host).
func (c *Client) GateConfig(ctx context.Context) (*api.GateConfig, error) {
	return c.GateConfigPoll(ctx, 0)
}

// GateConfigPoll long-polls for a gate node's route table. known is the
// Version of the configuration the caller holds (0: none, answered at
// once). A coordinator from v0.5.8 on holds the request until the
// configuration is another or the lease it sent is half over, and answers
// ErrNoChange when neither happens within the poll: the caller keeps what
// it has, lease included, and polls again. An older coordinator answers
// with the whole configuration every time, so a caller that gets answers
// at once with the version it sent should wait before it asks again.
func (c *Client) GateConfigPoll(ctx context.Context, known uint64) (*api.GateConfig, error) {
	var out api.GateConfig
	if _, err := c.post(ctx, api.PathGateConfig, api.GateConfigRequest{KnownVersion: known}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Release returns the coordinator's current signed release (unverified:
// the caller verifies it with the compiled-in keys).
func (c *Client) Release(ctx context.Context) (*release.Signed, error) {
	var out api.ReleaseResponse
	if _, err := c.post(ctx, api.PathRelease, struct{}{}, &out); err != nil {
		return nil, err
	}
	return &out.Signed, nil
}

// DownloadRelease writes one release binary to w, at most max bytes.
func (c *Client) DownloadRelease(ctx context.Context, version, platform, name string, w io.Writer, max int64) error {
	req, err := http.NewRequestWithContext(ctx, "GET", c.Server+api.PathReleaseFiles+version+"/"+platform+"/"+name, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &HTTPError{Status: resp.StatusCode, Msg: http.StatusText(resp.StatusCode)}
	}
	_, err = io.Copy(w, io.LimitReader(resp.Body, max))
	return err
}
