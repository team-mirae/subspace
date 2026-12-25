// SPDX-License-Identifier: BSD-2-Clause

// Package control is the node's client for the master node API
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
	"github.com/team-mirae/subspace/client/bypass"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/release"
)

// Timeouts and limits. (Variables where a test shortens them.)
var (
	// tcpKeepAlive is how long the control connection is idle before TCP
	// probes it. The long-poll exchanges data every 55 seconds, so a
	// connection in use is never idle that long and sends no probes at all;
	// Go's default of 15 seconds woke the radio of a laptop or phone four
	// times a minute for nothing (finding W5).
	tcpKeepAlive = 60 * time.Second
	// pingAfter and pingTimeout are the HTTP/2 health check: when nothing
	// has arrived on the connection for pingAfter (longer than a
	// long-poll, so never in normal operation), a ping is sent, and
	// without an answer within pingTimeout the connection is closed and
	// its requests fail. A connection that died silently (a NAT that
	// forgot it, a sleep, a network change) used to be reused request
	// after request, each one running into its full timeout (finding P1).
	pingAfter   = 60 * time.Second
	pingTimeout = 10 * time.Second
	// hashRetry is how long reports go in full after the coordinator asked
	// for the report twice in a row (SyncReport), and what is added for
	// each time more.
	hashRetry = 15 * time.Minute
	// deltaRetry is how long maps are asked for whole after one that came as
	// what changed didn't fit the map held (SyncReport).
	deltaRetry = time.Hour
)

const (
	// maxAnswer bounds any answer read whole from the coordinator. A map
	// is about 3 kB per peer with keys; the 4 MiB this used to be silently
	// cut maps of some 1,300 peers.
	maxAnswer = 64 << 20
	// downloadTimeout bounds a release download whose context has no
	// deadline of its own.
	downloadTimeout = 30 * time.Minute
)

// Client talks to one coordinator.
type Client struct {
	Server string // https://control_host
	// Dated, if set, is told when each answer came, when its request was
	// sent, and the time the coordinator put on it.
	Dated func(sent, got, date time.Time)
	http  *http.Client
	// dl is for release downloads: megabytes over what may be a slow link
	// don't fit the long-poll's timeout, which made a slow download fail
	// at 75 seconds and start from nothing every time.
	dl *http.Client

	mu sync.Mutex
	// caps are the sync capabilities the coordinator listed with its last
	// answer to a sync (api.HeaderSyncCaps); none if it listed none.
	caps []string
	// accepted is the digest of the report the coordinator holds, as far
	// as the last sync says: set when a sync is answered, cleared when the
	// next one is sent. needed counts the syncs in a row the coordinator
	// answered with SyncReportNeeded, and fullUntil is until when reports
	// go in full because of that.
	accepted  []byte
	needed    int
	fullUntil time.Time
	// wholeUntil is until when maps are asked for whole (deltaRetry).
	wholeUntil time.Time
}

// ErrNoChange means a long-poll ended without a new map.
var ErrNoChange = errors.New("control: no change")

// New returns a client for first contact (enrollment), before anything is
// pinned: the coordinator is authenticated by the public web PKI for
// control_host. caFile optionally adds a CA for that certificate (tests and
// private deployments); cert, if non-nil, is the node identity for mTLS.
// Enrolled nodes use NewPinned.
func New(server, caFile string, cert *tls.Certificate) (*Client, error) {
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
	dialer := &net.Dialer{Timeout: 30 * time.Second, Control: bypass.Control,
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: tcpKeepAlive, Interval: tcpKeepAlive, Count: 3}}
	tr := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, IdleConnTimeout: 90 * time.Second,
		DialContext: bypass.DialContext(dialer), TLSHandshakeTimeout: 15 * time.Second,
		ResponseHeaderTimeout: api.DefaultLongPoll + 15*time.Second,
		HTTP2:                 &http.HTTP2Config{SendPingTimeout: pingAfter, PingTimeout: pingTimeout}}
	return &Client{Server: base(server), http: &http.Client{Transport: tr, Timeout: api.DefaultLongPoll + 20*time.Second, CheckRedirect: stay},
		dl: &http.Client{Transport: tr, CheckRedirect: stay}}
}

// base is server without slashes at its end. With one, a path has two at its
// start, which the coordinator answers with a redirect to the path with one.
func base(server string) string { return strings.TrimRight(server, "/") }

// stay has a redirect taken for the answer it is, an error, and not
// followed. The coordinator sends none, and what this node says is for the
// host it was told to ask, as is the answer that counts (its date with it).
func stay(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// HTTPError is a non-success response.
type HTTPError struct {
	Status int
	Msg    string
	// RetryAfter is what the answer's Retry-After header asked for (zero:
	// none, or one that couldn't be read), at most maxRetryAfter.
	RetryAfter time.Duration
}

// maxRetryAfter bounds the wait a Retry-After header can ask for. The
// coordinator's longest is a renewal's (its limit is per hour).
const maxRetryAfter = 2 * time.Hour

// parseRetryAfter reads a Retry-After value: seconds, or an HTTP date
// (RFC 9110 §10.2.3). Zero for none, a bad one or one in the past.
func parseRetryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	var d time.Duration
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		d = time.Duration(min(secs, int64(maxRetryAfter/time.Second))) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = t.Sub(now)
	}
	return min(max(d, 0), maxRetryAfter)
}

// RetryAfter is the wait err's answer asked for with Retry-After (zero
// when err is no HTTPError, or it asked for none).
func RetryAfter(err error) time.Duration {
	var he *HTTPError
	if errors.As(err, &he) {
		return he.RetryAfter
	}
	return 0
}

func (e *HTTPError) Error() string { return fmt.Sprintf("coordinator: %s (HTTP %d)", e.Msg, e.Status) }

// ErrTooLarge means the coordinator's answer was larger than this client
// reads.
var ErrTooLarge = fmt.Errorf("control: the coordinator's answer is larger than %d MiB", maxAnswer>>20)

// readAnswer reads a response body whole, up to limit bytes; one byte more
// is ErrTooLarge, not a cut-off answer that then fails to parse.
func readAnswer(r io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("control: reading the coordinator's answer: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, ErrTooLarge
	}
	return body, nil
}

// do sends a request, and tells Dated of the answer's date.
func (c *Client) do(req *http.Request) (*http.Response, error) {
	sent := time.Now()
	resp, err := c.http.Do(req)
	if err != nil || c.Dated == nil {
		return resp, err
	}
	got := time.Now()
	if date, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		c.Dated(sent, got, date)
	}
	return resp, nil
}

// AskTime has the coordinator answer at once, for the date of its answer
// (Dated): the time a long-poll's answer gives is only as good as the poll
// was short.
func (c *Client) AskTime(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, "HEAD", c.Server+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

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
	resp, err := c.do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if path == api.PathSync && (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent) {
		// What the coordinator that answered this sync can do: also
		// nothing, when it lists nothing (it was put back to a version from
		// before v0.5.8, which would take a bare hash for an empty report).
		c.mu.Lock()
		c.caps = resp.Header.Values(api.HeaderSyncCaps)
		c.mu.Unlock()
	}
	body, err := readAnswer(resp.Body, maxAnswer)
	if err != nil && (resp.StatusCode == http.StatusOK || errors.Is(err, ErrTooLarge)) {
		return resp.StatusCode, err // (the status of a refusal counts even if its text was cut off)
	}
	switch {
	case resp.StatusCode == http.StatusOK:
		if a, ok := out.(*syncAnswer); ok {
			return resp.StatusCode, a.read(resp.Header.Get("Content-Type"), body)
		}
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
	return resp.StatusCode, &HTTPError{Status: resp.StatusCode, Msg: e.Error, RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())}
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

// pollRetryMax bounds the wait between enrollment polls after errors.
const pollRetryMax = 30 * time.Second

// PollEnroll waits for the user to approve, polling at the given interval
// until approval, denial, expiry or ctx cancellation (the caller's
// deadline is the enrollment's expiry).
//
// Only a definitive answer ends it: the approval, or a refusal (denied,
// expired, unknown, or any other answer about the request). A poll that
// got no answer (a connection reset, a coordinator restarting) or a 429 or
// 5xx is tried again, after a wait that doubles up to pollRetryMax, or as
// long as Retry-After asks. It used to give up at the first transport
// error, and the request could still be approved afterwards: the node then
// existed on the coordinator with no client holding its certificate
// (round-7 #207).
func (c *Client) PollEnroll(ctx context.Context, device string, every time.Duration) (*api.EnrollResult, error) {
	every = max(every, 10*time.Millisecond)
	wait := every
	for {
		var out api.EnrollResult
		code, err := c.post(ctx, api.PathEnrollPoll, api.EnrollPoll{DeviceCode: device}, &out)
		if err == nil {
			return &out, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		switch {
		case code == http.StatusAccepted:
			wait = every
		case code == 0 || code == http.StatusTooManyRequests || code >= 500:
			// No answer, or none about this request: again, a little later
			// each time.
			wait = max(min(2*wait, pollRetryMax), every, RetryAfter(err))
		default:
			return nil, err
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

// Sync long-polls for a map newer than known, sending req as it is. A map
// may name ML-KEM keys by hash if req lists api.SyncCapKEMHash: see
// KEMKeys.
func (c *Client) Sync(ctx context.Context, req api.SyncRequest) (*api.SignedNetMap, error) {
	return c.sync(ctx, req, nil)
}

// sync is Sync for a request that names held, a map this node has, in
// MapHash (nil: it names none).
func (c *Client) sync(ctx context.Context, req api.SyncRequest, held *api.SignedNetMap) (*api.SignedNetMap, error) {
	a := syncAnswer{held: held}
	if _, err := c.post(ctx, api.PathSync, req, &a); err != nil {
		return nil, err
	}
	return &a.sm, nil
}

// syncAnswer reads the signed map in an answer to a sync: whole, or as what
// changed in held (api.ContentTypeMapDelta).
type syncAnswer struct {
	held *api.SignedNetMap
	sm   api.SignedNetMap
}

func (a *syncAnswer) read(contentType string, body []byte) error {
	if contentType != api.ContentTypeMapDelta {
		return json.Unmarshal(body, &a.sm)
	}
	if a.held == nil {
		return api.ErrMapDelta // none was named
	}
	sm, err := api.ApplyMapDelta(a.held.Payload, body, maxAnswer)
	if err != nil {
		return err
	}
	a.sm = *sm
	return nil
}

// SyncReport is Sync for a client that takes care of what need not be sent
// again, in either direction. req is always the full request. held is the
// signed map the node has, whose ML-KEM keys it keeps (nil: none).
//
// The map: held is named by its hash (api.SyncCapMapDelta, which is added
// to req.Caps), and the coordinator may then send only what changed in it.
// What is returned is the whole signed map either way, not verified. When
// the changes don't fit held, the same call asks for the map whole, and so
// do the calls after it for deltaRetry.
//
// The report (api.SyncCapReportHash, added too): when it is the one the
// coordinator last took from this client, only its hash is sent in its
// place. An idle node's report, with one observation per peer, is most of
// what it sends (finding G5).
//
// The hash goes only where the sync before this one shows it will be
// read: that sync was answered (with a map or "no change"), by a
// coordinator that said it reads hashes (api.HeaderSyncCaps: one from
// before v0.5.8 would take a bare hash for a report with nothing in it),
// and the report is the one sent then. So the report goes in full on a new
// Client, whenever it changed, and after any sync that failed or was cut
// short: the coordinator may have been restarted since, or replaced by
// another version. It also goes again when the coordinator answers
// api.SyncReportNeeded (it restarted and holds no report). A coordinator
// that answers that way twice in a row may not compute the hash as this
// client does: it gets full reports for hashRetry, longer each time it
// happens again.
func (c *Client) SyncReport(ctx context.Context, req api.SyncRequest, held *api.SignedNetMap) (*api.SignedNetMap, error) {
	for _, name := range []string{api.SyncCapReportHash, api.SyncCapMapDelta} {
		if !api.HasCap(req.Caps, name) {
			req.Caps = append(slices.Clone(req.Caps), name)
		}
	}
	c.mu.Lock()
	if time.Now().Before(c.wholeUntil) {
		held = nil
	}
	c.mu.Unlock()
	req.MapHash = nil
	if held != nil {
		req.MapHash = api.MapHash(held.Payload)
	}
	sm, err := c.syncReport(ctx, req, held)
	if errors.Is(err, api.ErrMapDelta) {
		c.mu.Lock()
		c.wholeUntil = time.Now().Add(deltaRetry)
		c.mu.Unlock()
		req.MapHash = nil
		sm, err = c.syncReport(ctx, req, nil)
	}
	return sm, err
}

// syncReport is SyncReport for one way of asking for the map.
func (c *Client) syncReport(ctx context.Context, req api.SyncRequest, held *api.SignedNetMap) (*api.SignedNetMap, error) {
	req.ReportHash = nil
	digest := api.ReportDigest(req)
	c.mu.Lock()
	byHash := bytes.Equal(c.accepted, digest) && api.HasCap(c.caps, api.SyncCapReportHash) && !time.Now().Before(c.fullUntil)
	c.accepted = nil // until this sync is answered
	c.mu.Unlock()
	// answered notes a sync that came back with a map or "no change": the
	// coordinator has the report.
	answered := func(err error) {
		if err == nil || errors.Is(err, ErrNoChange) || errors.Is(err, api.ErrMapDelta) {
			c.mu.Lock()
			c.accepted = digest
			if byHash {
				c.needed = 0
			}
			c.mu.Unlock()
		}
	}
	if byHash {
		sm, err := c.sync(ctx, api.SyncRequest{KnownVersion: req.KnownVersion, Caps: req.Caps, ReportHash: digest, NeedKEM: req.NeedKEM, MapHash: req.MapHash}, held)
		var he *HTTPError
		if !errors.As(err, &he) || he.Status != api.SyncReportNeeded {
			answered(err)
			return sm, err
		}
		c.mu.Lock()
		if c.needed++; c.needed >= 2 {
			c.fullUntil = time.Now().Add(time.Duration(min(c.needed-1, 16)) * hashRetry)
		}
		c.mu.Unlock()
		byHash = false
	}
	sm, err := c.sync(ctx, req, held)
	answered(err)
	return sm, err
}

// KEMKeys keeps peers' ML-KEM keys by node id, for a client that lists
// api.SyncCapKEMHash: the coordinator then sends each key once and names
// it by hash afterwards. A node's key never changes (a node that re-enrolls
// is another node id). Kept are the keys of the last complete map: a peer
// that was gone from it comes back with its key.
//
// Use: verify the signed map, then Resolve it. With nothing missing the
// map is complete and can be applied. With keys missing, keep the map held
// before and sync again with NeedKEM set (and the version actually held):
// the coordinator answers with every key. Persist Keys next to the stored
// map, or start from the keys in the last complete map: a stored signed
// map may name keys by hash.
type KEMKeys struct {
	mu   sync.Mutex
	keys map[string][]byte
}

// NewKEMKeys returns a store holding keys (node id -> key; may be nil).
func NewKEMKeys(keys map[string][]byte) *KEMKeys {
	k := &KEMKeys{keys: map[string][]byte{}}
	for id, key := range keys {
		k.keys[id] = bytes.Clone(key)
	}
	return k
}

// Resolve fills in the keys m names by hash from the ones kept
// (api.NetMap.ResolveKEM) and returns the node ids of the peers it has no
// key for. When none is missing, the keys m carries are kept for later
// maps, and the keys of nodes that are no longer peers are forgotten.
func (k *KEMKeys) Resolve(m *api.NetMap) (missing []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if missing = m.ResolveKEM(func(id string) []byte { return k.keys[id] }); len(missing) != 0 {
		return missing
	}
	next := make(map[string][]byte, len(m.Peers))
	for _, p := range m.Peers {
		if len(p.MLKEMStatic) != 0 {
			next[p.NodeID] = p.MLKEMStatic
		}
	}
	k.keys = next
	return nil
}

// Keys returns a copy of the keys kept, for persisting.
func (k *KEMKeys) Keys() map[string][]byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make(map[string][]byte, len(k.keys))
	for id, key := range k.keys {
		out[id] = bytes.Clone(key)
	}
	return out
}

// Renew gets a new node certificate for the same identity key. It is safe
// to repeat: a coordinator from v0.5.8 on answers a renewal asked again
// with the certificate it issued the first time, for as long as that is the
// node's current one. Calls answered 409 mean "renew first", whatever the
// call.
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

// Rename renames this node (the one whose certificate makes the call). The
// certificate is revoked with it: the node renews next.
func (c *Client) Rename(ctx context.Context, name string) (*api.RenameResponse, error) {
	var out api.RenameResponse
	if _, err := c.post(ctx, api.PathRename, api.RenameRequest{Name: name}, &out); err != nil {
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
	resp, err := c.do(hreq)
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

// GateConfig fetches the route table for a gate node (midway host).
func (c *Client) GateConfig(ctx context.Context) (*api.GateConfig, error) {
	return c.GateConfigPoll(ctx, nil)
}

// GateConfigPoll long-polls for a gate node's route table. held is the
// configuration the caller has, as it was received (nil: none, answered at
// once). A coordinator from v0.5.8 on holds the request until the
// configuration is another or held's lease is half over, and answers
// ErrNoChange when neither happens within the poll: the caller keeps what
// it has, lease included, and polls again. An answer that is lost on the
// way costs nothing: the next poll names the lease the caller still has.
//
// An older coordinator answers with the whole configuration every time,
// so a caller that is answered with the version it already had should wait
// (30 seconds, as before) until it asks again.
func (c *Client) GateConfigPoll(ctx context.Context, held *api.GateConfig) (*api.GateConfig, error) {
	var req api.GateConfigRequest
	if held != nil {
		req.KnownVersion, req.LeaseExpires = held.Version, held.LeaseExpires
	}
	var out api.GateConfig
	if _, err := c.post(ctx, api.PathGateConfig, req, &out); err != nil {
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

// DownloadRelease writes one release binary to w, at most max bytes. The
// download is bounded by ctx (by downloadTimeout if ctx has no deadline),
// not by the timeout of the other calls. A coordinator from v0.5.8 on
// sends the binary gzip-compressed; it is decoded on the way, and the
// caller checks what was written against the signed manifest as before.
//
// from, if not empty, is the SHA-256 (lower-case hex) of a binary this node
// has. A coordinator that holds a delta from that one to the one asked for
// sends the delta: then it is returned (it, too, is at most max bytes) and
// nothing is written to w. See release.ApplyDelta. Not nil together with an
// error, delta says that the answer was one, which didn't come whole or is
// larger than max.
func (c *Client) DownloadRelease(ctx context.Context, version, platform, name, from string, w io.Writer, max int64) (delta []byte, err error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, downloadTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", c.Server+api.PathReleaseFiles+version+"/"+platform+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	if from != "" {
		req.Header.Set(api.HeaderDeltaFrom, from)
	}
	resp, err := c.dl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPError{Status: resp.StatusCode, Msg: http.StatusText(resp.StatusCode)}
	}
	if from != "" && resp.Header.Get(api.HeaderDeltaFrom) == from {
		delta, err = io.ReadAll(io.LimitReader(resp.Body, max+1))
		if err == nil && int64(len(delta)) > max {
			err = errors.New("control: a delta larger than the binary it is for")
		}
		return delta, err
	}
	_, err = io.Copy(w, io.LimitReader(resp.Body, max))
	return nil, err
}
