// SPDX-License-Identifier: BSD-2-Clause

package control

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// meshServer serves h under the coordinator's mesh certificate, over
// HTTP/2 like the real one, and returns a pinned client for it.
func meshServer(t *testing.T, h http.Handler) (*httptest.Server, *Client, *pki) {
	t.Helper()
	p := newPKI(t)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{p.meshCert}, NextProtos: []string{"h2", "http/1.1"}}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c, err := NewPinned(srv.URL, p.meshRoot.Raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return srv, c, p
}

// The report by hash (finding G5): SyncReport sends the full report first
// and whenever it changed, its hash while it stands, the full report again
// when the coordinator asks or a sync fails, and never a bare hash to a
// coordinator that hasn't said it reads them.
func TestSyncReport(t *testing.T) {
	var mu sync.Mutex
	var got []api.SyncRequest
	var onRecord []byte // the digest the coordinator holds
	// advertise: the coordinator is v0.5.8 (it lists what it can do and
	// reads hashes); forget: it never finds a report under a hash; down: it
	// fails the next request.
	advertise, forget, down := true, false, false
	_, c, _ := meshServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var req api.SyncRequest
		json.NewDecoder(r.Body).Decode(&req)
		got = append(got, req)
		if down {
			down = false
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if !advertise {
			w.WriteHeader(http.StatusNoContent) // before v0.5.8: whatever it was sent
			return
		}
		w.Header().Set(api.HeaderSyncCaps, api.SyncCapKEMHash+", "+api.SyncCapReportHash)
		if len(req.ReportHash) != 0 {
			if forget || !bytes.Equal(req.ReportHash, onRecord) {
				w.WriteHeader(api.SyncReportNeeded)
				json.NewEncoder(w).Encode(api.Error{Error: "send the report in full"})
				return
			}
		} else if !forget {
			onRecord = api.ReportDigest(req)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	ctx := context.Background()
	report := api.SyncRequest{KnownVersion: 7, WGPort: 51820, PQPort: 51821, ClientVersion: "v0.5.8", OS: "linux", Arch: "arm64", Datapath: "kernel",
		Caps: []string{api.SyncCapKEMHash}, Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.168.1.10:51820")},
		Observed: []api.ObservedEndpoint{{Peer: "peer1", Addr: netip.MustParseAddrPort("203.0.113.7:51820")}}}
	sync := func(req api.SyncRequest) {
		t.Helper()
		if _, err := c.SyncReport(ctx, req, nil); !errors.Is(err, ErrNoChange) {
			t.Fatalf("SyncReport: %v", err)
		}
	}
	// sent returns the requests since the last call: "full" or "hash".
	sent := func() string {
		mu.Lock()
		defer mu.Unlock()
		var out []string
		for _, r := range got {
			switch {
			case len(r.ReportHash) == 0 && r.WGPort != 0 && len(r.Endpoints) != 0:
				out = append(out, "full")
			case len(r.ReportHash) != 0 && r.WGPort == 0 && r.Endpoints == nil && r.Observed == nil && r.ClientVersion == "" && r.KnownVersion == 7 && api.HasCap(r.Caps, api.SyncCapKEMHash):
				out = append(out, "hash")
			default:
				out = append(out, "other")
			}
			if !api.HasCap(r.Caps, api.SyncCapReportHash) {
				out = append(out, "(capability not listed)")
			}
		}
		got = nil
		return strings.Join(out, " ")
	}

	sync(report)
	sync(report)
	sync(report)
	if s := sent(); s != "full hash hash" {
		t.Fatalf("an unchanged report: sent %q, want the report once and then its hash", s)
	}
	// The report changes: in full, then its hash.
	report.Observed = nil
	sync(report)
	sync(report)
	if s := sent(); s != "full hash" {
		t.Fatalf("a changed report: sent %q", s)
	}
	// The version held is no part of the report.
	report.KnownVersion = 7
	sync(report)
	if s := sent(); s != "hash" {
		t.Fatalf("after nothing changed: sent %q", s)
	}
	// The coordinator restarts and holds no report: asked, the client
	// sends it in full within the same call.
	mu.Lock()
	onRecord = nil
	mu.Unlock()
	sync(report)
	sync(report)
	if s := sent(); s != "hash full hash" {
		t.Fatalf("after the coordinator lost the report: sent %q, want the hash, then the report, then the hash again", s)
	}
	// A sync that fails says nothing about what the coordinator holds, or
	// which coordinator it is by now: the next report goes in full.
	mu.Lock()
	down = true
	mu.Unlock()
	if _, err := c.SyncReport(ctx, report, nil); err == nil || errors.Is(err, ErrNoChange) {
		t.Fatalf("a failed sync: %v", err)
	}
	sync(report)
	sync(report)
	if s := sent(); s != "hash full hash" {
		t.Fatalf("around a failed sync: sent %q, want the report in full after it", s)
	}
	// A coordinator that never finds the hash (it computes another): two
	// refusals in a row, and the client stops sending hashes for a while.
	mu.Lock()
	forget = true
	mu.Unlock()
	sync(report)
	sync(report)
	sync(report)
	sync(report)
	if s := sent(); s != "hash full hash full full full" {
		t.Fatalf("a coordinator that keeps asking for the report: sent %q", s)
	}
	mu.Lock()
	forget = false
	mu.Unlock()
	// Not for good: two restarts of the coordinator in a row look the same
	// from here, and a client runs for months.
	c.mu.Lock()
	pause := time.Until(c.fullUntil)
	c.fullUntil = time.Now().Add(-time.Second) // the wait is over
	c.mu.Unlock()
	if pause < hashRetry/2 || pause > hashRetry {
		t.Fatalf("after two refusals in a row hashes are held back for %v, want about %v", pause, hashRetry)
	}
	sync(report)
	sync(report)
	if s := sent(); s != "hash hash" {
		t.Fatalf("after the wait: sent %q, want hashes again", s)
	}

	// The coordinator is put back to a version from before v0.5.8, which
	// lists nothing and would take a bare hash for a report with nothing in
	// it. The sync that was waiting fails with the restart, so the next
	// report goes in full, and from its answer on the client knows.
	mu.Lock()
	advertise, down = false, true
	mu.Unlock()
	c.SyncReport(ctx, report, nil)
	sync(report)
	sync(report)
	sync(report)
	if s := sent(); s != "hash full full full" {
		t.Fatalf("after the coordinator was put back to an old version: sent %q, want full reports only after the failed sync", s)
	}
	// And forward again: the report once more, then hashes.
	mu.Lock()
	advertise = true
	mu.Unlock()
	sync(report)
	sync(report)
	if s := sent(); s != "full hash" {
		t.Fatalf("after the coordinator was upgraded again: sent %q", s)
	}
	// Even put back without the client seeing a request fail, an old
	// coordinator gets one hash at most.
	mu.Lock()
	advertise = false
	mu.Unlock()
	sync(report)
	sync(report)
	sync(report)
	if s := sent(); s != "hash full full" {
		t.Fatalf("an old coordinator in place of a new one, unnoticed: sent %q", s)
	}

	// A coordinator that doesn't say it reads hashes (before v0.5.8) never
	// gets one from a new client: it would take it for a report with
	// nothing in it.
	_, old, _ := meshServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var req api.SyncRequest
		json.NewDecoder(r.Body).Decode(&req)
		got = append(got, req)
		w.WriteHeader(http.StatusNoContent)
	}))
	for range 3 {
		if _, err := old.SyncReport(ctx, report, nil); !errors.Is(err, ErrNoChange) {
			t.Fatal(err)
		}
	}
	if s := sent(); s != "full full full" {
		t.Fatalf("to a coordinator that lists no capabilities: sent %q", s)
	}
}

// KEMKeys fills in the keys a map names by hash and says which it lacks.
func TestKEMKeys(t *testing.T) {
	key := func(b byte) []byte { return bytes.Repeat([]byte{b}, 1184) }
	k := NewKEMKeys(nil)
	// The first map: keys in full.
	m1 := &api.NetMap{Peers: []api.Peer{{NodeID: "a", MLKEMStatic: key(1)}, {NodeID: "b", MLKEMStatic: key(2)}}}
	if missing := k.Resolve(m1); len(missing) != 0 {
		t.Fatalf("a map with every key: missing %v", missing)
	}
	// The next: by hash for a and b, in full for the new peer c.
	m2 := &api.NetMap{Peers: []api.Peer{{NodeID: "a", MLKEMHash: api.KEMHash(key(1))}, {NodeID: "b", MLKEMHash: api.KEMHash(key(2))}, {NodeID: "c", MLKEMStatic: key(3)}}}
	if missing := k.Resolve(m2); len(missing) != 0 || !bytes.Equal(m2.Peers[0].MLKEMStatic, key(1)) || !bytes.Equal(m2.Peers[1].MLKEMStatic, key(2)) {
		t.Fatalf("a map with keys by hash: missing %v", missing)
	}
	// A hash for a key that isn't kept (b left and came back): the map
	// can't be used, and what is kept stays as it was.
	m3 := &api.NetMap{Peers: []api.Peer{{NodeID: "a", MLKEMHash: api.KEMHash(key(1))}, {NodeID: "d", MLKEMHash: api.KEMHash(key(4))}}}
	if missing := k.Resolve(m3); len(missing) != 1 || missing[0] != "d" {
		t.Fatalf("a hash for a key that isn't kept: missing %v", missing)
	}
	if kept := k.Keys(); len(kept) != 3 || !bytes.Equal(kept["c"], key(3)) {
		t.Fatalf("keys kept after a map that couldn't be resolved: %d", len(kept))
	}
	// Asked again with NeedKEM, the coordinator sends every key.
	m4 := &api.NetMap{Peers: []api.Peer{{NodeID: "a", MLKEMStatic: key(1)}, {NodeID: "d", MLKEMStatic: key(4)}}}
	if missing := k.Resolve(m4); len(missing) != 0 {
		t.Fatalf("missing %v", missing)
	}
	// Keys of nodes that are no longer peers are forgotten; a new store
	// starts from persisted keys.
	if kept := k.Keys(); len(kept) != 2 || kept["b"] != nil {
		t.Fatalf("keys kept: %d", len(kept))
	}
	k2 := NewKEMKeys(k.Keys())
	m5 := &api.NetMap{Peers: []api.Peer{{NodeID: "d", MLKEMHash: api.KEMHash(key(4))}}}
	if missing := k2.Resolve(m5); len(missing) != 0 || !bytes.Equal(m5.Peers[0].MLKEMStatic, key(4)) {
		t.Fatalf("resolving from persisted keys: missing %v", missing)
	}
}

// An answer larger than the client reads is an error that says so, and a
// map over the 4 MiB the client used to stop at arrives whole.
func TestAnswerSize(t *testing.T) {
	if b, err := readAnswer(strings.NewReader("12345678"), 8); err != nil || len(b) != 8 {
		t.Fatalf("an answer of exactly the limit: %v", err)
	}
	if _, err := readAnswer(strings.NewReader("123456789"), 8); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("an answer one byte over the limit: %v, want ErrTooLarge", err)
	}
	payload := bytes.Repeat([]byte("p"), 5<<20)
	_, c, _ := meshServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(api.SignedNetMap{Payload: payload, Sig: []byte("sig")})
	}))
	sm, err := c.Sync(context.Background(), api.SyncRequest{})
	if err != nil || !bytes.Equal(sm.Payload, payload) {
		t.Fatalf("a 5 MiB map: %v", err)
	}
}

// A release download is not bound by the long-poll's timeout, and a
// gzip-compressed one arrives decoded (finding G3).
func TestDownloadRelease(t *testing.T) {
	bin := bytes.Repeat([]byte("subspace release binary "), 20000)
	var encodings []string
	_, c, _ := meshServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		encodings = append(encodings, r.Header.Get("Accept-Encoding"))
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		zw.Write(bin[:len(bin)/2])
		zw.Flush()
		w.(http.Flusher).Flush()
		time.Sleep(300 * time.Millisecond) // a slow link: longer than the other calls may take
		zw.Write(bin[len(bin)/2:])
		zw.Close()
	}))
	c.http.Timeout = 100 * time.Millisecond
	var out bytes.Buffer
	if delta, err := c.DownloadRelease(context.Background(), "v0.5.8", "linux-arm64", "subspace", "", &out, int64(len(bin))+1); err != nil || delta != nil {
		t.Fatalf("download: %v", err)
	}
	if !bytes.Equal(out.Bytes(), bin) {
		t.Fatalf("downloaded %d bytes, want the %d of the binary, decoded", out.Len(), len(bin))
	}
	if len(encodings) != 1 || !strings.Contains(encodings[0], "gzip") {
		t.Fatalf("the download asked for encodings %q", encodings)
	}
	// Still bounded: by its context.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := c.DownloadRelease(ctx, "v0.5.8", "linux-arm64", "subspace", "", io.Discard, int64(len(bin))+1); err == nil {
		t.Fatal("a download outlived its context")
	}
	// And by max: what is written never exceeds it, however small the
	// compressed form.
	out.Reset()
	c.DownloadRelease(context.Background(), "v0.5.8", "linux-arm64", "subspace", "", &out, 1000)
	if out.Len() > 1000 {
		t.Fatalf("a download limited to 1000 bytes wrote %d", out.Len())
	}
}

// A node that names a binary it has may be sent a delta from that one; it is
// told apart from the binary by the header alone, which an older coordinator
// neither reads nor sends.
func TestDownloadReleaseDelta(t *testing.T) {
	const have = "5994471abb01112afcc18159f6cc74b4f511b99806da59b3caf5a9c173cacfc5"
	var asked, says string
	cut := false // the answer breaks off
	answer := []byte("what the coordinator sends")
	_, c, _ := meshServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.Header.Get(api.HeaderDeltaFrom)
		if says != "" {
			w.Header().Set(api.HeaderDeltaFrom, says)
		}
		w.Write(answer)
		if cut {
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
	}))
	get := func(from string, max int64) (delta []byte, whole string, err error) {
		var out bytes.Buffer
		delta, err = c.DownloadRelease(context.Background(), "v0.6.0", "linux-arm64", "subspace", from, &out, max)
		if asked != from {
			t.Fatalf("asked for a delta from %q, want %q", asked, from)
		}
		return delta, out.String(), err
	}
	says = have
	if delta, whole, err := get(have, 100); err != nil || !bytes.Equal(delta, answer) || whole != "" {
		t.Fatalf("a delta: %q, written %q, %v", delta, whole, err)
	}
	// One that can't be used is an error, and still told apart from a binary
	// that can't.
	if delta, whole, err := get(have, int64(len(answer))-1); err == nil || delta == nil || whole != "" {
		t.Fatalf("a delta over the limit: %q, written %q, %v", delta, whole, err)
	}
	cut = true
	if delta, whole, err := get(have, 100); err == nil || delta == nil || whole != "" {
		t.Fatalf("a delta that breaks off: %q, written %q, %v", delta, whole, err)
	}
	says = ""
	if delta, _, err := get(have, 100); err == nil || delta != nil {
		t.Fatalf("a binary that breaks off: delta %q, %v", delta, err)
	}
	cut = false
	// The binary itself: no such header, one about another binary, or one
	// that wasn't asked for.
	for from, header := range map[string]string{have: "", have[1:] + "0": have, "": have} {
		says = header
		if delta, whole, err := get(from, 100); err != nil || delta != nil || whole != string(answer) {
			t.Fatalf("asked from %q, answered %q: delta %q, written %q, %v", from, header, delta, whole, err)
		}
	}
}

// blackhole is a TCP forwarder whose connections can be made to go silent:
// still open, nothing passing either way. That is what a NAT that forgot a
// mapping, or a peer that lost power, looks like from the client.
type blackhole struct {
	l       net.Listener
	backend string
	mu      sync.Mutex
	dead    []*atomic.Bool
	conns   atomic.Int64
}

func newBlackhole(t *testing.T, backend string) *blackhole {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &blackhole{l: l, backend: backend}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", b.backend)
			if err != nil {
				conn.Close()
				continue
			}
			b.conns.Add(1)
			dead := &atomic.Bool{}
			b.mu.Lock()
			b.dead = append(b.dead, dead)
			b.mu.Unlock()
			pipe := func(dst, src net.Conn) {
				buf := make([]byte, 32<<10)
				for {
					n, err := src.Read(buf)
					if err != nil {
						dst.Close()
						return
					}
					if !dead.Load() {
						dst.Write(buf[:n])
					}
				}
			}
			go pipe(up, conn)
			go pipe(conn, up)
		}
	}()
	return b
}

// silence makes every connection made so far go silent.
func (b *blackhole) silence() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, d := range b.dead {
		d.Store(true)
	}
}

// A control connection that died without a word is given up (findings P1
// and W5): with no frame for pingAfter the client pings, and with no answer
// it closes the connection, so the request on it fails and the next one
// dials again. Before, every request ran into its full timeout on the same
// dead connection.
func TestDeadConnectionIsAbandoned(t *testing.T) {
	defer func(a, b time.Duration) { pingAfter, pingTimeout = a, b }(pingAfter, pingTimeout)
	pingAfter, pingTimeout = 150*time.Millisecond, 150*time.Millisecond

	p := newPKI(t)
	var slow atomic.Bool
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slow.Load() { // a long-poll: nothing for longer than pingAfter
			time.Sleep(600 * time.Millisecond)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{p.meshCert}, NextProtos: []string{"h2", "http/1.1"}}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	hole := newBlackhole(t, srv.Listener.Addr().String())
	c, err := NewPinned("https://"+hole.l.Addr().String(), p.meshRoot.Raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	poll := func() (time.Duration, error) {
		start := time.Now()
		_, err := c.Sync(ctx, api.SyncRequest{})
		return time.Since(start), err
	}
	if _, err := poll(); !errors.Is(err, ErrNoChange) {
		t.Fatalf("first request: %v", err)
	}
	// A healthy connection survives a quiet long-poll: the ping is
	// answered.
	slow.Store(true)
	if _, err := poll(); !errors.Is(err, ErrNoChange) || hole.conns.Load() != 1 {
		t.Fatalf("a long-poll on a healthy connection: %v, %d connections", err, hole.conns.Load())
	}
	slow.Store(false)

	// The connection goes silent. The request on it fails soon (not at the
	// 75-second request timeout) ...
	hole.silence()
	took, err := poll()
	if err == nil || errors.Is(err, ErrNoChange) || took > 5*time.Second {
		t.Fatalf("request on a dead connection: %v after %v, want an error within about %v", err, took, pingAfter+pingTimeout)
	}
	// ... and the next one goes out on a new connection.
	if took, err := poll(); !errors.Is(err, ErrNoChange) || took > 2*time.Second || hole.conns.Load() != 2 {
		t.Fatalf("request after the dead connection was given up: %v after %v on connection %d", err, took, hole.conns.Load())
	}
}
