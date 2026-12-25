// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/acme"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/midway/gate"
)

// fakeDaemon answers the gate socket with handle, which gets each request
// line as the daemon would read it.
func fakeDaemon(t *testing.T, handle func(line []byte, c net.Conn)) string {
	t.Helper()
	// A short path: unix socket names are limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "mw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "gate.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadBytes('\n')
				if err == nil {
					handle(line, c)
				}
			}()
		}
	}()
	return sock
}

// Finding G4, the gate socket. midway names the version it holds; a
// daemon that knows the field may answer "unchanged", and one from before
// v0.5.8, which ignores it, answers in full as it always did.
func TestDaemonSource(t *testing.T) {
	cfg := api.GateConfig{Version: 7, GateDomain: "midway.test", LeaseExpires: time.Now().Add(10 * time.Minute).UTC().Truncate(time.Second)}
	ctx := context.Background()

	// A v0.5.7 daemon: its request type has no known_version, and unknown
	// fields are ignored when it decodes.
	var seen atomic.Value
	old := fakeDaemon(t, func(line []byte, c net.Conn) {
		seen.Store(string(line))
		var req struct {
			Cmd string `json:"cmd"`
		}
		if json.Unmarshal(line, &req) != nil || req.Cmd != "gate" {
			json.NewEncoder(c).Encode(map[string]string{"error": "unknown command"})
			return
		}
		json.NewEncoder(c).Encode(map[string]any{"status": map[string]any{}, "gate": cfg})
	})
	for _, known := range []uint64{0, 7, 99} {
		got, err := daemonSource(old)(ctx, known)
		if err != nil || got.Version != 7 || got.GateDomain != "midway.test" || !got.LeaseExpires.Equal(cfg.LeaseExpires) {
			t.Fatalf("old daemon, known %d: %+v %v", known, got, err)
		}
	}
	if line := seen.Load().(string); !strings.Contains(line, `"known_version":99`) || !strings.Contains(line, `"cmd":"gate"`) {
		t.Fatalf("request with a known version: %s", line)
	}
	daemonSource(old)(ctx, 0)
	if line := seen.Load().(string); strings.TrimSpace(line) != `{"cmd":"gate"}` {
		t.Fatalf("request for the whole configuration should be what v0.5.7 sent: %s", line)
	}

	// A daemon that knows the field.
	held := make(chan struct{})
	daemon := fakeDaemon(t, func(line []byte, c net.Conn) {
		var req gateRequest
		json.Unmarshal(line, &req)
		switch req.KnownVersion {
		case 7:
			json.NewEncoder(c).Encode(map[string]any{"status": map[string]any{}, "unchanged": true})
		case 8:
			json.NewEncoder(c).Encode(map[string]string{"error": "coordinator unreachable"})
		case 9: // held until the caller goes away
			c.Read(make([]byte, 1))
			close(held)
		case 10:
			json.NewEncoder(c).Encode(map[string]any{}) // neither
		default:
			json.NewEncoder(c).Encode(map[string]any{"gate": cfg})
		}
	})
	src := daemonSource(daemon)
	if got, err := src(ctx, 0); err != nil || got.Version != 7 {
		t.Fatalf("whole configuration: %+v %v", got, err)
	}
	if got, err := src(ctx, 6); err != nil || got.Version != 7 {
		t.Fatalf("another version: %+v %v", got, err)
	}
	if got, err := src(ctx, 7); !errors.Is(err, gate.ErrUnchanged) || got != nil {
		t.Fatalf("same version: %+v %v", got, err)
	}
	if _, err := src(ctx, 8); err == nil || !strings.Contains(err.Error(), "coordinator unreachable") {
		t.Fatalf("daemon error: %v", err)
	}
	if _, err := src(ctx, 10); err == nil || errors.Is(err, gate.ErrUnchanged) {
		t.Fatalf("an answer with nothing in it: %v", err)
	}
	// A held call ends when the gate stops, not a minute and a half later.
	stop, cancel := context.WithCancel(ctx)
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	if _, err := src(stop, 9); !errors.Is(err, context.Canceled) {
		t.Fatalf("held call after cancel: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("a held call outlived its context by %s", d)
	}
	select {
	case <-held:
	case <-time.After(2 * time.Second):
		t.Fatal("the daemon's end of a cancelled call stayed open")
	}
	// No daemon at all.
	if _, err := daemonSource(filepath.Join(t.TempDir(), "none.sock"))(ctx, 0); err == nil {
		t.Fatal("no socket, no error")
	}
}

// `midway routes` says which routes this version of the gate will not
// serve and why (findings #74, #91), so that a rule an older gate read as a
// default is found before the new one closes its route.
func TestRoutesSaysWhatIsNotServed(t *testing.T) {
	route := func(host, rate, jail string) api.GateRoute {
		return api.GateRoute{Host: host, UpstreamScheme: "http", TargetFQDN: "web.cloud.subspace.test",
			TargetIP: netip.MustParseAddr("10.9.0.7"), TargetPort: 8080,
			Access: "public", Paths: []string{"/"}, Rate: rate, Jail: jail}
	}
	local := route("local.midway.test", "", "")
	local.TargetIP = netip.MustParseAddr("127.0.0.1")
	cfg := &api.GateConfig{Version: 12, GateDomain: "midway.test", LeaseExpires: time.Now().Add(10 * time.Minute), Routes: []api.GateRoute{
		route("app.midway.test", "", ""),
		route("api.midway.test", "5/m", "3/1h"),
		route("slow.midway.test", "5/min", ""),
		route("strict.midway.test", "", "5/1d"),
		route("evil.example\n", "", ""),
		local,
	}}
	var out bytes.Buffer
	if err := printRoutes(&out, cfg); err != nil {
		t.Fatal(err)
	}
	var notServed []string
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(l, "not served: ") {
			notServed = append(notServed, l)
		}
	}
	if len(notServed) != 4 {
		t.Fatalf("%d routes reported as not served, want 4:\n%s", len(notServed), &out)
	}
	for i, want := range []string{`"slow.midway.test": bad rate "5/min"`, `"strict.midway.test": bad jail "5/1d"`, `"evil.example\n": host "evil.example\n" is not a name`,
		`"local.midway.test": target address 127.0.0.1 is not a mesh address`} {
		if !strings.Contains(notServed[i], want) {
			t.Errorf("line %d is %q, want it to say %s", i, notServed[i], want)
		}
	}
	for _, served := range []string{"app.midway.test", "api.midway.test"} {
		if !strings.Contains(out.String(), served) || strings.Contains(strings.Join(notServed, "\n"), served) {
			t.Errorf("%s should be in the table and not among the unserved:\n%s", served, &out)
		}
	}
	// A table with nothing wrong prints as it always did.
	cfg.Routes = cfg.Routes[:2]
	out.Reset()
	if err := printRoutes(&out, cfg); err != nil || strings.Contains(out.String(), "not served") {
		t.Fatalf("a table with nothing wrong: %v\n%s", err, &out)
	}
}

// syncBuf is a log sink.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// Finding #115: the TLS server name is whatever bytes the client sends. It
// used to reach the journal as it came, so a name with a newline in it
// wrote log lines of the sender's choosing. Wired as serve does it.
func TestServerNameCantWriteLogLines(t *testing.T) {
	out := &syncBuf{}
	log := slog.New(slog.NewTextHandler(out, nil))
	certs := newCertManager(t.Context(), "http://127.0.0.1:1/directory", t.TempDir(), log)
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1", acme.ALPNProto}, GetCertificate: certs.get}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Each to a log of its own: of one client it writes only the first line
	// at once (core/serverlog).
	each := stdlog.New(writerFunc(func(p []byte) (int, error) { return errorLog(log).Writer().Write(p) }), "", 0)
	srv := &http.Server{Handler: http.NotFoundHandler(), TLSConfig: cfg, ErrorLog: each}
	go srv.Serve(ln)
	defer srv.Close()

	hello := func(sni string, protos ...string) {
		raw, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		c := tls.Client(raw, &tls.Config{ServerName: sni, NextProtos: protos, InsecureSkipVerify: true})
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if err := c.Handshake(); err == nil {
			t.Errorf("handshake for %q succeeded", sni)
		}
	}
	const forged = "INFO midway: route admin.midway.test removed by operator"
	evil := "x\n2026/11/26 09:00:00 " + forged + "\x1b[2K"
	sent := 0
	for _, protos := range [][]string{{acme.ALPNProto}, {"h2", "http/1.1"}} {
		for _, sni := range []string{evil, "a b.midway.test", "unknown.midway.test", "UNKNOWN.midway.test"} {
			hello(sni, protos...)
			sent++
		}
	}
	var lines []string
	for i := 0; i < 200; i++ { // the server logs after the client has its answer
		if lines = strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n"); len(lines) >= sent {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(lines) != sent {
		t.Fatalf("%d handshakes left %d log lines:\n%s", sent, len(lines), out)
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, "time=") || strings.ContainsFunc(l, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			t.Errorf("a log line that isn't one record: %q", l)
		}
		if strings.Contains(l, forged) {
			t.Errorf("the forged text reached the log: %q", l)
		}
	}
	// A real name is still named, so a missing route can be found in the log.
	if !strings.Contains(out.String(), "unknown.midway.test") {
		t.Errorf("an unknown but well-formed name isn't in the log:\n%s", out)
	}

	// And whatever else net/http reports through this logger stays one line.
	before := len(out.String())
	errorLog(log).Printf("http: something about %s", "a\nb\x1b[31m")
	if got := out.String()[before:]; strings.Count(got, "\n") != 1 || strings.Contains(got, "\x1b") {
		t.Fatalf("a message with control bytes: %q", got)
	}
}

// Of what net/http reports again and again there is one log line, and one
// more a minute (core/serverlog): here the GOAWAY frames of one connection.
func TestServerLogSaysLittleOfMany(t *testing.T) {
	out := &syncBuf{}
	srv := httptest.NewUnstartedServer(nil)
	srv.Config = publicServer(http.NotFoundHandler(), nil, defaultMaxHeader, slog.New(slog.NewTextHandler(out, nil)))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	c, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	const goAway = "\x00\x00\x08\x07\x00\x00\x00\x00\x00" + "\x00\x00\x00\x00" + "\x00\x00\x00\x01" // no stream, error 1
	io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"+strings.Repeat(goAway, 1000))
	io.Copy(io.Discard, c) // until the server closes the connection
	if got := out.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "received GOAWAY") || !strings.Contains(got, "count=1") {
		t.Fatalf("1000 frames, and the log says %d lines:\n%.2000s", strings.Count(got, "\n"), got)
	}
}

// The public server refuses headers past the limit, and says on HTTP/2 what
// that is, how many requests a connection may have open and how long a frame
// may be. The header of a longer frame ends the connection.
func TestPublicServerLimits(t *testing.T) {
	srv := httptest.NewUnstartedServer(nil)
	srv.Config = publicServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), nil, 16<<10, slog.New(slog.DiscardHandler))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	if srv.Config.ReadTimeout != gate.NoTimeout || srv.Config.WriteTimeout != gate.NoTimeout {
		t.Errorf("a stream begins with timeouts of %v and %v, want gate.NoTimeout", srv.Config.ReadTimeout, srv.Config.WriteTimeout)
	}
	tr := srv.Client().Transport.(*http.Transport).Clone()
	defer tr.CloseIdleConnections()
	tr.ForceAttemptHTTP2 = false
	tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	for size, want := range map[int]int{8 << 10: 200, 24 << 10: http.StatusRequestHeaderFieldsTooLarge} {
		r, _ := http.NewRequest("GET", srv.URL, nil)
		r.Header.Set("Cookie", "a="+strings.Repeat("b", size))
		resp, err := (&http.Client{Transport: tr}).Do(r)
		if err != nil {
			t.Fatalf("%d bytes: %v", size, err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%d bytes of headers: %d, want %d", size, resp.StatusCode, want)
		}
	}

	c, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
	h := make([]byte, 9)
	if _, err := io.ReadFull(c, h); err != nil || h[3] != 4 {
		t.Fatalf("no SETTINGS first: %x %v", h, err)
	}
	p := make([]byte, int(h[1])<<8|int(h[2]))
	if _, err := io.ReadFull(c, p); err != nil {
		t.Fatal(err)
	}
	settings := map[uint16]uint32{}
	for ; len(p) >= 6; p = p[6:] {
		settings[binary.BigEndian.Uint16(p)] = binary.BigEndian.Uint32(p[2:])
	}
	// SETTINGS_MAX_CONCURRENT_STREAMS, SETTINGS_MAX_FRAME_SIZE and
	// SETTINGS_MAX_HEADER_LIST_SIZE (the server allows a little for the
	// encoding).
	if settings[3] != maxStreams || settings[5] != maxFrame || settings[6] < 16<<10 || settings[6] > 17<<10 {
		t.Errorf("the server advertises %d streams, frames of %d bytes and %d bytes of headers, want %d, %d and about %d", settings[3], settings[5], settings[6], maxStreams, maxFrame, 16<<10)
	}

	// The header of a frame of a type nobody knows, a byte longer than a
	// frame may be, and nothing of the frame itself.
	io.WriteString(c, "\x00\x40\x01\x42\x00\x00\x00\x00\x00")
	for {
		if _, err := io.ReadFull(c, h); err != nil {
			t.Fatalf("no GOAWAY for a frame that is too long: %v", err)
		}
		p := make([]byte, int(h[0])<<16|int(h[1])<<8|int(h[2]))
		if _, err := io.ReadFull(c, p); err != nil {
			t.Fatal(err)
		}
		if h[3] == 7 { // GOAWAY
			if code := binary.BigEndian.Uint32(p[4:]); code != 6 { // FRAME_SIZE_ERROR
				t.Errorf("GOAWAY with code %d, want 6", code)
			}
			break
		}
	}
}

// A connection that has ended is out of memory once its requests are done, also
// if it ended with a request open.
func TestEndedConnIsLetGo(t *testing.T) {
	asked, gone := make(chan struct{}), make(chan struct{})
	srv := httptest.NewUnstartedServer(nil)
	srv.Config = publicServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(asked)
		<-r.Context().Done()
	}), nil, defaultMaxHeader, slog.New(slog.DiscardHandler))
	srv.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		runtime.AddCleanup(c.(*tls.Conn), func(c chan struct{}) { close(c) }, gone)
		return ctx
	}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	c, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
	io.WriteString(c, "\x00\x00\x06\x01\x05\x00\x00\x00\x01"+"\x82\x87\x84\x41\x01x") // GET, https, "/" and the host x (RFC 7541)
	<-asked
	c.Close()
	for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(50 * time.Millisecond) {
		runtime.GC()
		select {
		case <-gone:
			return
		default:
		}
	}
	t.Error("the server still holds a connection 10 s after its end")
}

// What the operator chose holds, whatever the host has; the default for
// connections goes by the memory midway may hold.
func TestBounds(t *testing.T) {
	host := gate.DefaultMemory()
	for _, c := range []struct {
		maxConns, maxMemory int
		conns               int
		memory              uint64
	}{
		{0, 0, gate.DefaultConns(host), host},
		{0, 512, gate.DefaultMaxConns, 512 << 20},
		{0, 64, gate.DefaultConns(64 << 20), 64 << 20},
		{10000, 64, 10000, 64 << 20},
		{10000, 0, 10000, host},
		{1, 512, 1, 512 << 20},
	} {
		if conns, memory := bounds(c.maxConns, c.maxMemory); conns != c.conns || memory != c.memory {
			t.Errorf("-max-conns %d -max-memory %d: %d connections and %d bytes, want %d and %d", c.maxConns, c.maxMemory, conns, memory, c.conns, c.memory)
		}
	}
	if few := gate.DefaultConns(64 << 20); few >= gate.DefaultMaxConns {
		t.Errorf("%d connections by default with 64 MiB: not fewer", few)
	}
}

// serve goes by them: a process of its own says at start what it took, and
// warns of more connections than the memory has room for.
func TestServeTakesTheBounds(t *testing.T) {
	if args := os.Getenv("MIDWAY_TEST_SERVE"); args != "" {
		t.Fatal(serve(strings.Fields(args)))
	}
	dir := t.TempDir()
	room := gate.ConnRoom(64 << 20)
	for args, want := range map[string]struct{ says, warns string }{
		"-max-memory 64": {fmt.Sprintf("max_conns=%d memory_limit_mb=64 compress_limit_mb=16", room), ""},
		fmt.Sprintf("-max-memory 64 -max-conns %d", room):   {fmt.Sprintf("max_conns=%d memory_limit_mb=64", room), ""},
		fmt.Sprintf("-max-memory 64 -max-conns %d", room+1): {fmt.Sprintf("max_conns=%d memory_limit_mb=64", room+1), fmt.Sprintf("max_conns=%d room_for=%d memory_limit_mb=64", room+1, room)},
		"-max-memory 64 -max-conns 10000":                   {"max_conns=10000 memory_limit_mb=64 compress_limit_mb=16", fmt.Sprintf("max_conns=10000 room_for=%d memory_limit_mb=64", room)},
	} {
		ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServeTakesTheBounds$")
		cmd.Env = append(os.Environ(), "MIDWAY_TEST_SERVE=-listen 127.0.0.1:0 -http-listen= -acme-directory http://127.0.0.1:1/ -data "+dir+" -socket "+dir+"/none "+args)
		out, err := cmd.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		line, warned := "", ""
		for sc := bufio.NewScanner(out); !strings.Contains(line, "midway serving") && sc.Scan(); {
			if line = sc.Text(); strings.Contains(line, "level=WARN") && strings.Contains(line, "-max-conns") {
				warned = line
			}
		}
		stop()
		cmd.Wait()
		if !strings.Contains(line, want.says) {
			t.Errorf("midway serve %s: %q, want %s", args, line, want.says)
		}
		if (warned != "") != (want.warns != "") || !strings.Contains(warned, want.warns) {
			t.Errorf("midway serve %s warns %q, want %q", args, warned, want.warns)
		}
	}
}

func TestLimitFlags(t *testing.T) {
	for _, a := range []string{"-max-header-bytes=100", "-max-memory=1", "-max-memory=-5", "-max-conns=-1"} {
		if err := serve([]string{a}); err == nil || !strings.Contains(err.Error(), strings.Split(a, "=")[0]) {
			t.Errorf("%s: %v", a, err)
		}
	}
}

// Finding #91: a certificate is managed for the names the route table has,
// and no longer once a route is gone. Finding #126: every name's manager
// uses the one account.
func TestCertManagerFollowsRoutes(t *testing.T) {
	log := slog.New(slog.NewTextHandler(&syncBuf{}, nil))
	// Nothing listens on port 1: each manager fails to reach the CA and
	// waits to retry, which is all this test needs of it.
	certs := newCertManager(t.Context(), "http://127.0.0.1:1/directory", t.TempDir(), log)
	names := func() string {
		certs.mu.RLock()
		defer certs.mu.RUnlock()
		var out []string
		for n := range certs.managers {
			out = append(out, n)
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	certs.ensure([]string{"a.midway.test", "b.midway.test", "midway.test", ""})
	if got := names(); got != "a.midway.test b.midway.test midway.test" {
		t.Fatalf("managers: %q", got)
	}
	certs.mu.RLock()
	a, b := certs.managers["a.midway.test"], certs.managers["b.midway.test"]
	certs.mu.RUnlock()
	if a.Account == nil || a.Account != b.Account {
		t.Fatal("the managers don't share one account")
	}
	certs.ensure([]string{"b.midway.test", "c.midway.test", "midway.test"})
	if got := names(); got != "b.midway.test c.midway.test midway.test" {
		t.Fatalf("managers after a route left and one arrived: %q", got)
	}
	select {
	case <-a.done:
	case <-time.After(3 * time.Second):
		t.Fatal("the removed route's manager is still running")
	}
	select {
	case <-b.done:
		t.Fatal("a kept route's manager was stopped")
	default:
	}
	certs.mu.RLock()
	same := certs.managers["b.midway.test"] == b
	certs.mu.RUnlock()
	if !same {
		t.Fatal("a kept route's manager was replaced")
	}
	if _, err := certs.get(&tls.ClientHelloInfo{ServerName: "a.midway.test"}); err == nil {
		t.Fatal("a removed route still answers handshakes")
	}
	// An empty table (no configuration yet, or no routes) stops them all.
	certs.mu.RLock()
	var rest []*managed
	for _, m := range certs.managers {
		rest = append(rest, m)
	}
	certs.mu.RUnlock()
	certs.ensure(nil)
	if got := names(); got != "" {
		t.Fatalf("managers with no routes: %q", got)
	}
	for _, m := range rest {
		select {
		case <-m.done:
		case <-time.After(3 * time.Second):
			t.Fatalf("the manager for %v is still running", m.Names)
		}
	}
}
