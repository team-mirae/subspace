// SPDX-License-Identifier: BSD-2-Clause

// Command midway is subspace's inbound gate (docs/spec.md §3e). It runs on
// a dedicated host next to a subspace daemon enrolled in the gate tranche,
// gets its routes through that daemon, and holds no CA key or user
// credential of its own.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/team-mirae/subspace/core"
	"github.com/team-mirae/subspace/core/acme"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/serverlog"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/midway/gate"
)

const letsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"

// defaultSocket is the daemon's gate socket: it answers only the route
// fetch, so midway's user needs no access to the full CLI socket. It is
// open to the midway group (the daemon's -gate-group).
const defaultSocket = "/var/run/subspace-gate.sock"

func usage() {
	fmt.Fprint(os.Stderr, `usage: midway <command> [flags]

  serve      run the public listener (needs a local subspace daemon in the gate tranche)
  routes     show the route table the daemon returns, and which routes this version won't serve
  version
`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "version", "--version":
		fmt.Println("midway", core.Version)
	case "serve":
		if err := core.Undumpable(); err != nil {
			fmt.Fprintln(os.Stderr, "midway: warning: memory stays open to same-user processes:", err)
		}
		err = serve(os.Args[2:])
	case "routes":
		err = routes(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "midway:", err)
		os.Exit(1)
	}
}

// How long the daemon may take to answer: at once when asked for the whole
// configuration, and up to about a minute when it holds the call until the
// configuration changes (heldCall leaves room for that minute and for the
// coordinator's own answer).
const (
	promptCall = 30 * time.Second
	heldCall   = 100 * time.Second
)

// gateRequest is what midway sends on the daemon's gate socket, and
// gateAnswer what comes back, one JSON object each.
//
// known_version (v0.5.8) is the version of the configuration midway
// holds; it is left out when midway wants the configuration whatever its
// version. A daemon that knows the field may hold the call until the
// coordinator has another version and answers {"unchanged": true} when it
// gives up waiting. A daemon from before v0.5.8 ignores the field and
// answers with the configuration at once, which is always a valid answer.
type gateRequest struct {
	Cmd          string `json:"cmd"`
	KnownVersion uint64 `json:"known_version,omitempty"`
}

type gateAnswer struct {
	Gate      *api.GateConfig `json:"gate"`
	Unchanged bool            `json:"unchanged"`
	Error     string          `json:"error"`
}

// daemonSource asks the local subspace daemon for the gate config over its
// socket (the daemon authenticates to the coordinator with the node's
// identity; midway never holds that key).
func daemonSource(socket string) gate.ConfigSource {
	return func(ctx context.Context, known uint64) (*api.GateConfig, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "unix", socket)
		if err != nil {
			return nil, fmt.Errorf("subspace daemon socket %s: %w (is midway's user in the midway group?)", socket, err)
		}
		defer c.Close()
		// A held call must not outlive the process's wish to stop.
		defer context.AfterFunc(ctx, func() { c.Close() })()
		timeout := promptCall
		if known != 0 {
			timeout = heldCall
		}
		c.SetDeadline(time.Now().Add(timeout))
		if err := json.NewEncoder(c).Encode(gateRequest{Cmd: "gate", KnownVersion: known}); err != nil {
			return nil, err
		}
		var resp gateAnswer
		if err := json.NewDecoder(bufio.NewReader(c)).Decode(&resp); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		switch {
		case resp.Error != "":
			return nil, errors.New(resp.Error)
		case resp.Gate != nil:
			return resp.Gate, nil
		case resp.Unchanged:
			return nil, gate.ErrUnchanged
		}
		return nil, errors.New("daemon returned no gate configuration")
	}
}

func routes(args []string) error {
	fs := flag.NewFlagSet("routes", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "subspace daemon gate socket")
	fs.Parse(args)
	cfg, err := daemonSource(*socket)(context.Background(), 0)
	if err != nil {
		return err
	}
	return printRoutes(os.Stdout, cfg)
}

// printRoutes writes the route table, and after it the routes this version
// of the gate does not serve, with the reason. A rule that can't be read
// closes its route instead of falling back to a default, so this is where
// to look before starting a gate on a table written for an older one.
func printRoutes(w io.Writer, cfg *api.GateConfig) error {
	fmt.Fprintf(w, "version %d, lease until %s\n", cfg.Version, cfg.LeaseExpires.Local().Format(time.DateTime))
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tTARGET\tACCESS\tPATHS\tREVIEW BY")
	for _, r := range cfg.Routes {
		fmt.Fprintf(tw, "%s\t%s://%s:%d\t%s\t%v\t%s\n", r.Host, r.UpstreamScheme, r.TargetFQDN, r.TargetPort, r.Access, r.Paths, r.ReviewAt.Format(time.DateOnly))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, r := range cfg.Routes {
		if why := gate.Unserved(r, cfg.GateDomain); why != "" {
			fmt.Fprintf(w, "not served: %q: %s\n", r.Host, why)
		}
	}
	return nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "subspace daemon gate socket")
	listen := fs.String("listen", ":443", "HTTPS listen address")
	httpListen := fs.String("http-listen", ":80", "HTTP listen address (redirect only); empty to disable")
	data := fs.String("data", "/var/lib/midway", "state directory (ACME account and certificates)")
	acmeDir := fs.String("acme-directory", letsEncrypt, "ACME directory URL")
	certFile := fs.String("tls-cert", "", "static certificate (e.g. a wildcard for the gate domain) instead of ACME")
	keyFile := fs.String("tls-key", "", "static certificate key")
	refresh := fs.Duration("refresh", 30*time.Second, "how often to fetch routes at most; a daemon that waits for changes is asked again as soon as it answers")
	maxConns := fs.Int("max-conns", 0, fmt.Sprintf("most connections the HTTPS listener holds (the HTTP one a quarter of it); when full, an idle one makes room, or a busy one of an IPv4 /16, an IPv6 /32 or a site over its share; 0 for %d, or fewer if the memory midway may hold has no room for them; a number over what it has room for is used, with a warning at start", gate.DefaultMaxConns))
	maxPerIP := fs.Int("max-conns-per-ip", gate.DefaultMaxPerSource, "most connections of one client (IPv4 address or IPv6 /64)")
	maxPerSite := fs.Int("max-conns-per-site", gate.DefaultMaxPerSite, "most connections of one IPv4 /24 or IPv6 /48")
	maxWSPerSite := fs.Int("max-websockets-per-site", gate.DefaultMaxUpgradesPerSite, "most WebSockets one IPv4 /24 or IPv6 /48 may have open; 0 for no limit")
	headerWait := fs.Duration("upstream-header-timeout", gate.UpstreamHeaderTimeout, "longest an upstream may take to start its answer (how long a long poll may hold back its headers); at least 1s")
	maxHeader := fs.Int("max-header-bytes", defaultMaxHeader, "most the headers of a request, and of an upstream's answer, may hold, in bytes; a larger request gets 431 or, over HTTP/2, mostly a closed connection, and a larger answer is a 502")
	maxMemory := fs.Int("max-memory", 0, "MiB of memory midway may hold; over it, requests wait and connections are closed until it is under it again; 0 for a quarter of the host's")
	maxLongWaits := fs.Int("max-long-waits-per-site", gate.DefaultMaxLongWaitsPerSite, "most requests of one IPv4 /24 or IPv6 /48 that may wait longer than a minute for their upstream to start an answer (long polls); others end with 504 then; 0 for no limit")
	fs.Parse(args)
	if *headerWait < time.Second {
		return fmt.Errorf("-upstream-header-timeout %s: at least 1s", *headerWait)
	}
	if *maxHeader < 4<<10 {
		return fmt.Errorf("-max-header-bytes %d: at least 4096", *maxHeader)
	}
	if *maxConns < 0 {
		return fmt.Errorf("-max-conns %d: at least 1, or 0 for what the memory has room for", *maxConns)
	}
	if *maxMemory != 0 && *maxMemory < 64 {
		return fmt.Errorf("-max-memory %d: at least 64 (MiB)", *maxMemory)
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g := gate.New(daemonSource(*socket), log)
	if _, port, err := net.SplitHostPort(*listen); err == nil && port != "" {
		g.SetPort(port) // a Host header may carry the listener's own port, no other
	}
	g.SetMaxUpgradesPerSite(*maxWSPerSite)
	g.SetUpstreamHeaderTimeout(*headerWait)
	g.SetMaxUpstreamHeader(*maxHeader)
	g.SetMaxLongWaitsPerSite(*maxLongWaits)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := g.Refresh(ctx); err != nil {
		log.Warn("no gate configuration yet; refusing all requests until it arrives", "err", err)
	}

	cfg := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	if *certFile != "" {
		pair, err := tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			return err
		}
		cfg.Certificates = []tls.Certificate{pair}
	} else {
		// One ACME certificate per route name, issued when the route appears
		// (never on demand for arbitrary SNI), via TLS-ALPN-01 on this
		// listener: no DNS API token on the gate (spec §3e).
		certs := newCertManager(ctx, *acmeDir, filepath.Join(*data, "acme"), log)
		cfg.NextProtos = append(cfg.NextProtos, acme.ALPNProto)
		cfg.GetCertificate = certs.get
		// The names with a certificate follow the route table: a route's is
		// requested when the route arrives and no longer renewed once it is
		// gone. The gate domain itself has one for the landing page.
		// A name that has left the table for good also loses its stored
		// certificate and key (certManager.prune); only a configuration
		// the gate holds says which names those are.
		follow := func() {
			names := append(g.Hosts(), g.Domain())
			certs.ensure(names)
			if g.Domain() != "" {
				certs.prune(names, time.Now())
			}
		}
		g.OnConfig(follow)
		follow()
	}
	go g.Run(ctx, *refresh)
	// Connections are bounded per client, per site and in all (see
	// gate.ConnLimiter): the TLS layer goes on top, so a connection over a
	// limit costs no handshake.
	conns, memory := bounds(*maxConns, *maxMemory)
	if room := gate.ConnRoom(memory); conns > room {
		log.Warn("-max-conns is above what the memory limit has room for: with that many busy connections the host can run out of memory", "max_conns", conns, "room_for", room, "memory_limit_mb", memory>>20)
	}
	limit := gate.NewConnLimiter(conns, *maxPerIP, *maxPerSite)
	srv := publicServer(g, cfg, *maxHeader, log)
	srv.RegisterOnShutdown(g.EndStreams) // the stop waits for other requests
	srv.RegisterOnShutdown(limit.CloseIdle)
	limit.Attach(srv)
	limit.SetMemory(memory)
	compress := gate.CompressMemory(memory)
	g.SetCompressMemory(compress)
	if os.Getenv("GOMEMLIMIT") == "" {
		// The collector otherwise waits until the heap is twice what was
		// live, which at the bound is a second time as much.
		debug.SetMemoryLimit(int64(memory + memory/2))
	}
	tcp, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	go limit.GuardMemory(ctx, log)
	go limit.EndIdle(ctx, idleTimeout)
	ln := limit.TLSListener(tcp, cfg)
	if *httpListen != "" {
		redirLimit := gate.NewConnLimiter(max(conns/4, 1), *maxPerIP, *maxPerSite)
		redir := &http.Server{Handler: g.RedirectHandler(), ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
			ErrorLog: errorLog(log)}
		redirLimit.Attach(redir)
		go func() {
			hl, err := net.Listen("tcp", *httpListen)
			if err == nil {
				err = redir.Serve(redirLimit.Listener(hl))
			}
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Warn("http redirect listener failed", "err", err)
			}
		}()
		defer redir.Close()
	}
	log.Info("midway serving", "addr", ln.Addr().String(), "version", core.Version, "max_conns", conns, "memory_limit_mb", memory>>20, "compress_limit_mb", compress>>20)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	case err := <-errc:
		return err
	}
}

const (
	// defaultMaxHeader bounds the headers of a request, and those of an
	// upstream's answer. net/http allows 1 MiB and 10 MiB. Browsers, and
	// most servers a gate stands in front of, stop well below this.
	defaultMaxHeader = gate.UpstreamMaxHeader
	// maxStreams is how many requests one HTTP/2 connection may have open
	// (net/http allows 250; RFC 9113 advises no fewer than 100).
	maxStreams = 100
	// maxFrame is the largest HTTP/2 frame midway takes, the least the
	// protocol lets a server say (net/http takes 1 MiB by default), as on
	// the master: a connection keeps a buffer as large as the largest frame
	// it was sent.
	maxFrame = 16 << 10
	// idleTimeout is how long a connection may be without a request, as on
	// the master.
	idleTimeout = 2 * time.Minute
)

// bounds are the most connections and the most memory midway holds: what
// the operator chose with -max-conns and -max-memory (in MiB), or for one
// that is 0 what the host has room for.
func bounds(maxConns, maxMemory int) (conns int, memory uint64) {
	if memory = uint64(maxMemory) << 20; memory == 0 {
		memory = gate.DefaultMemory()
	}
	if conns = maxConns; conns == 0 {
		conns = gate.DefaultConns(memory)
	}
	return conns, memory
}

// publicServer is the HTTPS server for h. A ReadTimeout or WriteTimeout that
// passes would end every long download, upload and stream, so they don't
// (gate.NoTimeout, which says why there are any). The gate sets a deadline
// for each read of a request body and each write of a response instead
// (gate.ReadIdle, WriteIdle); on HTTP/2 those are per stream, and
// WriteByteTimeout is the same rule for the connection underneath, when the
// client stops reading at all.
//
// It has no IdleTimeout, and the limiter ends idle connections in its place
// (gate.ConnLimiter.EndIdle). On HTTP/2 net/http starts that timer when the last
// request ends, also when the connection has ended with it, and keeps the
// connection and all it holds until the timer runs out.
func publicServer(h http.Handler, cfg *tls.Config, maxHeader int, log *slog.Logger) *http.Server {
	return &http.Server{Handler: h, TLSConfig: cfg, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: -1,
		ReadTimeout: gate.NoTimeout, WriteTimeout: gate.NoTimeout, MaxHeaderBytes: maxHeader, ErrorLog: errorLog(log),
		HTTP2: &http.HTTP2Config{WriteByteTimeout: gate.WriteIdle, MaxConcurrentStreams: maxStreams, MaxReadFrameSize: maxFrame}}
}

// errorLog is the logger for what net/http itself reports about a server:
// failed handshakes mostly, with the error text of whoever caused them. It
// writes through the structured handler, which quotes a message with
// control bytes in it, so a hostile name or header can't start a new line
// in the journal (finding #115), and says little of many (core/serverlog).
func errorLog(log *slog.Logger) *stdlog.Logger {
	return stdlog.New(serverlog.New(func(l serverlog.Line) {
		if l.Client != "" {
			log.Info("TLS handshakes failed", "client", l.Client, "count", l.Count, "err", l.Text)
		} else {
			log.Info(l.Text, "count", l.Count)
		}
	}), "", 0)
}

// certManager keeps one ACME certificate per route name.
type certManager struct {
	ctx     context.Context
	dir     string
	storage acme.DirStorage
	alpn    *acme.TLSALPN01Solver
	account *acme.SharedAccount // one account for every name, registered once
	log     *slog.Logger

	mu       sync.RWMutex
	managers map[string]*managed
}

// managed is one name's manager; stop ends its renewals, and done is closed
// when they have ended.
type managed struct {
	*acme.Manager
	stop context.CancelFunc
	done chan struct{}
}

func newCertManager(ctx context.Context, dir, storage string, log *slog.Logger) *certManager {
	return &certManager{ctx: ctx, dir: dir, storage: acme.DirStorage(storage), alpn: &acme.TLSALPN01Solver{}, account: &acme.SharedAccount{},
		log: log, managers: map[string]*managed{}}
}

// ensure makes names the names with a certificate: a manager is started for
// each new one and stopped for each that is gone (its stored certificate
// stays for goneGrace, see prune, and is used again should the route come
// back before then).
func (c *certManager) ensure(names []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for n, m := range c.managers {
		if !slices.Contains(names, n) {
			m.stop()
			delete(c.managers, n)
			c.log.Info("acme: route gone; its certificate is no longer renewed", "name", n)
		}
	}
	for _, n := range names {
		if _, ok := c.managers[n]; ok || n == "" {
			continue
		}
		ctx, stop := context.WithCancel(c.ctx)
		m := &managed{stop: stop, done: make(chan struct{}), Manager: &acme.Manager{DirectoryURL: c.dir, Names: []string{n},
			Storage: c.storage, TLSALPN: c.alpn, Account: c.account,
			Logf: func(f string, a ...any) { c.log.Info("acme: " + fmt.Sprintf(f, a...)) }}}
		c.managers[n] = m
		go func() {
			defer close(m.done)
			m.Run(ctx)
		}()
	}
}

// goneGrace is how long a name must have been out of the route table
// before its stored certificate and key are removed: long enough that a
// route taken away and put back (an edit, a mistake) costs no new
// certificate.
const goneGrace = 24 * time.Hour

// goneSuffix ends the name of the file that marks a stored certificate as
// belonging to no route; the file's time is when that was first seen.
const goneSuffix = ".gone"

// prune removes from storage the certificate and private key of every name
// that is not among names and has not been for goneGrace. names is the
// route table of a configuration the gate holds, never the empty table of
// a gate that has none yet. A certificate stays valid for up to 90 days
// after its route ended, or after the gate domain changed and every name
// with it, and nothing on this host should be able to answer for a name
// midway no longer serves. The ACME account key is not a certificate and
// stays.
func (c *certManager) prune(names []string, now time.Time) {
	dir := string(c.storage)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return // nothing stored yet
	}
	current := map[string]bool{}
	for _, n := range names {
		if n != "" {
			current[acme.CertKey(n)] = true
		}
	}
	stored := map[string]bool{}
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".pem") {
			stored[e.Name()] = true
		}
	}
	for _, e := range entries {
		key, isMark := strings.CutSuffix(e.Name(), goneSuffix)
		if !isMark || !e.Type().IsRegular() {
			continue
		}
		mark := filepath.Join(dir, e.Name())
		info, err := e.Info()
		switch {
		case current[key] || !stored[key]:
			os.Remove(mark) // the route is back, or there is nothing left to remove
		case err == nil && now.Sub(info.ModTime()) >= goneGrace:
			if err := os.Remove(filepath.Join(dir, key)); err != nil {
				c.log.Warn("acme: removing the certificate of a name with no route", "file", key, "err", err)
				continue
			}
			os.Remove(mark)
			c.log.Info("acme: removed the stored certificate and key of a name with no route", "file", key)
		}
		delete(stored, key) // marked already
	}
	for key := range stored {
		if current[key] {
			continue
		}
		mark := filepath.Join(dir, key+goneSuffix)
		err := os.WriteFile(mark, nil, 0o600)
		if err == nil {
			err = os.Chtimes(mark, now, now)
		}
		if err != nil {
			c.log.Warn("acme: marking the certificate of a name with no route", "file", key, "err", err)
		}
	}
}

func (c *certManager) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	// The server name is the client's to choose. Only a host name can be a
	// route, so anything else is refused before it is looked up anywhere,
	// and without repeating it.
	name := strings.ToLower(hello.ServerName)
	if validate.Domain(name) != nil {
		return nil, errors.New("server name is not a host name")
	}
	if acme.IsALPNChallenge(hello) {
		return c.alpn.GetCertificate(hello)
	}
	c.mu.RLock()
	m := c.managers[name]
	c.mu.RUnlock()
	if m == nil {
		return nil, fmt.Errorf("no route %q", name)
	}
	return m.GetCertificate(hello)
}
