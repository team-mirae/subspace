// SPDX-License-Identifier: BSD-2-Clause

// Command zeropoint is subspace's inbound gate (docs/spec.md §3e). It runs on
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
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/team-mirae/subspace/core"
	"github.com/team-mirae/subspace/core/acme"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/zeropoint/gate"
)

const letsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"

// defaultSocket is the daemon's gate socket: it answers only the route
// fetch, so zeropoint's user needs no access to the full CLI socket. It is
// open to the zeropoint group (the daemon's -gate-group).
const defaultSocket = "/var/run/subspace-gate.sock"

func usage() {
	fmt.Fprint(os.Stderr, `usage: zeropoint <command> [flags]

  serve      run the public listener (needs a local subspace daemon in the gate tranche)
  routes     show the route table the daemon returns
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
		fmt.Println("zeropoint", core.Version)
	case "serve":
		err = serve(os.Args[2:])
	case "routes":
		err = routes(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "zeropoint:", err)
		os.Exit(1)
	}
}

// daemonSource asks the local subspace daemon for the gate config over its
// socket (the daemon authenticates to the coordinator with the node's
// identity; zeropoint never holds that key).
func daemonSource(socket string) gate.ConfigSource {
	return func(ctx context.Context) (*api.GateConfig, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "unix", socket)
		if err != nil {
			return nil, fmt.Errorf("subspace daemon socket %s: %w (is zeropoint's user in the zeropoint group?)", socket, err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(30 * time.Second))
		if err := json.NewEncoder(c).Encode(map[string]string{"cmd": "gate"}); err != nil {
			return nil, err
		}
		var resp struct {
			Gate  *api.GateConfig `json:"gate"`
			Error string          `json:"error"`
		}
		if err := json.NewDecoder(bufio.NewReader(c)).Decode(&resp); err != nil {
			return nil, err
		}
		if resp.Error != "" {
			return nil, errors.New(resp.Error)
		}
		if resp.Gate == nil {
			return nil, errors.New("daemon returned no gate configuration")
		}
		return resp.Gate, nil
	}
}

func routes(args []string) error {
	fs := flag.NewFlagSet("routes", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "subspace daemon gate socket")
	fs.Parse(args)
	cfg, err := daemonSource(*socket)(context.Background())
	if err != nil {
		return err
	}
	fmt.Printf("version %d, lease until %s\n", cfg.Version, cfg.LeaseExpires.Local().Format(time.DateTime))
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tTARGET\tACCESS\tPATHS\tREVIEW BY")
	for _, r := range cfg.Routes {
		fmt.Fprintf(tw, "%s\t%s://%s:%d\t%s\t%v\t%s\n", r.Host, r.UpstreamScheme, r.TargetFQDN, r.TargetPort, r.Access, r.Paths, r.ReviewAt.Format(time.DateOnly))
	}
	return tw.Flush()
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	socket := fs.String("socket", defaultSocket, "subspace daemon gate socket")
	listen := fs.String("listen", ":443", "HTTPS listen address")
	httpListen := fs.String("http-listen", ":80", "HTTP listen address (redirect only); empty to disable")
	data := fs.String("data", "/var/lib/zeropoint", "state directory (ACME account and certificates)")
	acmeDir := fs.String("acme-directory", letsEncrypt, "ACME directory URL")
	certFile := fs.String("tls-cert", "", "static certificate (e.g. a wildcard for the gate domain) instead of ACME")
	keyFile := fs.String("tls-key", "", "static certificate key")
	refresh := fs.Duration("refresh", 30*time.Second, "how often to fetch routes")
	fs.Parse(args)

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g := gate.New(daemonSource(*socket), log)
	if _, port, err := net.SplitHostPort(*listen); err == nil && port != "" {
		g.SetPort(port) // a Host header may carry the listener's own port, no other
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := g.Refresh(ctx); err != nil {
		log.Warn("no gate configuration yet; refusing all requests until it arrives", "err", err)
	}
	go g.Run(ctx, *refresh)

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
		go func() {
			for {
				names := g.Hosts()
				if c := g.Config(); c != nil {
					names = append(names, c.GateDomain)
				}
				certs.ensure(names)
				select {
				case <-ctx.Done():
					return
				case <-time.After(*refresh):
				}
			}
		}()
	}
	// No ReadTimeout or WriteTimeout: they would end every long download,
	// upload and stream. The gate sets a deadline for each read of a request
	// body and each write of a response instead (gate.ReadIdle, WriteIdle);
	// on HTTP/2 those are per stream, and WriteByteTimeout is the same rule
	// for the connection underneath, when the client stops reading at all.
	srv := &http.Server{Handler: g, TLSConfig: cfg, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		HTTP2: &http.HTTP2Config{WriteByteTimeout: gate.WriteIdle}}
	ln, err := tls.Listen("tcp", *listen, cfg)
	if err != nil {
		return err
	}
	if *httpListen != "" {
		redir := &http.Server{Addr: *httpListen, Handler: g.RedirectHandler(), ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
		go func() {
			if err := redir.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Warn("http redirect listener failed", "err", err)
			}
		}()
		defer redir.Close()
	}
	log.Info("zeropoint serving", "addr", ln.Addr().String(), "version", core.Version)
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

type certManager struct {
	ctx     context.Context
	dir     string
	storage acme.DirStorage
	alpn    *acme.TLSALPN01Solver
	log     *slog.Logger

	mu       sync.RWMutex
	managers map[string]*acme.Manager
}

func newCertManager(ctx context.Context, dir, storage string, log *slog.Logger) *certManager {
	return &certManager{ctx: ctx, dir: dir, storage: acme.DirStorage(storage), alpn: &acme.TLSALPN01Solver{}, log: log, managers: map[string]*acme.Manager{}}
}

func (c *certManager) ensure(names []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range names {
		if _, ok := c.managers[n]; ok || n == "" {
			continue
		}
		m := &acme.Manager{DirectoryURL: c.dir, Names: []string{n}, Storage: c.storage, TLSALPN: c.alpn,
			Logf: func(f string, a ...any) { c.log.Info("acme: " + fmt.Sprintf(f, a...)) }}
		c.managers[n] = m
		go m.Run(c.ctx)
	}
}

func (c *certManager) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if acme.IsALPNChallenge(hello) {
		return c.alpn.GetCertificate(hello)
	}
	c.mu.RLock()
	m := c.managers[hello.ServerName]
	c.mu.RUnlock()
	if m == nil {
		return nil, fmt.Errorf("no route %q", hello.ServerName)
	}
	return m.GetCertificate(hello)
}
