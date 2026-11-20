// SPDX-License-Identifier: BSD-2-Clause

// Command hyperspace is the subspace coordinator CLI and control server
// (docs/spec.md §5). Implemented so far: init, serve, user add,
// user register-link, status, version.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/team-mirae/subspace/core"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/server/auth"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/hostctl"
	"github.com/team-mirae/subspace/server/hostenv"
	"github.com/team-mirae/subspace/server/store"
	"github.com/team-mirae/subspace/server/web"
	"github.com/team-mirae/subspace/server/webauthn"
)

const (
	defaultData = "/var/lib/hyperspace"
	defaultEnv  = "/etc/hyperspace/.env"
	socketName  = "control.sock"
)

func usage() {
	fmt.Fprint(os.Stderr, `usage: hyperspace <command> [flags]

  init                     create the store, deployment config and first admin
  serve                    run the control server
  user add <name>          add a user and print a one-time key registration link
  user register-link <name>  issue a new registration link
  status                   classical-auth sunset countdown, PQ readiness, users
  version

Run "hyperspace <command> -h" for flags.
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
		fmt.Println("hyperspace", core.Version)
	case "init":
		err = cmdInit(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	case "status":
		err = cmdHost("status", os.Args[2:])
	case "user":
		if len(os.Args) < 3 {
			usage()
		}
		switch os.Args[2] {
		case "add":
			err = cmdHost("user.add", os.Args[3:])
		case "register-link":
			err = cmdHost("user.register-link", os.Args[3:])
		default:
			usage()
		}
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "hyperspace:", err)
		os.Exit(1)
	}
}

func caller() string {
	name := "uid" + fmt.Sprint(os.Getuid())
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	h, _ := os.Hostname()
	return name + "@" + h
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	data := fs.String("data", defaultData, "store directory")
	envPath := fs.String("env", defaultEnv, "host .env file")
	controlHost := fs.String("control-host", "hyperspace.teammirae.dev", "public hostname of the control server")
	rpID := fs.String("rp-id", "", "WebAuthn RP ID (default: control host)")
	meshDomain := fs.String("mesh-domain", "subspace.teammirae.dev", "internal DNS suffix")
	meshCIDR := fs.String("mesh-cidr", "", "mesh address space: one IPv4 prefix and optionally one IPv6 ULA prefix, comma-separated (required)")
	gateDomain := fs.String("gate-domain", "zeropoint.teammirae.dev", "public zone for zeropoint routes")
	admin := fs.String("admin", "", "username of the first admin (required)")
	linkTTL := fs.Duration("link-ttl", 24*time.Hour, "lifetime of the admin's registration link")
	fs.Parse(args)
	if *admin == "" || *meshCIDR == "" {
		return errors.New("init: -admin and -mesh-cidr are required")
	}
	if *rpID == "" {
		*rpID = *controlHost
	}
	d := validate.Deployment{ControlHost: *controlHost, RPID: *rpID, MeshDomain: *meshDomain, GateDomain: *gateDomain}
	for _, p := range strings.Split(*meshCIDR, ",") {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(p))
		if err != nil {
			return fmt.Errorf("init: -mesh-cidr: %w", err)
		}
		d.MeshCIDR = append(d.MeshCIDR, pfx)
	}
	if err := d.Check(); err != nil {
		return fmt.Errorf("init: %w", err)
	}
	env, err := hostenv.Load(*envPath)
	if err != nil {
		return err
	}
	s, _, err := store.Open(*data, db.Schema, store.Options{})
	if err != nil {
		return err
	}
	defer s.Close()
	actor := store.Actor{Host: "host:" + caller()}
	if _, err := db.Init(s, actor, d, *admin); err != nil {
		return err
	}
	if _, err := db.RecordHostSettings(s, actor, env); err != nil {
		return err
	}
	a := auth.New(s, &webauthn.Config{RPID: d.RPID, Origin: "https://" + d.ControlHost, RequireUV: true}, env, "https://"+d.ControlHost)
	link, exp, err := a.NewRegistrationLink(actor, *admin, *linkTTL)
	if err != nil {
		return err
	}
	fmt.Printf("Initialized %s.\n\nRegister %s's security key (valid until %s, works once, needs `hyperspace serve` running):\n\n  %s\n\n",
		*data, *admin, exp.Format(time.RFC3339), link)
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	data := fs.String("data", defaultData, "store directory")
	envPath := fs.String("env", defaultEnv, "host .env file")
	listen := fs.String("listen", ":443", "HTTPS listen address")
	cert := fs.String("tls-cert", "", "TLS certificate (PEM) for control_host")
	key := fs.String("tls-key", "", "TLS private key (PEM)")
	dev := fs.String("dev", "", "development mode: plain HTTP on this loopback address (e.g. 127.0.0.1:8080), RP ID localhost")
	fs.Parse(args)

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	env, err := hostenv.Load(*envPath)
	if err != nil {
		return err // malformed sunset: refuse to start (spec §3b)
	}
	if env.SunsetDefaulted {
		log.Warn("classical-auth sunset not set in .env; using the default", "var", hostenv.VarSunset, "sunset", env.Sunset)
	}
	for _, k := range env.Unknown {
		log.Warn("unknown variable in .env", "var", k)
	}

	s, rep, err := store.Open(*data, db.Schema, store.Options{})
	if err != nil {
		return err
	}
	defer s.Close()
	log.Info("store opened", "seq", rep.Seq, "snapshot", rep.SnapshotSeq, "replayed", rep.Replayed)
	if rep.TornTail {
		log.Warn("discarded an incomplete final log record (a commit that never finished)", "bytes", rep.TornBytes)
	}

	var d validate.Deployment
	s.View(func(v *store.View) error {
		c, _ := store.Get(v, db.Config, db.ConfigID)
		d = c.Deployment
		return nil
	})
	if d.ControlHost == "" {
		return errors.New("store is not initialized; run hyperspace init")
	}
	hostActor := store.Actor{Host: "host:" + caller()}
	ch, err := db.RecordHostSettings(s, hostActor, env)
	if err != nil {
		return err
	}
	if ch.Changed && !ch.FirstRecord {
		log.Warn("classical-auth sunset changed since last start", "old", ch.Old, "new", ch.New, "postponed", ch.MovedLater)
	}

	rpID, origin := d.RPID, "https://"+d.ControlHost
	if *dev != "" {
		ap, err := netip.ParseAddrPort(*dev)
		if err != nil || !ap.Addr().IsLoopback() {
			return errors.New("-dev needs a loopback address:port")
		}
		rpID, origin = "localhost", fmt.Sprintf("http://localhost:%d", ap.Port())
		log.Warn("DEVELOPMENT MODE: plain HTTP, RP ID localhost; credentials registered here don't work in production", "origin", origin)
	}
	a := auth.New(s, &webauthn.Config{RPID: rpID, Origin: origin, RequireUV: true}, env, origin)
	st := a.SunsetStatus()
	log.Info("classical-auth sunset", "last_day", st.Sunset, "cutoff", st.Cutoff, "days_left", st.DaysLeft, "users_without_pq", len(st.UsersWithoutPQ))
	if st.LockoutRisk {
		log.Error("CRITICAL: admins without a post-quantum credential will be locked out at the cutoff", "admins", st.AdminsWithoutPQ, "days_left", st.DaysLeft)
	}

	h, err := web.New(a, origin, log)
	if err != nil {
		return err
	}
	ctl, err := hostctl.Serve(filepath.Join(*data, socketName), a)
	if err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	defer ctl.Close()

	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	var ln net.Listener
	if *dev != "" {
		ln, err = net.Listen("tcp", *dev)
	} else {
		if *cert == "" || *key == "" {
			return errors.New("serve needs -tls-cert and -tls-key (a publicly trusted certificate for control_host; built-in ACME arrives with milestone 4)")
		}
		pair, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			return err
		}
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
		ln, err = tls.Listen("tcp", *listen, srv.TLSConfig)
		if err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	log.Info("serving", "addr", ln.Addr().String(), "origin", origin)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		log.Info("shutting down")
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	case err := <-errc:
		return err
	}
}

// cmdHost runs a host command through the running server's control socket,
// or directly against the store when no server is running.
func cmdHost(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	data := fs.String("data", defaultData, "store directory")
	envPath := fs.String("env", defaultEnv, "host .env file")
	admin := fs.Bool("admin", false, "user add: make the user an admin")
	display := fs.String("display", "", "user add: display name")
	ttl := fs.Duration("ttl", auth.DefaultLinkTTL, "registration link lifetime")
	// Accept the username before or after the flags.
	var names []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		names, args = append(names, args[0]), args[1:]
	}
	fs.Parse(args)
	names = append(names, fs.Args()...)
	req := hostctl.Request{Cmd: cmd, Admin: *admin, Display: *display, TTL: *ttl, Caller: caller()}
	if cmd != "status" {
		if len(names) != 1 {
			return fmt.Errorf("%s needs exactly one username", cmd)
		}
		req.Username = names[0]
	}

	resp, err := hostctl.Call(filepath.Join(*data, socketName), req)
	if errors.Is(err, hostctl.ErrNoServer) {
		env, err := hostenv.Load(*envPath)
		if err != nil {
			return err
		}
		s, _, err := store.Open(*data, db.Schema, store.Options{})
		if err != nil {
			return err
		}
		defer s.Close()
		var d validate.Deployment
		s.View(func(v *store.View) error {
			c, _ := store.Get(v, db.Config, db.ConfigID)
			d = c.Deployment
			return nil
		})
		origin := "https://" + d.ControlHost
		a := auth.New(s, &webauthn.Config{RPID: d.RPID, Origin: origin, RequireUV: true}, env, origin)
		resp = hostctl.Execute(a, req)
	} else if err != nil {
		return err
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	switch cmd {
	case "status":
		st := resp.Status
		fmt.Printf("store seq %d\n\nClassical-auth sunset: last day %s UTC (cutoff %s)%s\n", resp.Seq, st.Sunset, st.Cutoff.Format(time.RFC3339), map[bool]string{true: " [default]", false: ""}[st.Defaulted])
		if st.Passed {
			fmt.Println("  PASSED: only post-quantum credentials are accepted")
		} else {
			fmt.Printf("  %d days left\n", st.DaysLeft)
		}
		fmt.Printf("  users without a PQ credential: %d %v\n  every admin has a PQ credential: %v\n", len(st.UsersWithoutPQ), st.UsersWithoutPQ, st.AllAdminsReady)
		if st.LockoutRisk {
			fmt.Println("  CRITICAL: admins without PQ credentials will be locked out at the cutoff")
		}
		fmt.Println("\nUsers:")
		for _, u := range resp.Users {
			warn := ""
			if u.Keys < 2 {
				warn = "  (needs a backup key)"
			}
			fmt.Printf("  %-20s %-8s %-9s keys %d (pq %d)%s\n", u.Username, strings.Join(u.Roles, ","), u.Status, u.Keys, u.PQKeys, warn)
		}
	default:
		fmt.Printf("Registration link for %s (valid until %s, works once):\n\n  %s\n", req.Username, resp.Expires.Format(time.RFC3339), resp.Link)
	}
	return nil
}
