// SPDX-License-Identifier: BSD-2-Clause

// Command master is the subspace coordinator CLI and control server
// (docs/spec.md §5).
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
	"github.com/team-mirae/subspace/core/acme"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostctl"
	"github.com/team-mirae/subspace/master/hostenv"
	"github.com/team-mirae/subspace/master/store"
	"github.com/team-mirae/subspace/master/web"
)

const (
	defaultData = "/var/lib/master"
	defaultEnv  = "/etc/master/.env"
	socketName  = "control.sock"
	letsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"
)

func usage() {
	fmt.Fprintf(os.Stderr, `usage: master <command> [args] [flags]

Server:
  init                   create the store, PKI, KEK and first admin
  serve                  run the control server
  restore <file>         restore a backup into an empty store directory (needs the KEK)
  repair                 say why the store won't open; -accept-lost-commits gives up commits it can't read
  install                (root) systemd unit, service user, daily backup timer
  key-policy             check the files master serve reads to recognise hardware keys
  version

Host commands (on the coordinator host; use the running server if any):
%s

Common flags for host commands: -data DIR (default %s), -env FILE (default %s)
`, strings.Join(hostctl.Commands(), "\n"), defaultData, defaultEnv)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "version", "--version":
		fmt.Println("master", core.Version)
	case "init":
		err = cmdInit(os.Args[2:])
	case "serve":
		if err := core.Undumpable(); err != nil {
			fmt.Fprintln(os.Stderr, "master: warning: memory stays open to same-user processes:", err)
		}
		err = cmdServe(os.Args[2:])
	case "restore":
		err = cmdRestore(os.Args[2:])
	case "repair":
		err = cmdRepair(os.Args[2:])
	case "install":
		err = cmdInstall(os.Args[2:])
	case "key-policy":
		err = cmdKeyPolicy(os.Args[2:], os.Stdout)
	case "-h", "--help", "help":
		usage()
	default:
		err = cmdHost(os.Args[1:])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "master:", err)
		if errors.Is(err, store.ErrLostCommits) {
			fmt.Fprint(os.Stderr, lostCommitsHint)
		}
		os.Exit(1)
	}
}

func atoi(s string) int {
	n := 0
	fmt.Sscan(s, &n)
	return n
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
	controlHost := fs.String("control-host", "", "public hostname of the control server, e.g. master.example.com (required)")
	rpID := fs.String("rp-id", "", "WebAuthn RP ID (default: control host)")
	meshDomain := fs.String("mesh-domain", "", "internal DNS suffix, e.g. subspace.example.com (required)")
	meshCIDR := fs.String("mesh-cidr", "", "mesh address space: one IPv4 prefix (and optionally one IPv6 ULA prefix), comma-separated (required)")
	gateDomain := fs.String("gate-domain", "", "public zone for midway routes, e.g. midway.example.net (required)")
	admin := fs.String("admin", "", "username of the first admin (required)")
	linkTTL := fs.Duration("link-ttl", 24*time.Hour, "lifetime of the admin's registration link")
	chownTo := fs.String("chown", "", "when run as root: give the store and KEK to this service user (e.g. master)")
	hardwareKeys := fs.String("hardware-keys", db.HardwareKeysEnforce, "the hardware-key rule: enforce (superadmins and admins register and sign in with attested hardware keys of approved models only; master serve needs -attestation-roots and the models) or warn (any key signs them in; master serve warns at every start). Change it later with: master config set hardware_keys")
	fs.Parse(args)
	if *admin == "" || *meshCIDR == "" || *controlHost == "" || *meshDomain == "" || *gateDomain == "" {
		return errors.New("init: -control-host, -mesh-domain, -gate-domain, -mesh-cidr and -admin are required")
	}
	if err := db.CheckHardwareKeys(*hardwareKeys); err != nil {
		return fmt.Errorf("init: -hardware-keys: want %s or %s", db.HardwareKeysEnforce, db.HardwareKeysWarn)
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
	if err := checkRestored(*data); err != nil {
		return fmt.Errorf("init: %w", err)
	}
	env, err := hostenv.Load(*envPath)
	if err != nil {
		return err
	}
	createdKEK := false
	if _, err := os.Stat(env.KEKFile); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(env.KEKFile), 0o700); err != nil {
			return err
		}
		if err := ca.GenerateKEKFile(env.KEKFile); err != nil {
			return err
		}
		createdKEK = true
	}
	kek, err := ca.LoadKEK(env.KEKFile)
	if err != nil {
		return err
	}
	s, _, err := store.Open(*data, db.Schema, store.Options{})
	if err != nil {
		return err
	}
	defer s.Close()
	actor := store.Actor{Host: "host:" + caller()}
	if _, err := db.Init(s, actor, d, *admin, *hardwareKeys); err != nil {
		return err
	}
	if err := coord.InitPKI(s, actor, kek, d, time.Now()); err != nil {
		return err
	}
	// The built-in relay tranche and the relay ticket key (docs/relay.md).
	authority, err := coord.LoadAuthority(s, kek)
	if err != nil {
		return err
	}
	if err := coord.New(s, nil, authority, kek, d, "", slog.New(slog.NewTextHandler(os.Stderr, nil))).EnsureRelay(actor); err != nil {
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
	s.Close()
	if *chownTo != "" {
		u, err := user.Lookup(*chownTo)
		if err != nil {
			return err
		}
		uid, gid := atoi(u.Uid), atoi(u.Gid)
		filepath.WalkDir(*data, func(p string, _ os.DirEntry, err error) error {
			if err == nil {
				os.Lchown(p, uid, gid)
			}
			return nil
		})
		if err := os.Chown(env.KEKFile, uid, gid); err != nil {
			return err
		}
	}
	fmt.Printf("Initialized %s: deployment config, root CA (constrained to %s), coordinator identity, default policy, relay tranche and ticket key.\n", *data, d.MeshDomain)
	if createdKEK {
		fmt.Printf("\nCreated the key-encryption key at %s (mode 0400).\nEscrow it now (spec §3d), e.g.:\n  aws secretsmanager create-secret --name master/kek --secret-string file://%s\nWithout it, the CA keys in backups can't be recovered.\n", env.KEKFile, env.KEKFile)
	}
	fmt.Printf("\nNext: create tranches, e.g.\n  master tranche add core -level 0\n  master tranche add cloud -level 1 -routable\n  master tranche add edge -level 2 -exposed -routable\n  master tranche add gate -level 3 -gate\n")
	if *hardwareKeys == db.HardwareKeysEnforce {
		fmt.Printf("\nHardware keys are enforced (hardware_keys = enforce): superadmins and admins, %s included, register and\nsign in only with attested hardware keys of models you approve. Before %s opens the link below,\ngive master serve the vendors' attestation root certificates (-attestation-roots; after `master install`:\n%s) and the approved models (-allowed-aaguids-file; %s), and restart it.\nSee docs/setup.md (Hardware keys).\n", *admin, *admin, attestationRootsFile, allowedAAGUIDsFile)
	} else {
		fmt.Printf("\nWARNING: hardware keys are NOT enforced (hardware_keys = warn): any key that verifies its user signs in a\nsuperadmin or admin, synced passkeys included. master serve says so at every start. To enforce:\n  master config set hardware_keys enforce      (docs/operations.md, Hardware keys)\n")
	}
	fmt.Printf("\nRegister %s's security key (valid until %s, works once, needs `master serve` running):\n\n  %s\n\n", *admin, exp.Format(time.RFC3339), link)
	return nil
}

// open loads everything a coordinator needs from the store directory.
func open(data, envPath string) (*coord.Coordinator, *store.Store, *hostenv.Env, *store.OpenReport, error) {
	env, err := hostenv.Load(envPath)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	kek, err := ca.LoadKEK(env.KEKFile)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("KEK: %w", err)
	}
	if err := checkRestored(data); err != nil {
		return nil, nil, nil, nil, err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	s, rep, err := store.Open(data, db.Schema, store.Options{Log: log, JournalBudget: db.JournalBudget})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	var d validate.Deployment
	s.View(func(v *store.View) error {
		c, _ := store.Get(v, db.Config, db.ConfigID)
		d = c.Deployment
		return nil
	})
	if d.ControlHost == "" {
		s.Close()
		return nil, nil, nil, nil, errors.New("store is not initialized; run master init")
	}
	authority, err := coord.LoadAuthority(s, kek)
	if err != nil {
		s.Close()
		return nil, nil, nil, nil, err
	}
	origin := "https://" + d.ControlHost
	a := auth.New(s, &webauthn.Config{RPID: d.RPID, Origin: origin, RequireUV: true}, env, origin)
	a.Log = log
	// The made-up credentials shown for unknown usernames must not change
	// when the server restarts (real ones don't): their key comes from the
	// KEK, which is the same at every start and after a restore.
	a.SetDecoyKey(kek.Derive("sign-in decoys"))
	c := coord.New(s, a, authority, kek, d, origin, log)
	c.BackupDir = filepath.Join(data, "backups")
	c.ReleaseDir = filepath.Join(data, "releases")
	return c, s, env, rep, nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	data := fs.String("data", defaultData, "store directory")
	envPath := fs.String("env", defaultEnv, "host .env file")
	listen := fs.String("listen", ":443", "HTTPS listen address")
	httpListen := fs.String("http-listen", ":80", "HTTP listen address for ACME HTTP-01 and the HTTPS redirect (empty to disable)")
	cert := fs.String("tls-cert", "", "TLS certificate (PEM) for control_host; default: obtain one with ACME")
	key := fs.String("tls-key", "", "TLS private key (PEM)")
	acmeDir := fs.String("acme-directory", letsEncrypt, "ACME directory URL")
	acmeEmail := fs.String("acme-email", "", "contact email for the ACME account (optional)")
	dev := fs.String("dev", "", "development mode: plain HTTP on this loopback address (e.g. 127.0.0.1:8080), RP ID localhost")
	meshOnly := fs.Bool("node-api-mesh-only", false, "refuse node and relay API requests that don't use the mesh TLS name (turn on once every node and relay pins the mesh root)")
	withholdOld := fs.Bool("withhold-from-old-clients", false, "tell clients older than v0.5.8 no more of the peers they may only answer than newer ones are told: keys and mesh addresses (turn on once every node runs v0.5.8 or later; an older node can be without a tunnel for minutes after it starts)")
	maxConns := fs.Int("max-conns", 1024, "connections with a node certificate served at once, per listener (anonymous connections can't take these)")
	maxConnsPerClient := fs.Int("max-conns-per-client", 64, "connections with a node certificate served at once from one client address (IPv4 address or IPv6 /64; a /56 gets twice as many, a /48 or an IPv4 /24 four times); every node behind one address needs one")
	maxAnon := fs.Int("max-anon-conns", 1024, "connections without a node certificate (browsers, enrollment) served at once, per listener; when full, the longest-idle one makes room, or with none idle one of the network holding the most. A sixteenth of it is kept for TLS handshakes from addresses nodes connect from: per owner, an address for each node, up to half of that")
	maxAnonPerClient := fs.Int("max-anon-conns-per-client", 8, "connections without a node certificate served at once from one client address (scaled for wider prefixes as -max-conns-per-client)")
	attRoots := fs.String("attestation-roots", "", "PEM file of the security key vendors' attestation root certificates: a new key whose packed attestation chains to one, of a model in -allowed-aaguids or -allowed-aaguids-file and not backup-eligible, is a hardware key, the only kind superadmins and admins use once hardware_keys is enforce (default: no key is a hardware key)")
	attModels := fs.String("allowed-aaguids", "", "with -attestation-roots: comma-separated authenticator models (AAGUIDs, as UUIDs) that count as hardware keys")
	attModelsFile := fs.String("allowed-aaguids-file", "", "with -attestation-roots: a file of authenticator models (AAGUIDs) that count as hardware keys, one per line, # starts a comment; added to -allowed-aaguids")
	fs.Parse(args)

	// Before anything is opened: the server does not start on a KEK or a
	// .env that someone else could read or change (finding #86: this was a
	// warning in the log, and .env was never looked at).
	if err := checkHostFiles(*envPath); err != nil {
		return err
	}
	c, s, env, rep, err := open(*data, *envPath)
	if err != nil {
		return err
	}
	defer s.Close()
	log := c.Log
	limitMemory(log)
	// Finding #37 is in force for every node only with this: until then a
	// pair with a client older than v0.5.8 in it is told what it was.
	c.WithholdFromOldClients = *withholdOld
	if !*withholdOld {
		log.Info("clients older than v0.5.8 are told the names and addresses of the peers they may only answer, as before; start with -withhold-from-old-clients once every node runs v0.5.8 or later")
	}
	if env.SunsetDefaulted {
		log.Warn("classical-auth sunset not set in .env; using the default", "var", hostenv.VarSunset, "sunset", env.Sunset)
	}
	for _, k := range env.Unknown {
		log.Warn("unknown variable in .env", "var", k)
	}
	log.Info("store opened", "seq", rep.Seq, "snapshot", rep.SnapshotSeq, "replayed", rep.Replayed, "migrated_to_journal", rep.Migrated)
	if rep.TornTail {
		log.Warn("discarded an incomplete final log record (a commit that never finished)", "bytes", rep.TornBytes)
	}
	// The sunset, sessions, certificates and leases are all judged by this
	// clock (spec §3b).
	synced, known := hostenv.ClockSynchronized()
	if problem := hostenv.ClockProblem(time.Now(), rep.LastTime, synced, known); problem != "" {
		log.Warn("the host clock looks wrong: sign-in cutoffs, certificate lifetimes and leases depend on it", "problem", problem)
	}
	if err := c.StoredPolicyProblem(); err != nil {
		log.Warn("the stored policy is in use, but `master policy set` would refuse it as it is", "problem", err)
	}
	hostActor := store.Actor{Host: "host:" + caller()}
	if err := c.EnsureRouteKey(hostActor); err != nil {
		return err
	}
	// Migration for stores that predate relays: relay tranche, relay
	// intermediate, ticket key (idempotent).
	if err := c.EnsureRelay(hostActor); err != nil {
		return err
	}
	if ch, err := db.RecordHostSettings(s, hostActor, env); err != nil {
		return err
	} else if ch.Changed && !ch.FirstRecord {
		log.Warn("classical-auth sunset changed since last start", "old", ch.Old, "new", ch.New, "postponed", ch.MovedLater)
	}

	if *dev != "" {
		ap, err := netip.ParseAddrPort(*dev)
		if err != nil || !ap.Addr().IsLoopback() {
			return errors.New("-dev needs a loopback address:port")
		}
		origin := fmt.Sprintf("http://localhost:%d", ap.Port())
		c.Origin = origin
		c.Auth.WA = &webauthn.Config{RPID: "localhost", Origin: origin, RequireUV: true}
		c.Auth.Origin = origin
		log.Warn("DEVELOPMENT MODE: plain HTTP, RP ID localhost; no node API (needs TLS)", "origin", origin)
	}
	if err := applyKeyPolicy(c.Auth, hostActor, log, *attRoots, *attModels, *attModelsFile); err != nil {
		return err
	}
	st := c.Auth.SunsetStatus()
	log.Info("classical-auth sunset", "last_day", st.Sunset, "cutoff", st.Cutoff, "days_left", st.DaysLeft, "users_without_pq", len(st.UsersWithoutPQ))
	if st.LockoutRisk {
		log.Error("CRITICAL: admins without a post-quantum credential will be locked out at the cutoff", "admins", st.AdminsWithoutPQ, "days_left", st.DaysLeft)
	}

	h, err := web.New(c.Auth, c.Origin, log, web.WithCoordinator(c))
	if err != nil {
		return err
	}
	ctl, err := hostctl.Serve(filepath.Join(*data, socketName), c)
	if err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	defer ctl.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go c.RunMaintenance(ctx.Done())
	go c.RunExpiries(ctx.Done())
	go c.RunReleaseDeltas(ctx.Done())
	go c.Auth.RunMaintenance(ctx.Done()) // expired sessions, spent links

	srv := publicServer(h, log)
	listen443 := *listen
	if *dev != "" {
		listen443 = *dev
	}
	lim := connLimits{nodeTotal: *maxConns, nodePerClient: *maxConnsPerClient, anonTotal: *maxAnon, anonPerClient: *maxAnonPerClient}.limits()
	lim.Node = c.ConnNode // only a node's current certificate takes a node slot
	pools, err := listenPublic(ctx, listen443, lim, log)
	if err != nil {
		return err
	}
	// The addresses nodes connected from before this start keep their
	// reserved pending slots (round-8 #209).
	addrsFile := filepath.Join(*data, nodeAddrsName)
	pools.RestoreNodeAddrs(loadNodeAddrs(addrsFile, log))
	go keepNodeAddrs(ctx, pools, addrsFile, log)
	var ln net.Listener = pools
	var plain *http.Server
	if *dev == "" {
		// The node API is served under two certificates, chosen by SNI: the
		// public one for control_host (browsers, first contact) and one from
		// the mesh root for master.<mesh_domain>, the only one enrolled
		// nodes and relays accept (core/api coordtls.go).
		if err := c.EnsureMeshTLS(); err != nil {
			return fmt.Errorf("mesh TLS certificate: %w", err)
		}
		if *meshOnly {
			srv.Handler = c.RequireMeshSNI(srv.Handler)
			log.Info("node API: mesh TLS name only", "name", c.MeshServerName())
		}
		cfg := publicTLS()
		c.TLSClientAuth(cfg)
		if *cert != "" || *key != "" {
			pair, err := tls.LoadX509KeyPair(*cert, *key)
			if err != nil {
				return err
			}
			cfg.Certificates = []tls.Certificate{pair}
			cfg.GetCertificate = c.WithMeshCertificate(nil)
		} else {
			// ACME for control_host: TLS-ALPN-01 on this listener, HTTP-01
			// on port 80 as a fallback.
			alpn, http01 := &acme.TLSALPN01Solver{}, &acme.HTTP01Solver{}
			m := &acme.Manager{DirectoryURL: *acmeDir, Names: []string{c.Deploy.ControlHost},
				Storage: acme.DirStorage(filepath.Join(*data, "acme")), TLSALPN: alpn, HTTP01: http01,
				Logf: func(f string, a ...any) { log.Info("acme: " + fmt.Sprintf(f, a...)) }}
			if *acmeEmail != "" {
				m.Contact = []string{"mailto:" + *acmeEmail}
			}
			cfg.NextProtos = append(cfg.NextProtos, acme.ALPNProto)
			cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if acme.IsALPNChallenge(hello) {
					return alpn.GetCertificate(hello)
				}
				return m.GetCertificate(hello)
			}
			cfg.GetCertificate = c.WithMeshCertificate(cfg.GetCertificate)
			go func() {
				if err := m.Run(ctx); err != nil && ctx.Err() == nil {
					log.Error("acme manager stopped", "err", err)
				}
			}()
			if *httpListen != "" {
				ln80, err := listenPublic(ctx, *httpListen, lim, log)
				if err != nil {
					return err
				}
				plain = redirectServer(plainRoutes(http01, c.Deploy.ControlHost), ln80, log)
				go func() {
					if err := plain.Serve(ln80); err != nil && !errors.Is(err, http.ErrServerClosed) {
						log.Error("http listener", "err", err)
					}
				}()
			}
		}
		srv.TLSConfig = cfg
		ln = tls.NewListener(ln, cfg)
	}
	usePools(srv, pools) // the handler as it stands: every answer is timed
	// A stop waits for the requests in progress, but not for the long polls
	// that every node, relay and gate has waiting.
	srv.RegisterOnShutdown(c.StopPolls)
	log.Info("serving", "addr", ln.Addr().String(), "origin", c.Origin, "version", core.Version)

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		log.Info("shutting down")
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if plain != nil {
			plain.Shutdown(sctx)
		}
		if err := saveNodeAddrs(addrsFile, pools.NodeAddrs()); err != nil {
			log.Warn("node addresses not saved", "file", addrsFile, "err", err)
		}
		return srv.Shutdown(sctx)
	case err := <-errc:
		return err
	}
}

// cmdHost runs a host command through the running server's control socket,
// or directly against the store when no server is running.
func cmdHost(argv []string) error {
	// Commands are one or two words ("status", "node list").
	name, rest := argv[0], argv[1:]
	if len(argv) > 1 && hostctl.Known(argv[0]+" "+argv[1]) {
		name, rest = argv[0]+" "+argv[1], argv[2:]
	}
	if !hostctl.Known(name) {
		usage()
	}
	data, envPath := defaultData, defaultEnv
	var args []string
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		switch {
		case (a == "-data" || a == "--data") && i+1 < len(rest):
			data, i = rest[i+1], i+1
		case strings.HasPrefix(a, "-data=") || strings.HasPrefix(a, "--data="):
			data = a[strings.Index(a, "=")+1:]
		case (a == "-env" || a == "--env") && i+1 < len(rest):
			envPath, i = rest[i+1], i+1
		case strings.HasPrefix(a, "-env=") || strings.HasPrefix(a, "--env="):
			envPath = a[strings.Index(a, "=")+1:]
		default:
			args = append(args, a)
		}
	}
	if name == "policy set" {
		if err := inlineFile(args); err != nil {
			return err
		}
	}
	req := hostctl.Request{Cmd: name, Args: args, Caller: caller()}
	resp, err := hostctl.Call(filepath.Join(data, socketName), req)
	if errors.Is(err, hostctl.ErrNoServer) {
		// Run by root (sudo master ...): continue as the store's owner,
		// as the server would have.
		if err := asStoreOwner(data); err != nil {
			return err
		}
		if err := checkHostFiles(envPath); err != nil {
			return err
		}
		c, s, _, _, err := open(data, envPath)
		if err != nil {
			return err
		}
		defer s.Close()
		resp = hostctl.ExecuteOffline(c, req)
	} else if err != nil {
		return err
	}
	fmt.Print(resp.Output)
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	return nil
}

// inlineFile puts the content of the file a command names in its place, the
// first argument that is no flag: the server may not read our files.
func inlineFile(args []string) error {
	for i, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		b, err := os.ReadFile(a)
		if err != nil {
			return err
		}
		args[i] = string(b)
		return nil
	}
	return nil
}

func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	data := fs.String("data", defaultData, "store directory (must be empty or absent)")
	envPath := fs.String("env", defaultEnv, "host .env file (for the KEK path)")
	newerThan := fs.String("newer-than", "", "refuse a backup older than this reference: the name of the newest backup you know of (master-<time>-seq<N>.ssbk), a time (RFC 3339 or YYYY-MM-DD), or seq:N")
	allowOlder := fs.Bool("allow-older", false, "with -newer-than: restore the backup although it is older than the reference")
	var file string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		file, args = args[0], args[1:]
	}
	fs.Parse(args)
	if file == "" && fs.NArg() > 0 {
		file = fs.Arg(0)
	}
	if file == "" {
		return errors.New("usage: master restore <backup-file> [-data DIR] [-newer-than REF [-allow-older]]")
	}
	env, err := hostenv.Load(*envPath)
	if err != nil {
		return err
	}
	kek, err := ca.LoadKEK(env.KEKFile)
	if err != nil {
		return fmt.Errorf("KEK (restore it from Secrets Manager first): %w", err)
	}
	blob, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	plain, _, err := openBackup(kek, blob, *newerThan, *allowOlder, os.Stdout)
	if err != nil {
		return err
	}
	work, err := beginRestore(*data)
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	seq, err := store.RestoreSnapshot(work, db.Schema, plain)
	if err != nil {
		return err
	}
	// Prove the keys unseal with this KEK before declaring success.
	c, s, _, _, err := open(work, *envPath)
	if err != nil {
		return fmt.Errorf("restored data does not open: %w", err)
	}
	root, _ := c.CA.Root()
	if testHookRestored != nil {
		testHookRestored()
	}
	// Nodes that renewed since the backup hold certificates this store has
	// never heard of: the stamp lets them renew with those for a week.
	asIs, err := db.MarkRestored(s, store.Actor{Host: "host:" + caller()}, seq)
	s.Close()
	if err != nil {
		return fmt.Errorf("recording the restore: %w", err)
	}
	if err := endRestore(work, *data); err != nil {
		return err
	}
	for _, e := range asIs {
		fmt.Printf("WARNING: restored as it was, but it breaks a rule that is newer than it, so it can't be changed and takes no new node: %v\n", e)
	}
	fmt.Printf("Restored %s at store seq %d. Root CA %q (unchanged), coordinator identity unchanged.\n"+
		"Nodes reconnect without re-enrolling: one that renewed its certificate since this backup renews again on first contact, for the next 7 days; "+
		"one that stays away longer must be deleted and enrolled again.\n"+
		"Every session is ended, and every registration link void: users sign in again, and one who was still to register needs a new link (master user register-link NAME).\n"+
		"What was changed after the backup is gone: redo it. That is enrollments (soon: the name of a node that is gone is free for anybody's node), "+
		"policy and routes, and also what took access away: "+
		"nodes deleted, disabled, quarantined, demoted, restricted or transferred, users suspended or taken out of a tranche, keys removed, "+
		"pinholes revoked, routes and relays disabled, a relay ticket key rotated.\n"+
		"Start the server: systemctl start master\n", *data, seq, root.Subject.CommonName)
	return nil
}
