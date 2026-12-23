// SPDX-License-Identifier: BSD-2-Clause

// Command relay is a subspace relay (docs/relay.md): it forwards WireGuard
// ciphertext and PQ exchange messages between nodes that can't reach each
// other directly, under coordinator-signed tickets and a daily egress cap,
// and answers endpoint-discovery echoes. It holds no key that decrypts
// traffic.
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"

	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/team-mirae/subspace/core"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/relay/coordclient"
	"github.com/team-mirae/subspace/relay/engine"
	"github.com/team-mirae/subspace/relay/state"
)

func usage() {
	fmt.Fprint(os.Stderr, `usage: relay <command> [flags]

  enroll   --server URL --name NAME [--state DIR] [--ca FILE]
           enroll this relay into the mesh's relay tranche (device code)
  serve    [--state DIR] [--udp :41900] [--tls :443]
           run the relay (env RELAY_DAILY_CAP, RELAY_NODE_SHARE,
           RELAY_DAY_UTC_OFFSET, RELAY_UDP, RELAY_TLS, RELAY_STATE,
           RELAY_REQUIRE_BIND_CHECK, RELAY_REFUSE_ANY_RELAY_TICKETS)
  status   [--state DIR] [--json]
           cap usage, registrations, ticket key, last coordinator sync
  install  [--bin /usr/local/bin/relay] (Linux, root)
           install the systemd unit running "relay serve" as user relay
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
		fmt.Println("relay", core.Version)
	case "enroll":
		err = enroll(os.Args[2:])
	case "serve":
		if err := core.Undumpable(); err != nil {
			fmt.Fprintln(os.Stderr, "relay: warning: memory stays open to same-user processes:", err)
		}
		err = serve(os.Args[2:])
	case "status":
		err = status(os.Args[2:])
	case "install":
		err = install(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "relay:", err)
		os.Exit(1)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// ---- enroll ----

func enroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	server := fs.String("server", "", "coordinator URL (https://control_host)")
	name := fs.String("name", "", "relay name (e.g. aws)")
	dir := fs.String("state", envOr("RELAY_STATE", state.DefaultDir), "state directory")
	ca := fs.String("ca", "", "extra CA file (PEM) for the control host's TLS certificate")
	fingerprint := fs.String("fingerprint", "", "enroll only with the coordinator that has this fingerprint")
	fs.Parse(args)
	if *server == "" || *name == "" {
		return errors.New("enroll needs --server and --name")
	}
	if err := validate.Label(*name); err != nil {
		return err
	}
	if err := state.EnsureDir(*dir); err != nil {
		return err
	}
	var existing state.Identity
	if err := state.Load(*dir, state.IdentityFile, &existing); err == nil {
		return fmt.Errorf("already enrolled as %s (remove %s/%s to enroll again)", existing.FQDN, *dir, state.IdentityFile)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	c, err := coordclient.New(*server, *ca, nil)
	if err != nil {
		return err
	}
	idKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	// EnrollStart requires a WireGuard and an ML-KEM-768 public key for
	// every node. A relay is not a mesh peer and never uses them, so it
	// sends valid throwaway keys and keeps no private halves.
	wg, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	kem, err := keyx.GenerateStatic([32]byte{})
	if err != nil {
		return err
	}
	req := api.EnrollStart{Name: *name, Tranche: state.Tranche, OS: runtime.GOOS, Arch: runtime.GOARCH,
		ClientVersion: core.Version, Datapath: "relay", WGPublicKey: wg.PublicKey().Bytes(),
		MLKEMStatic: kem.Public()}
	if err := coordclient.SignEnroll(&req, idKey); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	resp, err := c.StartEnroll(sctx, req)
	cancel()
	if err != nil {
		return err
	}
	if err := api.CheckShownFingerprint(resp.Fingerprint, *fingerprint); err != nil {
		return err
	}
	fmt.Printf("To approve relay %q, open\n\n    %s\n\nand enter the code  %s  (expires %s).\nWaiting for approval...\n",
		*name, resp.VerificationURL, resp.UserCode, resp.ExpiresAt.Local().Format(time.Kitchen))
	fmt.Printf("The approval page must show the same coordinator fingerprint:  %s\n", resp.Fingerprint)
	pctx, cancel := context.WithDeadline(ctx, resp.ExpiresAt)
	defer cancel()
	res, err := c.PollEnroll(pctx, resp.DeviceCode, time.Duration(max(resp.Interval, 1))*time.Second)
	if err != nil {
		return fmt.Errorf("enrollment: %w", err)
	}
	if err := api.CheckEnrollFingerprint(resp.Fingerprint, res); err != nil {
		return fmt.Errorf("enrollment: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(idKey)
	if err != nil {
		return err
	}
	id := state.Identity{Server: *server, CAFile: *ca, Name: *name, NodeID: res.NodeID, FQDN: res.FQDN,
		IdentityKey: pkcs8, CertChain: res.CertChain, RootCA: res.RootCA, CoordinatorKey: res.CoordinatorKey,
		EnrolledAt: time.Now().UTC()}
	if _, err := id.Certificate(); err != nil {
		return fmt.Errorf("coordinator returned an unusable certificate: %w", err)
	}
	if _, err := id.Roots(); err != nil {
		return err
	}
	if err := state.Save(*dir, state.IdentityFile, id); err != nil {
		return err
	}
	fmt.Printf("Enrolled as %s (node %s). State in %s.\n", res.FQDN, res.NodeID, *dir)
	fmt.Println("Next: give it endpoints and a priority on the coordinator (master relay set), then run relay serve.")
	return nil
}

// ---- serve ----

func serve(args []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runServe(ctx, args)
}

// compatSettings reads the two settings that decide whether the relay
// still serves clients the way it did before v0.5.8. Both are on unless
// the environment says false, so a relay started with no settings serves
// only on the current terms:
//
//   - RELAY_REQUIRE_BIND_CHECK: deliver over UDP only to an address the
//     node has confirmed it receives at. A node that doesn't offer to
//     confirm (one before v0.5.8) is still served, on its TLS stream.
//   - RELAY_REFUSE_ANY_RELAY_TICKETS: refuse a registration whose ticket
//     bundle names no relay (docs/relay.md, "Ticket bundles"). Clients
//     since v0.5.8 register with the bundle made for this relay.
//
// Setting one to false is for a network that still has clients from
// before v0.5.8, and brings back what that version closed.
func compatSettings() (requireBind, refuseAny bool, err error) {
	if requireBind, err = strconv.ParseBool(envOr("RELAY_REQUIRE_BIND_CHECK", "true")); err != nil {
		return false, false, fmt.Errorf("RELAY_REQUIRE_BIND_CHECK: want true or false: %w", err)
	}
	if refuseAny, err = strconv.ParseBool(envOr("RELAY_REFUSE_ANY_RELAY_TICKETS", "true")); err != nil {
		return false, false, fmt.Errorf("RELAY_REFUSE_ANY_RELAY_TICKETS: want true or false: %w", err)
	}
	return requireBind, refuseAny, nil
}

// runServe runs the relay until ctx ends (or a listener fails).
func runServe(parent context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dir := fs.String("state", envOr("RELAY_STATE", state.DefaultDir), "state directory")
	udpAddr := fs.String("udp", envOr("RELAY_UDP", ":41900"), "UDP listen address")
	tlsAddr := fs.String("tls", envOr("RELAY_TLS", ":443"), "TLS listen address")
	fs.Parse(args)
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	capBytes, err := engine.ParseCap(envOr("RELAY_DAILY_CAP", "1GB"))
	if err != nil {
		return fmt.Errorf("RELAY_DAILY_CAP: %w", err)
	}
	share, err := parseShare(envOr("RELAY_NODE_SHARE", "25%"))
	if err != nil {
		return fmt.Errorf("RELAY_NODE_SHARE: %w", err)
	}
	offStr := envOr("RELAY_DAY_UTC_OFFSET", "+09:00")
	offset, err := engine.ParseOffset(offStr)
	if err != nil {
		return fmt.Errorf("RELAY_DAY_UTC_OFFSET: %w", err)
	}
	requireBind, refuseAny, err := compatSettings()
	if err != nil {
		return err
	}
	var id state.Identity
	if err := state.Load(*dir, state.IdentityFile, &id); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("not enrolled: run relay enroll --state %s first", *dir)
		}
		return err
	}
	cert, err := id.Certificate()
	if err != nil {
		return err
	}
	roots, err := id.Roots()
	if err != nil {
		return err
	}
	var usage state.Usage
	if err := state.Load(*dir, state.UsageFile, &usage); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var cfg state.Config
	if err := state.Load(*dir, state.ConfigFile, &cfg); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var current atomic.Pointer[tls.Certificate]
	current.Store(cert)
	r := engine.New(engine.Options{Cert: cert, Roots: roots, Cap: capBytes, NodeShare: share, DayOffset: offset, Usage: usage, Config: cfg,
		RequireBindCheck: requireBind, RefuseAnyRelayTickets: refuseAny,
		SaveUsage: func(u state.Usage) error { return state.Save(*dir, state.UsageFile, u) }, Log: log})
	// Enrolled: the coordinator is authenticated by the pinned mesh root
	// only (finding #11); id.CAFile was for first contact.
	client, err := coordclient.NewPinned(id.Server, id.RootCA, current.Load)
	if err != nil {
		return err
	}

	ua, err := net.ResolveUDPAddr("udp", *udpAddr)
	if err != nil {
		return err
	}
	uc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	tl, err := net.Listen("tcp", *tlsAddr)
	if err != nil {
		uc.Close()
		return err
	}
	log.Info("relay serving", "relay", id.FQDN, "version", core.Version, "udp", uc.LocalAddr().String(),
		"tls", tl.Addr().String(), "cap_bytes", capBytes, "day_offset", offStr,
		"ticket_key_cached", len(cfg.TicketKey) > 0, "enabled", cfg.Enabled, "require_bind_check", requireBind,
		"refuse_any_relay_tickets", refuseAny)
	if !requireBind || !refuseAny {
		log.Warn("serving clients from before v0.5.8 on their terms (RELAY_REQUIRE_BIND_CHECK or RELAY_REFUSE_ANY_RELAY_TICKETS is false); unset them once no such client is left")
	}

	ctx, stop := context.WithCancel(parent)
	defer stop()
	var wg sync.WaitGroup
	go func() {
		if err := r.ServeUDP(uc); err != nil && ctx.Err() == nil {
			log.Error("udp listener", "err", err)
			stop()
		}
	}()
	go func() {
		if err := r.ServeTLS(tl); err != nil && ctx.Err() == nil {
			log.Error("tls listener", "err", err)
			stop()
		}
	}()
	wg.Add(1)
	go func() { defer wg.Done(); r.Maintain(ctx) }()

	var smu sync.Mutex
	st := state.Status{Version: core.Version, Name: id.Name, FQDN: id.FQDN, UDP: uc.LocalAddr().String(), TLS: tl.Addr().String()}
	renew := func(ctx context.Context) error {
		cr, err := client.Renew(ctx)
		if err != nil {
			return err
		}
		nid, c, err := id.Renewed(cr.CertChain)
		if err != nil {
			return err
		}
		if err := state.Save(*dir, state.IdentityFile, nid); err != nil {
			return err
		}
		id = nid
		current.Store(c)
		r.SetCertificate(c)
		// The coordinator now accepts only the new certificate: leave the
		// connection opened with the old one.
		client.Reconnect()
		log.Info("relay certificate renewed", "not_after", c.Leaf.NotAfter)
		return nil
	}
	var renewMu sync.Mutex
	doRenew := func(ctx context.Context) error {
		renewMu.Lock()
		defer renewMu.Unlock()
		return renew(ctx)
	}
	fetch := func(ctx context.Context, req api.RelaySyncRequest) (*api.RelaySyncResponse, error) {
		smu.Lock()
		st.LastSyncAttempt = time.Now()
		smu.Unlock()
		resp, err := client.RelaySync(ctx, req)
		var he *coordclient.HTTPError
		if errors.As(err, &he) && he.Status == 409 { // identity changed: renew into it
			if rerr := doRenew(ctx); rerr != nil {
				return nil, fmt.Errorf("%v; renewal: %v", err, rerr)
			}
			resp, err = client.RelaySync(ctx, req)
		}
		if errors.As(err, &he) && he.Status == 401 {
			// Refused: the connection may have been opened with a
			// certificate since replaced (a renewal by an earlier process,
			// or one whose answer was lost). Once more on a new one.
			client.Reconnect()
			resp, err = client.RelaySync(ctx, req)
		}
		if errors.Is(err, coordclient.ErrUnchanged) {
			return nil, engine.ErrUnchanged
		}
		return resp, err
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		failed := syncFailures{log: log}
		r.RunSync(ctx, core.Version, fetch, func(c *state.Config, err error) {
			smu.Lock()
			defer smu.Unlock()
			if err != nil {
				failed.note(st.LastSyncError == "", err, time.Now())
				st.LastSyncError = err.Error()
				return
			}
			if c == nil { // long-poll ended unchanged: still in contact
				st.LastSyncOK, st.LastSyncError = time.Now(), ""
				return
			}
			if st.LastSyncError != "" || st.LastSyncOK.IsZero() {
				log.Info("coordinator sync ok", "enabled", c.Enabled, "denylisted", len(c.Denylist))
			}
			st.LastSyncOK, st.LastSyncError = time.Now(), ""
			if err := state.Save(*dir, state.ConfigFile, c); err != nil {
				log.Error("saving configuration cache", "err", err)
			}
		})
	}()
	// Certificate renewal: node certificates live a week; renew with three
	// days left, like the node daemon.
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			if c := current.Load(); time.Until(c.Leaf.NotAfter) < 3*24*time.Hour {
				if err := doRenew(ctx); err != nil && ctx.Err() == nil {
					log.Error("certificate renewal failed", "not_after", c.Leaf.NotAfter, "err", err)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	writeStatus := func() {
		smu.Lock()
		s := st
		smu.Unlock()
		r.Snapshot(&s)
		s.Written = time.Now()
		s.CertNotAfter = current.Load().Leaf.NotAfter
		if err := state.Save(*dir, state.StatusFile, s); err != nil {
			log.Error("writing status file", "err", err)
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			writeStatus()
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()

	<-ctx.Done()
	log.Info("shutting down")
	uc.Close()
	tl.Close()
	wg.Wait()
	writeStatus()
	return nil
}

// syncFailures logs syncs that failed.
type syncFailures struct {
	log       *slog.Logger
	saidLarge time.Time // when it last said that the configuration is too large
}

// note logs a failed sync: the first one after a sync that worked, and one
// that failed because the configuration is larger than the relay reads
// whenever an hour has passed since the log last said so. That doesn't pass
// by itself as a coordinator out of reach does, and meanwhile the relay hears
// of no revoked certificate, no denylisted key and no new ticket key.
func (f *syncFailures) note(first bool, err error, now time.Time) {
	if errors.Is(err, coordclient.ErrTooLarge) {
		if f.saidLarge.IsZero() || now.Sub(f.saidLarge) >= time.Hour {
			f.saidLarge = now
			f.log.Error("the relay configuration is larger than this relay reads; serving on the one it has: revoked certificates, denylist and ticket keys stay as they are until the coordinator sends a smaller one", "err", err)
		}
		return
	}
	if first {
		f.log.Warn("coordinator sync failed; serving on cached configuration", "err", err)
	}
}

// ---- status ----

func status(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dir := fs.String("state", envOr("RELAY_STATE", state.DefaultDir), "state directory")
	asJSON := fs.Bool("json", false, "print the raw status")
	fs.Parse(args)
	var s state.Status
	if err := state.Load(*dir, state.StatusFile, &s); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no status in %s (relay serve has not run)", *dir)
		}
		return err
	}
	if *asJSON {
		b, _ := json.MarshalIndent(s, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	now := time.Now()
	ago := func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return now.Sub(t).Round(time.Second).String() + " ago"
	}
	fmt.Printf("relay %s (%s), version %s\n", s.Name, s.FQDN, s.Version)
	run := "running"
	if now.Sub(s.Written) > 30*time.Second {
		run = "NOT RUNNING? status is stale"
	}
	fmt.Printf("status:        written %s (%s)\n", ago(s.Written), run)
	fmt.Printf("listening:     udp %s, tls %s\n", s.UDP, s.TLS)
	pct := 0.0
	if s.CapBytes > 0 {
		pct = 100 * float64(s.EgressBytes) / float64(s.CapBytes)
	}
	fmt.Printf("egress today:  %s of %s (%.1f%%), day %s; cap reached %d times in total\n",
		human(s.EgressBytes), human(s.CapBytes), pct, s.Day, s.CapReachedTotal)
	en := "enabled"
	if !s.Enabled {
		en = "DISABLED (data refused, echo still answered)"
	}
	fmt.Printf("relaying:      %s; %d denylisted keys\n", en, s.Denylisted)
	if len(s.Serves) > 0 {
		fmt.Printf("serves:        nodes of %d tranches only (%s)\n", len(s.Serves), strings.Join(s.Serves, ", "))
	}
	if s.TicketKeyKnown {
		fmt.Printf("ticket key:    known, since %s (%s)\n", s.TicketKeySince.Local().Format(time.DateTime), ago(s.TicketKeySince))
	} else {
		fmt.Printf("ticket key:    unknown (no successful coordinator sync yet): registrations refused\n")
	}
	sync := "ok " + ago(s.LastSyncOK)
	if s.LastSyncError != "" {
		sync = fmt.Sprintf("FAILING (last ok %s): %s", ago(s.LastSyncOK), s.LastSyncError)
	}
	fmt.Printf("coordinator:   %s\n", sync)
	fmt.Printf("certificate:   valid until %s\n", s.CertNotAfter.Local().Format(time.DateTime))
	fmt.Printf("registrations: %d\n", len(s.Registrations))
	for _, g := range s.Registrations {
		udp := "tls only"
		if g.UDP != "" {
			udp = "udp " + g.UDP + ", seen " + ago(g.LastSeen)
		}
		fmt.Printf("  %-28s %s  %s, expires %s\n", g.NodeID, g.Key[:8], udp, g.Expires.Local().Format(time.DateTime))
	}
	fmt.Println()
	fmt.Printf("relay_egress_bytes_today %d\nrelay_egress_cap_bytes %d\nrelay_cap_reached_total %d\nrelay_registrations %d\n",
		s.EgressBytes, s.CapBytes, s.CapReachedTotal, len(s.Registrations))
	return nil
}

func human(b uint64) string {
	switch {
	case b >= 1e9:
		return fmt.Sprintf("%.2f GB", float64(b)/1e9)
	case b >= 1e6:
		return fmt.Sprintf("%.2f MB", float64(b)/1e6)
	case b >= 1e3:
		return fmt.Sprintf("%.1f kB", float64(b)/1e3)
	}
	return fmt.Sprintf("%d B", b)
}

// parseShare parses RELAY_NODE_SHARE, the part of the daily cap the nodes
// of one owner may use together: a percentage ("25%", "100%") or a
// fraction ("0.25"). (Written so that NaN, which "NaN" parses to and which
// compares false with everything, is refused too.)
func parseShare(s string) (float64, error) {
	s = strings.TrimSpace(s)
	pct := strings.HasSuffix(s, "%")
	f, err := strconv.ParseFloat(strings.TrimSuffix(s, "%"), 64)
	if pct {
		f /= 100
	}
	if err != nil || !(f > 0 && f <= 1) {
		return 0, fmt.Errorf("bad share %q (want e.g. 25%% or 0.25)", s)
	}
	return f, nil
}
