// SPDX-License-Identifier: BSD-2-Clause

// Command subspace is the node daemon and CLI (docs/spec.md §5).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/oshook"
	"github.com/team-mirae/subspace/client/sshd"
	"github.com/team-mirae/subspace/client/state"
	"github.com/team-mirae/subspace/core"
	"github.com/team-mirae/subspace/core/validate"
)

func usage() {
	fmt.Fprint(os.Stderr, `usage: subspace <command> [flags]

  up --server URL --tranche NAME [--name NAME]   (root) enroll (first time) and bring the tunnel up
  up                                             bring an enrolled node's tunnel back up
  down                                           take the tunnel down (stay enrolled)
  status [--json]                                node, tranche, datapath, map, errors
  peers                                          peers with handshake and PQ PSK state
  logout                                         (root) leave the mesh and discard keys (the coordinator lists the node until it is deleted there)
  rename <new-name>                              (root) rename this node; it renews its certificate into the new name
  cert issue <name> [--out DIR]                  (root) service cert for <name>.<node>.<tranche>.<mesh>
  trust install|uninstall                        (root) trust the mesh root CA system-wide
  doctor                                         check the platform, datapath, DNS, firewalls, clock
  ssh [-l user] [user@]node [ssh args]          log in with a 5-minute certificate (no TOFU)
  ssh server on|off|unguarded|status             the built-in mesh sshd (on by default; changes need root)
  ssh setup-host [--mesh-only]                   (root) use the system sshd instead (edits its config)
  evict-ssh [-n]                                 (root) end every ssh session that came in over the mesh (-n: list only)
  exit [--fallback] [NODE|off]                   send internet traffic through exit node NODE (held back while NODE is unavailable;
                                                 --fallback: out directly then; off: directly); no argument: show
  ping [ping options] node                       show the path to a peer and ping its mesh address
  path [NODE]                                    the direct routes to each peer, or to NODE: which is in use, latency, last tested speed
  path test [--time 3s] NODE [ROUTE...]          measure latency and bandwidth of the routes to NODE now (loads them; both ends need this version)
  path order NODE ROUTE...|auto                  the routes to NODE to prefer, first choice first (numbers from path NODE, or addresses)
  update [--check] [--force]                     (root) install the coordinator's signed release and reconnect (ends the mesh ssh session it runs in)
  daemon                                         run the daemon in the foreground
  install / uninstall                            (root) install the system service
  version

Common flag: --socket PATH (default /var/run/subspace.sock)
`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		greet(os.Stderr, "awake")
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "version", "--version":
		greet(os.Stdout, "awake")
		fmt.Println("subspace", core.Version)
	case "daemon":
		if err := core.Undumpable(); err != nil {
			fmt.Fprintln(os.Stderr, "subspace: warning: memory stays open to same-user processes:", err)
		}
		err = cmdDaemon(args)
	case oshook.DNSWatchdogCmd:
		err = cmdDNSWatchdog(args)
	case serviceStoppedCmd:
		err = cmdServiceStopped(args)
	case "up":
		err = cmdUp(args)
	case "logout":
		err = cmdLogout(args)
	case "down":
		err = cmdSimple(cmd, args)
	case "status":
		err = cmdStatus(args, false)
	case "peers":
		err = cmdStatus(args, true)
	case "rename":
		err = cmdRename(args)
	case "cert":
		err = cmdCert(args)
	case "trust":
		err = cmdTrust(args)
	case "doctor":
		err = cmdDoctor(args)
	case "ssh":
		err = cmdSSH(args)
	case "evict-ssh":
		err = cmdEvictSSH(args)
	case "ping":
		err = cmdPing(args)
	case "exit":
		err = cmdExit(args)
	case "path":
		err = cmdPath(args)
	case "update":
		err = cmdUpdate(args)
	case "install":
		err = cmdInstall(args)
	case "uninstall":
		err = cmdUninstall(args)
	default:
		usage()
	}
	if err != nil {
		// Errors quote what servers sent: never raw onto the terminal.
		fmt.Fprintln(os.Stderr, "subspace:", clean(err.Error()))
		os.Exit(exitCode(err))
	}
}

// exitOtherDaemon is the daemon's exit status when another daemon answers
// on its socket (daemon.CheckNoOtherDaemon). The systemd unit doesn't
// restart on it (RestartPreventExitStatus): the unit is failed, with the
// reason in its log, rather than trying again every two seconds.
const exitOtherDaemon = 3

// exitCode is the process's exit status for err.
func exitCode(err error) int {
	if _, ok := errors.AsType[*daemon.OtherDaemonError](err); ok {
		return exitOtherDaemon
	}
	return 1
}

func cmdDaemon(args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ExitOnError)
	dir := fs.String("state", state.DefaultDir(), "state directory")
	socket := fs.String("socket", daemon.DefaultSocket, "CLI socket")
	port := fs.Uint("port", 0, "WireGuard UDP port (default 41820; PQ exchange on port+1)")
	userspace := fs.Bool("userspace", false, "use the userspace datapath even if kernel WireGuard is available")
	kernel := fs.Bool("kernel", false, "Linux: keep kernel WireGuard even behind NAT (no hole punching once relayed)")
	gateSocket := fs.String("gate-socket", daemon.DefaultGateSocket, "socket that answers only midway's route fetch (empty: none)")
	gateGroup := fs.String("gate-group", daemon.DefaultGateGroup, "group allowed on the gate socket (root only if it doesn't exist)")
	verbose := fs.Bool("v", false, "debug logging")
	logPath := fs.String("log", "", "log to this file instead of stderr: readable by root and the CLI's group only, rotated at 16 MiB (one old file kept)")
	allowDevUpdate := fs.Bool("allow-dev-update", false, "let subspace update replace this build with a release although its own version is not one a release can be compared with (a development build)")
	fs.Parse(args)
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	out, err := daemonLog(*logPath)
	if err != nil {
		// A daemon without its log file is better than no daemon.
		fmt.Fprintf(os.Stderr, "subspace: log file %s: %v; logging to stderr\n", *logPath, err)
		out = os.Stderr
	}
	log := slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: level}))
	if *userspace && *kernel {
		return errors.New("-userspace and -kernel exclude each other")
	}
	// Before the DNS watchdog (macOS) as well as in Run: a second daemon's
	// watchdog would put the system's DNS back under the first one when
	// the second exits.
	if err := daemon.CheckNoOtherDaemon(*socket, daemon.OtherDaemonTimeout); err != nil {
		return err
	}
	d, err := daemon.New(daemon.Config{StateDir: *dir, Socket: *socket, Port: uint16(*port), ForceUserspace: *userspace, ForceKernel: *kernel, Log: log,
		GateSocket: *gateSocket, GateGroup: *gateGroup, AllowDevUpdate: *allowDevUpdate})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("subspace daemon", "version", core.Version, "state", *dir, "socket", *socket)
	if runtime.GOOS == "darwin" {
		// Before Run puts back what an earlier process left: the watchdog
		// is ready only once an earlier one's is done (finding #64).
		if w := startDNSWatchdog(*dir, log); w != nil {
			defer w.Close()
		}
	}
	return d.Run(ctx)
}

// startDNSWatchdog starts the process that puts the system's DNS back when
// this daemon ends without doing it itself (oshook.DNSWatchdog).
func startDNSWatchdog(dir string, log *slog.Logger) *oshook.DNSWatchdog {
	exe, err := os.Executable()
	if err == nil {
		var w *oshook.DNSWatchdog
		w, err = oshook.StartDNSWatchdog(exe, dir, 10*time.Second)
		if errors.Is(err, oshook.ErrWatchdogLate) {
			log.Warn("DNS watchdog", "err", err)
			return w
		}
		if err == nil {
			return w
		}
	}
	log.Warn("no DNS watchdog: if this daemon dies, the system's DNS points at its stub until it is started again", "err", err)
	return nil
}

// cmdDNSWatchdog runs the watchdog (hidden: the daemon starts it).
func cmdDNSWatchdog(args []string) error {
	if len(args) != 1 || !filepath.IsAbs(args[0]) {
		return errors.New("usage: subspace " + oshook.DNSWatchdogCmd + " STATE_DIR (started by the daemon)")
	}
	return oshook.RunDNSWatchdog(args[0], os.Stdin, os.Stdout)
}

// call sends a command to the daemon and returns its status, with every
// string in it made safe to print (clean): names, owners, endpoints and
// error texts in it come from the coordinator, relays and peers.
func call(socket string, req daemon.Request) (daemon.Status, error) {
	st, err := callRaw(socket, req)
	cleanStrings(reflect.ValueOf(&st).Elem())
	return st, err
}

// callRaw is call with the status as the daemon sent it (for JSON output,
// which escapes on its own; jsonSafe).
func callRaw(socket string, req daemon.Request) (daemon.Status, error) {
	resp, err := daemon.Call(socket, req)
	if err != nil {
		return daemon.Status{}, err
	}
	if resp.Error != "" {
		return resp.Status, errors.New(resp.Error)
	}
	return resp.Status, nil
}

// upRequest is what `subspace up` with these arguments asks of the daemon,
// and the socket to ask on.
func upRequest(args []string) (socket string, req daemon.Request, err error) {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	fs.StringVar(&socket, "socket", daemon.DefaultSocket, "CLI socket")
	server := fs.String("server", "", "coordinator URL, e.g. https://master.example.com")
	tranche := fs.String("tranche", "", "tranche to enroll into")
	name := fs.String("name", "", "node name (default: hostname)")
	ca := fs.String("ca", "", "extra CA file for the coordinator's TLS certificate (testing)")
	fingerprint := fs.String("fingerprint", "", "enroll only with the coordinator that has this fingerprint (from the admin page, or subspace status on an enrolled node)")
	fs.Parse(args)
	if *server != "" && !strings.HasPrefix(*server, "https://") {
		*server = "https://" + *server
	}
	req = daemon.Request{Cmd: "up", Server: *server, CAFile: *ca, Tranche: *tranche, Name: *name}
	// A fingerprint that was given goes on as given, empty or not:
	// --fingerprint "$FP" with FP unset must not enroll as if no fingerprint
	// had been asked for (finding #109).
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "fingerprint" {
			req.Fingerprint = fingerprint
		}
	})
	_, err = daemon.Fingerprint(req.Fingerprint)
	return socket, req, err
}

func cmdUp(args []string) error {
	sock, req, err := upRequest(args)
	if err != nil {
		return err
	}
	st, err := call(sock, req)
	if err != nil {
		return err
	}
	if st.Enroll != nil {
		fmt.Printf("To enroll this device, open:\n\n  %s\n\nsign in with your security key, and check the code matches:\n\n  %s\n\nWaiting for approval (until %s)...\n",
			st.Enroll.VerificationURL, st.Enroll.UserCode, st.Enroll.ExpiresAt.Local().Format("15:04"))
		fmt.Printf("The approval page must show the same coordinator fingerprint:\n\n  %s\n\n", st.Enroll.Fingerprint)
		for st.Enroll != nil && !st.Enrolled {
			time.Sleep(2 * time.Second)
			if st, err = call(sock, daemon.Request{Cmd: "status"}); err != nil {
				return err
			}
		}
		if !st.Enrolled {
			return fmt.Errorf("not enrolled: %s", st.Error)
		}
		greet(os.Stdout, "awake")
		fmt.Printf("Enrolled as %s.\n", st.FQDN)
	}
	for i := 0; i < 20 && st.MeshIP == ""; i++ {
		time.Sleep(500 * time.Millisecond)
		st, _ = call(sock, daemon.Request{Cmd: "status"})
	}
	printStatus(st)
	return nil
}

// exitLine is the status line about exit nodes ("" for none to show), and
// whether it reports a problem. For a node that chose an exit it says where
// its internet traffic goes now: through the exit, nowhere (blocked until
// the exit is available, and how to end that), or out directly.
func exitLine(st daemon.Status) (string, bool) {
	var parts []string
	bad := false
	why := func() string {
		if st.ExitError == "" {
			return ""
		}
		return ": " + st.ExitError
	}
	switch {
	case st.Exit == "" && st.ExitBlocked:
		// (Turned off, and its routes could not be removed.)
		parts = append(parts, "internet traffic is BLOCKED"+why())
		bad = true
	case st.Exit == "":
	case st.ExitActive:
		parts = append(parts, "internet traffic through exit node "+st.Exit+" (IPv4; IPv6 is dropped)")
		if !st.ExitHold {
			parts = append(parts, "goes out directly whenever "+st.Exit+" is unavailable, and names are looked up as without it (subspace exit "+st.Exit+" holds both to the exit node)")
		}
	case st.ExitBlocked:
		parts = append(parts, "exit node "+st.Exit+" chosen but not available; internet traffic is BLOCKED until it is (subspace exit off sends it out directly)"+why())
		bad = true
	case !st.Running:
		parts = append(parts, "exit node "+st.Exit+" chosen; the tunnel is down, so internet traffic goes out directly (subspace up)")
		bad = true
	default:
		parts = append(parts, "exit node "+st.Exit+" chosen but NOT in use, internet traffic goes out directly"+why())
		bad = true
	}
	if st.ExitWarning != "" && (st.ExitActive || st.ExitBlocked) {
		parts = append(parts, "warning: "+st.ExitWarning)
		bad = true
	}
	if st.ExitClients > 0 {
		parts = append(parts, fmt.Sprintf("exit node for %d nodes", st.ExitClients))
	}
	if st.ExitServeError != "" {
		parts = append(parts, "exit node, but NOT forwarding for its clients: "+st.ExitServeError)
		bad = true
	}
	if st.ExitServeWarning != "" {
		parts = append(parts, "warning: "+st.ExitServeWarning)
		bad = true
	}
	return strings.Join(parts, "; "), bad
}

// cmdExit chooses the exit node (subspace exit NODE|off) or shows it.
func cmdExit(args []string) error {
	fs := flag.NewFlagSet("exit", flag.ExitOnError)
	socket := fs.String("socket", daemon.DefaultSocket, "CLI socket")
	fallback := fs.Bool("fallback", false, "while NODE is unavailable, send internet traffic out directly instead of holding it back")
	fs.Parse(args)
	name := ""
	switch fs.NArg() {
	case 0:
	case 1:
		name = fs.Arg(0)
	default:
		return errors.New("usage: subspace exit [--fallback] [NODE|off]")
	}
	if *fallback && (name == "" || name == "off") {
		return errors.New("usage: subspace exit --fallback NODE")
	}
	st, err := call(*socket, daemon.Request{Cmd: "exit", Name: name, Fallback: *fallback})
	if err != nil {
		return err
	}
	if line, _ := exitLine(st); line != "" {
		fmt.Println(clean(line))
	} else {
		fmt.Println("no exit node: internet traffic goes out directly")
	}
	return nil
}

// renameRequest is what `subspace rename` with these arguments asks of the
// daemon, and the socket to ask on.
func renameRequest(args []string) (socket string, req daemon.Request, err error) {
	fs := flag.NewFlagSet("rename", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&socket, "socket", daemon.DefaultSocket, "CLI socket")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		return "", daemon.Request{}, errors.New("usage: subspace rename [--socket PATH] <new-name>")
	}
	name := fs.Arg(0)
	if err := validate.NodeName(name); err != nil {
		return "", daemon.Request{}, err
	}
	return socket, daemon.Request{Cmd: "rename", Name: name}, nil
}

// cmdRename renames this node (on the coordinator, with its own
// certificate), and has the daemon renew its certificate into the new name.
func cmdRename(args []string) error {
	socket, req, err := renameRequest(args)
	if err != nil {
		return err
	}
	resp, err := daemon.Call(socket, req)
	if err != nil {
		return err
	}
	if resp.Error != "" {
		return errors.New(resp.Error)
	}
	if resp.OldName == resp.Name {
		fmt.Println("this node is already named", clean(resp.Name))
		return nil
	}
	fmt.Printf("%s is now %s\n", clean(resp.OldName), clean(resp.Name))
	if !resp.Renewed {
		fmt.Println("its certificate is renewed automatically on the next call to the coordinator")
	}
	return nil
}

func cmdSimple(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	socket := fs.String("socket", daemon.DefaultSocket, "CLI socket")
	fs.Parse(args)
	st, err := call(*socket, daemon.Request{Cmd: cmd})
	if err != nil && st.Version == "" {
		return err // refused, or no daemon: nothing has changed
	}
	if cmd == "down" && st.Enrolled && !st.Running {
		greet(os.Stdout, "asleep")
	}
	printStatus(st)
	return err // done, and not saved
}

func cmdStatus(args []string, peers bool) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	socket := fs.String("socket", daemon.DefaultSocket, "CLI socket")
	asJSON := fs.Bool("json", false, "JSON output")
	fs.Parse(args)
	if *asJSON {
		// The values as they are, for whoever parses this; characters that
		// act on a terminal as JSON escapes.
		st, err := callRaw(*socket, daemon.Request{Cmd: "status"})
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(st, "", "  ")
		os.Stdout.Write(append(jsonSafe(b), '\n'))
		return nil
	}
	st, err := call(*socket, daemon.Request{Cmd: "status"})
	if err != nil {
		return err
	}
	if peers {
		printPeers(st)
	} else {
		printStatus(st)
	}
	return nil
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return time.Since(t).Round(time.Second).String() + " ago"
}

// printStatus prints the status: styled on a terminal (pretty.go), plain when
// piped, where scripts may be parsing it.
func printStatus(st daemon.Status) {
	if l, ok := terminalLook(os.Stdout, os.Getenv); ok {
		writeStatus(os.Stdout, st, l, time.Now())
		return
	}
	switch {
	case !st.Enrolled:
		fmt.Println("not enrolled (subspace up --server URL --tranche NAME)")
	case !st.Running:
		fmt.Printf("enrolled as %s, tunnel down (subspace up)\n", st.FQDN)
	default:
		fmt.Printf("%s  %s  (tranche %s, owner %s)\n", st.FQDN, st.MeshIP, st.Tranche, st.Owner)
		fmt.Printf("datapath %s on %s, port %d; map v%d, lease until %s\n", st.Datapath, st.Interface, st.Port, st.MapVersion, st.MapLease.Local().Format(time.DateTime))
		fmt.Printf("certificate until %s; node keys until %s\n", st.CertExpires.Local().Format(time.DateOnly), st.KeyExpires.Local().Format(time.DateOnly))
		fmt.Printf("coordinator %s, fingerprint %s\n", st.Server, st.Fingerprint)
		fmt.Println(publicLine(st))
		up := 0
		for _, p := range st.Peers {
			if !p.LastHandshake.IsZero() && time.Since(p.LastHandshake) < 3*time.Minute {
				up++
			}
		}
		fmt.Printf("%d peers, %d with a live session\n", len(st.Peers), up)
		fmt.Println(sshServerLine(st.SSHServer))
		if st.DNSAll {
			own := "none found"
			if len(st.DNSOwn) > 0 {
				own = strings.Join(st.DNSOwn, ", ")
			}
			fmt.Printf("dns: all queries via the mesh stub; other names to %s, then this system's own (%s)\n", strings.Join(st.DNSFallback, ", "), own)
		}
		if st.Quarantined {
			fmt.Println("QUARANTINED: only the coordinator is reachable")
		}
		for _, e := range st.RouteErrors {
			fmt.Println("route error:", e)
		}
		if st.GuardError != "" {
			fmt.Println("warning:", st.GuardError)
		}
		if len(st.KeyChanges) > 0 {
			fmt.Printf("LEFT OUT (keys changed): %s. The coordinator never changes a node's keys, so these peers are not configured; if nobody re-enrolled them under a new name, the coordinator may be compromised.\n", strings.Join(st.KeyChanges, ", "))
		}
		if line, _ := exitLine(st); line != "" {
			fmt.Println(line)
		}
		if st.KeyWarning != "" {
			fmt.Println("warning:", st.KeyWarning)
		}
	}
	if st.Error != "" {
		fmt.Println("error:", st.Error)
	}
}

// printPeers prints the peer table, styled or plain as printStatus does.
func printPeers(st daemon.Status) {
	if l, ok := terminalLook(os.Stdout, os.Getenv); ok {
		writePeers(os.Stdout, st, l, time.Now())
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PEER\tTRANCHE\tADDRESS\tYOU MAY OPEN\tPATH\tENDPOINT\tHANDSHAKE\tPQ PSK\tRX/TX")
	for _, p := range st.Peers {
		mayOpen := "replies only"
		if p.MayOpen {
			mayOpen = p.Ports
		}
		path := p.Path
		if p.Relay != "" && p.Path == "relay" {
			path = "relay:" + p.Relay
		}
		pq := ago(p.PQEstablished)
		if p.PQFailed {
			pq = "failed closed"
		}
		// A column is never empty: whoever splits this on spaces would
		// take the next one for it. (A peer this node may not open
		// connections to has no tranche in the map, and no endpoint until
		// its handshake.)
		tranche, endpoint := p.Tranche, p.Endpoint
		if tranche == "" {
			tranche = "-"
		}
		if endpoint == "" {
			endpoint = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d/%d\n", p.Name, tranche, p.MeshIP, mayOpen, path, endpoint,
			ago(p.LastHandshake), pq, p.RxBytes, p.TxBytes)
	}
	tw.Flush()
	if st.Running {
		fmt.Println(publicLine(st))
	}
	for _, r := range st.Relays {
		state := "registered"
		switch {
		case !r.Registered:
			state = "not registered"
		case !r.ExhaustedUntil.IsZero():
			state = "daily cap reached, resumes " + r.ExhaustedUntil.Local().Format(time.DateTime)
		case !r.UDP:
			state += " (TLS only)"
		}
		line := fmt.Sprintf("relay %s (priority %d): %s", r.Name, r.Priority, state)
		if r.RTT > 0 {
			line += fmt.Sprintf(", rtt %v", r.RTT.Round(time.Millisecond))
		}
		if r.Error != "" && !r.Registered {
			line += ": " + r.Error
		}
		fmt.Println(line)
	}
	if st.NAT != "" {
		fmt.Printf("NAT: %s %v\n", st.NAT, st.Mapped)
	}
}

func sshServerLine(in sshd.Info) string {
	switch in.State {
	case "running":
		return fmt.Sprintf("ssh server on %s port %d (host certificate until %s)", in.Binary, in.Port, in.CertUntil.Local().Format(time.DateOnly))
	case "off":
		return "ssh server off (subspace ssh server on)"
	}
	if in.Error != "" {
		return fmt.Sprintf("ssh server %s: %s", in.State, in.Error)
	}
	return "ssh server " + in.State
}
