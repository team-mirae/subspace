// SPDX-License-Identifier: BSD-2-Clause

// Package sshd runs the daemon's own OpenSSH sshd on the mesh address (spec
// §7), so `subspace ssh` works on any enrolled node without setup. It is a
// separate sshd instance with its own config, host key, certificate and
// port; the system sshd and its configuration are never touched. Logins are
// certificate-only: the tranche's SSH user CA, and the only principal
// accepted for a login is login@<this node's FQDN> (sshcert.TargetPrincipal),
// so a certificate issued for another node is refused.
package sshd

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/team-mirae/subspace/client/oshook"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/sshcert"
)

// DefaultPort is the first port tried on the mesh address. Port 22 is
// usually held by the system sshd on the wildcard address.
const DefaultPort = 41822

// portTries is how many ports from DefaultPort are tried.
const portTries = 16

// renewBefore is how early the host certificate is renewed.
const renewBefore = 7 * 24 * time.Hour

// Candidate sshd binaries, in order. The daemon runs what it finds as
// root, so only directories where root alone installs programs are
// looked in: not a package manager's prefix that a user account owns.
var binaries = []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd"}

// Find returns the sshd binary to run.
func Find() (string, error) {
	for _, b := range binaries {
		if fi, err := os.Stat(b); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return b, nil
		}
	}
	return "", errors.New("OpenSSH sshd not found (install openssh-server)")
}

// HostCertFunc fetches a host certificate for the given public key line.
type HostCertFunc func(ctx context.Context, pubLine string) (*api.SSHHostResponse, error)

// Want is the desired state, recomputed by the daemon from its settings and
// the current network map.
type Want struct {
	On      bool       // the node setting, and the map allows it (not quarantined, lease valid)
	Addr    netip.Addr // mesh address to bind
	Tranche string     // a change means a different user CA: fetch a new cert
	FQDN    string     // this node's name; a change means a new cert and principal binding
}

// Info describes the managed sshd for status and doctor.
type Info struct {
	State     string    `json:"state"` // off | running | starting | unavailable | error
	Port      uint16    `json:"port,omitempty"`
	Binary    string    `json:"binary,omitempty"`
	CertUntil time.Time `json:"cert_until,omitzero"`
	Error     string    `json:"error,omitempty"`
}

// Manager supervises one sshd process.
type Manager struct {
	Dir      string
	Log      *slog.Logger
	HostCert HostCertFunc
	// Enrollment names the enrollment this manager serves: any string that
	// differs between two enrollments of the node. The host certificate
	// and user CA kept in Dir are whatever a coordinator once sent, and
	// are good only for the enrollment they were sent under, so they are
	// recorded with this name and reused (after a daemon restart, while
	// the coordinator can't be reached) only under the same one. A cache
	// under another name, or under none (written by a version that kept
	// none), is removed and sshd waits for the coordinator's answer.
	// Empty: nothing in Dir is reused.
	Enrollment string
	// Systemd runs sshd as its own transient unit (systemd-run) instead of
	// as a child. Set when the daemon itself is a systemd service: the
	// service's sandbox (capability bounding set, ProtectHome,
	// ProtectSystem) would otherwise also confine sshd and every login.
	Systemd bool

	mu        sync.Mutex
	wanted    bool // the last Reconcile wanted sshd running
	started   bool // we started sshd and haven't stopped it
	proc      *os.Process
	exited    chan struct{}
	stopping  atomic.Bool // read by the exit watcher without mu (stopLocked holds mu while waiting)
	addr      netip.Addr
	port      uint16
	tranche   string
	certFQDN  string // Want.FQDN when the current cert was fetched
	bindFQDN  string // principals are bound to this name ("": plain login, older coordinator)
	certUntil time.Time
	bin       string
	state     string
	lastErr   string
	failures  int
	nextTry   time.Time

	// The transient unit's state as systemctl last gave it, and when: it is
	// asked at most every unitPoll (unitActiveLocked). leftover: a unit an
	// earlier daemon process may have left has been looked for.
	unitUp   bool
	unitAt   time.Time
	leftover bool

	exitOnce sync.Once
	exitCh   chan struct{} // Exited
}

// unitPoll is how often systemd is asked whether the transient unit still
// runs. Every Port, Info and Reconcile used to ask (systemctl is-active),
// four processes a minute for a daemon with nothing to do.
const unitPoll = 45 * time.Second

// Port returns the port sshd is listening on, or 0 if it isn't running.
func (m *Manager) Port() uint16 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.runningLocked() {
		return m.port
	}
	return 0
}

// Exited delivers a value when sshd has exited on its own (not when the
// manager stopped it): the moment to call Reconcile, which restarts it
// after a backoff. Together with Next the daemon needs no ticker to keep
// sshd running. As a systemd unit sshd's exit isn't reported; Next then
// names the time of the next look at the unit instead.
func (m *Manager) Exited() <-chan struct{} { return m.exitChan() }

func (m *Manager) exitChan() chan struct{} {
	m.exitOnce.Do(func() { m.exitCh = make(chan struct{}, 1) })
	return m.exitCh
}

// Next returns when Reconcile should be called again if nothing changes
// before (the node setting, the map, an exit): the retry after a failure,
// the renewal of the host certificate, the next look at the systemd unit,
// or another look for an sshd binary. The zero time: not until something
// changes. It is never more than a little in the past, and a caller that
// sleeps until then and reconciles does what the minute ticker did.
func (m *Manager) Next() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.wanted {
		return time.Time{}
	}
	now := time.Now()
	switch {
	case m.nextTry.After(now):
		return m.nextTry // Reconcile does nothing before the backoff is over
	case m.state == "unavailable":
		return now.Add(5 * time.Minute)
	case !m.started:
		return now.Add(time.Minute) // wanted, not running, no retry set: soon
	}
	// Running: the certificate's renewal, but not sooner than a minute from
	// now, so that one which is always due (a coordinator issuing short
	// ones) can't make the caller spin.
	next := m.certUntil.Add(-renewBefore)
	if soon := now.Add(time.Minute); next.Before(soon) {
		next = soon
	}
	if look := m.unitAt.Add(unitPoll); m.Systemd && look.Before(next) {
		next = look
	}
	return next
}

// Info returns the current state.
func (m *Manager) Info() Info {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.state
	if st == "" {
		st = "off"
	}
	in := Info{State: st, Binary: m.bin, Error: m.lastErr, CertUntil: m.certUntil}
	switch {
	case m.runningLocked():
		in.State, in.Port = "running", m.port
	case st == "running": // it exited; the next reconcile restarts it after a backoff
		in.State = "restarting"
		if in.Error == "" {
			in.Error = "sshd exited; restarting"
		}
	}
	return in
}

func (m *Manager) runningLocked() bool {
	if !m.started {
		return false
	}
	if m.Systemd {
		return m.unitActiveLocked()
	}
	if m.proc == nil {
		return false
	}
	select {
	case <-m.exited:
		return false
	default:
		return true
	}
}

// Reconcile moves the process toward w: starts, restarts (new address,
// tranche, or a certificate due for renewal) or stops sshd.
func (m *Manager) Reconcile(ctx context.Context, w Want) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	m.wanted = w.On && w.Addr.IsValid()
	if !m.wanted {
		m.stopLocked()
		m.state, m.lastErr, m.failures = "off", "", 0
		return
	}
	bin, err := Find()
	if err != nil {
		m.stopLocked()
		m.state, m.lastErr = "unavailable", err.Error()
		return
	}
	m.bin = bin
	running := m.runningLocked()
	if running && m.addr == w.Addr && m.tranche == w.Tranche && m.certFQDN == w.FQDN && time.Until(m.certUntil) > renewBefore {
		return
	}
	if !running && m.started {
		// It exited by itself: count it as a failure for the backoff.
		m.started, m.proc = false, nil
		m.failures++
		m.nextTry = time.Now().Add(backoff(m.failures))
	}
	// A backoff holds back restarts, never a look at an sshd whose user CA
	// and principal binding are for another tranche or name: startLocked
	// gives it the new ones or stops it.
	if time.Now().Before(m.nextTry) && !(running && (m.tranche != w.Tranche || m.certFQDN != w.FQDN)) {
		return
	}
	if err := m.startLocked(ctx, w); err != nil {
		m.failures++
		m.nextTry = time.Now().Add(backoff(m.failures))
		m.state, m.lastErr = "error", err.Error()
		m.Log.Warn("managed sshd", "err", err)
		return
	}
	m.state, m.lastErr = "running", ""
}

func backoff(n int) time.Duration {
	return min(time.Duration(1<<min(n, 6))*5*time.Second, 5*time.Minute)
}

// Stop stops sshd. Established SSH sessions are separate processes and
// survive; only new connections stop.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
	m.state = "off"
}

func (m *Manager) stopLocked() {
	if m.Systemd {
		// Also a unit left running by a previous daemon process, which is
		// looked for once: nobody else starts this unit.
		if m.started || !m.leftover && unitActive() {
			exec.Command(tool("systemctl"), "stop", Unit).Run()
		}
		m.started, m.leftover = false, true
		m.unitUp, m.unitAt = false, time.Now()
		return
	}
	m.started = false
	if m.proc == nil {
		return
	}
	m.stopping.Store(true)
	m.proc.Signal(syscall.SIGTERM)
	select {
	case <-m.exited:
	case <-time.After(5 * time.Second):
		m.proc.Kill()
		<-m.exited
	}
	m.proc = nil
	m.stopping.Store(false)
}

// Paths of the managed files inside Dir.
func (m *Manager) path(name string) string { return filepath.Join(m.Dir, name) }

func (m *Manager) startLocked(ctx context.Context, w Want) error {
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return err
	}
	os.Chmod(m.Dir, 0o700)
	pubLine, err := m.hostKey()
	if err != nil {
		return fmt.Errorf("host key: %w", err)
	}
	if m.tranche == "" {
		m.loadCachedCert(pubLine) // after a daemon restart: the cert on disk may still serve
	}
	// A new certificate unless the current one is for this tranche and not
	// yet due. A failed fetch can still start with a valid cached one.
	if m.tranche != w.Tranche || m.certFQDN != w.FQDN || time.Until(m.certUntil) <= renewBefore || !fileExists(m.path("ssh_host_ed25519_key-cert.pub")) {
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		r, err := m.HostCert(cctx, pubLine)
		cancel()
		if err == nil && !validFQDN(r.FQDN) {
			err = fmt.Errorf("coordinator sent a bad host name %q", r.FQDN)
		}
		if err == nil {
			err = CheckHostAnswer(pubLine, r.Certificate, r.UserCA)
		}
		// What is at hand still holds only for the same tranche and the
		// same name: the user CA is the tranche's, and logins are bound to
		// the name.
		current := m.tranche == w.Tranche && m.certFQDN == w.FQDN && time.Now().Before(m.certUntil)
		switch {
		case err == nil:
			if err := m.storeTrust(r, w); err != nil {
				m.stopLocked()
				m.forgetTrust()
				return err
			}
		case current && m.runningLocked() && m.addr == w.Addr:
			// Keep serving with the current certificate; retry with backoff.
			return fmt.Errorf("host certificate renewal (still serving the current one): %w", err)
		case current:
			m.Log.Warn("managed sshd: host certificate renewal failed; using the current one", "err", err)
		default:
			// Nothing here is for this tranche and name, and the
			// coordinator hasn't said what is. An sshd still running
			// (this manager's, or one an earlier daemon process left)
			// trusts another tranche's user CA or takes certificates
			// issued for another name: it stops, and what it trusted
			// goes, until the coordinator answers.
			m.stopLocked()
			m.forgetTrust()
			return fmt.Errorf("host certificate: %w", err)
		}
	}
	m.stopLocked()
	// Never without the name certificates must be issued for: sshd would
	// take any certificate of the tranche's user CA that names the login
	// (finding #31; a cached certificate from before v0.2.1 has none).
	if m.bindFQDN == "" {
		return errors.New("no host name to bind SSH certificates to (the coordinator has not answered yet); not starting sshd")
	}
	port, err := pickPort(w.Addr, m.port)
	if err != nil {
		return err
	}
	cfg := Config(ConfigOptions{Dir: m.Dir, Addr: w.Addr, Port: port, FQDN: m.bindFQDN})
	if err := writeFile(m.path("sshd_config"), cfg, 0o600); err != nil {
		return err
	}
	if runtime.GOOS == "linux" {
		os.MkdirAll("/run/sshd", 0o755) // privilege separation directory (Debian, Ubuntu)
	}
	if out, err := exec.Command(m.bin, "-t", "-f", m.path("sshd_config")).CombinedOutput(); err != nil {
		return fmt.Errorf("sshd -t: %s", strings.TrimSpace(string(out)))
	}
	if m.Systemd {
		return m.startUnitLocked(w, port)
	}
	// -e: sshd logs to stderr, which goes to the daemon's log (containers
	// often have no syslog).
	cmd := exec.Command(m.bin, "-D", "-e", "-f", m.path("sshd_config"))
	// A plain pipe, not StderrPipe: every session sshd forks inherits the
	// write end and keeps it open while the session lives, so "the log
	// reached EOF" must not stand for "sshd exited". Exit is awaited on
	// its own; the log is read until the last session closes it.
	r, wr, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd.Stderr = wr
	cmd.SysProcAttr = childAttr()
	started, exited := make(chan error, 1), make(chan struct{})
	go func() {
		// The signal of childAttr comes when the thread that started sshd
		// ends, and Go ends threads as it likes: this one is held until sshd
		// has exited.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		err := cmd.Start()
		started <- err
		if err != nil {
			return
		}
		err = cmd.Wait()
		stopping := m.stopping.Load()
		close(exited) // first: stopLocked may be waiting for it with mu held
		if !stopping {
			m.Log.Warn("managed sshd exited", "err", err)
			select {
			case m.exitChan() <- struct{}{}:
			default:
			}
		}
	}()
	err = <-started
	wr.Close() // the children hold their own copies
	if err != nil {
		r.Close()
		return err
	}
	m.proc, m.exited, m.addr, m.port, m.started = cmd.Process, exited, w.Addr, port, true
	go func() {
		defer r.Close()
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			m.Log.Info("sshd", "msg", sc.Text())
		}
	}()
	m.failures = 0
	m.Log.Info("managed sshd listening", "addr", netip.AddrPortFrom(w.Addr, port).String(), "cert_until", m.certUntil)
	return nil
}

// Unit is the transient systemd unit sshd runs as when Systemd is set; its
// log is `journalctl -u subspace-sshd`.
const Unit = "subspace-sshd"

// tool returns the path of a systemd tool: in a system directory, not
// looked up in PATH (oshook.SystemTool; tests replace it).
var tool = oshook.SystemTool

func unitActive() bool {
	return exec.Command(tool("systemctl"), "is-active", "--quiet", Unit).Run() == nil
}

// unitActiveLocked is unitActive, asked of systemd at most every unitPoll.
// A unit that died is noticed that much later; starting and stopping it
// here set the answer at once. m.mu is held.
func (m *Manager) unitActiveLocked() bool {
	if m.unitAt.IsZero() || time.Since(m.unitAt) >= unitPoll {
		m.unitUp, m.unitAt = unitActive(), time.Now()
	}
	return m.unitUp
}

// startUnitLocked runs sshd as a transient unit, outside the daemon
// service's sandbox. KillMode=process: stopping it (restart, update,
// quarantine) stops new logins but leaves established sessions alone.
func (m *Manager) startUnitLocked(w Want, port uint16) error {
	run := tool("systemd-run")
	if !fileExists(run) {
		return errors.New("systemd-run not found")
	}
	exec.Command(tool("systemctl"), "reset-failed", Unit).Run()
	out, err := exec.Command(run, "--unit="+Unit, "--description=subspace mesh sshd", "--collect", "--quiet",
		"--property=KillMode=process", "--property=Restart=no",
		m.bin, "-D", "-e", "-f", m.path("sshd_config")).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemd-run: %s", strings.TrimSpace(string(out)))
	}
	m.addr, m.port, m.started = w.Addr, port, true
	up := unitActive()
	for i := 0; i < 10 && !up; i++ {
		time.Sleep(100 * time.Millisecond)
		up = unitActive()
	}
	m.unitUp, m.unitAt = up, time.Now()
	if !up {
		m.started = false
		return fmt.Errorf("sshd exited at once (journalctl -u %s)", Unit)
	}
	m.failures = 0
	m.Log.Info("managed sshd listening", "addr", netip.AddrPortFrom(w.Addr, port).String(), "unit", Unit, "cert_until", m.certUntil)
	return nil
}

// trustFiles are the files in Dir that say whom sshd trusts and as what:
// the host certificate, the tranche's user CA, the name logins are bound
// to, the tranche, and the enrollment they were stored under.
var trustFiles = []string{"enrollment", "user_ca.pub", "ssh_host_ed25519_key-cert.pub", "fqdn", "tranche"}

// storeTrust keeps the coordinator's answer for w in Dir. The enrollment's
// name is taken away first and written last, so files left half replaced
// by a crash are under no enrollment and are not used.
func (m *Manager) storeTrust(r *api.SSHHostResponse, w Want) error {
	if err := os.Remove(m.path("enrollment")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, f := range [][2]string{
		{"ssh_host_ed25519_key-cert.pub", r.Certificate}, {"user_ca.pub", r.UserCA}, {"fqdn", r.FQDN}, {"tranche", w.Tranche},
	} {
		if err := writeFile(m.path(f[0]), f[1]+"\n", 0o644); err != nil {
			return err
		}
	}
	if m.Enrollment != "" {
		if err := writeFile(m.path("enrollment"), m.Enrollment+"\n", 0o600); err != nil {
			return err
		}
	}
	m.certUntil, m.tranche, m.certFQDN, m.bindFQDN = r.ValidBefore, w.Tranche, w.FQDN, r.FQDN
	return nil
}

// forgetTrust removes what sshd trusts from Dir and from the manager. An
// sshd that still runs reads the user CA file at every login, so with the
// file gone it accepts none.
func (m *Manager) forgetTrust() {
	for _, f := range trustFiles {
		if err := os.Remove(m.path(f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			m.Log.Warn("managed sshd: removing cached trust", "file", f, "err", err)
		}
	}
	m.tranche, m.certFQDN, m.bindFQDN, m.certUntil = "", "", "", time.Time{}
}

// Forget removes everything the managed sshd kept in dir: its host key and
// certificate, the user CA it trusted, its configuration. For when the
// enrollment they belong to ends; the sshd must have been stopped.
func Forget(dir string) error {
	return os.RemoveAll(dir)
}

// loadCachedCert restores the certificate's tranche and expiry from disk,
// if they were stored under this enrollment (Manager.Enrollment); what
// was stored under another, or under none, is removed instead. The files
// count only when they are whole and the certificate is for the host key
// pubLine; else the coordinator is asked again.
func (m *Manager) loadCachedCert(pubLine string) {
	if tag, err := os.ReadFile(m.path("enrollment")); err != nil || m.Enrollment == "" || strings.TrimSpace(string(tag)) != m.Enrollment {
		m.forgetTrust()
		return
	}
	tr, err1 := os.ReadFile(m.path("tranche"))
	fqdn, _ := os.ReadFile(m.path("fqdn")) // absent: a cert from an older coordinator
	line, err2 := os.ReadFile(m.path("ssh_host_ed25519_key-cert.pub"))
	ca, err3 := os.ReadFile(m.path("user_ca.pub"))
	if err1 != nil || err2 != nil || err3 != nil {
		return
	}
	if err := CheckHostAnswer(pubLine, strings.TrimSpace(string(line)), strings.TrimSpace(string(ca))); err != nil {
		m.Log.Warn("managed sshd: what is stored of the last answer can't be used", "err", err)
		return
	}
	c, err := sshcert.Parse(line)
	if err != nil {
		return
	}
	m.tranche, m.certUntil = strings.TrimSpace(string(tr)), certEnd(c.ValidBefore)
	if f := strings.TrimSpace(string(fqdn)); validFQDN(f) {
		m.certFQDN, m.bindFQDN = f, f
	}
}

// certEnd is a certificate's ValidBefore as a time: the start of the year
// 9999 for a later one, sshcert.Forever among them (a time after that year
// can't be written as JSON, which the status is).
func certEnd(validBefore uint64) time.Time {
	return time.Unix(int64(min(validBefore, 253370764800)), 0)
}

// hostKey loads or creates the Ed25519 host key and returns its public
// key line. A file with no key in it counts as none: the coordinator signs a
// certificate for the new key as it did for the old one.
func (m *Manager) hostKey() (string, error) {
	p := m.path("ssh_host_ed25519_key")
	var priv ed25519.PrivateKey
	b, err := os.ReadFile(p)
	if err == nil {
		if priv, _, err = sshcert.ParsePrivateKey(b); err != nil {
			m.Log.Warn("managed sshd: the host key can't be read; making a new one", "err", err)
		}
	}
	if err != nil {
		m.forgetTrust() // a certificate that is left is for another key
		if _, priv, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return "", err
		}
		pemKey, err := sshcert.MarshalPrivateKey(priv, "subspace-managed-sshd")
		if err != nil {
			return "", err
		}
		if err := writeFile(p, string(pemKey), 0o600); err != nil {
			return "", err
		}
	}
	line, err := sshcert.MarshalAuthorizedKey(priv.Public(), "subspace-managed-sshd")
	if err != nil {
		return "", err
	}
	return line, writeFile(p+".pub", line+"\n", 0o644)
}

// FallbackPort is the port tried on the mesh address when none from
// DefaultPort is free. Ports from DefaultPort can be bound by any local
// user, who could hold all of them (or take the one picked before sshd
// binds it) to keep the managed sshd from starting; this one, below 1024,
// only root can bind on Linux. (A variable for tests.)
var FallbackPort uint16 = 822

// pickPort returns the first port that can be bound on addr: the previous
// port, then DefaultPort and those after it, then FallbackPort.
func pickPort(addr netip.Addr, prev uint16) (uint16, error) {
	try := []uint16{}
	if prev != 0 {
		try = append(try, prev)
	}
	for p := uint16(DefaultPort); p < DefaultPort+portTries; p++ {
		try = append(try, p)
	}
	try = append(try, FallbackPort)
	for _, p := range try {
		l, err := net.Listen("tcp", netip.AddrPortFrom(addr, p).String())
		if err == nil {
			l.Close()
			return p, nil
		}
	}
	return 0, fmt.Errorf("no free port in %d-%d or %d on %v (another program, or a local user, holds them)", DefaultPort, DefaultPort+portTries-1, FallbackPort, addr)
}

// ConfigOptions are the inputs of Config.
type ConfigOptions struct {
	Dir  string
	Addr netip.Addr
	Port uint16
	// FQDN binds principals: a login as L needs a certificate for L@FQDN.
	// The manager never starts sshd without one.
	FQDN string
}

// Config renders the sshd_config. Certificate logins only: no
// authorized_keys, no passwords, only this tranche's user CA, and only
// certificates issued for this node.
func Config(o ConfigOptions) string {
	p := func(name string) string { return filepath.Join(o.Dir, name) }
	lines := []string{
		"# Managed by the subspace daemon and rewritten on every start.",
		"# This is not the system sshd: it listens only on the mesh address.",
		"ListenAddress " + net.JoinHostPort(o.Addr.String(), strconv.Itoa(int(o.Port))),
		"HostKey " + p("ssh_host_ed25519_key"),
		"HostCertificate " + p("ssh_host_ed25519_key-cert.pub"),
		"TrustedUserCAKeys " + p("user_ca.pub"),
		"AuthorizedKeysFile none",
		"AuthorizedPrincipalsFile none",
	}
	if o.FQDN != "" {
		lines = append(lines, PrincipalsDirectives(o.FQDN)...)
	}
	lines = append(lines,
		"PubkeyAuthentication yes",
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
		"PermitRootLogin prohibit-password",
		"UsePAM yes",
		"PidFile "+p("sshd.pid"),
		"LoginGraceTime 30",
		"MaxAuthTries 3",
		// Server keepalive: traffic from this end too keeps the path warm
		// while the client idles; a client that stays silent for 4 hours
		// (gone for good) has its session reaped.
		"ClientAliveInterval 30",
		"ClientAliveCountMax 480",
		"TCPKeepAlive yes",
		"Subsystem sftp internal-sftp",
	)
	return strings.Join(lines, "\n") + "\n"
}

// echoBins are the candidate echo programs for AuthorizedPrincipalsCommand.
var echoBins = []string{"/bin/echo", "/usr/bin/echo"}

// echoBin returns the echo binary sshd runs as AuthorizedPrincipalsCommand.
// sshd insists that it and every directory above it are owned by root and
// writable by no one else.
func echoBin() string {
	for _, b := range echoBins {
		if fi, err := os.Stat(b); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o022 == 0 {
			return b
		}
	}
	return echoBins[0]
}

// PrincipalsDirectives returns the sshd_config lines that make sshd accept
// a user certificate for login L only if it lists the principal L@fqdn
// (sshcert.TargetPrincipal): the command's output is the list of accepted
// principals, %u is the login. sshd runs it without a shell, as nobody;
// echo is root-owned and needs no state, so nothing here can be tampered
// with. fqdn must pass validFQDN.
func PrincipalsDirectives(fqdn string) []string {
	return []string{
		"AuthorizedPrincipalsCommand " + echoBin() + " " + sshcert.TargetPrincipal("%u", fqdn),
		"AuthorizedPrincipalsCommandUser nobody",
	}
}

// SystemDirectives returns the sshd_config lines `subspace ssh setup-host`
// writes for the system sshd: the host certificate, this tranche's user CA
// as the only one, and certificate logins only for principals issued for
// this host. AuthorizedPrincipalsFile none: a principals file elsewhere in
// the configuration would also accept plain logins (finding #31).
func SystemDirectives(certFile, caFile, fqdn string) []string {
	return append([]string{
		"HostCertificate " + certFile,
		"TrustedUserCAKeys " + caFile,
		"AuthorizedPrincipalsFile none",
	}, PrincipalsDirectives(fqdn)...)
}

// MissingDirectives returns the lines of want that are not in effect
// according to effective, the output of `sshd -T` (lowercase keywords, one
// setting per line; HostCertificate may appear among several).
func MissingDirectives(effective string, want []string) []string {
	have := map[string]bool{}
	for _, l := range strings.Split(effective, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		have[strings.ToLower(k)+" "+strings.TrimSpace(v)] = true
	}
	var miss []string
	for _, w := range want {
		k, v, _ := strings.Cut(w, " ")
		if !have[strings.ToLower(k)+" "+v] {
			miss = append(miss, w)
		}
	}
	return miss
}

// ListensElsewhere returns the addresses that effective, the output of
// `sshd -T`, has sshd listen on other than only (an IP address). sshd adds
// up the ListenAddress lines of every file it reads, so one in the main
// sshd_config (0.0.0.0, ::, a public address) stays in effect beside the
// one setup-host --mesh-only writes.
func ListensElsewhere(effective, only string) []string {
	want, werr := netip.ParseAddr(only)
	var other []string
	for _, l := range strings.Split(effective, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		if !strings.EqualFold(k, "listenaddress") {
			continue
		}
		addr, _, _ := strings.Cut(strings.TrimSpace(v), " ") // an rdomain may follow
		if ap, err := netip.ParseAddrPort(addr); werr == nil && err == nil && ap.Addr().Unmap() == want.Unmap() {
			continue
		}
		other = append(other, addr)
	}
	return other
}

// validFQDN reports whether s is a lowercase DNS name, safe in sshd_config.
func validFQDN(s string) bool {
	if s == "" || len(s) > 253 || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// ValidFQDN is validFQDN for setup-host.
func ValidFQDN(s string) bool { return validFQDN(s) }

// SystemDropIn is the system sshd configuration `subspace ssh setup-host`
// writes (the legacy path; the managed sshd never touches /etc/ssh).
const SystemDropIn = "/etc/ssh/sshd_config.d/50-subspace.conf"

// SystemDropInLegacy reports whether SystemDropIn exists but was written
// by a setup-host before target-bound principals, so the system sshd
// accepts only plain-login certificates, which the coordinator no longer
// issues (finding #31). The daemon reports it on sync
// (api.SyncRequest.SSHHostLegacy); re-running setup-host clears it.
func SystemDropInLegacy() bool { return dropInLegacy(SystemDropIn) }

func dropInLegacy(path string) bool {
	b, err := os.ReadFile(path)
	return err == nil && !strings.Contains(string(b), "AuthorizedPrincipalsCommand ")
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// writeFile gives p new contents. They are on the disk before p names them,
// so a power cut leaves the old file or the new one and never an empty one.
func writeFile(p, content string, mode os.FileMode) error {
	tmp := p + ".tmp"
	os.Remove(tmp) // left by a crash
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.WriteString(content)
	if err == nil {
		err = f.Chmod(mode) // whatever the umask
	}
	if err == nil {
		err = syncFile(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, p)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// syncFile is what writeFile calls (a variable for tests).
var syncFile = (*os.File).Sync
