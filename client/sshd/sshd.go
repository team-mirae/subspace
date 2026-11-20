// SPDX-License-Identifier: BSD-2-Clause

// Package sshd runs the daemon's own OpenSSH sshd on the mesh address (spec
// §7), so `subspace ssh` works on any enrolled node without setup. It is a
// separate sshd instance with its own config, host key, certificate and
// port; the system sshd and its configuration are never touched. Logins are
// certificate-only: the tranche's SSH user CA, principal = login name.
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

// Candidate sshd binaries, in order.
var binaries = []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd", "/opt/homebrew/sbin/sshd"}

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
	// Systemd runs sshd as its own transient unit (systemd-run) instead of
	// as a child. Set when the daemon itself is a systemd service: the
	// service's sandbox (capability bounding set, ProtectHome,
	// ProtectSystem) would otherwise also confine sshd and every login.
	Systemd bool

	mu        sync.Mutex
	started   bool // we started sshd and haven't stopped it
	proc      *os.Process
	exited    chan struct{}
	stopping  atomic.Bool // read by the exit watcher without mu (stopLocked holds mu while waiting)
	addr      netip.Addr
	port      uint16
	tranche   string
	certUntil time.Time
	bin       string
	state     string
	lastErr   string
	failures  int
	nextTry   time.Time
}

// Port returns the port sshd is listening on, or 0 if it isn't running.
func (m *Manager) Port() uint16 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.runningLocked() {
		return m.port
	}
	return 0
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
		return unitActive()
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
	if !w.On || !w.Addr.IsValid() {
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
	if running && m.addr == w.Addr && m.tranche == w.Tranche && time.Until(m.certUntil) > renewBefore {
		return
	}
	if !running && m.started {
		// It exited by itself: count it as a failure for the backoff.
		m.started, m.proc = false, nil
		m.failures++
		m.nextTry = time.Now().Add(backoff(m.failures))
	}
	if time.Now().Before(m.nextTry) {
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
		// Also a unit left running by a previous daemon process.
		if m.started || unitActive() {
			exec.Command(systemctlBin(), "stop", Unit).Run()
		}
		m.started = false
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
		m.loadCachedCert() // after a daemon restart: the cert on disk may still serve
	}
	// A new certificate unless the current one is for this tranche and not
	// yet due. A failed fetch can still start with a valid cached one.
	if m.tranche != w.Tranche || time.Until(m.certUntil) <= renewBefore || !fileExists(m.path("ssh_host_ed25519_key-cert.pub")) {
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		r, err := m.HostCert(cctx, pubLine)
		cancel()
		switch {
		case err == nil:
			if err := writeFile(m.path("ssh_host_ed25519_key-cert.pub"), r.Certificate+"\n", 0o644); err != nil {
				return err
			}
			if err := writeFile(m.path("user_ca.pub"), r.UserCA+"\n", 0o644); err != nil {
				return err
			}
			if err := writeFile(m.path("tranche"), w.Tranche+"\n", 0o644); err != nil {
				return err
			}
			m.certUntil, m.tranche = r.ValidBefore, w.Tranche
		case m.tranche == w.Tranche && time.Now().Before(m.certUntil) && m.runningLocked() && m.addr == w.Addr:
			// Keep serving with the current certificate; retry with backoff.
			return fmt.Errorf("host certificate renewal (still serving the current one): %w", err)
		case m.tranche == w.Tranche && time.Now().Before(m.certUntil):
			m.Log.Warn("managed sshd: host certificate renewal failed; using the current one", "err", err)
		default:
			return fmt.Errorf("host certificate: %w", err)
		}
	}
	m.stopLocked()
	port, err := pickPort(w.Addr, m.port)
	if err != nil {
		return err
	}
	cfg := Config(ConfigOptions{Dir: m.Dir, Addr: w.Addr, Port: port})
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
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	exited := make(chan struct{})
	m.proc, m.exited, m.addr, m.port, m.started = cmd.Process, exited, w.Addr, port, true
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			m.Log.Info("sshd", "msg", sc.Text())
		}
		err := cmd.Wait()
		if !m.stopping.Load() {
			m.Log.Warn("managed sshd exited", "err", err)
		}
		close(exited)
	}()
	m.failures = 0
	m.Log.Info("managed sshd listening", "addr", netip.AddrPortFrom(w.Addr, port).String(), "cert_until", m.certUntil)
	return nil
}

// Unit is the transient systemd unit sshd runs as when Systemd is set; its
// log is `journalctl -u subspace-sshd`.
const Unit = "subspace-sshd"

func systemctlBin() string {
	if p, err := exec.LookPath("systemctl"); err == nil {
		return p
	}
	return "/usr/bin/systemctl"
}

func unitActive() bool {
	return exec.Command(systemctlBin(), "is-active", "--quiet", Unit).Run() == nil
}

// startUnitLocked runs sshd as a transient unit, outside the daemon
// service's sandbox. KillMode=process: stopping it (restart, update,
// quarantine) stops new logins but leaves established sessions alone.
func (m *Manager) startUnitLocked(w Want, port uint16) error {
	run, err := exec.LookPath("systemd-run")
	if err != nil {
		return errors.New("systemd-run not found")
	}
	exec.Command(systemctlBin(), "reset-failed", Unit).Run()
	out, err := exec.Command(run, "--unit="+Unit, "--description=subspace mesh sshd", "--collect", "--quiet",
		"--property=KillMode=process", "--property=Restart=no",
		m.bin, "-D", "-e", "-f", m.path("sshd_config")).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemd-run: %s", strings.TrimSpace(string(out)))
	}
	m.addr, m.port, m.started = w.Addr, port, true
	for i := 0; i < 10 && !unitActive(); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if !unitActive() {
		m.started = false
		return fmt.Errorf("sshd exited at once (journalctl -u %s)", Unit)
	}
	m.failures = 0
	m.Log.Info("managed sshd listening", "addr", netip.AddrPortFrom(w.Addr, port).String(), "unit", Unit, "cert_until", m.certUntil)
	return nil
}

// loadCachedCert restores the certificate's tranche and expiry from disk.
func (m *Manager) loadCachedCert() {
	tr, err1 := os.ReadFile(m.path("tranche"))
	line, err2 := os.ReadFile(m.path("ssh_host_ed25519_key-cert.pub"))
	if err1 != nil || err2 != nil || !fileExists(m.path("user_ca.pub")) {
		return
	}
	c, err := sshcert.Parse(line)
	if err != nil || c.Type != sshcert.HostCert {
		return
	}
	m.tranche, m.certUntil = strings.TrimSpace(string(tr)), time.Unix(int64(c.ValidBefore), 0)
}

// hostKey loads or creates the Ed25519 host key and returns its public
// key line.
func (m *Manager) hostKey() (string, error) {
	p := m.path("ssh_host_ed25519_key")
	var priv ed25519.PrivateKey
	if b, err := os.ReadFile(p); err == nil {
		if priv, _, err = sshcert.ParsePrivateKey(b); err != nil {
			return "", err
		}
	} else {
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

// pickPort returns the first port from DefaultPort (or the previous port,
// if still free) that can be bound on addr.
func pickPort(addr netip.Addr, prev uint16) (uint16, error) {
	try := []uint16{}
	if prev != 0 {
		try = append(try, prev)
	}
	for p := uint16(DefaultPort); p < DefaultPort+portTries; p++ {
		try = append(try, p)
	}
	for _, p := range try {
		l, err := net.Listen("tcp", netip.AddrPortFrom(addr, p).String())
		if err == nil {
			l.Close()
			return p, nil
		}
	}
	return 0, fmt.Errorf("no free port in %d-%d on %v", DefaultPort, DefaultPort+portTries-1, addr)
}

// ConfigOptions are the inputs of Config.
type ConfigOptions struct {
	Dir  string
	Addr netip.Addr
	Port uint16
}

// Config renders the sshd_config. Certificate logins only: no
// authorized_keys, no passwords, and only this tranche's user CA.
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
		"PubkeyAuthentication yes",
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
		"PermitRootLogin prohibit-password",
		"UsePAM yes",
		"PidFile " + p("sshd.pid"),
		"LoginGraceTime 30",
		"MaxAuthTries 3",
		"Subsystem sftp internal-sftp",
	}
	return strings.Join(lines, "\n") + "\n"
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func writeFile(p, content string, mode os.FileMode) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), mode); err != nil {
		return err
	}
	os.Chmod(tmp, mode)
	return os.Rename(tmp, p)
}
