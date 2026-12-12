// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// Request is a CLI command sent over the socket.
type Request struct {
	Cmd     string `json:"cmd"` // up, down, logout, status
	Server  string `json:"server,omitempty"`
	CAFile  string `json:"ca_file,omitempty"`
	Tranche string `json:"tranche,omitempty"`
	Name    string `json:"name,omitempty"`
	// Fallback, for "exit": while the chosen exit node is not available,
	// internet traffic goes out directly instead of being held back.
	Fallback bool `json:"fallback,omitempty"`
	// Fingerprint, for "up": the coordinator fingerprint to insist on. A
	// pointer, so that one given empty (--fingerprint "$UNSET") is not
	// taken for none given: see Fingerprint.
	Fingerprint *string `json:"fingerprint,omitempty"`
	// For "sshcert" and "sshhost".
	SSH *api.SSHCertRequest `json:"ssh,omitempty"`
	Key string              `json:"key,omitempty"`
	// KnownVersion, for "gate" (v0.5.8): the version of the gate
	// configuration the caller holds. With it the daemon may hold the call
	// until the coordinator has another one, and answer Unchanged when it
	// gives up waiting (Daemon.GateConfig). Without it the configuration is
	// returned at once, as to every caller before v0.5.8.
	KnownVersion uint64 `json:"known_version,omitempty"`
}

// Response carries the status after the command, or an error.
type Response struct {
	Status Status `json:"status"`
	Error  string `json:"error,omitempty"`
	// For "root" and "cert".
	CertPEM []byte               `json:"cert_pem,omitempty"`
	KeyPEM  []byte               `json:"key_pem,omitempty"`
	Name    string               `json:"name,omitempty"`
	SSH     *api.SSHCertResponse `json:"ssh,omitempty"`
	SSHHost *api.SSHHostResponse `json:"ssh_host,omitempty"`
	Gate    *api.GateConfig      `json:"gate,omitempty"`
	// Unchanged answers a "gate" that named a version: the configuration
	// is still that one, and Gate is left out.
	Unchanged bool         `json:"unchanged,omitempty"`
	Release   *ReleaseInfo `json:"release,omitempty"`
	// For "rename": the node's name before (Name is the new one), and
	// whether its certificate was renewed into the new name already.
	OldName string `json:"old_name,omitempty"`
	Renewed bool   `json:"renewed,omitempty"`
}

// Who may run what. The CLI socket is open to root and to the members of
// one group (subspace on Linux, admin on macOS), and a group member must not
// be able to turn that into root: enrolling with a coordinator of their
// choice would make its user CA trusted by the managed sshd. So commands
// that pick the coordinator, discard the identity, replace the daemon or
// change what the host trusts or serves need a root caller, decided by the
// peer's credentials (SO_PEERCRED / LOCAL_PEERCRED), not by the socket's
// mode. Group members keep the day-to-day commands:
//
//	status, root, gate, sshcert  read-only, or a user certificate that the
//	                             coordinator authorizes on its own (subspace ssh)
//	up                           only to bring an enrolled node back up with
//	                             its existing coordinator (no flags)
//	down                         the tunnel's on/off switch: it changes no
//	                             trust, the node stays enrolled, and whoever
//	                             may re-up may also take it down
//	release check                read the manifest (subspace update --check)
//	sshserver status             read-only
//
// Root only: up that enrolls (node not enrolled, or any of server, CA file,
// tranche or name given), logout, cert, sshhost, sshserver on/off, release
// (staging a binary), reexec and rename (it changes the node's name and
// certificate for everyone, as only its owner should). The code and page of an enrollment that
// waits for approval are root's too: every status a group member is sent
// comes without them (withoutCode).
//
// The gate socket answers gate and nothing else, for whoever can open it
// (midway's user, through the socket's group).

// errNeedsRoot is returned to unprivileged callers of root-only commands.
var errNeedsRoot = errors.New("this command needs root (run it with sudo)")

// authorize decides whether a caller may run req. privileged means the
// caller is root (or the daemon's own user); enrolled is the node's
// enrollment state; gateOnly marks the gate socket.
func authorize(req Request, privileged, enrolled, gateOnly bool) error {
	if gateOnly {
		if req.Cmd != "gate" {
			return errors.New("this socket only answers gate")
		}
		return nil
	}
	switch req.Cmd {
	case "status", "root", "gate", "sshcert", "down":
		return nil
	case "up":
		if privileged || enrolled && req.Server == "" && req.CAFile == "" && req.Tranche == "" && req.Name == "" {
			return nil
		}
	case "release":
		if privileged || req.Name == "check" {
			return nil
		}
	case "sshserver":
		if privileged || req.Name == "" || req.Name == "status" {
			return nil
		}
	case "exit": // the node's users choose where their traffic goes
		return nil
	case "logout", "cert", "sshhost", "reexec", "rename":
		if privileged {
			return nil
		}
	default:
		return errors.New("unknown command")
	}
	return errNeedsRoot
}

// privileged reports whether the peer of c is root or the daemon's own
// user. Failing to read the credentials counts as unprivileged.
func (d *Daemon) privileged(c net.Conn) bool {
	uid := d.callerUID(c)
	return uid >= 0 && (uid == 0 || uid == os.Geteuid())
}

// callerUID is the uid of c's peer, or -1 when it can't be read.
func (d *Daemon) callerUID(c net.Conn) int {
	f := d.peerUID
	if f == nil {
		f = peerUID
	}
	uid, err := f(c)
	if err != nil || uid < 0 {
		return -1
	}
	return uid
}

func (d *Daemon) enrolled() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.st.Enrolled
}

func (d *Daemon) serve(l net.Listener, gateOnly bool) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go d.serveConn(c, gateOnly)
	}
}

// What one caller may cost the daemon (finding #90: a connection used to
// cost a goroutine for 30 seconds and a request as much memory as its
// sender cared to fill, and anyone in the socket's group could open as many
// as they liked).
const (
	// maxRequest bounds a request: a command and a few names, the largest
	// with an SSH public key in it.
	maxRequest = 64 << 10
	// requestWait is how long a caller has to send its request, callWait
	// how long the daemon has to answer it.
	requestWait = 10 * time.Second
	callWait    = 30 * time.Second
)

// A kind of caller, each with a number of connections served at a time of
// its own: root's commands don't wait behind the group's, and neither waits
// behind midway's on the gate socket, which holds a call for a minute
// when it waits for a change.
const (
	callerRoot = iota
	callerGroup
	callerGate
	callerKinds
)

// maxCallers is how many connections of each kind are served at a time (a
// variable for tests). One more is told so and closed.
var maxCallers = [callerKinds]int{callerRoot: 16, callerGroup: 32, callerGate: 8}

var errBusy = errors.New("the daemon is answering too many callers; try again in a moment")

// enter takes a place among the callers of a kind and reports whether there
// was one; leave gives it back.
func (d *Daemon) enter(kind int) bool {
	d.callMu.Lock()
	defer d.callMu.Unlock()
	if d.callers[kind] >= maxCallers[kind] {
		return false
	}
	d.callers[kind]++
	return true
}

func (d *Daemon) leave(kind int) {
	d.callMu.Lock()
	d.callers[kind]--
	d.callMu.Unlock()
}

func (d *Daemon) serveConn(c net.Conn, gateOnly bool) {
	defer c.Close()
	uid := d.callerUID(c)
	privileged := uid >= 0 && (uid == 0 || uid == os.Geteuid())
	kind := callerGroup
	switch {
	case gateOnly:
		kind = callerGate
	case privileged:
		kind = callerRoot
	}
	c.SetDeadline(time.Now().Add(requestWait))
	if !d.enter(kind) {
		json.NewEncoder(c).Encode(Response{Error: errBusy.Error()})
		return
	}
	defer d.leave(kind)
	var req Request
	body := &io.LimitedReader{R: c, N: maxRequest + 1}
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		if body.N <= 0 {
			json.NewEncoder(c).Encode(Response{Error: "request too large"})
		}
		return
	}
	c.SetDeadline(time.Now().Add(callWait))
	var resp Response
	if err := authorize(req, privileged, d.enrolled(), gateOnly); err != nil {
		resp.Error = err.Error()
	} else {
		switch {
		case req.Cmd == "release":
			c.SetDeadline(time.Now().Add(LongCallTimeout))
		case req.Cmd == "rename":
			c.SetDeadline(time.Now().Add(renameCallWait))
		case req.Cmd == "gate" && req.KnownVersion != 0:
			c.SetDeadline(time.Now().Add(gateCallWait)) // it may be held for a change
		}
		resp = d.handleFrom(req, uid)
	}
	if !privileged {
		resp.Status.Enroll = resp.Status.Enroll.withoutCode()
	}
	json.NewEncoder(c).Encode(resp)
}

// withoutCode is what a caller who isn't root sees of an enrollment that
// waits for approval: that there is one, until when, and with which
// coordinator, but not its code or its page. Whoever types the code on that
// page, signed in as themselves, becomes the owner of this node; status is
// open to the CLI's whole group, and only root may enroll (finding #40).
func (e *EnrollInfo) withoutCode() *EnrollInfo {
	if e == nil {
		return nil
	}
	return &EnrollInfo{ExpiresAt: e.ExpiresAt, Fingerprint: e.Fingerprint}
}

// handle runs an authorized request from an unknown local caller.
func (d *Daemon) handle(req Request) Response { return d.handleFrom(req, -1) }

// handleFrom runs an authorized request from the local user uid (-1:
// unknown).
func (d *Daemon) handleFrom(req Request, uid int) Response {
	var resp Response
	var err error
	switch req.Cmd {
	case "up":
		var fp string
		if fp, err = Fingerprint(req.Fingerprint); err == nil {
			resp.Status, err = d.Up(req.Server, req.CAFile, req.Tranche, req.Name, fp)
		} else {
			resp.Status = d.Status()
		}
	case "down":
		resp.Status = d.Down()
	case "logout":
		resp.Status = d.Logout()
	case "status":
		resp.Status = d.Status()
	case "root":
		resp.CertPEM, resp.Name, err = d.RootPEM()
	case "cert":
		resp.CertPEM, resp.KeyPEM, resp.Name, err = d.ServiceCert(req.Name)
	case "sshcert":
		if req.SSH == nil {
			err = errors.New("missing request")
		} else {
			resp.SSH, err = d.SSHCertFor(uid, *req.SSH)
		}
	case "gate":
		resp.Gate, resp.Unchanged, err = d.GateConfig(req.KnownVersion)
	case "release": // Name "check": manifest only; otherwise also stage the binary
		resp.Release, err = d.FetchRelease(req.Name == "check")
	case "reexec":
		err = d.Reexec()
	case "sshserver":
		switch req.Name {
		case "on", "off", "unguarded":
			resp.Status, err = d.SetSSHServer(req.Name != "off", req.Name == "unguarded")
		case "", "status":
			resp.Status = d.Status()
		default:
			err = errors.New("ssh server: want on, off, unguarded or status")
		}
	case "exit":
		if req.Name == "" || req.Name == "status" {
			resp.Status = d.Status()
		} else {
			resp.Status, err = d.SetExit(req.Name, !req.Fallback)
		}
	case "sshhost":
		resp.SSHHost, err = d.SSHHostCert(req.Key)
	case "rename":
		var res *api.RenameResponse
		if res, resp.Renewed, err = d.Rename(req.Name); err == nil {
			resp.OldName, resp.Name = res.OldName, res.Name
		}
	default:
		err = errors.New("unknown command")
	}
	if err != nil {
		resp.Error = err.Error()
	}
	return resp
}

// Fingerprint returns the coordinator fingerprint an up was given: "" when
// none was (given is nil), and an error for one that has no hex digit in
// it. An empty one used to count as none given, so `subspace up
// --fingerprint "$FP"` with FP unset enrolled with whoever answered
// (finding #109). The CLI checks its flag with this, and the daemon checks
// what arrives on the socket.
func Fingerprint(given *string) (string, error) {
	if given == nil {
		return "", nil
	}
	if api.NormalizeFingerprint(*given) == "" {
		return "", errors.New("the fingerprint given is empty; give the coordinator's (the approval page and subspace status on an enrolled node show it), or leave --fingerprint out")
	}
	return *given, nil
}

// ErrNoDaemon means the daemon isn't running (nothing answers on the
// socket).
var ErrNoDaemon = errors.New("cannot reach the subspace daemon (is it running?)")

// ErrNoAccess means the socket is there but this user may not open it:
// the daemon may well be running.
var ErrNoAccess = errors.New("no permission to talk to the subspace daemon: run this with sudo, or add your user to the " + cliGroup() + " group")

// OtherDaemonError is why a daemon does not start: another one answers on
// its socket.
type OtherDaemonError struct {
	Socket  string
	Version string // what the other daemon reports
}

func (e *OtherDaemonError) Error() string {
	v := ""
	if e.Version != "" {
		v = " (" + e.Version + ")"
	}
	return "another subspace daemon" + v + " answers on " + e.Socket + " (one run by hand, or the service); not starting a second one, which would take over its socket and fight it for the interface: stop that one first"
}

// OtherDaemonTimeout is how long a daemon that starts waits for an answer
// from one that may already run (CheckNoOtherDaemon).
const OtherDaemonTimeout = 5 * time.Second

// CheckNoOtherDaemon returns an *OtherDaemonError if a daemon answers on
// socket. A second daemon used to remove the first one's socket and listen
// in its place, and the two then fought over the tunnel interface and the
// system's DNS; the unit's ExecStopPost could no longer see the first
// either. A socket file nobody listens on (a daemon that was killed) is no
// daemon, nor is one that doesn't answer within timeout.
func CheckNoOtherDaemon(socket string, timeout time.Duration) error {
	resp, err := CallTimeout(socket, Request{Cmd: "status"}, timeout)
	if err != nil {
		return nil
	}
	v := resp.Status.Version
	if len(v) > 64 || strings.Trim(v, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-+_") != "" {
		v = ""
	}
	return &OtherDaemonError{Socket: socket, Version: v}
}

// LongCallTimeout bounds commands that download (release).
const LongCallTimeout = 6 * time.Minute

// Call sends a request to the daemon.
func Call(socket string, req Request) (Response, error) {
	return CallTimeout(socket, req, 30*time.Second)
}

// CallTimeout is Call with a different deadline.
func CallTimeout(socket string, req Request, timeout time.Duration) (Response, error) {
	c, err := net.DialTimeout("unix", socket, 2*time.Second)
	if errors.Is(err, os.ErrPermission) {
		return Response{}, ErrNoAccess
	}
	if err != nil {
		return Response{}, ErrNoDaemon
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return Response{}, err
	}
	var resp Response
	err = json.NewDecoder(c).Decode(&resp)
	return resp, err
}
