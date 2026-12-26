// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"errors"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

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
//	exit, path                   where this node's own traffic goes: through
//	                             which exit, on which route to a peer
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

// A command is what a caller on the socket can ask for by its name
// (Request.Cmd).
type command struct {
	// group is whether a member of the socket's group may run req, on a node
	// that is enrolled or not. Without it the command is root's alone.
	group func(req Request, enrolled bool) bool
	// wait is how long the daemon has to answer req (without it, callWait).
	wait func(req Request) time.Duration
	run  func(d *Daemon, req Request, uid int, resp *Response) error
}

// always lets the group run a command, whatever its arguments.
func always(Request, bool) bool { return true }

// commands are all the commands there are: authorize refuses what is not
// here, and handleFrom runs nothing else. (Filled by init, because one of
// them, reexec, serves the socket again.)
var commands map[string]command

func init() {
	commands = map[string]command{
		"up": {
			group: func(req Request, enrolled bool) bool {
				return enrolled && req.Server == "" && req.CAFile == "" && req.Tranche == "" && req.Name == ""
			},
			run: func(d *Daemon, req Request, _ int, resp *Response) error {
				fp, err := Fingerprint(req.Fingerprint)
				if err != nil {
					resp.Status = d.Status()
					return err
				}
				resp.Status, err = d.Up(req.Server, req.CAFile, req.Tranche, req.Name, fp)
				return err
			},
		},
		"down": {group: always, run: func(d *Daemon, _ Request, _ int, resp *Response) (err error) {
			resp.Status, err = d.Down()
			return err
		}},
		"logout": {run: func(d *Daemon, _ Request, _ int, resp *Response) (err error) {
			resp.Status, err = d.Logout()
			return err
		}},
		"status": {group: always, run: func(d *Daemon, _ Request, _ int, resp *Response) error {
			resp.Status = d.Status()
			return nil
		}},
		"root": {group: always, run: func(d *Daemon, _ Request, _ int, resp *Response) (err error) {
			resp.CertPEM, resp.Name, err = d.RootPEM()
			return err
		}},
		"cert": {run: func(d *Daemon, req Request, _ int, resp *Response) (err error) {
			resp.CertPEM, resp.KeyPEM, resp.Name, err = d.ServiceCert(req.Name)
			return err
		}},
		"sshcert": {group: always, run: func(d *Daemon, req Request, uid int, resp *Response) (err error) {
			if req.SSH == nil {
				return errors.New("missing request")
			}
			resp.SSH, err = d.SSHCertFor(uid, *req.SSH)
			return err
		}},
		"gate": {
			group: always,
			wait: func(req Request) time.Duration {
				if req.KnownVersion != 0 {
					return gateCallWait // it may be held for a change
				}
				return callWait
			},
			run: func(d *Daemon, req Request, _ int, resp *Response) (err error) {
				resp.Gate, resp.Unchanged, err = d.GateConfig(req.KnownVersion)
				return err
			},
		},
		// Name "check": the manifest only; otherwise also stage the binary.
		"release": {
			group: func(req Request, _ bool) bool { return req.Name == "check" },
			wait:  func(Request) time.Duration { return LongCallTimeout },
			run: func(d *Daemon, req Request, _ int, resp *Response) (err error) {
				resp.Release, err = d.FetchRelease(req.Name == "check")
				return err
			},
		},
		"reexec": {run: func(d *Daemon, _ Request, _ int, _ *Response) error { return d.Reexec() }},
		"sshserver": {
			group: func(req Request, _ bool) bool { return req.Name == "" || req.Name == "status" },
			run: func(d *Daemon, req Request, _ int, resp *Response) (err error) {
				switch req.Name {
				case "on", "off", "unguarded":
					resp.Status, err = d.SetSSHServer(req.Name != "off", req.Name == "unguarded")
				case "", "status":
					resp.Status = d.Status()
				default:
					err = errors.New("ssh server: want on, off, unguarded or status")
				}
				return err
			},
		},
		// The node's users choose where their traffic goes.
		"exit": {group: always, run: func(d *Daemon, req Request, _ int, resp *Response) (err error) {
			if req.Name == "" || req.Name == "status" {
				resp.Status = d.Status()
				return nil
			}
			resp.Status, err = d.SetExit(req.Name, !req.Fallback)
			return err
		}},
		// Where this node sends to a peer is its users' to choose, like the
		// exit; a test loads a route no more than their own traffic could.
		"path": {
			group: always,
			wait:  func(Request) time.Duration { return pathCallWait },
			run: func(d *Daemon, req Request, _ int, resp *Response) (err error) {
				var pr PathRequest
				if req.Path != nil {
					pr = *req.Path
				}
				resp.Paths, err = d.Paths(pr)
				return err
			},
		},
		"sshhost": {run: func(d *Daemon, req Request, _ int, resp *Response) (err error) {
			resp.SSHHost, err = d.SSHHostCert(req.Key)
			return err
		}},
		"rename": {
			wait: func(Request) time.Duration { return renameCallWait },
			run: func(d *Daemon, req Request, _ int, resp *Response) (err error) {
				var res *api.RenameResponse
				if res, resp.Renewed, err = d.Rename(req.Name); err == nil {
					resp.OldName, resp.Name = res.OldName, res.Name
				}
				return err
			},
		},
	}
}

// command is the command req asks for. ok is false if there is none of that
// name.
func (req Request) command() (c command, ok bool) {
	c, ok = commands[req.Cmd]
	return c, ok
}

var (
	// errNeedsRoot is returned to unprivileged callers of root-only commands.
	errNeedsRoot      = errors.New("this command needs root (run it with sudo)")
	errUnknownCommand = errors.New("unknown command")
)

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
	c, ok := req.command()
	switch {
	case !ok:
		return errUnknownCommand
	case privileged || c.group != nil && c.group(req, enrolled):
		return nil
	}
	return errNeedsRoot
}
