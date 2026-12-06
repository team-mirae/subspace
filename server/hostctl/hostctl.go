// SPDX-License-Identifier: BSD-2-Clause

// Package hostctl implements hyperspace's host-shell commands (spec §5) and
// the local control socket that carries them to a running server (only one
// process may hold the store). The socket is mode 0600 inside the 0700 store
// directory, so only the service user and root can use it: the same trust as
// editing the store or .env directly (spec §3d: host access is the root of
// trust). Commands are parsed the same way whichever path carries them.
package hostctl

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/team-mirae/subspace/server/coord"
)

// Request is one command: its name, its arguments (as typed), and who ran it.
type Request struct {
	Cmd  string   `json:"cmd"` // e.g. "node quarantine"
	Args []string `json:"args"`
	// Caller names who ran the command, for the audit log ("root@host").
	// Over the control socket the server fills it in from the connection's
	// peer credentials and ignores what the client sent (finding #86): the
	// socket's file mode says who may run commands, and until v0.5.7 the
	// audit entry named whoever the client said it was.
	Caller string `json:"caller"`
}

// Response is the command's text output or error.
type Response struct {
	Output string `json:"output,omitempty"`
	Error  string `json:"error,omitempty"`
}

type command struct {
	usage string
	run   func(e *env, fs *flag.FlagSet, args []string) error
	flags func(fs *flag.FlagSet)
}

type env struct {
	c      *coord.Coordinator
	caller string
	out    *bytes.Buffer
	// offline: no server is running (ExecuteOffline), so c has none of
	// the settings serve takes as flags.
	offline bool
}

func (e *env) printf(format string, a ...any) { fmt.Fprintf(e.out, format, a...) }

func (e *env) table(header string, rows [][]string) {
	tw := tabwriter.NewWriter(e.out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, header)
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	tw.Flush()
}

// Commands lists every command with its usage line, for help output.
func Commands() []string {
	var out []string
	for name, c := range commands {
		out = append(out, fmt.Sprintf("  %-22s %s", name, c.usage))
	}
	sort.Strings(out)
	return out
}

// Known reports whether name is a command.
func Known(name string) bool { _, ok := commands[name]; return ok }

// Execute runs a command in the server that serves c.
func Execute(c *coord.Coordinator, req Request) Response {
	return execute(c, req, false)
}

// ExecuteOffline runs a command on a store no server holds (c was opened
// by the command itself). What only the server's own flags say, c doesn't
// know, and commands say so rather than guess.
func ExecuteOffline(c *coord.Coordinator, req Request) Response {
	return execute(c, req, true)
}

func execute(c *coord.Coordinator, req Request, offline bool) Response {
	cmd, ok := commands[req.Cmd]
	if !ok {
		return Response{Error: fmt.Sprintf("unknown command %q", req.Cmd)}
	}
	fs := flag.NewFlagSet(req.Cmd, flag.ContinueOnError)
	var ferr bytes.Buffer
	fs.SetOutput(&ferr)
	if cmd.flags != nil {
		cmd.flags(fs)
	}
	// Accept positional arguments before or after flags.
	var pos []string
	args := req.Args
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return Response{Error: fmt.Sprintf("%v\nusage: hyperspace %s %s", err, req.Cmd, cmd.usage)}
		}
		args = fs.Args()
		if len(args) > 0 {
			pos, args = append(pos, args[0]), args[1:]
		}
	}
	e := &env{c: c, caller: req.Caller, out: &bytes.Buffer{}, offline: offline}
	if err := cmd.run(e, fs, pos); err != nil {
		return Response{Output: e.out.String(), Error: err.Error()}
	}
	return Response{Output: e.out.String()}
}

func need(args []string, n int, usage string) error {
	if len(args) != n {
		return fmt.Errorf("usage: %s", usage)
	}
	return nil
}

// Serve listens on the control socket and executes requests until the
// listener is closed.
func Serve(path string, c *coord.Coordinator) (net.Listener, error) {
	os.Remove(path) // a stale socket from an unclean exit
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(60 * time.Second))
				var req Request
				if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&req); err != nil {
					json.NewEncoder(conn).Encode(Response{Error: "bad request"})
					return
				}
				req.Caller = peerCaller(conn)
				json.NewEncoder(conn).Encode(Execute(c, req))
			}()
		}
	}()
	return l, nil
}

// peerCaller names the process at the other end of a control-socket
// connection, from the kernel's record of it: "<user>@<host>", or
// "uid<N>@<host>" when the uid has no name here.
func peerCaller(conn net.Conn) string {
	host, _ := os.Hostname()
	uid, err := peerUID(conn)
	if err != nil {
		return "unknown@" + host
	}
	return uidName(uid) + "@" + host
}

func uidName(uid int) string {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil && u.Username != "" {
		return u.Username
	}
	return "uid" + strconv.Itoa(uid)
}

// ErrNoServer means no server is listening on the control socket.
var ErrNoServer = errors.New("hostctl: no running server")

// Call sends a request to a running server.
func Call(path string, req Request) (Response, error) {
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return Response{}, ErrNoServer
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return Response{}, err
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return Response{}, err
	}
	return resp, nil
}
