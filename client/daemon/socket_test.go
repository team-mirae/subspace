// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAuthorize(t *testing.T) {
	type tc struct {
		req                          Request
		privileged, enrolled, gateOK bool
		want                         bool
	}
	up := Request{Cmd: "up"}
	enroll := Request{Cmd: "up", Server: "https://evil.example", CAFile: "/tmp/ca.pem", Tranche: "t"}
	cases := []tc{
		// Root may do anything on the CLI socket.
		{req: enroll, privileged: true, want: true},
		{req: Request{Cmd: "logout"}, privileged: true, enrolled: true, want: true},
		{req: Request{Cmd: "reexec"}, privileged: true, want: true},
		{req: Request{Cmd: "release"}, privileged: true, want: true},
		{req: Request{Cmd: "cert", Name: "web"}, privileged: true, want: true},
		{req: Request{Cmd: "sshhost", Key: "k"}, privileged: true, want: true},
		{req: Request{Cmd: "sshserver", Name: "off"}, privileged: true, want: true},
		{req: Request{Cmd: "rename", Name: "studio"}, privileged: true, enrolled: true, want: true},
		// Group members: the read-only and day-to-day commands.
		{req: Request{Cmd: "status"}, want: true},
		{req: Request{Cmd: "root"}, want: true},
		{req: Request{Cmd: "gate"}, want: true},
		{req: Request{Cmd: "sshcert"}, want: true},
		{req: Request{Cmd: "down"}, enrolled: true, want: true},
		{req: up, enrolled: true, want: true},
		{req: Request{Cmd: "release", Name: "check"}, want: true},
		{req: Request{Cmd: "sshserver"}, want: true},
		{req: Request{Cmd: "sshserver", Name: "status"}, want: true},
		// ...but nothing that picks the coordinator or changes trust.
		{req: up, enrolled: false},
		{req: enroll, enrolled: false},
		{req: enroll, enrolled: true},
		{req: Request{Cmd: "up", Server: "https://same.example"}, enrolled: true},
		{req: Request{Cmd: "up", CAFile: "/tmp/ca.pem"}, enrolled: true},
		{req: Request{Cmd: "up", Name: "x"}, enrolled: true},
		{req: Request{Cmd: "logout"}, enrolled: true},
		{req: Request{Cmd: "reexec"}},
		{req: Request{Cmd: "release"}},
		{req: Request{Cmd: "release", Name: "stage"}},
		{req: Request{Cmd: "cert", Name: "web"}},
		{req: Request{Cmd: "sshhost", Key: "k"}},
		{req: Request{Cmd: "sshserver", Name: "on"}},
		{req: Request{Cmd: "sshserver", Name: "off"}},
		{req: Request{Cmd: "rename", Name: "studio"}, enrolled: true},
		{req: Request{Cmd: "bogus"}},
		{req: Request{Cmd: "bogus"}, privileged: true},
		// The gate socket answers gate only, whoever asks.
		{req: Request{Cmd: "gate"}, gateOK: true, want: true},
		{req: Request{Cmd: "gate"}, gateOK: true, privileged: true, want: true},
		{req: Request{Cmd: "status"}, gateOK: true},
		{req: up, gateOK: true, enrolled: true},
		{req: enroll, gateOK: true, privileged: true},
		{req: Request{Cmd: "sshcert"}, gateOK: true},
	}
	for _, c := range cases {
		err := authorize(c.req, c.privileged, c.enrolled, c.gateOK)
		if (err == nil) != c.want {
			t.Errorf("authorize(%+v, privileged=%v, enrolled=%v, gate=%v) = %v, want allowed=%v",
				c.req, c.privileged, c.enrolled, c.gateOK, err, c.want)
		}
	}
}

// askAs sends req through the socket handler as a caller with the given
// peer credentials and returns the answer.
func askAs(t *testing.T, d *Daemon, uid int, credErr error, gateOnly bool, req Request) Response {
	t.Helper()
	d.peerUID = func(net.Conn) (int, error) { return uid, credErr }
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() { d.serveConn(a, gateOnly); close(done) }()
	go json.NewEncoder(b).Encode(req)
	var resp Response
	if err := json.NewDecoder(b).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	b.Close()
	<-done
	return resp
}

// TestServeConnCredentials runs requests through the socket handler with
// injected peer credentials.
func TestServeConnCredentials(t *testing.T) {
	d, err := New(Config{StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(uid int, credErr error, gateOnly bool, req Request) Response {
		t.Helper()
		return askAs(t, d, uid, credErr, gateOnly, req)
	}
	other := os.Geteuid() + 12345
	if r := ask(other, nil, false, Request{Cmd: "status"}); r.Error != "" {
		t.Fatalf("member status: %s", r.Error)
	}
	for _, req := range []Request{
		{Cmd: "up", Server: "https://evil.example", Tranche: "t"},
		{Cmd: "logout"},
		{Cmd: "reexec"},
		{Cmd: "cert", Name: "web"},
	} {
		if r := ask(other, nil, false, req); r.Error != errNeedsRoot.Error() {
			t.Errorf("member %s: error %q, want %q", req.Cmd, r.Error, errNeedsRoot)
		}
		// Unknown credentials count as unprivileged.
		if r := ask(0, errors.New("no creds"), false, req); r.Error != errNeedsRoot.Error() {
			t.Errorf("no-cred %s: error %q, want %q", req.Cmd, r.Error, errNeedsRoot)
		}
	}
	// Root reaches the handler (logout on an empty state just resets it).
	if r := ask(0, nil, false, Request{Cmd: "logout"}); r.Error != "" {
		t.Errorf("root logout: %s", r.Error)
	}
	// The gate socket refuses everything but gate, even for root.
	if r := ask(0, nil, true, Request{Cmd: "logout"}); r.Error == "" || r.Error == errNeedsRoot.Error() {
		t.Errorf("gate socket logout: error %q", r.Error)
	}
	if r := ask(other, nil, true, Request{Cmd: "gate"}); strings.Contains(r.Error, "only answers") || r.Error == errNeedsRoot.Error() {
		t.Errorf("gate socket gate: %q", r.Error)
	}
}

// TestPeerUID checks the platform credential lookup on a real socket.
func TestPeerUID(t *testing.T) {
	dir, err := os.MkdirTemp("", "ss")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := net.Dial("unix", filepath.Join(dir, "s"))
		if err == nil {
			defer c.Close()
			c.Read(make([]byte, 1))
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	uid, err := peerUID(c)
	if err != nil {
		if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
			t.Skipf("peer credentials unavailable here: %v", err)
		}
		t.Fatal(err)
	}
	if uid != os.Geteuid() {
		t.Fatalf("peerUID = %d, want %d", uid, os.Geteuid())
	}
}

// The code of an enrollment that waits for approval is root's: whoever
// types it on the approval page owns the node. A member of the CLI's group
// may ask for status and must not get it (finding #40).
func TestStatusHidesEnrollCodeFromGroup(t *testing.T) {
	d := testDaemon(t)
	until := time.Now().Add(10 * time.Minute)
	d.mu.Lock()
	d.enroll = &EnrollInfo{UserCode: "BCDF-GHJK", VerificationURL: "https://hyperspace.example/device", ExpiresAt: until,
		Fingerprint: "0123-4567-89AB-CDEF-0123-4567-89AB-CDEF"}
	d.mu.Unlock()
	other := os.Geteuid() + 12345
	for _, req := range []Request{{Cmd: "status"}, {Cmd: "sshserver"}, {Cmd: "sshserver", Name: "status"}, {Cmd: "down"}} {
		for _, who := range []struct {
			name    string
			uid     int
			credErr error
		}{{"a group member", other, nil}, {"a caller without credentials", 0, errors.New("no creds")}} {
			r := askAs(t, d, who.uid, who.credErr, false, req)
			e := r.Status.Enroll
			if r.Error != "" || e == nil {
				t.Fatalf("%s %s: error %q, pending enrollment %v; want the status with a pending enrollment", req.Cmd, who.name, r.Error, e)
			}
			if e.UserCode != "" || e.VerificationURL != "" {
				t.Errorf("%s as %s returned the enrollment code %q and page %q", req.Cmd, who.name, e.UserCode, e.VerificationURL)
			}
			if !e.ExpiresAt.Equal(until) || e.Fingerprint == "" {
				t.Errorf("%s as %s: pending enrollment %+v lost its expiry or fingerprint", req.Cmd, who.name, e)
			}
		}
	}
	// Root, who started it, sees it whole; and hiding it changed nothing.
	if e := askAs(t, d, 0, nil, false, Request{Cmd: "status"}).Status.Enroll; e == nil || e.UserCode != "BCDF-GHJK" || e.VerificationURL == "" {
		t.Fatalf("root's status: pending enrollment %+v, want the code and page", e)
	}
}
