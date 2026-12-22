// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/core/api"
)

// The key made for one login is removed also when a signal ends the login:
// subspace ssh hands the signal to ssh, waits for it, cleans up and ends the
// way ssh did: with its status, or by the same signal.
func TestSSHKeyRemovedOnSignal(t *testing.T) {
	const helper = "SUBSPACE_TEST_SSH_SOCKET"
	if socket := os.Getenv(helper); socket != "" { // the subspace ssh under test
		t.Fatal(cmdSSH([]string{"--socket", socket, "root@web"}))
	}

	dir, err := os.MkdirTemp("", "sshsig") // short: it holds a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	tmp, bin, started := filepath.Join(dir, "tmp"), filepath.Join(dir, "bin"), filepath.Join(dir, "started")
	os.Mkdir(tmp, 0o700)
	os.Mkdir(bin, 0o700)
	// Stands in for ssh: says it runs, and exits with 3 on a signal. It also
	// ends with this test's directory, so a failure leaves nothing running.
	script := "#!/bin/sh\ntrap 'exit 3' HUP INT TERM QUIT\n: > " + started + "\nwhile [ -d " + tmp + " ]; do sleep 0.05; done\n"
	socket := filepath.Join(dir, "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			json.NewDecoder(c).Decode(&daemon.Request{})
			json.NewEncoder(c).Encode(daemon.Response{
				Status: daemon.Status{Running: true, Peers: []daemon.PeerInfo{{Name: "web", MeshIP: "10.96.1.2"}}},
				SSH:    &api.SSHCertResponse{Certificate: "c", KnownHosts: "k", FQDN: "web.cloud.mesh.test", Address: "10.96.1.2"},
			})
			c.Close()
		}
	}()
	keys := func() []string { m, _ := filepath.Glob(filepath.Join(tmp, "subspace-ssh-*", "id")); return m }

	// The second stand-in dies of the signal, as ssh does while it connects.
	dies := "#!/bin/sh\n: > " + started + "\nexec sleep 20\n"
	for _, c := range []struct {
		s      syscall.Signal
		script string
		status int            // what subspace ssh exits with, or
		by     syscall.Signal // the signal it dies of
	}{
		{syscall.SIGHUP, script, 3, 0},
		{syscall.SIGINT, script, 3, 0},
		{syscall.SIGTERM, script, 3, 0},
		{syscall.SIGQUIT, script, 3, 0},
		{syscall.SIGHUP, dies, -1, syscall.SIGHUP},
		{syscall.SIGINT, dies, -1, syscall.SIGINT},
		{syscall.SIGTERM, dies, -1, syscall.SIGTERM},
		{syscall.SIGQUIT, dies, 128 + int(syscall.SIGQUIT), 0},
	} {
		s := c.s
		if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(c.script), 0o755); err != nil {
			t.Fatal(err)
		}
		os.Remove(started)
		cmd := exec.Command(os.Args[0], "-test.run=^TestSSHKeyRemovedOnSignal$")
		cmd.Env = append(os.Environ(), helper+"="+socket, "TMPDIR="+tmp, "PATH="+bin+":/usr/bin:/bin")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		up := false
		for i := 0; i < 500 && !up; i++ {
			time.Sleep(20 * time.Millisecond)
			_, err := os.Stat(started)
			up = err == nil
		}
		if !up || len(keys()) != 1 {
			cmd.Process.Kill()
			cmd.Wait()
			t.Fatalf("setup: ssh started: %v, keys %v", up, keys())
		}
		cmd.Process.Signal(s)
		err := cmd.Wait()
		ee, ok := errors.AsType[*exec.ExitError](err)
		if !ok {
			t.Fatalf("%v: ended with %v", s, err)
		}
		if ws := ee.Sys().(syscall.WaitStatus); ee.ExitCode() != c.status || c.by != 0 && ws.Signal() != c.by {
			t.Errorf("%v: ended with %v, want status %d or signal %v", s, err, c.status, c.by)
		}
		if left := keys(); len(left) != 0 {
			t.Errorf("%v: the key is still there: %v", s, left)
			os.RemoveAll(filepath.Dir(left[0]))
		}
	}
}
