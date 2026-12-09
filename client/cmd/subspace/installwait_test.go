// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
)

// install waits for the daemon it started: a `subspace up` right after it
// found no daemon on macOS, where launchd starts it a moment later.
func TestWaitDaemon(t *testing.T) {
	dir, err := os.MkdirTemp("", "sw")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s.sock")

	start := time.Now()
	waitDaemon(sock, 300*time.Millisecond)
	if d := time.Since(start); d < 300*time.Millisecond || d > 3*time.Second {
		t.Errorf("no daemon: waited %v, want about the limit", d)
	}

	go func() {
		time.Sleep(400 * time.Millisecond)
		l, err := net.Listen("unix", sock)
		if err != nil {
			return
		}
		defer l.Close()
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var req daemon.Request
		json.NewDecoder(c).Decode(&req)
		json.NewEncoder(c).Encode(daemon.Response{})
	}()
	start = time.Now()
	waitDaemon(sock, 10*time.Second)
	if d := time.Since(start); d < 400*time.Millisecond || d > 5*time.Second {
		t.Errorf("daemon starting late: returned after %v", d)
	}
}
