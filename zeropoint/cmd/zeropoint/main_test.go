// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/zeropoint/gate"
)

// fakeDaemon answers the gate socket with handle, which gets each request
// line as the daemon would read it.
func fakeDaemon(t *testing.T, handle func(line []byte, c net.Conn)) string {
	t.Helper()
	// A short path: unix socket names are limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "zp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "gate.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadBytes('\n')
				if err == nil {
					handle(line, c)
				}
			}()
		}
	}()
	return sock
}

// Finding G4, the gate socket. zeropoint names the version it holds; a
// daemon that knows the field may answer "unchanged", and one from before
// v0.5.8, which ignores it, answers in full as it always did.
func TestDaemonSource(t *testing.T) {
	cfg := api.GateConfig{Version: 7, GateDomain: "zeropoint.test", LeaseExpires: time.Now().Add(10 * time.Minute).UTC().Truncate(time.Second)}
	ctx := context.Background()

	// A v0.5.7 daemon: its request type has no known_version, and unknown
	// fields are ignored when it decodes.
	var seen atomic.Value
	old := fakeDaemon(t, func(line []byte, c net.Conn) {
		seen.Store(string(line))
		var req struct {
			Cmd string `json:"cmd"`
		}
		if json.Unmarshal(line, &req) != nil || req.Cmd != "gate" {
			json.NewEncoder(c).Encode(map[string]string{"error": "unknown command"})
			return
		}
		json.NewEncoder(c).Encode(map[string]any{"status": map[string]any{}, "gate": cfg})
	})
	for _, known := range []uint64{0, 7, 99} {
		got, err := daemonSource(old)(ctx, known)
		if err != nil || got.Version != 7 || got.GateDomain != "zeropoint.test" || !got.LeaseExpires.Equal(cfg.LeaseExpires) {
			t.Fatalf("old daemon, known %d: %+v %v", known, got, err)
		}
	}
	if line := seen.Load().(string); !strings.Contains(line, `"known_version":99`) || !strings.Contains(line, `"cmd":"gate"`) {
		t.Fatalf("request with a known version: %s", line)
	}
	daemonSource(old)(ctx, 0)
	if line := seen.Load().(string); strings.TrimSpace(line) != `{"cmd":"gate"}` {
		t.Fatalf("request for the whole configuration should be what v0.5.7 sent: %s", line)
	}

	// A daemon that knows the field.
	held := make(chan struct{})
	daemon := fakeDaemon(t, func(line []byte, c net.Conn) {
		var req gateRequest
		json.Unmarshal(line, &req)
		switch req.KnownVersion {
		case 7:
			json.NewEncoder(c).Encode(map[string]any{"status": map[string]any{}, "unchanged": true})
		case 8:
			json.NewEncoder(c).Encode(map[string]string{"error": "coordinator unreachable"})
		case 9: // held until the caller goes away
			c.Read(make([]byte, 1))
			close(held)
		case 10:
			json.NewEncoder(c).Encode(map[string]any{}) // neither
		default:
			json.NewEncoder(c).Encode(map[string]any{"gate": cfg})
		}
	})
	src := daemonSource(daemon)
	if got, err := src(ctx, 0); err != nil || got.Version != 7 {
		t.Fatalf("whole configuration: %+v %v", got, err)
	}
	if got, err := src(ctx, 6); err != nil || got.Version != 7 {
		t.Fatalf("another version: %+v %v", got, err)
	}
	if got, err := src(ctx, 7); !errors.Is(err, gate.ErrUnchanged) || got != nil {
		t.Fatalf("same version: %+v %v", got, err)
	}
	if _, err := src(ctx, 8); err == nil || !strings.Contains(err.Error(), "coordinator unreachable") {
		t.Fatalf("daemon error: %v", err)
	}
	if _, err := src(ctx, 10); err == nil || errors.Is(err, gate.ErrUnchanged) {
		t.Fatalf("an answer with nothing in it: %v", err)
	}
	// A held call ends when the gate stops, not a minute and a half later.
	stop, cancel := context.WithCancel(ctx)
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	if _, err := src(stop, 9); !errors.Is(err, context.Canceled) {
		t.Fatalf("held call after cancel: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("a held call outlived its context by %s", d)
	}
	select {
	case <-held:
	case <-time.After(2 * time.Second):
		t.Fatal("the daemon's end of a cancelled call stayed open")
	}
	// No daemon at all.
	if _, err := daemonSource(filepath.Join(t.TempDir(), "none.sock"))(ctx, 0); err == nil {
		t.Fatal("no socket, no error")
	}
}
