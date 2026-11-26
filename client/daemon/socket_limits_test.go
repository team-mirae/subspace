// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// A request is read up to maxRequest and no further (finding #90).
func TestSocketRequestSize(t *testing.T) {
	d := testDaemon(t)
	d.peerUID = func(net.Conn) (int, error) { return os.Geteuid() + 12345, nil }
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() { d.serveConn(a, false); close(done) }()
	wrote := make(chan int, 1)
	go func() {
		// A megabyte of name: the pipe hands over only what the daemon reads.
		n, _ := b.Write(append([]byte(`{"cmd":"status","name":"`), bytes.Repeat([]byte("a"), 1<<20)...))
		wrote <- n
	}()
	var resp Response
	if err := json.NewDecoder(b).Decode(&resp); err != nil {
		t.Fatalf("no answer to a request that is too large: %v", err)
	}
	if !strings.Contains(resp.Error, "too large") {
		t.Fatalf("answer to a request of a megabyte: error %q", resp.Error)
	}
	<-done
	b.Close()
	if n := <-wrote; n > maxRequest+1 {
		t.Fatalf("the daemon read %d bytes of one request, want at most %d", n, maxRequest+1)
	}

	// One just under the limit is a request like any other.
	name := strings.Repeat("a", maxRequest-1024)
	if r := askAs(t, d, os.Geteuid()+12345, nil, false, Request{Cmd: "status", Name: name}); r.Error != "" {
		t.Fatalf("a request of %d bytes: %s", len(name), r.Error)
	}
}

// Each kind of caller has its own number of connections served at a time:
// the group can't keep root out, and neither waits behind the gate socket.
func TestSocketCallerLimits(t *testing.T) {
	old := maxCallers
	maxCallers = [callerKinds]int{callerRoot: 1, callerGroup: 2, callerGate: 1}
	defer func() { maxCallers = old }()

	d := testDaemon(t)
	member := os.Geteuid() + 12345
	var mu sync.Mutex
	uids := map[net.Conn]int{}
	d.peerUID = func(c net.Conn) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return uids[c], nil
	}
	// open connects a caller; the returned function ends its connection and
	// waits for the daemon to be done with it.
	open := func(uid int, gate bool) (net.Conn, func()) {
		a, b := net.Pipe()
		mu.Lock()
		uids[a] = uid
		mu.Unlock()
		done := make(chan struct{})
		go func() { d.serveConn(a, gate); close(done) }()
		return b, func() { b.Close(); <-done }
	}
	ask := func(uid int, gate bool, cmd string) Response {
		t.Helper()
		b, end := open(uid, gate)
		defer end()
		go json.NewEncoder(b).Encode(Request{Cmd: cmd})
		var resp Response
		b.SetReadDeadline(time.Now().Add(5 * time.Second))
		if err := json.NewDecoder(b).Decode(&resp); err != nil {
			t.Fatalf("%s as uid %d (gate socket %v): %v", cmd, uid, gate, err)
		}
		return resp
	}
	served := func(kind, want int) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			d.callMu.Lock()
			n := d.callers[kind]
			d.callMu.Unlock()
			if n == want {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%d callers of kind %d being served, want %d", n, kind, want)
			}
		}
	}

	// Two group members connect and send nothing.
	_, end1 := open(member, false)
	_, end2 := open(member, false)
	served(callerGroup, 2)
	if r := ask(member, false, "status"); r.Error != errBusy.Error() {
		t.Fatalf("a third group caller: error %q, want %q", r.Error, errBusy)
	}
	if r := ask(0, false, "status"); r.Error != "" {
		t.Fatalf("root while the group's connections are used up: %s", r.Error)
	}
	if r := ask(member, true, "gate"); r.Error == errBusy.Error() || r.Error == "" {
		t.Fatalf("the gate socket while the group's connections are used up: error %q, want the gate command's own", r.Error)
	}

	// The gate socket's one connection held: the CLI socket is as it was.
	_, endGate := open(member, true)
	served(callerGate, 1)
	if r := ask(member, true, "gate"); r.Error != errBusy.Error() {
		t.Fatalf("a second gate caller: error %q, want %q", r.Error, errBusy)
	}
	if r := ask(0, false, "status"); r.Error != "" {
		t.Fatalf("root while the gate socket is busy: %s", r.Error)
	}

	// A place that is given back is taken again.
	end1()
	served(callerGroup, 1)
	if r := ask(member, false, "status"); r.Error != "" {
		t.Fatalf("a group caller after one left: %s", r.Error)
	}
	end2()
	endGate()
	served(callerGroup, 0)
	served(callerGate, 0)
	served(callerRoot, 0)
}
