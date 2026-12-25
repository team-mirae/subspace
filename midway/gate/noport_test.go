// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/team-mirae/subspace/core/api"
)

// A kernel that has no local port left for an upstream is asked for one once a
// second, not by every request. A request that needs a connection meanwhile
// gets the one another request is done with. Where there is none it fails, and
// the log has one line for all that do.
func TestNoLocalPortLeft(t *testing.T) {
	const host, requests = "app.midway.test", 20
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Rate: "1000/s"})
	up := w.g.routes[host].up
	connect := up.connect
	var none atomic.Bool
	var asked atomic.Int32
	up.connect = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !none.Load() {
			return connect(ctx, network, addr)
		}
		asked.Add(1)
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.EADDRNOTAVAIL)}
	}
	get := func() int { return w.do("GET", host, "/", nil, "").Code }
	// crowd has one request ask the kernel, and then many more need a
	// connection as well; it returns their answers.
	crowd := func(meanwhile func()) map[int]int {
		up.noPort.Store(nil)
		asked.Store(0)
		answers := make(chan int, requests)
		go func() { answers <- get() }()
		eventually(t, "the kernel to be asked", func() bool { return up.noPort.Load() != nil })
		for range requests - 1 {
			go func() { answers <- get() }()
		}
		meanwhile()
		codes := map[int]int{}
		for range requests {
			codes[<-answers]++
		}
		if n := asked.Load(); n > requests/2 { // (one, but for a machine that stalls)
			t.Errorf("%d requests asked the kernel %d times", requests, n)
		}
		return codes
	}

	if code := get(); code != http.StatusOK { // its connection stays, idle
		t.Fatalf("status %d", code)
	}
	none.Store(true)
	if code := get(); code != http.StatusOK || asked.Load() != 0 {
		t.Fatalf("with an idle connection: status %d, the kernel asked %d times", code, asked.Load())
	}
	held := make(chan struct{})
	go func() { // now it has a request
		defer close(held)
		w.do("GET", host, "/hold", nil, "")
	}()
	eventually(t, "the connection to be in use", func() bool { return w.held.Load() == 1 })

	if codes := crowd(func() {}); codes[http.StatusBadGateway] != requests {
		t.Errorf("without a port or a connection: %v, want %d of 502", codes, requests)
	}
	if n := strings.Count(w.log.String(), "upstream error"); n < 1 || n > int(asked.Load()) {
		t.Errorf("%d lines in the log for %d answers of the kernel's", n, asked.Load())
	}
	if codes := crowd(w.letGo); codes[http.StatusOK] != requests {
		t.Errorf("with a connection that another request is done with: %v, want %d of 200", codes, requests)
	}
	<-held
}
