// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// When the kernel's word that no local port is left has had its time, one
// request asks again, however many come before it has its answer: each search
// goes through all ports. When it gets one, the others may ask as well.
func TestOneRequestAsksForAPortAgain(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}})
	up := w.g.routes[host].up
	asked, answer := make(chan struct{}, 8), make(chan error)
	up.connect = func(ctx context.Context, _, _ string) (net.Conn, error) {
		asked <- struct{}{}
		select {
		case err := <-answer:
			if err != nil {
				return nil, err
			}
			c, _ := net.Pipe()
			return c, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	over := func() *noPort { return &noPort{at: time.Now().Add(-noPortFor), err: syscall.EADDRNOTAVAIL} }
	dial := func(ctx context.Context) chan error {
		done := make(chan error, 1)
		go func() {
			c, err := up.dial(ctx, "tcp", "")
			if err == nil {
				c.Close()
			}
			done <- err
		}()
		return done
	}
	gone, leave := context.WithCancel(context.Background())
	leave() // these don't stay for the second they would have to wait

	up.noPort.Store(over())
	first := dial(context.Background())
	<-asked
	for range 5 {
		if err := <-dial(gone); !errors.As(err, new(*noPort)) {
			t.Fatalf("while one request asks another got %v, want the word there is", err)
		}
	}
	if len(asked) != 0 {
		t.Fatalf("%d more asked meanwhile", len(asked))
	}
	answer <- nil
	if err := <-first; err != nil {
		t.Fatalf("the one that asked: %v", err)
	}
	next := dial(context.Background())
	<-asked
	answer <- nil
	if err := <-next; err != nil {
		t.Fatal(err)
	}

	up.noPort.Store(over())
	again := dial(context.Background())
	<-asked
	answer <- syscall.EADDRNOTAVAIL
	eventually(t, "the kernel's new word", func() bool { n := up.noPort.Load(); return n != nil && time.Since(n.at) < noPortFor })
	if err := <-again; !errors.As(err, new(*noPort)) {
		t.Fatalf("still no port: %v", err)
	}
}

// Once the kernel has local ports again, a page gets all its connections,
// however long ago it had none.
func TestPageAfterNoLocalPort(t *testing.T) {
	for _, ago := range []time.Duration{noPortFor + 100*time.Millisecond, time.Hour} {
		t.Run(ago.String(), func(t *testing.T) {
			t.Parallel()
			const host = "app.midway.test"
			w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Rate: "1000/s"})
			w.answer = func(http.ResponseWriter, *http.Request) bool { time.Sleep(50 * time.Millisecond); return true }
			up := w.g.routes[host].up
			connect := up.connect
			up.connect = func(ctx context.Context, network, addr string) (net.Conn, error) {
				time.Sleep(20 * time.Millisecond) // the target's distance
				return connect(ctx, network, addr)
			}
			up.noPort.Store(&noPort{at: time.Now().Add(-ago), err: syscall.EADDRNOTAVAIL})
			start := time.Now()
			if bad := pageOf(w, host, 40); bad != 0 {
				t.Errorf("%d parts of 40 failed", bad)
			}
			if took := time.Since(start); ago > 2*noPortFor && took > noPortFor/2 {
				t.Errorf("the page took %v", took.Round(time.Millisecond))
			}
		})
	}
}

// A target with few workers is no exception when there is no local port left:
// requests share the connections that its route has.
func TestFewWorkersAndNoLocalPort(t *testing.T) {
	const host = "app.midway.test"
	w := newWorld(t, api.GateRoute{Host: host, Access: "public", Paths: []string{"/"}, Rate: "1000/s"})
	w.answer = func(http.ResponseWriter, *http.Request) bool { time.Sleep(20 * time.Millisecond); return true }
	up := w.g.routes[host].up
	connect := up.connect
	var none atomic.Bool
	up.connect = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if none.Load() {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.EADDRNOTAVAIL)}
		}
		return connect(ctx, network, addr)
	}
	up.few.Store(&fewWorkers{at: time.Now(), held: 1000})
	if bad := pageOf(w, host, 10); bad != 0 {
		t.Fatalf("%d parts of 10 failed", bad)
	}
	none.Store(true)
	for page := range 3 {
		if bad := pageOf(w, host, 20); bad != 0 {
			t.Errorf("page %d without a port left: %d parts of 20 failed", page+1, bad)
		}
	}
}
