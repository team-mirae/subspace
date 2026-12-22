// SPDX-License-Identifier: BSD-2-Clause

package tun

import (
	"syscall"
	"testing"
	"time"
)

// ReadWaiting takes what is there, a packet at a time and in order, and
// neither waits nor gets in the way of the Read that does.
func TestReadWaiting(t *testing.T) {
	// A pair of datagram sockets does what matters here as a TUN does.
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	os := func(p string) {
		t.Helper()
		if _, err := syscall.Write(fds[1], []byte(p)); err != nil {
			t.Fatal(err)
		}
	}
	d, err := newLinuxTUN(fds[0], "t0")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	defer syscall.Close(fds[1])

	buf := make([]byte, 2048)
	waiting := func(want string) {
		t.Helper()
		if n, ok := d.ReadWaiting(buf); string(buf[:n]) != want || ok != (want != "") {
			t.Fatalf("got %q (%v), want %q", buf[:n], ok, want)
		}
	}
	waiting("")
	os("first")
	os("second")
	os("third")
	if n, err := d.Read(buf); err != nil || string(buf[:n]) != "first" {
		t.Fatalf("Read: %q, %v", buf[:n], err)
	}
	waiting("second")
	waiting("third")
	waiting("")

	// A Read after it still waits for the next packet.
	got := make(chan string, 1)
	go func() {
		n, _ := d.Read(buf)
		got <- string(buf[:n])
	}()
	select {
	case p := <-got:
		t.Fatalf("Read returned %q with nothing there", p)
	case <-time.After(50 * time.Millisecond):
	}
	os("late")
	select {
	case p := <-got:
		if p != "late" {
			t.Fatalf("Read: %q", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read never saw the packet")
	}

	d.Close()
	if n, ok := d.ReadWaiting(buf); n != 0 || ok {
		t.Fatalf("%d bytes from a closed device (%v)", n, ok)
	}
}
