// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package tun

import (
	"bytes"
	"os"
	"sync"
	"syscall"
	"testing"
)

// pipeTUN is the real darwinTUN on a pipe: a utun needs root, but the
// framing code doesn't care what the descriptor is.
func pipeTUN(t testing.TB) (in, out *darwinTUN) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	return newDarwinTUN(r, "utunX"), newDarwinTUN(w, "utunX")
}

// Findings P6: reading into the device's 65535-byte buffer allocated 64 KB
// for every outbound packet, and every write allocated the packet again.
// Both keep one buffer now.
func TestReadWriteDoNotAllocate(t *testing.T) {
	in, out := pipeTUN(t)
	pkt := make([]byte, 1280)
	pkt[0] = 0x45
	for i := range pkt[1:] {
		pkt[1+i] = byte(i)
	}
	buf := make([]byte, 65535)
	roundTrip := func() {
		if n, err := out.Write(pkt); err != nil || n != len(pkt) {
			t.Fatalf("write: %d, %v", n, err)
		}
		n, err := in.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], pkt) {
			t.Fatalf("read: %d bytes, %v", n, err)
		}
	}
	roundTrip() // the first packet sizes the kept buffers
	if n := testing.AllocsPerRun(200, roundTrip); n != 0 {
		t.Fatalf("a packet written and read back allocates %v times", n)
	}
	// The frame carries the address family of the packet.
	v6 := make([]byte, 60)
	v6[0] = 0x60
	if _, err := out.Write(v6); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 128)
	n, err := in.f.Read(frame)
	if err != nil || n != len(v6)+utunHeader || !bytes.Equal(frame[:utunHeader], []byte{0, 0, 0, syscall.AF_INET6}) {
		t.Fatalf("IPv6 frame: % x (%v)", frame[:min(n, 8)], err)
	}
	if n, err := out.Write(nil); n != 0 || err != nil {
		t.Fatalf("empty write: %d, %v", n, err)
	}
}

// ReadWaiting takes what is there, and doesn't wait.
func TestReadWaiting(t *testing.T) {
	in, out := pipeTUN(t)
	buf := make([]byte, 1500)
	if n, ok := in.ReadWaiting(buf); ok || n != 0 {
		t.Fatalf("%d bytes of nothing", n)
	}
	pkt := bytes.Repeat([]byte{0x45}, 100)
	round := func() {
		if _, err := out.Write(pkt); err != nil {
			t.Fatal(err)
		}
		if n, ok := in.ReadWaiting(buf); !ok || !bytes.Equal(buf[:n], pkt) {
			t.Fatalf("%v, %x", ok, buf[:n])
		}
	}
	round()
	if n := testing.AllocsPerRun(200, round); n != 0 {
		t.Errorf("%v allocations", n)
	}
	out.Write(pkt)
	if n, err := in.Read(buf); err != nil || n != len(pkt) {
		t.Fatalf("Read after it: %d, %v", n, err)
	}
	in.Close()
	if _, ok := in.ReadWaiting(buf); ok {
		t.Fatal("read from a closed one")
	}
}

// The device writes from two goroutines (packets from peers, and its own
// ICMP errors): frames must not mix.
func TestConcurrentWrites(t *testing.T) {
	in, out := pipeTUN(t)
	const writers, each = 4, 200
	var wg sync.WaitGroup
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pkt := bytes.Repeat([]byte{byte(0x40 + w)}, 100+w)
			for range each {
				if _, err := out.Write(pkt); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// A pipe is a byte stream (a utun keeps packet boundaries), so read
		// frame by frame: the length follows from the first packet byte.
		frame := make([]byte, 256)
		for range writers * each {
			if _, err := readFull(in.f, frame[:utunHeader+1]); err != nil {
				t.Error(err)
				return
			}
			size := 100 + int(frame[utunHeader]-0x40)
			if _, err := readFull(in.f, frame[utunHeader+1:utunHeader+size]); err != nil {
				t.Error(err)
				return
			}
			if !bytes.Equal(frame[utunHeader:utunHeader+size], bytes.Repeat([]byte{frame[utunHeader]}, size)) {
				t.Error("two writers' frames are mixed")
				return
			}
		}
	}()
	wg.Wait()
	<-done
}

func readFull(f *os.File, p []byte) (int, error) {
	got := 0
	for got < len(p) {
		n, err := f.Read(p[got:])
		if err != nil {
			return got, err
		}
		got += n
	}
	return got, nil
}

// Findings #126: the utun descriptor was inherited by every program the
// daemon starts.
func TestControlSocketIsCloseOnExec(t *testing.T) {
	fd, err := controlSocket()
	if err != nil {
		t.Skipf("no PF_SYSTEM control socket here: %v", err)
	}
	defer syscall.Close(fd)
	flags, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if e != 0 {
		t.Fatal(e)
	}
	if flags&syscall.FD_CLOEXEC == 0 {
		t.Fatal("the utun control socket is not close-on-exec")
	}
}
