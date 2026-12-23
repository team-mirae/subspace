// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
)

// Findings P4: transport padding never grows a packet past the tunnel's
// MTU. A full 1420-byte packet padded to 1424 made a 1504-byte datagram on
// an IPv6 underlay; kernel WireGuard and wireguard-go clamp, and so do we.
func TestPaddingStopsAtTheMTU(t *testing.T) {
	for _, c := range []struct{ n, mtu, want int }{
		{0, 1280, 0}, // keepalive
		{1, 1280, 16},
		{16, 1280, 16},
		{17, 1280, 32},
		{1265, 1280, 1280},
		{1279, 1280, 1280},
		{1280, 1280, 1280},
		{1419, 1420, 1420}, // would be 1424
		{1420, 1420, 1420},
		{1409, 1420, 1420},
		{1408, 1420, 1408},
		// Longer than the MTU (the interface is set larger than the device
		// was told): what is past the MTU is rounded up, as the Linux and
		// Go implementations do.
		{1281, 1280, 1296},
		{1420, 1280, 1424},
		{2560, 1280, 2560},
		{1420, 0, 1424}, // MTU unknown: the whitepaper's plain rounding
		{1419, 0, 1424},
	} {
		if got := PaddedSize(c.n, c.mtu); got != c.want {
			t.Errorf("PaddedSize(%d, mtu %d) = %d, want %d", c.n, c.mtu, got, c.want)
		}
	}
	ka, kb := newPair(t).handshake(t)
	for _, mtu := range []int{1280, 1420} {
		for n := mtu - 20; n <= mtu; n++ {
			pkt := bytes.Repeat([]byte{byte(n)}, n)
			msg, err := ka.SealMTU(nil, pkt, mtu)
			if err != nil {
				t.Fatal(err)
			}
			if inner := len(msg) - MessageTransportHeaderSize - chacha20poly1305.Overhead; inner > mtu {
				t.Fatalf("a %d-byte packet became %d bytes of plaintext on an MTU of %d", n, inner, mtu)
			}
			// The receiver gets the packet back, padding or not.
			pt, err := kb.Open(nil, msg)
			if err != nil || !bytes.Equal(pt[:n], pkt) {
				t.Fatalf("open after padding to the MTU: %v", err)
			}
		}
	}
	// Seal without an MTU still pads to 16, as before.
	msg, _ := ka.Seal(nil, make([]byte, 1419))
	if len(msg) != MessageTransportHeaderSize+1424+chacha20poly1305.Overhead {
		t.Fatalf("Seal: %d bytes", len(msg))
	}
}

// Findings #48: a session's transport keys are overwritten when it is
// wiped, and the session then refuses to seal or open instead of running on
// zero keys.
func TestKeypairWipe(t *testing.T) {
	ka, kb := newPair(t).handshake(t)
	msg, err := ka.Seal(nil, []byte("before the wipe"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kb.Open(nil, msg); err != nil {
		t.Fatal(err)
	}
	back, _ := kb.Seal(nil, []byte("reply"))
	ka.Wipe()
	if ka.send != (chacha20poly1305.Key{}) || ka.recv != (chacha20poly1305.Key{}) {
		t.Fatal("Wipe left key material in the session")
	}
	if _, err := ka.Seal(nil, []byte("after")); !errors.Is(err, ErrWiped) {
		t.Fatalf("Seal after Wipe: %v", err)
	}
	if _, err := ka.Open(nil, back); !errors.Is(err, ErrWiped) {
		t.Fatalf("Open after Wipe: %v", err)
	}
	ka.Wipe() // twice is harmless
}

// A session is wiped (expiry, removal) while other goroutines still hold it
// and seal or open: none of them may use a half-erased key. Under the race
// detector this also shows the keys are guarded.
func TestKeypairWipeWhileInUse(t *testing.T) {
	ka, kb := newPair(t).handshake(t)
	first, _ := ka.Seal(nil, []byte("confirm"))
	if _, err := kb.Open(nil, first); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 0, 256)
			pkt := []byte("a packet sealed while the session is being wiped")
			for {
				select {
				case <-stop:
					return
				default:
				}
				msg, err := ka.SealMTU(buf[:0], pkt, DefaultMTU)
				if err != nil {
					if !errors.Is(err, ErrWiped) {
						t.Errorf("seal: %v", err)
					}
					return
				}
				// Whatever was sealed was sealed under the real key.
				// (A goroutine preempted between sealing and opening can
				// fall behind the replay window: that says nothing about
				// the key.)
				pt, err := kb.Open(nil, msg)
				if errors.Is(err, ErrReplay) {
					continue
				}
				if err != nil || !bytes.HasPrefix(pt, pkt) {
					t.Errorf("a message sealed around the wipe does not open: %v", err)
					return
				}
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	ka.Wipe()
	wg.Wait()
	close(stop)
}

// Findings P6: sealing into a buffer the caller keeps and opening in place
// allocate nothing (three allocations each before).
func TestTransportDoesNotAllocate(t *testing.T) {
	ka, kb := newPair(t).handshake(t)
	pkt := make([]byte, DefaultMTU)
	out := make([]byte, 0, DefaultMTU+MessageTransportHeaderSize+chacha20poly1305.Overhead)
	if n := testing.AllocsPerRun(200, func() {
		msg, err := ka.SealMTU(out[:0], pkt, DefaultMTU)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := kb.Open(msg[MessageTransportHeaderSize:][:0], msg)
		if err != nil || len(pt) != DefaultMTU {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Fatalf("seal and open allocate %v times per packet", n)
	}
	// A forged message opened in place leaves the buffer as it was.
	msg, _ := ka.SealMTU(out[:0], pkt, DefaultMTU)
	msg[len(msg)-1] ^= 1
	before := bytes.Clone(msg)
	if _, err := kb.Open(msg[MessageTransportHeaderSize:][:0], msg); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("forged message: %v", err)
	}
	if !bytes.Equal(msg, before) {
		t.Fatal("a forged message was written over while being checked")
	}
}

// wallShifted returns t with its wall clock reading moved by d (whole
// seconds) and its monotonic reading untouched: what time.Now gives after
// the system slept for d, or after the wall clock was set. Only the OS
// sets the two apart, so the wall reading is changed in place (a time.Time
// from time.Now keeps it in its first word, seconds above bit 30); ok is
// false if this Go's time.Time is laid out differently.
func wallShifted(t time.Time, d time.Duration) (shifted time.Time, ok bool) {
	shifted = t
	(*struct {
		wall uint64
		ext  int64
		loc  *time.Location
	})(unsafe.Pointer(&shifted)).wall += uint64(d/time.Second) << 30
	return shifted, shifted.Sub(t) == 0 && shifted.Round(0).Sub(t.Round(0)) == d
}

// fakeSleeps has sleepTotal answer *total (ok: a boot clock can be read)
// until the test ends, with the log started over a second before from.
func fakeSleeps(t *testing.T, from time.Time, total *time.Duration, ok bool) {
	t.Helper()
	saved := sleepTotal
	sleepTotal = func() (time.Duration, bool) { return *total, ok }
	sleeps.Lock()
	sleeps.ok, sleeps.at, sleeps.total, sleeps.read = ok, []time.Time{from.Add(-time.Second)}, []time.Duration{*total}, time.Time{}
	sleeps.Unlock()
	t.Cleanup(func() { sleepTotal = saved; resetSleeps() })
}

// Elapsed (findings P1, round 10 R10-02): a sleep, which only the wall
// clock and the boot clock count, makes a key older; a wall clock set
// forward with no sleep doesn't; set back, it can't make one younger than
// the monotonic clock says.
func TestElapsed(t *testing.T) {
	now := time.Now()
	if d := Elapsed(now.Add(90*time.Second), now); d != 90*time.Second {
		t.Fatalf("90 s later: %v", d)
	}
	created := now.Add(-time.Minute) // a key made a minute ago
	woke, ok := wallShifted(now, 8*time.Hour)
	if !ok {
		t.Log("time.Time is not laid out as wallShifted assumes: the two clocks can't be set apart here")
	} else {
		if d := woke.Sub(created); d != time.Minute {
			t.Fatalf("the monotonic clock counted the sleep: %v", d)
		}
		var slept time.Duration
		fakeSleeps(t, created, &slept, true)
		if d := Elapsed(woke, created); d != time.Minute {
			t.Fatalf("a wall clock set 8 h forward made a minute-old key %v old", d)
		}
		slept = 8 * time.Hour
		sleeps.Lock()
		sleeps.read = time.Time{} // a real sleep moves the wall clock, which reads again
		sleeps.Unlock()
		if d := Elapsed(woke, created); d != 8*time.Hour+time.Minute {
			t.Fatalf("a key made a minute before an 8 h sleep is %v old on waking, want 8h1m", d)
		}
		// The sleep is logged now: a key made after it is as old as the
		// monotonic clock says, whatever the wall clock is set to next.
		made := time.Now()
		if later, _ := wallShifted(made, 15*time.Minute); Elapsed(later, made) != 0 {
			t.Fatalf("a key made after the sleep, the wall clock then set 15 min forward: %v old", Elapsed(later, made))
		}
		// A sleep can't make a key older than the wall clock says.
		short, _ := wallShifted(now, time.Hour)
		if d := Elapsed(short, created); d != time.Hour+time.Minute {
			t.Fatalf("an 8 h sleep with the wall clock an hour on: %v, want 1h1m", d)
		}
		back, _ := wallShifted(now, -8*time.Hour) // the wall clock was set back
		if d := Elapsed(back, created); d != time.Minute {
			t.Fatalf("a wall clock set back made a minute-old key %v old", d)
		}
		// No boot clock: the wall clock as it is.
		fakeSleeps(t, created, &slept, false)
		if d := Elapsed(woke, created); d != 8*time.Hour+time.Minute {
			t.Fatalf("without a boot clock: %v, want 8h1m", d)
		}
	}
	// A time read back from storage (no monotonic reading) is judged by the
	// wall clock.
	then := now.Add(-time.Hour).Round(0)
	if d := Elapsed(now, then); d < time.Hour || d > time.Hour+time.Second {
		t.Fatalf("an hour by the wall clock: %v", d)
	}
	if d := Elapsed(now, time.Time{}); d < 1000*time.Hour {
		t.Fatalf("since the zero time: %v", d)
	}
}

func BenchmarkTransport(b *testing.B) {
	p := &pair{now: time.Unix(1_800_000_000, 0)}
	ka0, _ := GeneratePrivateKey(nil)
	kb0, _ := GeneratePrivateKey(nil)
	p.a, _ = NewLocal(ka0)
	p.b, _ = NewLocal(kb0)
	p.pa, p.pb = p.a.NewPeer(p.b.Public()), p.b.NewPeer(p.a.Public())
	init, _ := p.pa.CreateInitiation(1)
	peer, err := p.b.ConsumeInitiation(init, p.lookupB)
	if err != nil {
		b.Fatal(err)
	}
	resp, kb, _ := peer.CreateResponse(2)
	ka, err := p.pa.ConsumeResponse(resp)
	if err != nil {
		b.Fatal(err)
	}
	for _, n := range []int{64, DefaultMTU} {
		pkt := make([]byte, n)
		out := make([]byte, 0, n+64)
		b.Run(fmt.Sprintf("SealOpen/%d", n), func(b *testing.B) {
			b.SetBytes(int64(n))
			b.ReportAllocs()
			for b.Loop() {
				msg, err := ka.SealMTU(out[:0], pkt, DefaultMTU)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := kb.Open(msg[MessageTransportHeaderSize:][:0], msg); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// The boot clock is read where the system has one, and two readings a
// moment apart agree: nothing slept in between.
func TestSleepTotalReads(t *testing.T) {
	a, ok := readSleepTotal()
	if !ok {
		t.Skip("no boot clock here")
	}
	time.Sleep(20 * time.Millisecond)
	b, _ := readSleepTotal()
	if d := b - a; d < -50*time.Millisecond || d > 50*time.Millisecond {
		t.Fatalf("sleep total moved %v in 20 ms awake", d)
	}
}

// Lasted counts sleep whatever the wall clock is set to, and only the sleep
// since then, also after more sleeps than the log holds.
func TestLasted(t *testing.T) {
	defer func() {
		simulated.Store(0)
		resetSleeps()
	}()
	resetSleeps()
	if !sleeps.ok {
		t.Skip("no boot clock here")
	}
	SimulateSleep(10 * time.Hour)
	noteSleeps()
	then := time.Now()
	near := func(what string, want time.Duration) {
		t.Helper()
		if d := Lasted(time.Now(), then); d < want || d > want+time.Minute {
			t.Fatalf("%s: %v, want %v", what, d, want)
		}
	}
	near("no sleep", 0)
	SimulateSleep(2 * time.Hour)
	near("a sleep the wall clock doesn't show", 2*time.Hour)
	resetSleeps()
	SimulateSleep(10 * time.Hour)
	noteSleeps()
	then = time.Now()
	for i := range maxSleeps + 10 {
		SimulateSleep(2 * time.Second)
		noteSleeps()
		if d := Lasted(time.Now(), then); d > time.Duration(i+1)*2*time.Second+time.Minute {
			t.Fatalf("after %d sleeps of 2 s: %v", i+1, d)
		}
	}
}
