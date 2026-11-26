// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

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
		{1281, 1280, 1281}, // already too long: nothing is added
		{1420, 1280, 1420},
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
				if pt, err := kb.Open(nil, msg); err != nil || !bytes.HasPrefix(pt, pkt) {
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

// Elapsed is the larger of the two clocks' answers: when either time has no
// monotonic reading only the wall clock speaks, and with both it is never
// less than the monotonic difference.
func TestElapsed(t *testing.T) {
	now := time.Now()
	if d := Elapsed(now.Add(90*time.Second), now); d != 90*time.Second {
		t.Fatalf("90 s later: %v", d)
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
