// SPDX-License-Identifier: BSD-2-Clause

package wireguard

import (
	"math/rand/v2"
	"testing"
	"time"
)

// Passed says what Elapsed says, whatever the clocks did: slept, were set
// forward or back, by how much, before or after the key was made, with a
// boot clock to tell the two apart or without; and at the limit itself.
func TestPassedAgreesWithElapsed(t *testing.T) {
	base := time.Now()
	if _, ok := wallShifted(base, time.Hour); !ok {
		t.Skip("time.Time is not laid out as wallShifted assumes")
	}
	r := rand.New(rand.NewPCG(12, 3))
	dur := func(max time.Duration) time.Duration { return time.Duration(r.Int64N(int64(max))) }
	// asked: how often the limit lay between the clocks; over: how often
	// the answer was yes then.
	asked, over := 0, 0
	for i := range 20000 {
		mono := dur(6 * time.Minute)
		shift := time.Duration(0)
		switch r.IntN(4) {
		case 1:
			shift = dur(10*time.Minute) / time.Second * time.Second
		case 2:
			shift = -dur(10*time.Minute) / time.Second * time.Second
		case 3:
			shift = time.Second
		}
		slept := time.Duration(0)
		if r.IntN(2) == 0 {
			slept = dur(12 * time.Minute)
		}
		var total time.Duration
		fakeSleeps(t, base, &total, r.IntN(8) != 0)
		// A sleep before the key was made, in the log as such, and one
		// after it.
		sleeps.Lock()
		if r.IntN(2) == 0 {
			total += time.Hour
			sleeps.at, sleeps.total = append(sleeps.at, base.Add(-time.Millisecond)), append(sleeps.total, total)
		}
		if total += slept; slept > 0 {
			sleeps.at, sleeps.total = append(sleeps.at, base.Add(mono/2)), append(sleeps.total, total)
		}
		sleeps.read = time.Now()
		sleeps.Unlock()

		now, _ := wallShifted(base.Add(mono), shift)
		d, wall := now.Sub(base), now.Round(0).Sub(base.Round(0))
		for _, limit := range []time.Duration{RejectAfterTime, RekeyAfterTime, d, d + 1, wall, wall + 1, d + slept, d + slept + 1, dur(12 * time.Minute)} {
			want := Elapsed(now, base) >= limit
			if got := Passed(now, base, limit); got != want {
				t.Fatalf("round %d: monotonic %v, wall %v, slept %v: %v passed is %v, Elapsed says %v", i, d, wall, slept, limit, got, Elapsed(now, base))
			}
			if d < limit && limit <= wall {
				asked++
				if want {
					over++
				}
			}
		}
	}
	if asked < 1000 || over < 100 || asked-over < 100 {
		t.Fatalf("the limit lay between the clocks %d times (%d of them over): the rounds don't cover it", asked, over)
	}
	// Times without a monotonic reading, and the zero time.
	for _, then := range []time.Time{base.Add(-time.Hour).Round(0), {}} {
		for _, limit := range []time.Duration{time.Minute, 2 * time.Hour} {
			if got, want := Passed(base, then, limit), Elapsed(base, then) >= limit; got != want {
				t.Fatalf("%v passed since %v: %v, Elapsed says %v", limit, then, got, want)
			}
		}
	}
}

// The question asked per packet takes no lock unless the two clocks are on
// different sides of the limit.
func TestPassedTakesNoLock(t *testing.T) {
	sleeps.Lock() // Passed would wait here for ever
	defer sleeps.Unlock()
	created := time.Now()
	for range 1000 {
		if Passed(time.Now(), created, RejectAfterTime) {
			t.Fatal("a key just made is over")
		}
	}
	if !Passed(created.Add(RejectAfterTime), created, RejectAfterTime) {
		t.Fatal("a key is not over at its limit")
	}
}

// A key made right after a sleep isn't charged with it, though nothing
// asked for an age in between: the log is brought up to date before the
// key's time is taken. It used to depend on a packet having come first.
func TestKeyMadeAfterSleepIsYoung(t *testing.T) {
	ka, _ := GeneratePrivateKey(nil)
	kb, _ := GeneratePrivateKey(nil)
	a, _ := NewLocal(ka)
	b, _ := NewLocal(kb)
	pa, pb := a.NewPeer(b.Public()), b.NewPeer(a.Public())
	var total time.Duration
	fakeSleeps(t, time.Now(), &total, true)
	total = time.Hour // just woke up
	init, err := pa.CreateInitiation(1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ConsumeInitiation(init, func(PublicKey) *Peer { return pb }); err != nil {
		t.Fatal(err)
	}
	resp, kpb, err := pb.CreateResponse(2)
	if err != nil {
		t.Fatal(err)
	}
	kpa, err := pa.ConsumeResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	for _, kp := range []*Keypair{kpa, kpb} {
		// The wall clock is set 15 minutes forward a little later.
		now, ok := wallShifted(kp.Created.Add(100*time.Second), 15*time.Minute)
		if !ok {
			t.Skip("time.Time is not laid out as wallShifted assumes")
		}
		if Passed(now, kp.Created, RejectAfterTime) {
			t.Fatalf("a key made after a sleep is %v old 100 s later", Elapsed(now, kp.Created))
		}
	}
	// A sleep since then counts.
	total += time.Hour
	sleeps.Lock()
	sleeps.read = time.Time{} // a real sleep moves the wall clock, which reads again
	sleeps.Unlock()
	for _, kp := range []*Keypair{kpa, kpb} {
		if now, _ := wallShifted(kp.Created.Add(100*time.Second), time.Hour); !Passed(now, kp.Created, RejectAfterTime) {
			t.Fatal("a key is not over after an hour's sleep")
		}
	}
}

// BenchmarkKeyAge is the per-packet question whether a session is over, by
// Elapsed and by Passed, on one goroutine and on all: the device's readers
// of the TUN and of the socket ask it at the same time.
func BenchmarkKeyAge(b *testing.B) {
	created := time.Now()
	time.Sleep(10 * time.Millisecond)
	now, ok := wallShifted(time.Now(), time.Second) // the wall clock is ahead, as it mostly is
	if !ok {
		b.Skip("time.Time is not laid out as wallShifted assumes")
	}
	for _, f := range []struct {
		name string
		over func() bool
	}{
		{"Elapsed", func() bool { return Elapsed(now, created) >= RejectAfterTime }},
		{"Passed", func() bool { return Passed(now, created, RejectAfterTime) }},
	} {
		b.Run(f.name, func(b *testing.B) {
			for b.Loop() {
				f.over()
			}
		})
		b.Run(f.name+"/parallel", func(b *testing.B) {
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					f.over()
				}
			})
		})
	}
}
