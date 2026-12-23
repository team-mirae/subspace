// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"cmp"
	"context"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"runtime/metrics"
	"slices"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/hostmem"
)

// What the listener's connections hold, in all.
//
// A connection's memory is not only what the gate knows of. An HTTP/2
// connection carries many requests, each with its headers, a goroutine and
// buffers, and keeps those whose answer the client doesn't take; some of
// them net/http answers itself (headers over the limit) and no handler ever
// hears of. The limits on connections, on requests per connection and on
// headers bound each of these, but their product, over all the connections
// a listener may hold, is more than a small host has. So what the process
// holds has a bound (SetMemory), over which it makes room:
//
//   - While it is over it, and until GuardMemory is done, an HTTP/2
//     connection doesn't read its next request (tlsConn, waitForMemory).
//     That is where the memory would be taken, so it holds however many
//     requests are on their way.
//   - Meanwhile GuardMemory collects garbage and, if that isn't enough,
//     closes connections until the process is under the bound again: those
//     that hold the most, on sites that hold the most (closeSome). The
//     others read on.
//
// The bound is not a ceiling. What isn't an HTTP/2 request or upload counts
// towards it but doesn't wait, so until enough connections are closed the
// process can hold more, by an amount that goes with their number: hence
// DefaultConns, and a default bound well below what the host has.
//
// A gate that closes connections for this still serves; one the kernel has
// killed for its memory serves nobody.
const (
	// memoryCheck is how often the bound is checked when no connection
	// asks.
	memoryCheck = 250 * time.Millisecond
	// memoryFresh is how long a look at the memory in use is good for.
	memoryFresh = 5 * time.Millisecond
	// memoryWait is the longest a request waits for memory; then it is read
	// all the same.
	memoryWait = 10 * time.Second
	// memoryTurn is how much later, once GuardMemory has made room, a request
	// is read for each request's worth its connection holds, and
	// memoryTurns the most that are counted.
	memoryTurn  = time.Millisecond
	memoryTurns = 100
	// memoryShare is the part of the bound that the requests read at one look
	// may take while they go by turns: what they take shows only at the next.
	memoryShare = 8
	// memoryTry is how long GuardMemory closes connections at a time, and
	// memoryRetry the pause if the process is still over its bound then.
	memoryTry   = 5 * time.Second
	memoryRetry = time.Second
	// memoryEnd is how long the requests of closed connections get to end
	// before the memory is looked at again. memorySettle is how often
	// letEnd looks whether any still are, and memoryQuiet how many looks in
	// a row must see none: a busy host may not have let the process run in
	// between.
	memoryEnd    = time.Second
	memorySettle = 20 * time.Millisecond
	memoryQuiet  = 5
	// defaultMemory is the bound where the host's memory isn't known.
	defaultMemory = 512 << 20
)

// memoryBound is the part of a ConnLimiter that has to do with memory.
type memoryBound struct {
	memory    func() uint64 // what the process holds
	maxMemory uint64        // the bound; 0 for none

	wait  time.Duration // memoryWait, but for tests
	asked chan struct{} // a request waits: GuardMemory, look now

	lookMu   sync.Mutex
	over     bool          // the process was over the bound when last looked at
	lookAt   time.Time     // when to look again
	shedding bool          // GuardMemory is at work
	shedAt   time.Time     // when it last was done
	left     int           // how many requests may be read by turn before the next look
	looked   chan struct{} // closed when GuardMemory has looked
}

// SetMemory sets the bound of what the process may hold, in bytes. Call it
// before serving, and run GuardMemory.
func (l *ConnLimiter) SetMemory(max uint64) {
	l.maxMemory, l.looked = max, make(chan struct{})
}

// overMemory reports whether the process is over its bound, and if so
// returns a channel that is closed when GuardMemory has looked next. room is
// when GuardMemory last was done making room. One caller looks and the others
// wait for it: were they to go on with what was true before, nothing would
// hold them for as long as that one gets no turn, which with a hundred
// thousand goroutines ready to run is long. While GuardMemory is at work the
// answer is yes: what it frees is not to be taken again before it has seen
// that it is enough.
func (l *ConnLimiter) overMemory() (over bool, room time.Time, looked <-chan struct{}) {
	l.lookMu.Lock()
	defer l.lookMu.Unlock()
	if !l.shedding && !time.Now().Before(l.lookAt) {
		l.over = l.memory() > l.maxMemory
		l.lookAt = time.Now().Add(memoryFresh)
		if time.Since(l.shedAt) >= memoryFresh { // else GuardMemory's own look counts
			l.left = l.oneLook()
		}
	}
	return l.over || l.shedding, l.shedAt, l.looked
}

// setShedding says that GuardMemory begins its work, or that it is done and
// the requests that wait are to look for themselves.
func (l *ConnLimiter) setShedding(on bool) {
	l.lookMu.Lock()
	defer l.lookMu.Unlock()
	if l.shedding && !on {
		l.shedAt = time.Now()
	}
	if l.shedding = on; !on {
		l.lookAt, l.left = time.Time{}, l.oneLook()
		close(l.looked)
		l.looked = make(chan struct{})
	}
}

// oneLook is how many requests may be read by turn at one look.
func (l *ConnLimiter) oneLook() int { return int(max(1, l.maxMemory/memoryShare/requestWeight)) }

// takeTurn counts a request that c reads by turn. It reports whether there
// was one left at this look.
func (l *ConnLimiter) takeTurn(c *limitedConn) bool {
	l.lookMu.Lock()
	defer l.lookMu.Unlock()
	if l.left == 0 {
		return false
	}
	l.left--
	c.reads++
	return true
}

// waitForMemory holds up a request that c is about to read while the
// process is over its bound. It fails if the limiter has closed c.
//
// When there is room again, it goes to those that hold the least first. In a
// flood it is taken again within milliseconds, and if all that wait went for
// it at once, chance would decide: a visitor's one request would lose to a
// thousand others, round after round. So a request on a connection that holds
// nothing goes as soon as GuardMemory is done, and any other a little later,
// the more its connection holds, if there still is room then. No more are read
// at one look than the bound has some room for (memoryShare): thousands at
// once would take the process far over it before anyone looks again.
func (l *ConnLimiter) waitForMemory(c *limitedConn) error {
	if l.maxMemory > 0 {
		l.awaitMemory(c)
	}
	select {
	case <-c.gone:
		return net.ErrClosed
	default:
		return nil
	}
}

// awaitMemory returns when it is c's turn to read a request, when that has
// waited for as long as it may, or when c is closed.
func (l *ConnLimiter) awaitMemory(c *limitedConn) {
	var late <-chan time.Time
	for {
		over, room, looked := l.overMemory()
		if !over && time.Since(room) > memoryTurns*memoryTurn {
			return
		}
		var turn <-chan time.Time
		if over {
			select {
			case l.asked <- struct{}{}:
			default:
			}
		} else {
			wait := time.Until(room.Add(l.turnOf(c, room)))
			if wait <= 0 {
				if l.takeTurn(c) {
					return
				}
				wait = memoryFresh
			}
			turn, looked = time.After(wait), nil
		}
		if late == nil {
			t := time.NewTimer(l.wait)
			defer t.Stop()
			late = t.C
		}
		select {
		case <-turn:
		case <-looked:
			// Room was made for whoever holds nothing: by the time this
			// runs it may be taken.
			if _, room, _ = l.overMemory(); l.turnOf(c, room) == 0 && l.takeTurn(c) {
				return
			}
		case <-late:
			return
		case <-c.gone:
			return
		}
	}
}

// turnOf is how long after GuardMemory made room, at the given time, c may
// read a request. What it has read since counts too: those requests may not
// have got to an upstream yet. Where the bound hasn't room for a request on
// every connection nobody waits longer than another: with the requests spread
// evenly over all of them, a visitor's connection would be among those that
// hold the most, and closed.
func (l *ConnLimiter) turnOf(c *limitedConn, room time.Time) time.Duration {
	if !c.room.Equal(room) {
		c.room, c.reads = room, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if uint64(len(l.conns))*(connWeight+requestWeight) > l.maxMemory {
		return 0
	}
	holds := (c.weightLocked(l.now()) - connWeight) / requestWeight
	return time.Duration(min(holds+float64(c.reads), memoryTurns) * float64(memoryTurn))
}

// GuardMemory brings what the process holds back under SetMemory's bound
// whenever it is over it, until ctx ends.
func (l *ConnLimiter) GuardMemory(ctx context.Context, log *slog.Logger) {
	if l.maxMemory == 0 {
		return
	}
	t := time.NewTicker(memoryCheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-l.asked:
		}
		if before := l.memory(); before > l.maxMemory {
			l.setShedding(true)
			closed, now := l.shed()
			if closed > 0 || now > l.maxMemory {
				log.Warn("over the memory limit: closed connections", "connections", closed, "held_mb", before>>20, "now_mb", now>>20, "limit_mb", l.maxMemory>>20)
			}
			if now > l.maxMemory { // not the connections' doing, or not over yet
				select {
				case <-ctx.Done():
				case <-time.After(memoryRetry):
				}
			}
		}
		l.setShedding(false)
	}
}

// shed closes connections until the process holds no more than its bound,
// for memoryTry at most, and returns how many it closed and what is held
// then.
func (l *ConnLimiter) shed() (closed int, held uint64) {
	for start := time.Now(); ; {
		// So that only what is live counts. Twice, because what is in a
		// sync.Pool survives one collection, and net/http keeps the state
		// of requests that are over in some, headers included.
		runtime.GC()
		runtime.GC()
		if held = l.memory(); held <= l.maxMemory || time.Since(start) > memoryTry {
			return closed, held
		}
		conns := l.closeSome(float64(held-l.maxMemory) / float64(held))
		if len(conns) == 0 {
			return closed, held
		}
		closed += len(conns)
		letEnd(conns)
	}
}

// letEnd waits until the closed connections and their requests are over, for
// memoryEnd at most. What they hold is free only then, and a flood's
// requests take a while to end, one goroutine each: to look at the memory
// before that is to close others for nothing.
func letEnd(conns []*limitedConn) {
	late := time.NewTimer(memoryEnd)
	defer late.Stop()
	for _, c := range conns { // the server has let go of it
		select {
		case <-c.ended:
		case <-late.C:
			return
		}
	}
	least := runtime.NumGoroutine()
	for quiet := 0; quiet < memoryQuiet; quiet++ { // and nothing more is ending
		select {
		case <-time.After(memorySettle):
		case <-late.C:
			return
		}
		if n := runtime.NumGoroutine(); n < least {
			least, quiet = n, -1
		}
	}
}

// What a connection is taken to hold when some must be closed. Only their
// order and number depend on it, not whether any are.
const (
	// connWeight is what the server keeps for a connection beside its
	// requests (see connMemory).
	connWeight = 300 << 10
	// requestWeight is a request at an upstream or whose answer is being
	// sent: the goroutines and buffers on both sides of the gate, and the
	// piece of the answer the client hasn't taken.
	requestWeight = 80 << 10
	// restWeight is a connection's hundred requests (what midway allows on
	// one): see weightLocked.
	restWeight = 100 * requestWeight
	// restLong is when a connection at rest is no longer taken for one the
	// gate is just dealing with.
	restLong = 100 * time.Millisecond
)

// rests reports whether the connection is busy with nothing at an upstream.
func (c *limitedConn) rests() bool { return !c.idle && c.proxied == 0 }

// weightLocked estimates what the connection holds.
//
// What one at rest holds the gate can't tell: what is left of its requests
// is in the server's hands. The gate is done with a request of its own in
// well under a millisecond, so one that has rested for longer is a slow
// client or one that won't finish, and counts for the most there can be. One
// that rests just now may be anybody's, and counts for no more than what the
// server keeps for it.
//
// The first answer being compressed is left out: what all of them hold has
// a bound of its own (gzipBudget), and an ordinary stream may be one.
func (c *limitedConn) weightLocked(now time.Time) float64 {
	w := connWeight + requestWeight*int64(c.proxied) + max(c.gzip.Load()-gzipMemory, 0)
	if c.rests() && now.Sub(c.rested) > restLong {
		w += restWeight
	}
	return float64(w)
}

// closeSome closes the connections that hold the most, until they are about
// the given part of what all of them hold by weight, and returns them.
//
// A connection goes before another by what it holds times what its site
// holds. By its own weight alone, a site with many connections that each
// hold little would outlast a visitor with one that holds a bit more; by the
// site's alone, an office or a carrier's NAT full of ordinary visitors would
// go before a client that holds a great deal on one connection, and a
// visitor before others when each of those comes from a site of its own.
// This way whoever wants to outlast a visitor has to hold no more than the
// visitor does. A connection with nothing at an upstream counts as if it and
// its site held twice as much: closing it ends no request that is still
// running, so it goes before a visitor with a few of them, though it holds
// less. Among equals chance decides, by client, so that nobody can arrange to
// be last; the equal connections of one client go together.
func (l *ConnLimiter) closeSome(part float64) (closed []*limitedConn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	type held struct {
		c            *limitedConn
		weight, rank float64
		chance       uint64
	}
	var all []held
	var total float64
	now := l.now()
	chance := map[netip.Addr]uint64{}
	for _, set := range l.bySite {
		var site float64
		first := len(all)
		for c := range set {
			if _, ok := chance[c.src]; !ok {
				chance[c.src] = rand.Uint64()
			}
			all = append(all, held{c: c, weight: c.weightLocked(now), chance: chance[c.src]})
			site += all[len(all)-1].weight
		}
		for i := first; i < len(all); i++ {
			all[i].rank = all[i].weight * site
			if all[i].c.proxied == 0 {
				all[i].rank *= 2 * 2
			}
		}
		total += site
	}
	slices.SortFunc(all, func(a, b held) int {
		return cmp.Or(cmp.Compare(b.rank, a.rank), cmp.Compare(a.chance, b.chance))
	})
	left := part * total
	for i, h := range all {
		if i > 0 && left < h.weight/2 && (h.rank != all[i-1].rank || h.chance != all[i-1].chance) {
			break
		}
		l.closeLocked(h.c)
		closed = append(closed, h.c)
		left -= h.weight
	}
	return closed
}

// heldMemory is what the process holds: its objects, those the collector
// hasn't got to yet included, and its goroutines' stacks.
func heldMemory() uint64 {
	s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/memory/classes/heap/stacks:bytes"}}
	metrics.Read(s)
	var n uint64
	for _, v := range s {
		if v.Value.Kind() == metrics.KindUint64 {
			n += v.Value.Uint64()
		}
	}
	return n
}

// DefaultMemory is the bound where none was chosen: a quarter of what the
// host, or the control group midway runs in, has. The rest is for what
// comes while connections are being closed, for what the collector hasn't
// got to yet, and for the host's other processes.
func DefaultMemory() uint64 {
	if n := hostmem.Total(); n > 0 {
		return n / 4
	}
	return defaultMemory
}

// connMemory is what the bound must have for each connection of the
// listener, so that a small host doesn't take more connections than it has
// room for. An idle one takes 32 KiB, one kept as busy as can be about 300.
// The bound is a quarter of the host's memory, so there are four times this
// for each: room for that, and for the host's other processes.
const connMemory = 112 << 10

// ConnRoom is how many connections the bound memory has room for, but no
// fewer than one site may have.
func ConnRoom(memory uint64) int { return int(max(DefaultMaxPerSite, memory/connMemory)) }

// DefaultConns is how many connections a listener holds where no number was
// chosen: DefaultMaxConns, or as many as the bound memory has room for.
func DefaultConns(memory uint64) int { return min(DefaultMaxConns, ConnRoom(memory)) }
