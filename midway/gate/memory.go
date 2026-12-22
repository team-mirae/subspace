// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"os"
	"path"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"time"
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
//     closes connections until the process is under the bound again: the
//     busy ones on which nothing is at an upstream first, since the gate is
//     done with a request of its own in well under a millisecond and these
//     are slow clients or ones that won't finish; then all those of the
//     site that has the most, and so on. The others read on.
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
	looked   chan struct{} // closed when GuardMemory has looked
}

// SetMemory sets the bound of what the process may hold, in bytes. Call it
// before serving, and run GuardMemory.
func (l *ConnLimiter) SetMemory(max uint64) {
	l.maxMemory, l.looked = max, make(chan struct{})
}

// overMemory reports whether the process is over its bound, and if so
// returns a channel that is closed when GuardMemory has looked next. One
// caller looks and the others wait for it: were they to go on with what was
// true before, nothing would hold them for as long as that one gets no
// turn, which with a hundred thousand goroutines ready to run is long. While
// GuardMemory is at work the answer is yes: what it frees is not to be taken
// again before it has seen that it is enough.
func (l *ConnLimiter) overMemory() (over bool, looked <-chan struct{}) {
	l.lookMu.Lock()
	defer l.lookMu.Unlock()
	if !l.shedding && time.Now().After(l.lookAt) {
		l.over = l.memory() > l.maxMemory
		l.lookAt = time.Now().Add(memoryFresh)
	}
	return l.over || l.shedding, l.looked
}

// setShedding says that GuardMemory begins its work, or that it is done and
// the requests that wait are to look for themselves.
func (l *ConnLimiter) setShedding(on bool) {
	l.lookMu.Lock()
	defer l.lookMu.Unlock()
	if l.shedding = on; !on {
		l.lookAt = time.Time{}
		close(l.looked)
		l.looked = make(chan struct{})
	}
}

// waitForMemory holds up a request that c is about to read while the
// process is over its bound. It fails if the limiter has closed c.
func (l *ConnLimiter) waitForMemory(c *limitedConn) error {
	if l.maxMemory > 0 {
		var late <-chan time.Time
		for over, looked := l.overMemory(); over; over, looked = l.overMemory() {
			if late == nil {
				t := time.NewTimer(l.wait)
				defer t.Stop()
				late = t.C
			}
			select {
			case l.asked <- struct{}{}:
			default:
			}
			select {
			case <-looked:
				continue
			case <-late:
			case <-c.gone:
			}
			break
		}
	}
	select {
	case <-c.gone:
		return net.ErrClosed
	default:
		return nil
	}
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
		conns := l.closeSome(true)
		if len(conns) == 0 {
			conns = l.closeSome(false)
		}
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

// closeSome closes the busy connections that rest, or all those of the site
// that has the most, and returns them.
func (l *ConnLimiter) closeSome(resting bool) (closed []*limitedConn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var set connSet
	if resting {
		set = connSet{}
		for c := range l.conns {
			if !c.idle && c.proxied == 0 {
				set[c] = struct{}{}
			}
		}
	} else {
		for _, s := range l.bySite {
			if len(s) > len(set) {
				set = s
			}
		}
	}
	for c := range set {
		l.closeLocked(c)
		closed = append(closed, c)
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
	if n := memoryOf(os.ReadFile); n > 0 {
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

// DefaultConns is how many connections a listener holds where no number was
// chosen: DefaultMaxConns, or as many as the bound memory has room for, but
// no fewer than one site may have.
func DefaultConns(memory uint64) int {
	return int(min(DefaultMaxConns, max(DefaultMaxPerSite, memory/connMemory)))
}

// memoryOf is the smaller of the host's memory and the control group's
// limit (cgroup v2), read with read; 0 where neither can be told (not
// Linux).
func memoryOf(read func(string) ([]byte, error)) uint64 {
	least := uint64(0)
	take := func(s string, unit uint64) {
		if n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64); err == nil && n > 0 && n < 1<<50 && (least == 0 || n*unit < least) {
			least = n * unit
		}
	}
	if b, err := read("/proc/meminfo"); err == nil {
		for line := range bytes.Lines(b) {
			if v, ok := strings.CutPrefix(string(line), "MemTotal:"); ok {
				take(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 1<<10)
			}
		}
	}
	if b, err := read("/proc/self/cgroup"); err == nil {
		for line := range bytes.Lines(b) {
			if p, ok := strings.CutPrefix(strings.TrimSpace(string(line)), "0::"); ok {
				if b, err := read(path.Join("/sys/fs/cgroup", p, "memory.max")); err == nil {
					take(string(b), 1) // "max" is no number, and no limit
				}
			}
		}
	}
	return least
}
