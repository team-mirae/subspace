// SPDX-License-Identifier: BSD-2-Clause

package store

import (
	"flag"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// Seq, Watch and ReadJournal take no lock, so they can't be the second
// lock of a nested pair (finding #92). What can still nest is a View, an
// Update, a Snapshot or a Backup called inside a View's callback: each
// waits for a lock that a commit arriving in between will not let it
// have, and nothing shows until one does. A nested call works every time
// it is tried, and then one day the store stops.
//
// So in test binaries the store looks: it remembers which goroutines are
// inside a View and panics when one of them enters the store again. Any
// test that walks through such a path then fails at once and every time,
// with the stack that says where. Outside tests nothing is checked (asking
// the runtime who is running costs more than most Views).

// nesting tracks the goroutines inside a View, in test binaries only.
type nesting struct {
	on bool
	mu sync.Mutex
	in map[uint64]bool
}

// underTest reports whether this is a test binary: those, and only those,
// register the testing flags.
var underTest = sync.OnceValue(func() bool { return flag.Lookup("test.v") != nil })

// goroutineID returns the running goroutine's id, 0 if it can't be read.
// The runtime offers it only as text: "goroutine 42 [running]:".
func goroutineID() uint64 {
	var buf [64]byte
	s := string(buf[:runtime.Stack(buf[:], false)])
	s, ok := strings.CutPrefix(s, "goroutine ")
	if !ok {
		return 0
	}
	num, _, _ := strings.Cut(s, " ")
	id, _ := strconv.ParseUint(num, 10, 64)
	return id
}

// enterView notes that the calling goroutine is inside a View and returns
// the function that takes the note back; it panics if the goroutine is
// inside one already.
func (n *nesting) enterView() (leave func()) {
	if !n.on {
		return func() {}
	}
	id := goroutineID()
	if id == 0 {
		return func() {}
	}
	n.mu.Lock()
	nested := n.in[id]
	if !nested {
		if n.in == nil {
			n.in = map[uint64]bool{}
		}
		n.in[id] = true
	}
	n.mu.Unlock()
	if nested {
		panic(nestedMessage("View"))
	}
	return func() {
		n.mu.Lock()
		delete(n.in, id)
		n.mu.Unlock()
	}
}

// mustBeOutsideView panics if the calling goroutine is inside a View.
func (n *nesting) mustBeOutsideView(what string) {
	if !n.on {
		return
	}
	id := goroutineID()
	n.mu.Lock()
	nested := id != 0 && n.in[id]
	n.mu.Unlock()
	if nested {
		panic(nestedMessage(what))
	}
}

func nestedMessage(what string) string {
	return fmt.Sprintf("store: %s called inside a View: it waits for a lock that a commit arriving now would never let it have, and the store would stop for good (finding #92). Read what you need in the View and call %s after it. (Seq, Watch and ReadJournal are fine inside a View.)", what, what)
}
