// SPDX-License-Identifier: BSD-2-Clause

package bypass

import (
	"net"
	"testing"
)

// Untrack removes what Track stored: a closed socket is not kept in the
// table, where every later Set would fail on it and hide a socket that
// really could not be pinned.
func TestUntrackForgetsTheSocket(t *testing.T) {
	mu.Lock()
	before := len(tracked)
	mu.Unlock()
	var open []*net.UDPConn
	for range 5 {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		if err := Track(c); err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
	}
	mu.Lock()
	n := len(tracked)
	mu.Unlock()
	if n != before+5 {
		t.Fatalf("%d sockets tracked after 5 Track calls", n-before)
	}
	// Before closing and after: both orders occur in the callers.
	for i, c := range open {
		if i%2 == 0 {
			Untrack(c)
			c.Close()
		} else {
			c.Close()
			Untrack(c)
		}
	}
	mu.Lock()
	n = len(tracked)
	mu.Unlock()
	if n != before {
		t.Fatalf("%d closed sockets are still tracked after Untrack", n-before)
	}
}
