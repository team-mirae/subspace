// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// failuresEvery is how often the log says anything of the failed TLS
	// handshakes of one client.
	failuresEvery = time.Minute
	// failuresClients is how many clients' failures are counted apart; those
	// of any more share a count, and a line.
	failuresClients = 1024
	// handshakeFailed is how net/http begins its line about one, before the
	// client's address and port, a colon and the reason.
	handshakeFailed = "http: TLS handshake error from "
)

// serverErrors takes what net/http reports about a server, one message a
// Write, and logs it. Of failed handshakes, of which a scanner makes
// thousands a second, it writes one line for each client (an IPv4 address or
// an IPv6 /64) and minute: the first at once, and at the end of each minute
// with any more their number and the last reason. The rest of the journal, a
// warning about memory or a jailed client, would drown in one line each.
type serverErrors struct {
	log *slog.Logger

	mu     sync.Mutex
	failed map[string]*failures // by client, or otherClients
}

// failures are those of one client since its last line.
type failures struct {
	n   int
	why string
}

const otherClients = "others"

func (s *serverErrors) Write(p []byte) (int, error) {
	msg := strings.TrimSuffix(string(p), "\n")
	if what, ok := strings.CutPrefix(msg, handshakeFailed); ok {
		from, why, _ := strings.Cut(what, ": ")
		if a, err := netip.ParseAddrPort(from); err == nil {
			s.handshake(client(a.Addr()), why)
			return len(p), nil
		}
	}
	s.log.Info(msg)
	return len(p), nil
}

// client is what an address is counted as.
func client(a netip.Addr) string {
	if a = a.Unmap(); a.Is4() {
		return a.String()
	}
	p, _ := a.WithZone("").Prefix(64)
	return p.String()
}

// handshake notes a failed handshake of a client.
func (s *serverErrors) handshake(client, why string) {
	s.mu.Lock()
	if s.failed[client] == nil && len(s.failed) >= failuresClients {
		client = otherClients
	}
	if f := s.failed[client]; f != nil {
		f.n, f.why = f.n+1, why
		s.mu.Unlock()
		return
	}
	if s.failed == nil {
		s.failed = map[string]*failures{}
	}
	s.failed[client] = &failures{}
	s.mu.Unlock()
	s.say(client, failures{1, why})
	time.AfterFunc(failuresEvery, func() { s.minute(client) })
}

// minute ends a client's minute: it logs what came in it, or if that is
// nothing forgets the client.
func (s *serverErrors) minute(client string) {
	s.mu.Lock()
	f := *s.failed[client]
	if f.n == 0 {
		delete(s.failed, client)
	} else {
		s.failed[client] = &failures{}
	}
	s.mu.Unlock()
	if f.n > 0 {
		s.say(client, f)
		time.AfterFunc(failuresEvery, func() { s.minute(client) })
	}
}

func (s *serverErrors) say(client string, f failures) {
	s.log.Info("TLS handshakes failed", "client", client, "count", f.n, "err", f.why)
}
