// SPDX-License-Identifier: BSD-2-Clause

// Package serverlog takes what net/http reports about a server (its
// http.Server.ErrorLog) and passes little of it on to the program's log.
//
// Whoever reaches a server's port can have it report something, thousands
// of times a second. So there is one line for each client whose TLS
// handshakes fail, and one for each kind of any other message, and minute:
// the first at once, and at the end of each minute with any more their number
// and the last of them. The rest of the journal, a warning about memory or a
// jailed client, would drown in one line each.
package serverlog

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// Every is how often there is a line about one client or one kind.
	Every = time.Minute
	// maxClients is how many clients' failures are counted apart; those of
	// any more share a count, and a line (Others).
	maxClients = 1024
	// maxKinds is the same for kinds of messages, of which net/http has
	// about a dozen.
	maxKinds = 64
	// maxReason bounds the reason of a failed handshake, which can list all
	// that the client offered.
	maxReason = 1024
	// handshakeFailed is how net/http begins its line about one, before the
	// client's address and port, a colon and the reason.
	handshakeFailed = "http: TLS handshake error from "
)

// Others is the client, or the kind, of what there was no room to count
// apart.
const Others = "others"

// Line is what the log is to say of one message or more.
type Line struct {
	// Client is whose TLS handshakes failed: an IPv4 address, an IPv6 /64
	// or Others. It is empty for any other message.
	Client string
	// Count is how many messages the line stands for.
	Count int
	// Text is the last of them; of a failed handshake only the reason. The
	// other side has had its say in it: it can hold any bytes.
	Text string
}

// Writer is the io.Writer for an http.Server.ErrorLog.
type Writer struct {
	say func(Line)

	mu sync.Mutex
	// What came since the last line, by client and by kind of message. An
	// entry stays until a minute has passed without one.
	clients, kinds map[string]*Line
}

// New returns a Writer that hands say each line for the log.
func New(say func(Line)) *Writer {
	return &Writer{say: say, clients: map[string]*Line{}, kinds: map[string]*Line{}}
}

// Write takes one message, as log.Logger writes them.
func (w *Writer) Write(p []byte) (int, error) {
	msg := strings.TrimRight(string(p), "\r\n")
	if what, ok := strings.CutPrefix(msg, handshakeFailed); ok {
		from, why, _ := strings.Cut(what, ": ")
		if a, err := netip.ParseAddrPort(from); err == nil {
			if len(why) > maxReason {
				why = why[:maxReason] + "..."
			}
			from = client(a.Addr())
			w.note(w.clients, maxClients, from, Line{Client: from, Count: 1, Text: why})
			return len(p), nil
		}
	}
	w.note(w.kinds, maxKinds, kind(msg), Line{Count: 1, Text: msg})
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

// kind is what other messages are told apart by: their first three words
// ("http2: received GOAWAY", "http: panic serving"). Those are net/http's
// own; what the other side sent, its address included, comes after them.
func kind(msg string) string {
	words := strings.SplitN(msg, " ", 4)
	return strings.Join(words[:min(len(words), 3)], " ")
}

// note counts a message with those of key in counts: w.clients or w.kinds,
// with room for most keys.
func (w *Writer) note(counts map[string]*Line, most int, key string, l Line) {
	w.mu.Lock()
	if counts[key] == nil && len(counts) >= most {
		key = Others
		if l.Client != "" {
			l.Client = Others
		}
	}
	if since := counts[key]; since != nil {
		since.Count, since.Text = since.Count+1, l.Text
		w.mu.Unlock()
		return
	}
	counts[key] = &Line{Client: l.Client}
	w.mu.Unlock()
	w.tell(counts, key, l)
}

// tell hands over a line of key, and looks at what came after it in a
// minute.
func (w *Writer) tell(counts map[string]*Line, key string, l Line) {
	w.say(l)
	time.AfterFunc(Every, func() { w.minute(counts, key) })
}

// minute ends a minute of key: it tells what came in it, or if that is
// nothing forgets the key.
func (w *Writer) minute(counts map[string]*Line, key string) {
	w.mu.Lock()
	l := *counts[key]
	if l.Count == 0 {
		delete(counts, key)
	} else {
		counts[key] = &Line{Client: l.Client}
	}
	w.mu.Unlock()
	if l.Count > 0 {
		w.tell(counts, key, l)
	}
}
