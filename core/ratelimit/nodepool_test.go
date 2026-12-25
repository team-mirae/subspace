// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// nodePoolLimits are the coordinator's limits with its node pool rules: a
// cap per node and per owner, and the pool judged again every 30 s.
func nodePoolLimits() Limits {
	lim := reserveLimits()
	lim.NodePerNode, lim.NodePerOwner, lim.NodeRecheck = 8, 256, 30*time.Second
	lim.Node = certNode
	return lim
}

// One owner's nodes hold NodePerOwner places in the node pool between
// them and no more, however many nodes and connections they have: the
// rest are served as anonymous connections, and the nodes of other owners
// find the room that is left.
func TestListenerNodePoolPerOwner(t *testing.T) {
	p := newPools(t, nodePoolLimits())
	// 100 nodes of one owner, 8 connections each, from 16 addresses in 4
	// networks (under every per-address cap).
	for n := range 100 {
		for i := range 8 {
			c := p.dial(fmt.Sprintf("10.7.%d.%d:%d", n/32, 1+(n%32)/8, 1000+n*8+i))
			p.requestAs(c, fmt.Sprintf("big%d/alice", n))
			p.idle(c)
		}
	}
	if st := p.stats(); st.Nodes != 256 {
		t.Fatalf("one owner's 800 connections hold %d node places, want its share of 256; %+v", st.Nodes, st)
	}
	// Four such owners would fill the pool; two leave half of it.
	for n := range 100 {
		for i := range 8 {
			c := p.dial(fmt.Sprintf("10.8.%d.%d:%d", n/32, 1+(n%32)/8, 1000+n*8+i))
			p.requestAs(c, fmt.Sprintf("more%d/bob", n))
			p.idle(c)
		}
	}
	if st := p.stats(); st.Nodes != 512 {
		t.Fatalf("two owners hold %d node places, want 256 each; %+v", st.Nodes, st)
	}
	// Someone else's fleet: 100 nodes, two connections each, all in.
	for n := range 100 {
		for i := range 2 {
			c := p.dial(fmt.Sprintf("10.9.%d.7:%d", n, 2000+i))
			p.requestAs(c, fmt.Sprintf("fleet%d/carol", n))
			if isClosed(c.fake) {
				t.Fatalf("node %d of a third owner was refused; %+v", n, p.stats())
			}
		}
	}
	if st := p.stats(); st.Nodes != 712 {
		t.Fatalf("a third owner's 200 connections: %d node places, want 712 in all; %+v", st.Nodes, st)
	}
	// A place given back is the owner's to take again.
	p.l.mu.Lock()
	held := p.l.byOwner["alice"]
	p.l.mu.Unlock()
	if held != 256 {
		t.Fatalf("alice is counted with %d connections, want 256", held)
	}
}

// A connection keeps its place in the node pool only while Limits.Node
// still accepts its certificate. With every node of two owners deleted
// while their connections stay open, the pool is theirs no longer than
// NodeRecheck: the connections are served as anonymous ones (and closed
// as those are, once idle), and a node that connects then gets a place.
func TestListenerNodePoolRecheck(t *testing.T) {
	lim := nodePoolLimits()
	lim.NodePerOwner = 0 // the pool can be filled by two owners
	var deleted atomic.Bool
	lim.Node = func(cs tls.ConnectionState) (id, owner string, ok bool) {
		id, owner, _ = strings.Cut(cs.PeerCertificates[0].Subject.CommonName, "/")
		return id, owner, !(deleted.Load() && strings.HasPrefix(id, "gone"))
	}
	p := newPools(t, lim)
	var held []conn
	for n := range 128 {
		for i := range 8 {
			c := p.dial(fmt.Sprintf("10.7.%d.%d:%d", n/32, 1+(n%32)/8, 1000+n*8+i))
			p.requestAs(c, fmt.Sprintf("gone%d/user%d", n, n/64))
			held = append(held, c)
		}
	}
	// One of theirs in the middle of a request, and one node that stays.
	stays := p.dial("203.0.113.9:4242")
	p.requestAs(stays, "stays/alice")
	if st := p.stats(); st.Nodes != 1024 || st.NodeOverflow != 1 || st.Anonymous != 1 {
		t.Fatalf("the pool is not full of the two owners' connections: %+v", st)
	}
	stays.server.Close()
	for _, c := range held[8:] {
		p.idle(c) // waiting between requests; the first node's are busy
	}

	deleted.Store(true)
	p.advance(lim.NodeRecheck)
	st := p.stats()
	if st.Nodes != 0 {
		t.Fatalf("%d connections of deleted nodes are still in the node pool after NodeRecheck; %+v", st.Nodes, st)
	}
	// The busy ones are not cut in mid-request: they are anonymous
	// connections now, as many as one address may have (64 of them were
	// offered from each address).
	busy := 0
	for _, c := range held[:8] {
		if !isClosed(c.fake) {
			busy++
		}
	}
	if busy != 8 {
		t.Fatalf("%d of 8 connections in a request were kept when their node was deleted; %+v", busy, st)
	}
	node := p.dial("203.0.113.9:4243")
	p.requestAs(node, "honest/alice")
	if st := p.stats(); st.Nodes != 1 || isClosed(node.fake) {
		t.Fatalf("a node that connects after the deleted ones were judged again: %+v", st)
	}
	// As anonymous connections they expire: the idle ones after Idle, the
	// busy ones at HardAge.
	p.advance(lim.Idle)
	idleLeft := 0
	for _, c := range held[8:] {
		if !isClosed(c.fake) {
			idleLeft++
		}
	}
	if idleLeft != 0 {
		t.Fatalf("%d idle connections of deleted nodes are open after Idle; %+v", idleLeft, p.stats())
	}
	p.advance(lim.HardAge)
	if st := p.stats(); st.Anonymous != 0 || st.Nodes != 1 {
		t.Fatalf("after HardAge: %+v, want only the honest node's connection", st)
	}
	// A node that is still accepted is left where it is, every time.
	for range 5 {
		p.advance(lim.NodeRecheck)
	}
	if st := p.stats(); st.Nodes != 1 || isClosed(node.fake) {
		t.Fatalf("a node in good standing lost its place to the recheck: %+v", st)
	}
}

// A deleted node's connection that leaves the node pool does not renew
// its address's claim on the reserved pending slots: the address keeps
// them for NodeRecent from when the connection was taken in, not from
// when it was put out.
func TestListenerRecheckDoesNotRememberAddress(t *testing.T) {
	lim := nodePoolLimits()
	var deleted atomic.Bool
	lim.Node = func(cs tls.ConnectionState) (id, owner string, ok bool) {
		return "n", "u", !deleted.Load()
	}
	p := newPools(t, lim)
	c := p.dial("203.0.113.5:1000")
	p.requestAs(c, "n/u")
	p.advance(2 * lim.NodeRecent)
	reserved := func() bool {
		p.l.mu.Lock()
		defer p.l.mu.Unlock()
		return p.l.nodeAddrLocked("203.0.113.5", p.clock())
	}
	if !reserved() {
		t.Fatal("an address with a node connected is not a node address")
	}
	deleted.Store(true)
	p.advance(lim.NodeRecheck)
	if st := p.stats(); st.Nodes != 0 || reserved() || len(p.l.NodeAddrs()) != 0 {
		t.Fatalf("a deleted node's address is still a node address: %+v, %v", st, p.l.NodeAddrs())
	}
}

// Nodes that share an address (an office, a home) each keep it: when one
// of them moves on and the address falls off its list, it is still a node
// address for the others, with a reserved pending slot and a place in
// what is saved for the next start.
func TestListenerNodeAddrShared(t *testing.T) {
	lim := reserveLimits()
	lim.Node = certNode
	p := newPools(t, lim)
	const office = "203.0.113.5"
	desk := p.dial(office + ":1000")
	p.requestAs(desk, "desk/alice")
	lap := p.dial(office + ":1001")
	p.requestAs(lap, "lap/bob")
	reserved := func(addr string) bool {
		p.l.mu.Lock()
		defer p.l.mu.Unlock()
		return p.l.nodeAddrLocked(addr, p.clock())
	}
	saved := func(addr, node string) bool {
		for _, a := range p.l.NodeAddrs() {
			if a.Addr == addr && a.Node == node {
				return true
			}
		}
		return false
	}
	// The laptop leaves, and connects from more places than a node keeps.
	lap.server.Close()
	for i := range nodeAddrsPerNode {
		p.advance(time.Minute)
		p.requestAs(p.dial(fmt.Sprintf("198.51.%d.9:2000", 100+i)), "lap/bob")
	}
	if !reserved(office) || !saved(office, "desk") {
		t.Fatalf("the office address was forgotten with the desktop still there: reserved %v, saved %v", reserved(office), p.l.NodeAddrs())
	}
	if saved(office, "lap") {
		t.Fatal("the laptop still keeps the address it moved on from")
	}
	// Carried over a restart, for each node that keeps it.
	q := newPools(t, lim)
	q.now = p.clock()
	q.l.RestoreNodeAddrs(p.l.NodeAddrs())
	q.l.mu.Lock()
	restored := q.l.nodeAddrLocked(office, q.clock()) && q.l.nodeRecent[office].nodes["desk"] == "alice" &&
		len(q.l.nodeAddrs["lap"]) == nodeAddrsPerNode
	q.l.mu.Unlock()
	if !restored {
		t.Fatalf("not restored as saved: %v", p.l.NodeAddrs())
	}
	// With the desktop gone too, the address is forgotten in its time.
	desk.server.Close()
	p.advance(lim.NodeRecent - time.Second)
	if !reserved(office) {
		t.Fatal("the office address was forgotten before NodeRecent")
	}
	p.advance(2 * time.Second)
	if reserved(office) || saved(office, "desk") {
		t.Fatal("the office address is still a node address NodeRecent after its last node left")
	}
	// A node's own cap still holds: the laptop keeps its latest four.
	p.l.mu.Lock()
	n := len(p.l.nodeAddrs["lap"])
	p.l.mu.Unlock()
	if n != nodeAddrsPerNode {
		t.Fatalf("the laptop keeps %d addresses, want %d", n, nodeAddrsPerNode)
	}
}

// nodeStallServer is stallServer with a time for the node pool's writes
// as well: stall for anonymous connections, nodeStall for nodes'.
func nodeStallServer(t *testing.T, stall, nodeStall time.Duration) (*httptest.Server, *Listener, *atomic.Int32) {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := NewListener(tcp, Limits{Pending: 64, Total: 64, PerClient: 16, Idle: time.Minute, MaxAge: time.Hour, HardAge: time.Hour,
		NodeTotal: 64, NodePerClient: 16, WriteStall: stall, NodeWriteStall: nodeStall,
		Node: func(tls.ConnectionState) (string, string, bool) { return "n", "u", true }})
	var writing atomic.Int32
	srv := httptest.NewUnstartedServer(l.CutStalls(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/map": // built, then written
			writing.Add(1)
			defer writing.Add(-1)
			w.Write(make([]byte, 1<<20))
		case "/wait": // a long-poll: waits well past both times, then answers
			time.Sleep(2 * nodeStall)
			io.WriteString(w, "ok\n")
		default:
			io.WriteString(w, "ok\n")
		}
	})))
	srv.Listener = l
	srv.Config.ConnContext = l.ConnContext
	srv.Config.ConnState = l.ConnState
	srv.Config.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: 32}
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, l, &writing
}

// A node pool connection whose client takes none of its answers is closed
// after NodeWriteStall, and the handlers blocked in their writes with it:
// 32 streams with no flow-control window on one HTTP/2 connection, each
// holding what it built. A node that waits in a long-poll is not writing,
// and one that reads its answer slowly keeps its connection.
func TestCutStallsNodePool(t *testing.T) {
	const stall, nodeStall = 100 * time.Millisecond, 400 * time.Millisecond
	srv, l, writing := nodeStallServer(t, stall, nodeStall)
	cert := clientCert(t)

	c := dialTLS(t, srv, "h2", &cert)
	b := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	b = h2Frame(b, 0x4, 0, 0, []byte{0, 4, 0, 0, 0, 0}) // SETTINGS: INITIAL_WINDOW_SIZE 0
	b = h2Frame(b, 0x4, 0x1, 0, nil)
	for s := range 32 {
		path := "/map"
		block := []byte{0x82, 0x87, 0x41, 1, 'x', 0x04, byte(len(path))}
		block = append(block, path...)
		b = h2Frame(b, 0x1, 0x4|0x1, uint32(2*s+1), block)
	}
	start := time.Now() // the server may be writing before Write is back
	if _, err := c.Write(b); err != nil {
		t.Fatal(err)
	}
	for end := start.Add(nodeStall / 2); time.Now().Before(end) && writing.Load() < 32; {
		time.Sleep(5 * time.Millisecond)
	}
	if st := l.Stats(); writing.Load() != 32 || st.Nodes != 1 {
		t.Fatalf("%d handlers writing on the node connection, want 32; %+v", writing.Load(), st)
	}
	if !closedWithin(c, 10*nodeStall) {
		t.Fatal("a node connection with every stream stuck on flow control was not closed")
	}
	if d := time.Since(start); d < nodeStall {
		t.Fatalf("closed after %v, before NodeWriteStall (%v)", d, nodeStall)
	}
	for end := time.Now().Add(10 * nodeStall); time.Now().Before(end) && writing.Load() > 0; {
		time.Sleep(5 * time.Millisecond)
	}
	if st := l.Stats(); writing.Load() != 0 || st.Nodes != 0 {
		t.Fatalf("%d handlers still blocked after the connection was closed; %+v", writing.Load(), st)
	}

	// Waiting is not writing, and a megabyte read at leisure is progress,
	// over HTTP/2 and HTTP/1.1.
	for _, proto := range []string{"h2", "http/1.1"} {
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.ForceAttemptHTTP2 = proto == "h2"
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		tr.TLSClientConfig.NextProtos = []string{proto}
		tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
		client := &http.Client{Transport: tr}
		for _, path := range []string{"/wait", "/", "/map"} {
			resp, err := client.Get(srv.URL + path)
			if err != nil {
				t.Fatalf("%s %s on a node connection: %v", proto, path, err)
			}
			var n int
			buf := make([]byte, 64<<10)
			for {
				m, err := io.ReadFull(resp.Body, buf)
				n += m
				if err != nil {
					break
				}
				time.Sleep(nodeStall / 8) // 16 reads with a pause after each, well inside the time
			}
			resp.Body.Close()
			if want := map[string]int{"/wait": 3, "/": 3, "/map": 1 << 20}[path]; n != want {
				t.Fatalf("%s %s on a node connection: %d bytes, want %d", proto, path, n, want)
			}
		}
		if st := l.Stats(); st.Nodes != 1 || st.Anonymous != 0 {
			t.Fatalf("%s: the node's requests were not all on one node pool connection: %+v", proto, st)
		}
		tr.CloseIdleConnections()
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && l.Stats().Nodes > 0; {
			time.Sleep(5 * time.Millisecond)
		}
	}
}

// What is left of a request body is given BodyWait on a node pool
// connection as on any other: a node whose request is refused before its
// body is read does not keep an HTTP/1 connection busy with a body it
// never sends.
func TestUnreadBodyNodePool(t *testing.T) {
	const wait = 200 * time.Millisecond
	srv, l := bodyServer(t, wait)
	cert := clientCert(t)
	c := dialTLS(t, srv, "http/1.1", &cert)
	if _, err := io.WriteString(c, "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(wait / 2)
	if st := l.Stats(); st.Nodes != 1 {
		t.Fatalf("not a node pool connection: %+v", st)
	}
	if !closedWithin(c, wait+3*time.Second) {
		t.Fatalf("a node connection with an unsent body was left open; %+v", l.Stats())
	}
	// (The server holds a connection it has answered and is closing for
	// a moment longer, so that the client reads the answer.)
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end) && l.Stats().Nodes > 0; {
		time.Sleep(5 * time.Millisecond)
	}
	if st := l.Stats(); st.Nodes != 0 {
		t.Fatalf("its place in the node pool is still taken: %+v", st)
	}
}
