// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"context"
	"crypto/tls"
	stdlog "log"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/team-mirae/subspace/core/acme"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/ratelimit"
	"github.com/team-mirae/subspace/core/serverlog"
	"github.com/team-mirae/subspace/master/routes"
)

const (
	// maxNodeStreams is how many requests one HTTP/2 connection of a node
	// may have in flight (net/http allows 250 by default): a node holds one
	// long-poll and makes a few short calls.
	maxNodeStreams = 32

	// maxAnonStreams is the same for a connection without a node's
	// certificate. A browser that loads a page, its style and its script,
	// or a client that enrolls, needs no more at once; what a browser wants
	// beyond it, it asks for as the first answers come.
	maxAnonStreams = 4

	// maxHeader bounds the headers of a request. The longest there are
	// belong to browsers: a session cookie of under 100 bytes, and whatever
	// other sites of the same domain have set for all of it.
	maxHeader = 16 << 10

	// maxHeaderFields is how many header fields a request may have, and
	// how many names its Trailer header may list, which net/http bounds
	// apart from the rest (500 of each by default, and maxHeader bytes of
	// each). A field may be one byte on the wire, and so may the whole
	// list, but in the server each is a place in a map: 224 are what one
	// of 256 places holds. Browsers send a field for each cookie, and Chrome,
	// Edge and Firefox keep 180 of a site at most; no client sends trailers.
	maxHeaderFields = 224

	// maxFrame is the largest HTTP/2 frame the server takes, the least the
	// protocol lets it say (net/http takes 1 MiB by default): a connection
	// keeps a buffer as large as the largest frame it was sent.
	maxFrame = 16 << 10

	// maxAnonUnread is how much of its requests' bodies an HTTP/2
	// connection without a node's certificate may have sent ahead of the
	// handlers that read them (net/http takes 1 MiB by default). Such a
	// body is 64 KiB at most (web's maxBody).
	maxAnonUnread = 64 << 10

	// keepAlive is how long a public connection is silent before TCP
	// probes it. Go's default is 15 s: four probes a minute, from each
	// side, on a connection whose long-poll exchanges data every 55 s
	// anyway (W5: half of what an idle node costs the coordinator).
	keepAlive = 60 * time.Second
)

// publicServer is the HTTPS server: sign-in pages, their API and the node
// API. It has no ReadTimeout or WriteTimeout: a sync is a long-poll, and a
// release download takes as long as it takes. Request bodies get their
// deadline where they are read (ratelimit.ReadBody), or once the handler
// has answered without reading them (anonBodyWait), and what a client can
// hold open is bounded by the stream and connection limits (finding #41).
//
// Requests are built, headers and all, before any handler sees them, so
// how much of them the server can be made to hold is for these limits
// alone: with the connection pools at their defaults, 1,024 connections
// without a node's certificate have 4,096 requests in flight between
// them, of maxHeader and maxHeaderFields each. One that its client gives up
// counts until it is done (handedConn). On its own the server gives every
// connection the limits of an anonymous one; usePools tells nodes apart.
func publicServer(h http.Handler, log *slog.Logger) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: maxHeader,
		MaxHeaderValueCount: maxHeaderFields, HTTP2: anonHTTP2(), ErrorLog: serverLog(log, "https")}
}

// anonHTTP2 and nodeHTTP2 are the HTTP/2 limits of a connection without a
// node's certificate, and of a node's.
func anonHTTP2() *http.HTTP2Config {
	return &http.HTTP2Config{MaxConcurrentStreams: maxAnonStreams, MaxReadFrameSize: maxFrame,
		MaxReceiveBufferPerConnection: maxAnonUnread, MaxReceiveBufferPerStream: maxAnonUnread}
}

func nodeHTTP2() *http.HTTP2Config {
	return &http.HTTP2Config{MaxConcurrentStreams: maxNodeStreams, MaxReadFrameSize: maxFrame}
}

// splitHTTP2 has srv serve HTTP/2 with the limits of nodeHTTP2 on the
// connections that show a certificate the node pool takes, and with those
// of anonHTTP2 on every other one. A server tells its clients these limits
// before their first request, and has one set of them, so there is a server
// for each kind. srv goes on accepting connections, shaking hands and
// serving HTTP/1.1; a connection that chose HTTP/2 is handed to one of the
// two (http.Server.TLSNextProto) once its handshake has shown whose it is.
// They take their settings and hooks from srv as it is now, and shut down
// with it. How long a connection may be without a request is handedConn's to
// see to, not theirs.
//
// As many requests of a connection are in the server as it may have open
// (handedConn), or as an anonymous one may if it has no place in the node
// pool, whatever certificate it showed.
func splitHTTP2(srv *http.Server, pools *ratelimit.Listener) {
	with := func(conf *http.HTTP2Config) *http.Server {
		s := &http.Server{Handler: counted(srv.Handler), HTTP2: conf, MaxHeaderBytes: srv.MaxHeaderBytes, MaxHeaderValueCount: srv.MaxHeaderValueCount,
			ReadHeaderTimeout: srv.ReadHeaderTimeout, IdleTimeout: -1, ErrorLog: srv.ErrorLog,
			DisableGeneralOptionsHandler: srv.DisableGeneralOptionsHandler,
			ConnState: func(c net.Conn, state http.ConnState) {
				c.(*handedConn).state(state)
				srv.ConnState(c, state)
			},
			ConnContext: func(ctx context.Context, c net.Conn) context.Context {
				return c.(*handedConn).context(srv.ConnContext(ctx, c))
			}}
		srv.RegisterOnShutdown(func() { s.Shutdown(context.Background()) })
		return s
	}
	anons, nodes := with(anonHTTP2()), with(nodeHTTP2())
	srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
		"h2": func(_ *http.Server, c *tls.Conn, _ http.Handler) {
			s := anons
			if pools.NodeCert(c.ConnectionState()) {
				s = nodes
			}
			told := s.HTTP2.MaxConcurrentStreams
			most := func() int {
				if pools.InNodePool(c) {
					return maxNodeStreams
				}
				return maxAnonStreams
			}
			// Serve returns once the connection is closed, or at once when
			// the server is shutting down; srv closes it then.
			s.Serve(&handedOver{c: newHandedConn(c, most, told, pools.Closed(c), srv.IdleTimeout)})
		},
	}
}

// handedOver is a listener with one connection, already accepted. After it
// there is nothing more to accept, which it says when the connection is
// closed.
type handedOver struct {
	c    *handedConn
	done bool // the connection has been accepted
}

func (l *handedOver) Accept() (net.Conn, error) {
	if !l.done {
		l.done = true
		return l.c, nil
	}
	<-l.c.closed
	return nil, net.ErrClosed
}

func (l *handedOver) Close() error   { return nil }
func (l *handedOver) Addr() net.Addr { return l.c.LocalAddr() }

// plainRoutes are the routes of the port-80 server: what an ACME server asks
// for, and the way to the same address on host over HTTPS.
func plainRoutes(challenges http.Handler, host string) *routes.Table {
	t := routes.New()
	t.Handle(acme.HTTP01Path, routes.Anyone, challenges.ServeHTTP)
	t.Handle("/", routes.Anyone, func(w http.ResponseWriter, r *http.Request) {
		// The address and no page: Redirect writes one, with the address in
		// it again, unless the type is set.
		w.Header()["Content-Type"] = nil
		http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
	return t
}

// redirectServer is the port-80 server, for the connections of pools. It
// answers an ACME challenge or a redirect and nothing else, so every phase
// of a request has a deadline (it had one for the headers only, and idle
// connections never expired). It answers at the pace of the HTTPS port.
func redirectServer(h http.Handler, pools *ratelimit.Listener, log *slog.Logger) *http.Server {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: serverLog(log, "http")}
	usePools(srv, pools)
	return srv
}

// publicTLS is the HTTPS listener's TLS configuration before certificates:
// TLS 1.3 only. Every browser in use negotiates it, and so does every
// subspace client and relay (Go's TLS has spoken 1.3 since before v0.1).
func publicTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}}
}

// Anonymous connections (no node certificate: browsers, clients that
// enroll, anyone) are closed after anonIdle without a request, at their
// first idle moment after anonMaxAge, and after anonHardAge whatever they
// are doing. A browser reconnects without its user noticing. Connections
// with a node certificate keep the server's IdleTimeout.
const (
	anonIdle    = 15 * time.Second
	anonMaxAge  = time.Minute
	anonHardAge = 5 * time.Minute
)

// New connections per client address (ratelimit.Limits.AcceptEvery): a
// burst of acceptBurst, then one every acceptEvery; an IPv4 /24 or an
// IPv6 /48 gets four times as many. The burst (at least
// -max-conns-per-client) lets every node behind one address reconnect at
// once after a restart; past it, a client can't churn the pending pool
// faster than its handshakes complete.
const (
	acceptBurst = 64
	acceptEvery = 125 * time.Millisecond
)

// What anonymous connections send, per client address
// (ratelimit.Limits.ReadEvery): anonReadBurst KiB are read as they come, then
// one every anonReadEvery; an IPv4 /24 or an IPv6 /48 gets four times as many.
// While no more than one in anonReadCalm of all that may be are open, it is
// four times as much. A request takes the server the more memory and time the
// more fields its headers have, all of it before a handler sees it (paced). A
// device sends some 3 KiB to enroll, a browser no more for a page with all it
// loads, and the longest body the pages' API takes is 64 KiB.
const (
	anonReadCalm  = 8
	anonReadBurst = 16
	anonReadEvery = 250 * time.Millisecond
)

// nodePerNode bounds the node pool connections of one node. A node holds
// one or two; one over is served as an anonymous connection.
const nodePerNode = 8

// nodePerOwner bounds the node pool connections of one owner's nodes
// together, for a pool of total: a quarter of it, and at least two for
// each node a user may own (as far as the pool goes), so that an owner
// with as many nodes as one may have is not short of room, and the nodes
// of a few owners cannot take every place between them. One over is
// served as an anonymous connection.
func nodePerOwner(total int) int {
	return max(total/4, min(total, 2*model.MaxNodesPerUser))
}

// nodeRecheck is how often the connections in the node pool are judged
// again (ratelimit.Limits.NodeRecheck): one whose node has been deleted,
// or whose certificate has been retired or has run out, gives its place
// back within this time. Every request is checked where it is served;
// this is about the place only.
const nodeRecheck = 30 * time.Second

// nodeWriteStall is how long one write of a response on a node pool
// connection may make no progress before the connection is closed
// (ratelimit.Limits.NodeWriteStall). A write is at most 32 KiB, so this
// is a floor of a few hundred bytes a second under a download, far below
// any link a node works over, and a node waiting in a long-poll is not
// writing: as long as the server lets a connection sit idle.
const nodeWriteStall = 2 * time.Minute

// nodeRecent is how long an address that held a node pool connection may
// still take the pending slots kept for nodes (ratelimit.Limits.NodeRecent).
const nodeRecent = time.Hour

// anonWriteStall is how long one write of a response on an anonymous
// connection may make no progress before the connection is closed
// (ratelimit.Limits.WriteStall): as long as one may sit idle.
const anonWriteStall = anonIdle

// anonBodyWait is how long the rest of an HTTP/1 request body may take to
// arrive on an anonymous connection once the request has been answered
// without it (a refusal, a rate limit, no such page): the answer is then
// sent with "Connection: close" (ratelimit.Limits.BodyWait). A body sent
// with its headers is there long before, and a connection whose body does
// not come is closed at the end of this time instead of counting as busy.
const anonBodyWait = 2 * time.Second

// usePools makes srv's connections pools': through ConnState the listener
// learns what each connection is and does, and an anonymous one whose
// client stops taking its answer, or does not send the body it declared,
// is closed (ratelimit.Listener.CutStalls, round-8 #209 follow-up: such
// connections stayed active, and active anonymous connections from 32
// /24s held the whole anonymous pool), and one that asks for more and more
// is made to wait (paced). A connection with a certificate the
// node pool takes gets a node's HTTP/2 limits, every other one those of an
// anonymous connection (splitHTTP2). Call it with srv as it will be
// served.
func usePools(srv *http.Server, pools *ratelimit.Listener) {
	srv.ConnState = pools.ConnState
	srv.ConnContext = pools.ConnContext
	srv.Handler = pools.CutStalls(paced(srv.Handler, pools.Anonymous))
	srv.DisableGeneralOptionsHandler = true // net/http would answer "OPTIONS *" itself, at any pace
	splitHTTP2(srv, pools)
	srv.RegisterOnShutdown(pools.ClosePending) // a stop doesn't wait for those without a request
}

// Requests on anonymous connections, per client address: paceBurst at once,
// then one every paceEvery; an IPv4 /24 or an IPv6 /48 gets four times as
// many. What comes faster is answered all the same, paceWait later. A page
// is five requests with all it loads.
const (
	paceBurst = 100
	paceEvery = 50 * time.Millisecond
	paceWait  = 500 * time.Millisecond
)

// paced returns h with that pace. A client that asks again as soon as it has
// an answer takes all the time the host has, whatever the answer, and
// everyone else's requests wait behind it. How many it may have in flight is
// bounded (maxAnonStreams on each connection of the pool), so making it wait
// bounds how many it makes. The wait doesn't end when the client gives the
// request up: it could make the next one then (handedConn). New connections
// have a pace of their own (acceptEvery).
func paced(h http.Handler, anonymous func(*http.Request) bool) http.Handler {
	asked := ratelimit.NewTiered(paceEvery, paceBurst, paceBurst, 50000)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if anonymous(r) {
			if ok, _ := asked.Allow(r.RemoteAddr, time.Now()); !ok {
				time.Sleep(paceWait)
				if r.Context().Err() != nil {
					return
				}
			}
		}
		h.ServeHTTP(w, r)
	})
}

// connLimits are the limits of one public listener (ratelimit.Limits).
type connLimits struct {
	nodeTotal, nodePerClient int // connections with a node certificate
	anonTotal, anonPerClient int // every other one
}

// limits returns the listener limits for c. A quarter of the anonymous
// total, at least 16, is the room for connections still in their TLS
// handshake, and a quarter of that is kept for addresses nodes connect
// from. Per client, pending connections get the larger of the two
// per-client limits: before its handshake a connection is anyone's, and
// every node behind one address reconnects at once after a restart
// (round-7 #205: with the anonymous 8, they closed each other's
// handshakes for minutes).
func (c connLimits) limits() ratelimit.Limits {
	pending := max(c.anonTotal/4, 16)
	return ratelimit.Limits{
		Pending: pending, PendingPerClient: max(c.anonPerClient, c.nodePerClient),
		NodeReserve: pending / 4, NodeRecent: nodeRecent,
		Total: c.anonTotal, PerClient: c.anonPerClient,
		Idle: anonIdle, MaxAge: anonMaxAge, HardAge: anonHardAge, WriteStall: anonWriteStall, BodyWait: anonBodyWait,
		NodeTotal: c.nodeTotal, NodePerClient: c.nodePerClient, NodePerNode: nodePerNode, NodePerOwner: nodePerOwner(c.nodeTotal),
		NodeRecheck: nodeRecheck, NodeWriteStall: nodeWriteStall,
		AcceptEvery: acceptEvery, AcceptBurst: max(acceptBurst, c.nodePerClient),
		ReadCalm: c.anonTotal / anonReadCalm, ReadEvery: anonReadEvery, ReadBurst: anonReadBurst, ReadWait: paceWait,
	}
}

// listenPublic opens a listener for a public port: TCP keep-alive after
// keepAlive of silence, and the connection pools of ratelimit.Listener
// (its ConnState must be the server's). When a pool is full (connections
// refused, displaced or served outside the node pool) it says so in the
// log, once a minute, until ctx ends.
func listenPublic(ctx context.Context, addr string, lim ratelimit.Limits, log *slog.Logger) (*ratelimit.Listener, error) {
	lc := net.ListenConfig{KeepAlive: keepAlive}
	tcp, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	l := ratelimit.NewListener(tcp, lim)
	go func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		var seen ratelimit.Stats
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			if st := l.Stats(); saturated(seen, st) {
				log.Warn("connection pool full", "listener", addr,
					"refused", st.Refused-seen.Refused, "displaced", st.Evicted-seen.Evicted,
					"node_pool_full", st.NodeOverflow-seen.NodeOverflow,
					"pending", st.Pending, "anonymous", st.Anonymous, "nodes", st.Nodes)
				seen = st
			}
		}
	}()
	return l, nil
}

// saturated reports whether a pool was full at some point between two
// readings of a listener's stats.
func saturated(old, cur ratelimit.Stats) bool {
	return cur.Refused != old.Refused || cur.Evicted != old.Evicted || cur.NodeOverflow != old.NodeOverflow
}

// serverLog is an http.Server.ErrorLog that writes through log, little of
// many (core/serverlog) and with control bytes escaped. net/http prints
// what the other side sent into its error lines as it came (the server name
// of a failed TLS handshake, for one), so without this a client writes
// whatever it likes, newlines included, into the log operators read (finding
// #115).
func serverLog(log *slog.Logger, server string) *stdlog.Logger {
	return stdlog.New(serverlog.New(func(l serverlog.Line) {
		if l.Client != "" {
			log.Warn("TLS handshakes failed", "server", server, "client", l.Client, "count", l.Count, "err", escapeLog(l.Text))
		} else {
			log.Warn("http server", "server", server, "count", l.Count, "line", escapeLog(l.Text))
		}
	}), "", 0)
}

// maxLogLine bounds one escaped line.
const maxLogLine = 1024

// Unicode's line and paragraph separators: some viewers end a line at them.
const (
	lineSeparator      = 0x2028
	paragraphSeparator = 0x2029
)

// escapeLog returns s with every control character (C0, DEL, C1), every
// byte that isn't valid UTF-8 and the two Unicode separators written as
// backslash escapes (x and two hex digits, or u and four), and backslashes
// doubled so the result reads one way only.
func escapeLog(s string) string {
	const hex = "0123456789abcdef"
	var b strings.Builder
	for i := 0; i < len(s); {
		if b.Len() >= maxLogLine {
			b.WriteString("…")
			break
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1, r < 0x20, r == 0x7f:
			b.WriteString(`\x`)
			b.WriteByte(hex[s[i]>>4])
			b.WriteByte(hex[s[i]&0xf])
		case r >= 0x80 && r < 0xa0, r == lineSeparator, r == paragraphSeparator:
			b.WriteString(`\u`)
			for shift := 12; shift >= 0; shift -= 4 {
				b.WriteByte(hex[(r>>shift)&0xf])
			}
		case r == '\\':
			b.WriteString(`\\`)
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}
