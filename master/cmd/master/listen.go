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

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/ratelimit"
)

const (
	// maxStreams is how many requests one HTTP/2 connection may have in
	// flight (net/http allows 250 by default). A node holds one long-poll
	// and makes a few short calls; a browser loads a page and its script.
	maxStreams = 32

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
func publicServer(h http.Handler, log *slog.Logger) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
		HTTP2:    &http.HTTP2Config{MaxConcurrentStreams: maxStreams},
		ErrorLog: serverLog(log, "https")}
}

// redirectServer is the port-80 server. It answers an ACME challenge or a
// redirect and nothing else, so every phase of a request has a deadline
// (it had one for the headers only, and idle connections never expired).
func redirectServer(h http.Handler, log *slog.Logger) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: serverLog(log, "http")}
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
// /24s held the whole anonymous pool). Call it with srv.Handler as it
// will be served.
func usePools(srv *http.Server, pools *ratelimit.Listener) {
	srv.ConnState = pools.ConnState
	srv.ConnContext = pools.ConnContext
	srv.Handler = pools.CutStalls(srv.Handler)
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

// serverLog is an http.Server.ErrorLog that writes through log with
// control bytes escaped. net/http prints what the other side sent into its
// error lines as it came (the server name of a failed TLS handshake, for
// one), so without this a client writes whatever it likes, newlines
// included, into the log operators read (finding #115).
func serverLog(log *slog.Logger, server string) *stdlog.Logger {
	return stdlog.New(logWriter{log, server}, "", 0)
}

type logWriter struct {
	log    *slog.Logger
	server string
}

func (w logWriter) Write(p []byte) (int, error) {
	w.log.Warn("http server", "server", w.server, "line", escapeLog(strings.TrimRight(string(p), "\r\n")))
	return len(p), nil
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
