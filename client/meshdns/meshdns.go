// SPDX-License-Identifier: BSD-2-Clause

// Package meshdns is the daemon's DNS stub (docs/spec.md §0 "Split-horizon
// DNS", §8 "Mesh DNS"). It answers names under the mesh domain itself, and
// only with the records the node's network map contains (nodes it may
// reach); any other mesh name is NXDOMAIN, so low-trust nodes can't even
// look up higher-trust names. Outside names the map overrides (master
// dns records outside the mesh domain, e.g. 0.0.0.0 to block an ad server)
// are answered from the map too, for the name and every name under it.
// Everything else is forwarded, unchanged but for its id: first to the network-wide
// fallback resolvers from the map (in order), then to the system's own
// resolvers. A mesh name is never forwarded.
package meshdns

import (
	"context"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/dns"
	"github.com/team-mirae/subspace/core/validate"
)

// Server is a running stub resolver. It answers on UDP and TCP (clients
// retry over TCP when a UDP answer is truncated, and once the stub takes
// all of the system's queries, large answers are routine).
type Server struct {
	udp []*net.UDPConn
	tcp []*net.TCPListener
	log *slog.Logger

	// What local clients can make the daemon hold at once: forwarding has a
	// slot per forwarded UDP query in progress, conns one per open TCP
	// connection. Without them a flood of queries cost a goroutine, a
	// socket and a 64 KiB buffer each (finding #64). Names the stub answers
	// itself need no slot.
	forwarding chan struct{}
	conns      chan struct{}
	dropped    atomic.Uint64 // queries and connections refused for lack of a slot
	foreign    atomic.Uint64 // outside answers refused for naming a mesh or overridden name
	dropSaid   atomic.Int64  // when that was last logged (Unix seconds)

	limits // how long resolvers get

	mu       sync.RWMutex
	domain   string
	records  map[string][]netip.Addr
	search   []string
	tranches map[string]bool         // tranche names the map shows (see nodeName)
	closed   map[string]bool         // SetClosedNames
	searched bool                    // SetSearched (set from the start)
	fallback []netip.AddrPort        // network-wide resolvers, tried first
	own      func() []netip.AddrPort // the system's own resolvers, tried last
	// reach, if set, says which resolvers may be asked at all
	// (SetResolverFilter).
	reach func(netip.AddrPort) bool

	// health holds the resolvers that are not answering (hmu).
	hmu    sync.Mutex
	health map[netip.AddrPort]*health
}

// health is a resolver that has not been answering.
type health struct {
	strikes int       // queries in a row that a later resolver answered first
	paused  time.Time // not asked before this (zero: not paused)
	probing bool      // a probe of the stub's own is on its way
}

// TTL for mesh answers: short, so changes in the map show up quickly.
const TTL = 30

// How resolvers are asked. The resolvers of a list are raced, not queued:
// the next one is asked as well when the one before has failed or has not
// answered within raceDelay, and the list as a whole gets its timeout
// (fallbackTimeout, ownTimeout), counted from the first question. In
// sequence, with each resolver given the timeout for itself, a network
// that drops queries to four public resolvers made a lookup take six
// seconds (P9); it now takes one and a half, once.
const (
	raceDelay       = 250 * time.Millisecond
	fallbackTimeout = 1500 * time.Millisecond
	ownTimeout      = 3 * time.Second
	// fallbackPause is how long a resolver that didn't answer is left out.
	// The stub asks it a question of its own, at once and again after each
	// pause, and uses it again only once one is answered: no client waits
	// for a resolver that was silent the last time. (Until v0.5.7 all the
	// fallbacks were skipped for this long once none had answered, and the
	// first query after that waited for every one of them again.)
	fallbackPause = 30 * time.Second
	// strikeOut: a resolver that this many queries in a row found slower
	// than raceDelay, while a later one answered, is paused too.
	strikeOut = 2

	maxForwarding = 256 // forwarded UDP queries in progress
	maxConns      = 64  // TCP connections
	maxFallback   = 8   // fallback resolvers used from a map
	tcpIdle       = 10 * time.Second
)

// limits are a server's bounds and timings (tests make them small).
type limits struct {
	queries, tcpConns                                     int // forwarded UDP queries in progress, open TCP connections
	raceDelay, fallbackTimeout, ownTimeout, fallbackPause time.Duration
}

var defaultLimits = limits{maxForwarding, maxConns, raceDelay, fallbackTimeout, ownTimeout, fallbackPause}

// bufPool holds the buffers answers from resolvers are read into: a UDP
// answer may be as large as the client's EDNS size allows, so each read
// needs 64 KiB, which used to be allocated per query (P9).
var bufPool = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

// Listen starts the stub on addr (e.g. 127.0.0.1:53530), on UDP and on TCP.
// Both or neither: see AddListener.
func Listen(addr netip.AddrPort, log *slog.Logger) (*Server, error) {
	return listen(addr, log, defaultLimits)
}

func listen(addr netip.AddrPort, log *slog.Logger, l limits) (*Server, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Server{log: log, records: map[string][]netip.Addr{}, health: map[netip.AddrPort]*health{}, searched: true,
		forwarding: make(chan struct{}, l.queries), conns: make(chan struct{}, l.tcpConns), limits: l}
	if err := s.AddListener(addr); err != nil {
		return nil, err
	}
	return s, nil
}

// AddListener also answers on addr, on UDP and on TCP. If either can't be
// bound it listens on neither and returns the error: the stub's addresses
// are unprivileged, so a local user could hold the TCP port the stub
// didn't get, and clients that retry a truncated answer over TCP (or ask
// over TCP to begin with) would be asking that user (finding #64). The
// daemon installs no DNS hook for an address AddListener refused.
func (s *Server) AddListener(addr netip.AddrPort) error {
	// With port 0 the port UDP got may be taken on TCP: try another.
	tries := 1
	if addr.Port() == 0 {
		tries = 8
	}
	var u *net.UDPConn
	var t *net.TCPListener
	var err error
	for range tries {
		if u, err = listenUDP(addr); err != nil {
			return err
		}
		bound := u.LocalAddr().(*net.UDPAddr).AddrPort()
		if t, err = net.ListenTCP("tcp", net.TCPAddrFromAddrPort(bound)); err == nil {
			break
		}
		u.Close()
		err = fmt.Errorf("mesh DNS needs %v on TCP as well as on UDP: %w", bound, err)
	}
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.udp, s.tcp = append(s.udp, u), append(s.tcp, t)
	s.mu.Unlock()
	go s.serveUDP(u)
	go s.serveTCP(t)
	return nil
}

// Listening reports whether the stub already answers on addr.
func (s *Server) Listening(addr netip.AddrPort) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.udp {
		if u.LocalAddr().(*net.UDPAddr).AddrPort() == addr {
			return true
		}
	}
	return false
}

// Addr returns the first listening address.
func (s *Server) Addr() netip.AddrPort {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.udp[0].LocalAddr().(*net.UDPAddr).AddrPort()
}

// Close stops the server.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.udp {
		u.Close()
	}
	for _, t := range s.tcp {
		t.Close()
	}
	return nil
}

// SetUpstreams sets the system's own resolvers (tried after the fallbacks).
func (s *Server) SetUpstreams(ups []netip.AddrPort) {
	s.SetUpstreamSource(func() []netip.AddrPort { return ups })
}

// SetUpstreamSource sets where the system's own resolvers come from; it is
// called for each query that needs them (the source caches if lookups are
// costly).
func (s *Server) SetUpstreamSource(f func() []netip.AddrPort) {
	s.mu.Lock()
	s.own = f
	s.mu.Unlock()
}

// SetFallback sets the network-wide resolvers non-mesh queries go to first,
// in order (the coordinator's dns upstreams); nil: the system's own only.
func (s *Server) SetFallback(ups []netip.AddrPort) {
	if len(ups) > maxFallback {
		ups = ups[:maxFallback]
	}
	s.mu.Lock()
	changed := !slices.Equal(s.fallback, ups)
	if changed {
		s.fallback = slices.Clone(ups)
	}
	s.mu.Unlock()
	if changed { // a new list starts fresh
		s.hmu.Lock()
		s.health = map[netip.AddrPort]*health{}
		s.hmu.Unlock()
	}
}

// SetResolverFilter sets which resolvers outside names may be sent to: only
// those reach says yes to, of the fallbacks and of the system's own alike
// (nil: all of them). A resolver it refuses is sent nothing, not a query
// and not a probe; a name that no allowed resolver answers is SERVFAIL.
// The daemon sets it while the node sends its internet traffic through an
// exit node, to the resolvers that are reached through the tunnel: the
// names a machine looks up say as much about it as where it connects, and
// a resolver on the local network would otherwise still be asked
// directly. Each call starts what is known about the resolvers afresh.
func (s *Server) SetResolverFilter(reach func(netip.AddrPort) bool) {
	s.mu.Lock()
	s.reach = reach
	s.mu.Unlock()
	s.hmu.Lock()
	s.health = map[netip.AddrPort]*health{}
	s.hmu.Unlock()
}

// reachable are the resolvers of ups that may be asked (s.reach).
func (s *Server) reachable(ups []netip.AddrPort, reach func(netip.AddrPort) bool) []netip.AddrPort {
	if reach == nil {
		return ups
	}
	out := make([]netip.AddrPort, 0, len(ups))
	for _, u := range ups {
		if reach(u) {
			out = append(out, u)
		}
	}
	return out
}

// Update loads the records and search domains from a network map.
func (s *Server) Update(m *api.NetMap) {
	recs := map[string][]netip.Addr{}
	for _, r := range m.DNS {
		n := strings.ToLower(r.Name)
		// An IPv4-mapped address is an IPv4 one: it answers A queries,
		// not AAAA ones.
		recs[n] = append(recs[n], r.Addr.Unmap())
	}
	domain := strings.ToLower(strings.TrimSuffix(m.MeshDomain, "."))
	tranches := map[string]bool{}
	if t := strings.ToLower(m.Self.Tranche); t != "" {
		tranches[t] = true
	}
	for _, z := range m.SearchDomains {
		if t, ok := zoneTranche(strings.ToLower(strings.TrimSuffix(z, ".")), domain); ok {
			tranches[t] = true
		}
	}
	for n := range recs {
		if _, zone, ok := strings.Cut(n, "."); ok {
			if t, ok := zoneTranche(zone, domain); ok {
				tranches[t] = true
			}
		}
	}
	s.mu.Lock()
	s.domain, s.records, s.search, s.tranches = domain, recs, m.SearchDomains, tranches
	s.mu.Unlock()
}

// discoveryLabels are first labels that operating systems and browsers look
// up by themselves, under each search domain, to configure the machine:
// WPAD (the web proxy) and ISATAP (an IPv6 router). A mesh name never
// answers them.
var discoveryLabels = map[string]bool{"wpad": true, "isatap": true}

// zoneTranche returns the tranche of a tranche zone, <tranche>.<domain>.
func zoneTranche(zone, domain string) (string, bool) {
	t, ok := strings.CutSuffix(zone, "."+domain)
	if !ok || t == "" || strings.Contains(t, ".") {
		return "", false
	}
	return t, true
}

// nodeName reports whether name is one service names sit under: a name in
// the map with the shape of a node's, <node>.<tranche>.<mesh>, whose first
// label is not itself a tranche's name. A node named after a tranche
// ("core" in edge) would otherwise answer for every <x>.core that the
// search domain of its own tranche turns into <x>.core.edge.<mesh>.
// s.mu is held.
func (s *Server) nodeName(name string) bool {
	if _, ok := s.records[name]; !ok {
		return false
	}
	node, zone, ok := strings.Cut(name, ".")
	if !ok || s.tranches[node] {
		return false
	}
	_, ok = zoneTranche(zone, s.domain)
	return ok
}

// SearchOrder returns m's search domains in the order the system should try
// them: this node's own tranche first, then the others as the map lists
// them. A short name then resolves to a node of this node's own tranche
// before one of the same name elsewhere.
func SearchOrder(m *api.NetMap) []string {
	own := ""
	if m.Self.Tranche != "" {
		own = strings.ToLower(m.Self.Tranche + "." + strings.TrimSuffix(m.MeshDomain, "."))
	}
	out := make([]string, 0, len(m.SearchDomains))
	for _, sd := range m.SearchDomains {
		if own != "" && strings.ToLower(strings.TrimSuffix(sd, ".")) == own {
			out = append(out, sd)
		}
	}
	for _, sd := range m.SearchDomains {
		if own == "" || strings.ToLower(strings.TrimSuffix(sd, ".")) != own {
			out = append(out, sd)
		}
	}
	return out
}

// SetClosedNames sets the single-label names that are answered NXDOMAIN
// instead of being forwarded; nil clears them. The daemon sets them while
// the node has failed closed (the map lease ran out, the node is
// quarantined or rejected), to the short names its last map made
// resolvable (ShortNames), and clears them with the next live map.
//
// SetSearched says whether the system has the mesh's zones as search
// domains (oshook: Linux). Its resolvers then ask for x.com.<tranche>.<mesh>
// when x.com did not resolve as given (a slip of the hand, a name a filter
// blocks, an AAAA lookup of a name with only an A), which is a service
// name of a node called "com": whoever got a node approved under the name
// of a top-level domain would be given what was meant for hosts outside.
// So while it is set, service names don't resolve under a node named like a
// top-level domain (validate.IsTLD); the node's own name does. It is set
// until the owner says otherwise.
func (s *Server) SetSearched(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.searched = on
}

// Failed closed, the stub keeps the mesh domain and has no names in it, so
// "db.core.<mesh>" is NXDOMAIN. Where the OS resolver has the mesh's zones
// as search domains (Linux), it then tries the bare "db", which the stub
// forwards to the system's own resolvers like any single-label name:
// whoever answers for the local network could give it an address of their
// own, and what was meant for a mesh peer would go there in clear
// (finding #111).
func (s *Server) SetClosedNames(names []string) {
	var closed map[string]bool
	for _, n := range names {
		if n = strings.ToLower(strings.TrimSuffix(n, ".")); n != "" && !strings.Contains(n, ".") {
			if closed == nil {
				closed = map[string]bool{}
			}
			closed[n] = true
		}
	}
	s.mu.Lock()
	s.closed = closed
	s.mu.Unlock()
}

// ShortNames returns the single-label names that m's search domains make
// resolvable: the first label of every record that sits right under one of
// them. Sorted, without duplicates.
func ShortNames(m *api.NetMap) []string {
	var out []string
	for _, r := range m.DNS {
		label, zone, ok := strings.Cut(strings.ToLower(strings.TrimSuffix(r.Name, ".")), ".")
		if !ok || label == "" {
			continue
		}
		for _, sd := range m.SearchDomains {
			if zone == strings.ToLower(strings.TrimSuffix(sd, ".")) {
				out = append(out, label)
				break
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (s *Server) serveUDP(c *net.UDPConn) {
	buf := make([]byte, 4096)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(10 * time.Millisecond) // not a reason to stop answering, nor to spin
			continue
		}
		q, err := dns.ParseQuery(buf[:n])
		if err != nil {
			continue
		}
		if resp, ok := s.local(q); ok {
			c.WriteToUDPAddrPort(resp, from)
			continue
		}
		select {
		case s.forwarding <- struct{}{}:
		default:
			// No answer rather than SERVFAIL: the client asks again in a
			// moment, when there may be room.
			s.refused("mesh DNS: too many forwarded queries in progress; dropping new ones")
			continue
		}
		pkt := slices.Clone(buf[:n])
		go func() {
			defer func() { <-s.forwarding }()
			c.WriteToUDPAddrPort(s.forward(q, pkt, false), from)
		}()
	}
}

func (s *Server) serveTCP(l *net.TCPListener) {
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(10 * time.Millisecond) // e.g. out of descriptors: later connections may fare better
			continue
		}
		select {
		case s.conns <- struct{}{}:
		default:
			c.Close()
			s.refused("mesh DNS: too many TCP connections; refusing new ones")
			continue
		}
		go func() {
			defer func() { c.Close(); <-s.conns }()
			// A client may send several queries on one connection.
			for {
				c.SetDeadline(time.Now().Add(tcpIdle))
				pkt, err := readTCPMessage(c)
				if err != nil {
					return
				}
				resp := s.answer(pkt, true)
				if resp == nil {
					return
				}
				c.SetDeadline(time.Now().Add(tcpIdle)) // forwarding may have used up the first
				if writeTCPMessage(c, resp) != nil {
					return
				}
			}
		}()
	}
}

// refused counts a query or connection turned away for lack of a slot and
// says so at most once a minute.
func (s *Server) refused(msg string) {
	n := s.dropped.Add(1)
	now := time.Now().Unix()
	if last := s.dropSaid.Load(); now-last >= 60 && s.dropSaid.CompareAndSwap(last, now) {
		s.log.Warn(msg, "refused_so_far", n)
	}
}

func readTCPMessage(c net.Conn) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(c, b)
	return b, err
}

func writeTCPMessage(c net.Conn, b []byte) error {
	out := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(b)), uint16(len(b)))
	_, err := c.Write(append(out, b...))
	return err
}

func inDomain(name, domain string) bool {
	return domain != "" && (name == domain || strings.HasSuffix(name, "."+domain))
}

// answer handles one query: names the stub answers itself from the map,
// everything else forwarded. nil: drop it (unparseable).
func (s *Server) answer(pkt []byte, tcp bool) []byte {
	q, err := dns.ParseQuery(pkt)
	if err != nil {
		return nil
	}
	if resp, ok := s.local(q); ok {
		return resp
	}
	return s.forward(q, pkt, tcp)
}

// local answers a query the stub answers itself, without any resolver:
// a name under the mesh domain (from the map, or NXDOMAIN), an outside
// name the map overrides, or a short name closed while the node has failed
// closed. ok is false for every other name: those are forwarded.
func (s *Server) local(q *dns.Query) (resp []byte, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	matching := func(addrs []netip.Addr) []netip.Addr {
		var answer []netip.Addr
		for _, a := range addrs {
			if q.Type == dns.TypeA && a.Is4() || q.Type == dns.TypeAAAA && a.Is6() {
				answer = append(answer, a)
			}
		}
		return answer
	}
	if inDomain(q.Name, s.domain) {
		var addrs []netip.Addr
		known := false
		// Names that systems look up on their own, under every search domain,
		// to configure themselves (a web proxy, an IPv6 transition router)
		// are not answered from the mesh: whoever enrolled a node by that
		// name would configure every node that can see it.
		if first, parent, _ := strings.Cut(q.Name, "."); !discoveryLabels[first] {
			addrs, known = s.records[q.Name]
			// Service names (spec §0): <service>.<node>.<tranche>.<mesh>
			// resolve to the node, for nodes this one may reach; only under a
			// node's own name (see nodeName).
			// Nor under a node named like those (one that already held it),
			// nor, where the system searches the mesh's zones, under one
			// named like a top-level domain (SetSearched).
			if node, _, _ := strings.Cut(parent, "."); !known && !discoveryLabels[node] && !(s.searched && validate.IsTLD(node)) && s.nodeName(parent) {
				addrs, known = s.records[parent]
			}
		}
		rcode := dns.RcodeSuccess
		if !known {
			rcode = dns.RcodeNXDomain
		}
		return q.Reply(rcode, TTL, matching(addrs)), true
	}
	// An override: the map's record for an outside name, for the name
	// itself or its nearest enclosing name that has one. Other types (and
	// the family it has no address for) get an empty answer, so nothing
	// falls through to a real resolver.
	for n := q.Name; n != ""; {
		if addrs, ok := s.records[n]; ok && !inDomain(n, s.domain) {
			return q.Reply(dns.RcodeSuccess, TTL, matching(addrs)), true
		}
		_, n, _ = strings.Cut(n, ".")
	}
	if s.closed[q.Name] {
		return q.Reply(dns.RcodeNXDomain, TTL, nil), true
	}
	return nil, false
}

// forward answers a query for an outside name: from the fallback resolvers
// that are answering, then from the system's own. An answer that names
// anything the stub answers itself (a mesh name or an override, as the
// owner of a record in any section or as a CNAME or DNAME target) is not
// passed on: the client gets SERVFAIL instead. Mesh names come only from
// the map, and a record for one from an outside resolver, passed on, could
// be cached by the system's resolver and answer later lookups of that name.
func (s *Server) forward(q *dns.Query, pkt []byte, tcp bool) []byte {
	resp := s.forwarded(q, pkt, tcp)
	if s.claimsLocal(resp) {
		s.foreign.Add(1)
		s.log.Debug("mesh DNS: an outside answer named a mesh or overridden name; answering SERVFAIL", "name", q.Name)
		return q.Reply(dns.RcodeServFail, 0, nil)
	}
	return resp
}

// claimsLocal reports whether a resolver's answer names something the stub
// answers itself, or can't be read well enough to tell (an answer with more
// records than dns.MaxRecords among them: what an answer costs to check is
// the resolver's to choose otherwise).
func (s *Server) claimsLocal(resp []byte) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	local := false
	err := dns.EachName(resp, func(name string) bool {
		local = s.ownsName(name)
		return !local
	})
	return local || err != nil
}

// ownsName reports whether the stub answers name itself: it is under the
// mesh domain, or the map overrides it or a name above it. s.mu is held.
func (s *Server) ownsName(name string) bool {
	if inDomain(name, s.domain) {
		return true
	}
	for n := name; n != ""; {
		if _, ok := s.records[n]; ok {
			return true
		}
		_, n, _ = strings.Cut(n, ".")
	}
	return false
}

// forwarded is what the resolvers answered, as they answered it.
func (s *Server) forwarded(q *dns.Query, pkt []byte, tcp bool) []byte {
	s.mu.RLock()
	fallback, ownSource, reach := s.fallback, s.own, s.reach
	s.mu.RUnlock()
	fallback = s.reachable(fallback, reach)
	// The system's own resolvers are the last resort: if none of them has
	// been answering, they are all asked anyway.
	own := func() ([]byte, bool) {
		if ownSource == nil {
			return nil, false
		}
		return s.race(pkt, s.usable(s.reachable(ownSource(), reach), true), s.ownTimeout, tcp)
	}
	var resp []byte
	if !LocalOnly(q.Name) {
		if live := s.usable(fallback, false); len(live) > 0 {
			r, ok := s.race(pkt, live, s.fallbackTimeout, tcp)
			if ok && rcode(r) != dns.RcodeNXDomain {
				return r
			}
			// SERVFAIL/REFUSED, or a name the public resolvers don't know (a
			// LAN or company-internal name): the system's own may know better.
			resp = r
			if ok {
				// NXDOMAIN from the fallbacks: keep it unless the system's own
				// resolvers have the name.
				if r2, ok2 := own(); ok2 && rcode(r2) == dns.RcodeSuccess {
					return r2
				}
				return resp
			}
		}
	}
	if r, ok := own(); ok || r != nil {
		resp = r
	}
	if resp == nil {
		resp = q.Reply(dns.RcodeServFail, 0, nil)
	}
	return resp
}

func rcode(r []byte) int { return int(r[3] & 0x0f) }

// localSuffixes are zones that never exist in public DNS (RFC 6761/6762/
// 8375 and names in wide private use that will not be delegated), plus the
// reverse zones of private address ranges.
var localSuffixes = []string{
	"local", "lan", "home", "home.arpa", "internal", "localdomain", "localhost", "corp", "intranet", "private",
	"10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa", "d.f.ip6.arpa", "8.e.f.ip6.arpa",
}

// LocalOnly reports whether a name can only be known to the local network's
// resolvers: a single label (a host name on the LAN, a container name), a
// private zone, or a reverse lookup of a private address. Such names go
// straight to the system's own resolvers, never to the public fallbacks.
func LocalOnly(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if !strings.Contains(name, ".") {
		return true
	}
	for _, z := range localSuffixes {
		if name == z || strings.HasSuffix(name, "."+z) {
			return true
		}
	}
	// 172.16.0.0/12: 16-31.172.in-addr.arpa
	if strings.HasSuffix(name, ".172.in-addr.arpa") {
		labels := strings.Split(strings.TrimSuffix(name, ".172.in-addr.arpa"), ".")
		var b int
		if _, err := fmt.Sscan(labels[len(labels)-1], &b); err == nil && b >= 16 && b <= 31 {
			return true
		}
	}
	return false
}

// ---- resolvers that don't answer ----

// usable returns the resolvers of a list to ask, in order: those that are
// not paused. One whose pause is over is still left out, and asked a
// question of the stub's own in the background instead (probe). With must
// (the last list there is), a list whose resolvers are all paused is
// returned whole.
func (s *Server) usable(ups []netip.AddrPort, must bool) []netip.AddrPort {
	s.hmu.Lock()
	defer s.hmu.Unlock()
	if len(s.health) == 0 {
		return ups
	}
	now := time.Now()
	live := make([]netip.AddrPort, 0, len(ups))
	for _, u := range ups {
		h := s.health[u]
		switch {
		case h == nil || h.paused.IsZero():
			live = append(live, u)
		case !h.probing && !now.Before(h.paused):
			h.probing = true
			go s.probe(u)
		}
	}
	if must && len(live) == 0 {
		return ups
	}
	return live
}

// answered: the resolver is fine (again).
func (s *Server) answered(u netip.AddrPort) {
	s.hmu.Lock()
	delete(s.health, u)
	s.hmu.Unlock()
}

// unwell returns u's entry, making one if there is none. The system's own
// resolvers change with the network, so entries of resolvers that are no
// longer asked (their pause long over, no probe out) are dropped when the
// table has grown. s.hmu is held.
func (s *Server) unwell(u netip.AddrPort) *health {
	h := s.health[u]
	if h != nil {
		return h
	}
	if len(s.health) >= 64 {
		for k, old := range s.health {
			if !old.probing && time.Since(old.paused) > 10*s.fallbackPause {
				delete(s.health, k)
			}
		}
	}
	h = &health{}
	s.health[u] = h
	return h
}

// silent pauses a resolver that didn't answer in the time it had, or
// couldn't be reached at all, and probes it at once: a resolver that only
// took too long over one name, or was asked late, is back with the probe's
// answer.
func (s *Server) silent(u netip.AddrPort) {
	s.hmu.Lock()
	h := s.unwell(u)
	h.paused = time.Now().Add(s.fallbackPause)
	probe := !h.probing
	h.probing = true
	s.hmu.Unlock()
	if probe {
		go s.probe(u)
	}
}

// slow counts a query that a later resolver answered while this one, asked
// at least raceDelay before, had not; strikeOut of them in a row pause it.
func (s *Server) slow(u netip.AddrPort) {
	s.hmu.Lock()
	h := s.unwell(u)
	h.strikes++
	out := h.strikes >= strikeOut && h.paused.IsZero()
	if out {
		h.paused = time.Now().Add(s.fallbackPause)
	}
	s.hmu.Unlock()
	if out {
		s.log.Debug("mesh DNS: resolver slower than the next one; leaving it out for a while", "resolver", u)
	}
}

// probe asks a paused resolver for the root's name servers (every resolver
// has that answer, and it says nothing about what this node looks up). An
// answer of any kind puts the resolver back in use; none pauses it again.
func (s *Server) probe(u netip.AddrPort) {
	s.mu.RLock()
	reach := s.reach
	s.mu.RUnlock()
	if reach != nil && !reach(u) {
		return // no longer one that may be asked (SetResolverFilter)
	}
	r := exchange(context.Background(), dns.BuildQuery(uint16(rand.Uint32()), "", dns.TypeNS), u, s.fallbackTimeout, false)
	s.hmu.Lock()
	h := s.health[u]
	switch {
	case h == nil: // the list changed meanwhile
	case r != nil:
		delete(s.health, u)
	default:
		h.probing, h.paused = false, time.Now().Add(s.fallbackPause)
	}
	s.hmu.Unlock()
	if h != nil && r == nil {
		s.log.Debug("mesh DNS: resolver not answering; leaving it out until it does", "resolver", u)
	}
}

// ---- asking resolvers ----

// race asks ups in order and returns the first usable answer (ok). The
// next resolver is asked as soon as the one before has failed, or when it
// has not answered within raceDelay; all that were asked stay in the race
// until timeout, which the list gets as a whole from the first question (a
// resolver asked later has what is left of it). An answer of SERVFAIL or
// REFUSED counts as a failure (the next resolver may do better) but is
// returned if nothing better comes. What each resolver did is remembered
// (answered, silent, slow) for the queries that follow.
func (s *Server) race(pkt []byte, ups []netip.AddrPort, timeout time.Duration, tcp bool) (resp []byte, ok bool) {
	if len(ups) == 0 {
		return nil, false
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel() // the losers stop waiting
	type result struct {
		i int
		r []byte
	}
	results := make(chan result, len(ups))
	asked := make([]time.Time, len(ups))
	done := make([]bool, len(ups))
	next, pending := 0, 0
	deadline := time.Now().Add(timeout)
	ask := func() {
		i := next
		next, pending = next+1, pending+1
		asked[i] = time.Now()
		left := deadline.Sub(asked[i])
		go func() { results <- result{i, exchange(ctx, pkt, ups[i], left, tcp)} }()
	}
	ask()
	timer := time.NewTimer(s.raceDelay)
	defer timer.Stop()
	for pending > 0 {
		select {
		case res := <-results:
			pending--
			done[res.i] = true
			if res.r != nil {
				s.answered(ups[res.i])
				if rc := rcode(res.r); rc != dns.RcodeServFail && rc != dns.RcodeRefused {
					for j := range next {
						if !done[j] && time.Since(asked[j]) >= s.raceDelay {
							s.slow(ups[j])
						}
					}
					return res.r, true
				}
				if resp == nil {
					resp = res.r
				}
			} else {
				s.silent(ups[res.i])
			}
			// This one is out: the next needn't wait for the delay.
			if next < len(ups) && time.Now().Before(deadline) {
				ask()
				timer.Reset(s.raceDelay)
			}
		case <-timer.C:
			if next < len(ups) && time.Now().Before(deadline) {
				ask()
				timer.Reset(s.raceDelay)
			}
		}
	}
	return resp, false
}

// exchange sends a query to one resolver and returns its answer, or nil if
// none came before the timeout or ctx's end. Only an answer to this query
// counts (dns.AnswersQuery): a datagram with another id or question used
// to end the wait and count as the resolver's failure, although the real
// answer was a moment behind (finding #126).
//
// Each resolver is asked under an id made here: the asker's may be easy to
// guess, and the resolver has no use for it. The answer has the asker's again.
func exchange(ctx context.Context, pkt []byte, u netip.AddrPort, timeout time.Duration, tcp bool) []byte {
	if len(pkt) < 2 {
		return nil
	}
	own := slices.Clone(pkt)
	crand.Read(own[:2]) // (never fails)
	ask := exchangeUDP
	if tcp {
		ask = exchangeTCP
	}
	r := ask(ctx, own, u, timeout)
	if r != nil {
		copy(r[:2], pkt)
	}
	return r
}

func exchangeUDP(ctx context.Context, pkt []byte, u netip.AddrPort, timeout time.Duration) []byte {
	// A connected socket: only this resolver's datagrams arrive on it, and
	// an ICMP error from it ends the wait at once.
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(u))
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	defer context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })()
	if _, err := c.Write(pkt); err != nil {
		return nil
	}
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	for {
		n, err := c.Read(*bp)
		if err != nil {
			return nil
		}
		if dns.AnswersQuery((*bp)[:n], pkt) {
			return slices.Clone((*bp)[:n])
		}
	}
}

func exchangeTCP(ctx context.Context, pkt []byte, u netip.AddrPort, timeout time.Duration) []byte {
	c, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", u.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	defer context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })()
	if writeTCPMessage(c, pkt) != nil {
		return nil
	}
	r, err := readTCPMessage(c)
	if err != nil || !dns.AnswersQuery(r, pkt) {
		return nil
	}
	return r
}
