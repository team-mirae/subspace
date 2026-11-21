// SPDX-License-Identifier: BSD-2-Clause

// Package meshdns is the daemon's DNS stub (docs/spec.md §0 "Split-horizon
// DNS", §8 "Mesh DNS"). It answers names under the mesh domain itself, and
// only with the records the node's network map contains (nodes it may
// reach); any other mesh name is NXDOMAIN, so low-trust nodes can't even
// look up higher-trust names. Outside names the map overrides (hyperspace
// dns records outside the mesh domain, e.g. 0.0.0.0 to block an ad server)
// are answered from the map too, for the name and every name under it.
// Everything else is forwarded unchanged: first to the network-wide
// fallback resolvers from the map (in order), then to the system's own
// resolvers.
package meshdns

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/dns"
)

// Server is a running stub resolver. It answers on UDP and TCP (clients
// retry over TCP when a UDP answer is truncated, and once the stub takes
// all of the system's queries, large answers are routine).
type Server struct {
	udp []*net.UDPConn
	tcp []*net.TCPListener
	log *slog.Logger

	mu       sync.RWMutex
	domain   string
	records  map[string][]netip.Addr
	search   []string
	fallback []netip.AddrPort        // network-wide resolvers, tried first
	own      func() []netip.AddrPort // the system's own resolvers, tried last
	// fallbackDownUntil skips the fallback resolvers for a while after they
	// all failed (a captive portal, a network that blocks them), so every
	// query doesn't wait for their timeouts first.
	fallbackDownUntil time.Time
}

// TTL for mesh answers: short, so changes in the map show up quickly.
const TTL = 30

// Timeouts per upstream attempt, and how long the fallbacks are skipped
// after they all failed.
const (
	fallbackTimeout = 1500 * time.Millisecond
	ownTimeout      = 3 * time.Second
	fallbackPause   = 30 * time.Second
)

// Listen starts the stub on addr (e.g. 127.0.0.1:53530), UDP and TCP. A
// TCP port that can't be bound is logged, not fatal.
func Listen(addr netip.AddrPort, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Server{log: log, records: map[string][]netip.Addr{}}
	if err := s.AddListener(addr); err != nil {
		return nil, err
	}
	return s, nil
}

// AddListener also answers on addr (UDP, and TCP when it can be bound).
func (s *Server) AddListener(addr netip.AddrPort) error {
	u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.udp = append(s.udp, u)
	s.mu.Unlock()
	go s.serveUDP(u)
	addr = u.LocalAddr().(*net.UDPAddr).AddrPort() // the same port for TCP when addr asked for any
	if t, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr)); err != nil {
		s.log.Warn("mesh DNS: no TCP listener", "addr", addr, "err", err)
	} else {
		s.mu.Lock()
		s.tcp = append(s.tcp, t)
		s.mu.Unlock()
		go s.serveTCP(t)
	}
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
// called per query (the source caches if lookups are costly).
func (s *Server) SetUpstreamSource(f func() []netip.AddrPort) {
	s.mu.Lock()
	s.own = f
	s.mu.Unlock()
}

// SetFallback sets the network-wide resolvers non-mesh queries go to first,
// in order (the coordinator's dns upstreams); nil: the system's own only.
func (s *Server) SetFallback(ups []netip.AddrPort) {
	s.mu.Lock()
	if !slices.Equal(s.fallback, ups) {
		s.fallback, s.fallbackDownUntil = slices.Clone(ups), time.Time{}
	}
	s.mu.Unlock()
}

// Update loads the records and search domains from a network map.
func (s *Server) Update(m *api.NetMap) {
	recs := map[string][]netip.Addr{}
	for _, r := range m.DNS {
		n := strings.ToLower(r.Name)
		recs[n] = append(recs[n], r.Addr)
	}
	s.mu.Lock()
	s.domain, s.records, s.search = strings.ToLower(m.MeshDomain), recs, m.SearchDomains
	s.mu.Unlock()
}

func (s *Server) serveUDP(c *net.UDPConn) {
	buf := make([]byte, 4096)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		go func() {
			if resp := s.answer(pkt, false); resp != nil {
				c.WriteToUDPAddrPort(resp, from)
			}
		}()
	}
}

func (s *Server) serveTCP(l *net.TCPListener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			// A client may send several queries on one connection.
			for {
				c.SetDeadline(time.Now().Add(10 * time.Second))
				pkt, err := readTCPMessage(c)
				if err != nil {
					return
				}
				resp := s.answer(pkt, true)
				if resp == nil || writeTCPMessage(c, resp) != nil {
					return
				}
			}
		}()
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

// answer handles one query: mesh names from the map, everything else
// forwarded. nil: drop it (unparseable).
func (s *Server) answer(pkt []byte, tcp bool) []byte {
	q, err := dns.ParseQuery(pkt)
	if err != nil {
		return nil
	}
	s.mu.RLock()
	domain := s.domain
	addrs, known := s.records[q.Name]
	if !known {
		// Service names (spec §0): <service>.<node>.<tranche>.<mesh> resolve
		// to the node, for nodes this one may reach.
		if _, parent, ok := strings.Cut(q.Name, "."); ok {
			addrs, known = s.records[parent]
		}
	}
	fallback, own, skip := s.fallback, s.own, time.Now().Before(s.fallbackDownUntil)
	s.mu.RUnlock()
	if inDomain(q.Name, domain) {
		var answer []netip.Addr
		for _, a := range addrs {
			if q.Type == dns.TypeA && a.Is4() || q.Type == dns.TypeAAAA && a.Is6() {
				answer = append(answer, a)
			}
		}
		rcode := dns.RcodeSuccess
		if !known {
			rcode = dns.RcodeNXDomain
		}
		return q.Reply(rcode, TTL, answer)
	}
	if addrs, ok := s.override(q.Name); ok {
		var answer []netip.Addr
		for _, a := range addrs {
			if q.Type == dns.TypeA && a.Is4() || q.Type == dns.TypeAAAA && a.Is6() {
				answer = append(answer, a)
			}
		}
		// Other types (and the family it has no address for) get an empty
		// answer, so nothing falls through to a real resolver.
		return q.Reply(dns.RcodeSuccess, TTL, answer)
	}
	var ups []netip.AddrPort
	if own != nil {
		ups = own()
	}
	var resp []byte
	if len(fallback) > 0 && !skip && !LocalOnly(q.Name) {
		r, ok, reached := forward(pkt, fallback, fallbackTimeout, tcp)
		if ok && rcode(r) != dns.RcodeNXDomain {
			return r
		}
		// SERVFAIL/REFUSED, or a name the public resolvers don't know (a
		// LAN or company-internal name): the system's own may know better.
		resp = r
		if !reached {
			// None answered at all: skip them for a while.
			s.mu.Lock()
			if slices.Equal(s.fallback, fallback) {
				s.fallbackDownUntil = time.Now().Add(fallbackPause)
			}
			s.mu.Unlock()
			s.log.Debug("mesh DNS: fallback resolvers unreachable; using the system's own for a while", "fallback", fallback)
		}
		if ok {
			// NXDOMAIN from the fallbacks: keep it unless the system's own
			// resolvers have the name.
			if r2, ok2, _ := forward(pkt, ups, ownTimeout, tcp); ok2 && rcode(r2) == dns.RcodeSuccess {
				return r2
			}
			return resp
		}
	}
	if r, ok, _ := forward(pkt, ups, ownTimeout, tcp); ok || r != nil {
		resp = r
	}
	if resp == nil {
		resp = q.Reply(dns.RcodeServFail, 0, nil)
	}
	return resp
}

// override finds the map's record for an outside name: the name itself or
// its nearest enclosing name that has one. Mesh names never match (they
// are answered above), so this only sees operator overrides.
func (s *Server) override(name string) ([]netip.Addr, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for n := name; n != ""; {
		if addrs, ok := s.records[n]; ok && !inDomain(n, s.domain) {
			return addrs, true
		}
		_, n, _ = strings.Cut(n, ".")
	}
	return nil, false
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

// forward tries ups in order and returns the first usable answer (ok). An
// answer of SERVFAIL or REFUSED counts as a failure (the next resolver may
// do better) but is returned if nothing better comes. reached reports
// whether any resolver answered at all.
func forward(pkt []byte, ups []netip.AddrPort, timeout time.Duration, tcp bool) (resp []byte, ok, reached bool) {
	for _, u := range ups {
		r := exchange(pkt, u, timeout, tcp)
		if len(r) < 4 || !bytes.Equal(r[:2], pkt[:2]) {
			continue
		}
		reached = true
		if rc := int(r[3] & 0x0f); rc == dns.RcodeServFail || rc == dns.RcodeRefused {
			resp = r
			continue
		}
		return r, true, true
	}
	return resp, false, reached
}

func exchange(pkt []byte, u netip.AddrPort, timeout time.Duration, tcp bool) []byte {
	network := "udp"
	if tcp {
		network = "tcp"
	}
	c, err := net.DialTimeout(network, u.String(), timeout)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if tcp {
		if writeTCPMessage(c, pkt) != nil {
			return nil
		}
		r, err := readTCPMessage(c)
		if err != nil {
			return nil
		}
		return r
	}
	if _, err := c.Write(pkt); err != nil {
		return nil
	}
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}
