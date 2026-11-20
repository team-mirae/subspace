// SPDX-License-Identifier: BSD-2-Clause

// Package meshdns is the daemon's DNS stub (docs/spec.md §0 "Split-horizon
// DNS", §8 "Mesh DNS"). It answers names under the mesh domain itself, and
// only with the records the node's network map contains (nodes it may
// reach); any other mesh name is NXDOMAIN, so low-trust nodes can't even
// look up higher-trust names. Everything else is forwarded unchanged to the
// system's upstream resolvers.
package meshdns

import (
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/dns"
)

// Server is a running stub resolver.
type Server struct {
	conn *net.UDPConn
	log  *slog.Logger

	mu        sync.RWMutex
	domain    string
	records   map[string][]netip.Addr
	search    []string
	upstreams []netip.AddrPort
}

// TTL for mesh answers: short, so changes in the map show up quickly.
const TTL = 30

// Listen starts the stub on addr (e.g. 127.0.0.1:53530).
func Listen(addr netip.AddrPort, log *slog.Logger) (*Server, error) {
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Server{conn: c, log: log, records: map[string][]netip.Addr{}}
	go s.serve()
	return s, nil
}

// Addr returns the listening address.
func (s *Server) Addr() netip.AddrPort { return s.conn.LocalAddr().(*net.UDPAddr).AddrPort() }

// Close stops the server.
func (s *Server) Close() error { return s.conn.Close() }

// SetUpstreams sets where non-mesh queries go.
func (s *Server) SetUpstreams(ups []netip.AddrPort) {
	s.mu.Lock()
	s.upstreams = ups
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

func (s *Server) serve() {
	buf := make([]byte, 4096)
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		go s.handle(pkt, from)
	}
}

func inDomain(name, domain string) bool {
	return domain != "" && (name == domain || strings.HasSuffix(name, "."+domain))
}

func (s *Server) handle(pkt []byte, from netip.AddrPort) {
	q, err := dns.ParseQuery(pkt)
	if err != nil {
		return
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
	ups := s.upstreams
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
		s.conn.WriteToUDPAddrPort(q.Reply(rcode, TTL, answer), from)
		return
	}
	resp := forward(pkt, ups)
	if resp == nil {
		resp = q.Reply(dns.RcodeServFail, 0, nil)
	}
	s.conn.WriteToUDPAddrPort(resp, from)
}

func forward(pkt []byte, ups []netip.AddrPort) []byte {
	for _, u := range ups {
		c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(u))
		if err != nil {
			continue
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write(pkt); err == nil {
			buf := make([]byte, 4096)
			if n, err := c.Read(buf); err == nil {
				c.Close()
				return buf[:n]
			}
		}
		c.Close()
	}
	return nil
}
