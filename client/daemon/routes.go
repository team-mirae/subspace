// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/client/state"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/wireguard"
)

// PathRequest is what `subspace path` asks for: the routes to a peer, or to
// all; with SetOrder also a new order for the peer's, with Test a test of one.
type PathRequest struct {
	// Peer is the peer's mesh address ("": all peers).
	Peer string `json:"peer,omitempty"`
	// SetOrder gives the peer the order Order (addresses without a port, the
	// first choice first); an empty one leaves its routes to subspace again.
	SetOrder bool     `json:"set_order,omitempty"`
	Order    []string `json:"order,omitempty"`
	// Test tests the route to this address and port of the peer's, with load
	// for Millis each way (0: for its latency alone).
	Test   string `json:"test,omitempty"`
	Millis int    `json:"millis,omitempty"`
}

// PeerRoutes are the routes to one peer.
type PeerRoutes struct {
	Name   string `json:"name"`
	MeshIP string `json:"mesh_ip"`
	// Order is the order the user gave, as addresses; one that is not among
	// the routes is an address the peer doesn't report now.
	Order  []string `json:"order,omitempty"`
	Routes []Route  `json:"routes"`
	// Relay is the relay the peer would be reached through (or is, with
	// RelayInUse), and RelayRTT how far that relay is.
	Relay      string        `json:"relay,omitempty"`
	RelayInUse bool          `json:"relay_in_use,omitempty"`
	RelayRTT   time.Duration `json:"relay_rtt,omitempty"`
}

// Route is one direct route to a peer.
type Route struct {
	Addr    string        `json:"addr"`
	Via     string        `json:"via,omitempty"`   // the interface it leaves by
	Order   int           `json:"order,omitempty"` // its place in the order, from 1
	InUse   bool          `json:"in_use,omitempty"`
	Asked   bool          `json:"asked,omitempty"`   // it was probed
	Answers bool          `json:"answers,omitempty"` // and answered the last time
	RTT     time.Duration `json:"rtt,omitempty"`
	Last    time.Time     `json:"last,omitzero"` // the last answer
	// Packs: messages that are ready together go in one datagram here
	// (relaynet.Sock.AskPacks).
	Packs bool `json:"packs,omitempty"`
	// Test is the last test of the route since the daemon started.
	Test *relaynet.RouteTest `json:"test,omitempty"`
}

// routeKey names a route in the daemon's table of tests.
type routeKey struct {
	node string // node id
	addr netip.AddrPort
}

const (
	// maxPathOrders is how many peers may have an order.
	maxPathOrders = 1024
	// measureWait is how long a listing waits for the probes it sends, and
	// measureGap the least time between two listings that send some: a peer
	// answers one probe a second.
	measureWait = 400 * time.Millisecond
	measureGap  = 5 * time.Second
	// pathCallWait covers a test at its longest.
	pathCallWait = 30 * time.Second
)

var errNoRoutes = errors.New("this node runs kernel WireGuard, which can't probe routes or keep to an order (subspace daemon -userspace can)")

// parseOrder reads an order as the state or a request has it.
func parseOrder(in []string) ([]netip.Addr, error) {
	if len(in) > relaynet.MaxOrder {
		return nil, fmt.Errorf("an order has at most %d routes", relaynet.MaxOrder)
	}
	var out []netip.Addr
	for _, s := range in {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("%q is not an address of a route", s)
		}
		if a = a.Unmap(); slices.Contains(out, a) {
			return nil, fmt.Errorf("%s is in the order twice", a)
		}
		out = append(out, a)
	}
	return out, nil
}

// loadOrders takes the orders the state has. One that can't be read is left
// out.
func (d *Daemon) loadOrders(st *state.State) {
	m := map[string][]netip.Addr{}
	for id, in := range st.PathOrders {
		if o, err := parseOrder(in); err == nil && len(o) > 0 {
			m[id] = o
		}
	}
	d.orders.Store(&m)
}

// ordersLocked are the orders of the session's peers. s.mu is held.
func (s *session) ordersLocked() map[relaynet.Key][]netip.Addr {
	m := s.d.orders.Load()
	if m == nil || len(*m) == 0 {
		return nil
	}
	out := map[relaynet.Key][]netip.Addr{}
	for pk, id := range s.byKey {
		if o := (*m)[id]; len(o) > 0 {
			out[relaynet.Key(pk)] = o
		}
	}
	return out
}

// mayTest reports whether a peer may test its routes to this node: one the map
// lets open connections here, which could load them that way as well.
func (l *links) mayTest(peer relaynet.Key) bool {
	m := l.testers.Load()
	return m != nil && (*m)[peer]
}

// Paths does what `subspace path` asks and returns the routes after it.
func (d *Daemon) Paths(req PathRequest) ([]PeerRoutes, error) {
	s, err := d.session()
	if err != nil {
		return nil, err
	}
	if s.sock == nil {
		return nil, errNoRoutes
	}
	if req.Peer == "" {
		if req.SetOrder || req.Test != "" {
			return nil, errors.New("name the peer")
		}
		return s.routes(nil), nil
	}
	p, pk, err := s.pathPeer(req.Peer)
	if err != nil {
		return nil, err
	}
	switch {
	case req.SetOrder:
		if err := d.setOrder(s, p.NodeID, req.Order); err != nil {
			return nil, err
		}
	case req.Test != "":
		if err := d.testRoute(s, p.NodeID, relaynet.Key(pk), req); err != nil {
			return nil, err
		}
	}
	return s.routes(&pk), nil
}

// pathPeer finds a configured peer by its mesh address.
func (s *session) pathPeer(ip string) (p api.Peer, pk wireguard.PublicKey, err error) {
	a, perr := netip.ParseAddr(ip)
	s.mu.Lock()
	defer s.mu.Unlock()
	if perr == nil && s.netmap != nil {
		for _, p := range s.netmap.Peers {
			copy(pk[:], p.WGPublicKey)
			if _, ok := s.byKey[pk]; ok && (p.MeshIP4 == a || p.MeshIP6 == a) {
				return p, pk, nil
			}
		}
	}
	return p, pk, fmt.Errorf("%s is not a peer of this node", ip)
}

// setOrder saves a peer's order and puts it into effect.
func (d *Daemon) setOrder(s *session, id string, in []string) error {
	o, err := parseOrder(in)
	if err != nil {
		return err
	}
	s.mu.Lock()
	here := map[string]bool{}
	for _, id := range s.byKey {
		here[id] = true
	}
	s.mu.Unlock()
	d.mu.Lock()
	if d.sess != s {
		// Down, logged out or started over since: the state may be another
		// enrollment's.
		d.mu.Unlock()
		return errors.New("the tunnel went down or started over meanwhile; try again")
	}
	was := d.st.PathOrders
	next := maps.Clone(was)
	if next == nil {
		next = map[string][]string{}
	}
	delete(next, id)
	if len(o) > 0 {
		if len(next) >= maxPathOrders { // those of nodes that are gone make room
			maps.DeleteFunc(next, func(id string, _ []string) bool { return !here[id] })
		}
		if len(next) >= maxPathOrders {
			d.mu.Unlock()
			return fmt.Errorf("%d peers have an order already", maxPathOrders)
		}
		for _, a := range o {
			next[id] = append(next[id], a.String())
		}
	}
	d.st.PathOrders = next
	if err := d.st.Save(); err != nil {
		d.st.PathOrders = was
		d.mu.Unlock()
		return fmt.Errorf("the order could not be saved, and is not in effect: %w", err)
	}
	d.loadOrders(d.st)
	d.mu.Unlock()
	s.mu.Lock()
	s.paths.SetOrders(s.ordersLocked(), time.Now()) // (under the lock: another call's may be newer)
	s.mu.Unlock()
	poke(s.pathPoke)
	if len(o) > 0 {
		// The first answers decide where the peer goes; the caller is shown
		// that.
		select {
		case <-time.After(2 * measureWait):
		case <-s.ctx.Done():
		}
	}
	return nil
}

func (d *Daemon) testRoute(s *session, id string, k relaynet.Key, req PathRequest) error {
	to, err := netip.ParseAddrPort(req.Test)
	if err != nil {
		return fmt.Errorf("%q is not a route", req.Test)
	}
	// Only where the peer is said to be: a test sends as much as it can.
	if !slices.ContainsFunc(s.paths.Routes(k, s.endpoint(k), time.Now()), func(r relaynet.RouteInfo) bool { return r.Addr == to }) {
		return fmt.Errorf("%s is not a route to this peer", to)
	}
	if req.Millis < 0 || time.Duration(req.Millis)*time.Millisecond > relaynet.MaxPathTest {
		return fmt.Errorf("a test runs for at most %v each way", relaynet.MaxPathTest)
	}
	res, err := s.sock.TestRoute(s.ctx, k, to, time.Duration(req.Millis)*time.Millisecond)
	if err != nil {
		return fmt.Errorf("%s: %w", to, err)
	}
	d.testMu.Lock()
	defer d.testMu.Unlock()
	if d.tests == nil || len(d.tests) >= 4096 {
		d.tests = map[routeKey]relaynet.RouteTest{}
	}
	key := routeKey{id, to}
	if was, ok := d.tests[key]; ok && req.Millis == 0 {
		// The speeds of the last test with load stay.
		res.Up, res.Down, res.SentUp, res.SentDown, res.At = was.Up, was.Down, was.SentUp, was.SentDown, was.At
	}
	d.tests[key] = res
	return nil
}

// endpoint is where the datapath sends to a peer.
func (s *session) endpoint(k relaynet.Key) netip.AddrPort {
	return s.dp.Stats()[wireguard.PublicKey(k)].Endpoint
}

// routes lists the routes to one peer (nil: to all), measured now unless they
// were a moment ago.
func (s *session) routes(only *wireguard.PublicKey) []PeerRoutes {
	type entry struct {
		p  api.Peer
		pk wireguard.PublicKey
	}
	var peers []entry
	now := time.Now()
	s.mu.Lock()
	if s.netmap != nil {
		for _, p := range s.netmap.Peers {
			var pk wireguard.PublicKey
			copy(pk[:], p.WGPublicKey)
			if _, ok := s.byKey[pk]; ok && (only == nil || *only == pk) {
				peers = append(peers, entry{p, pk})
			}
		}
	}
	var measure []wireguard.PublicKey
	for _, e := range peers {
		if now.Sub(s.measured[e.pk]) >= measureGap {
			if s.measured == nil {
				s.measured = map[wireguard.PublicKey]time.Time{}
			}
			s.measured[e.pk] = now
			measure = append(measure, e.pk)
		}
	}
	s.mu.Unlock()
	stats := s.dp.Stats()
	for _, pk := range measure {
		var addrs []netip.AddrPort
		for _, r := range s.paths.Routes(relaynet.Key(pk), stats[pk].Endpoint, now) {
			addrs = append(addrs, r.Addr)
		}
		s.sock.Measure(relaynet.Key(pk), addrs)
	}
	if len(measure) > 0 {
		select {
		case <-time.After(measureWait):
		case <-s.ctx.Done():
		}
	}
	now, stats = time.Now(), s.dp.Stats()
	via := interfaces()
	rtts := map[string]time.Duration{}
	for _, r := range s.rel.States() {
		rtts[r.Name] = r.RTT
	}
	orders := *s.d.orders.Load()
	s.d.testMu.Lock()
	defer s.d.testMu.Unlock()
	out := make([]PeerRoutes, 0, len(peers))
	for _, e := range peers {
		k, ep := relaynet.Key(e.pk), stats[e.pk].Endpoint
		ip := e.p.MeshIP4
		if !ip.IsValid() {
			ip = e.p.MeshIP6
		}
		pr := PeerRoutes{Name: e.p.Name, MeshIP: ip.String()}
		if pr.Name == "" {
			pr.Name = pr.MeshIP
		}
		for _, a := range orders[e.p.NodeID] {
			pr.Order = append(pr.Order, a.String())
		}
		for _, r := range s.paths.Routes(k, ep, now) {
			rt := Route{Addr: r.Addr.String(), Via: via(r.Addr.Addr()), Order: r.Order, InUse: r.InUse, Asked: r.Asked, Answers: r.Answers, RTT: r.RTT, Last: r.Last}
			rt.Packs = s.sock != nil && s.sock.Packs(r.Addr, now)
			if t, ok := s.d.tests[routeKey{e.p.NodeID, r.Addr}]; ok {
				rt.Test = &t
			}
			pr.Routes = append(pr.Routes, rt)
		}
		if name, ok := s.paths.RelayName(k); ok {
			pr.Relay, pr.RelayRTT, pr.RelayInUse = name, rtts[name], relaynet.IsVirtual(ep)
		}
		out = append(out, pr)
	}
	return out
}

// interfaces returns what says which interface an address is reached by: the
// one with the narrowest subnet it is in, else the default route's.
func interfaces() func(netip.Addr) string {
	type subnet struct {
		p    netip.Prefix
		name string
	}
	var subnets []subnet
	def, defName := defaultSource(), ""
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			if p.Addr() == def {
				defName = ifc.Name
			}
			if !p.IsSingleIP() {
				subnets = append(subnets, subnet{p, ifc.Name})
			}
		}
	}
	return func(a netip.Addr) string {
		best, name := -1, ""
		for _, s := range subnets {
			if s.p.Contains(a.Unmap()) && s.p.Bits() > best {
				best, name = s.p.Bits(), s.name
			}
		}
		if name == "" && a.Unmap().Is4() == def.Is4() {
			return defName
		}
		return name
	}
}
