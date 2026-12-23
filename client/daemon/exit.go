// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/team-mirae/subspace/client/bypass"
	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/client/meshdns"
	"github.com/team-mirae/subspace/client/state"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/validate"
)

// exitDatapath is a datapath that can use an exit node and be one (the
// userspace datapath).
type exitDatapath interface {
	SetExitClients(clients []netip.Addr, mesh []netip.Prefix) error
	// SetExitRoute routes all traffic into the tunnel, or stops doing so.
	// The warning is what is not covered while it is on (an IPv6 route
	// that couldn't be added); the error means IPv4 is not routed.
	SetExitRoute(on bool) (warning, err error)
	// LeaveExitGuard leaves what holds the traffic to the tunnel in place
	// for the daemon that follows, for a minute at most, whatever
	// SetExitRoute(false) and Close do after it. It reports whether it
	// stays (it can't on macOS).
	LeaveExitGuard() bool
}

// exitCapable is dp as a datapath that can use an exit node and be one.
func exitCapable(dp datapath.Datapath) (exitDatapath, bool) {
	edp, ok := dp.(exitDatapath)
	return edp, ok && dp.Kind() == "userspace"
}

// noExitDatapath is why a node on the kernel datapath has no exit node.
const noExitDatapath = "this node's tunnel runs on kernel WireGuard, which can't use an exit node (the daemon's -userspace)"

// exitPick is the user's choice of exit node (subspace exit).
type exitPick struct {
	name string // "" for none
	// hold: while the exit is not available, the node's internet traffic is
	// held in the tunnel and dropped there, rather than sent out directly.
	hold bool
}

// exitHeld reports whether the choice saved in st holds the node's internet
// traffic to an exit node.
func exitHeld(st *state.State) bool { return st.ExitNode != "" && st.ExitHold }

// releaseExit takes away what a daemon process before this one, or a session
// before this one's, left to hold the node to its exit (closeExit): nothing
// is to be held any more.
func (d *Daemon) releaseExit() {
	if err := dropExitGuard(); err != nil {
		d.log.Warn("exit node: what held the traffic to the tunnel may stay for up to a minute", "err", err)
	}
}

// chosenExit is the choice of exit node in effect.
func (d *Daemon) chosenExit() exitPick {
	if c := d.exitChoice.Load(); c != nil {
		return *c
	}
	return exitPick{}
}

// exitState is what a session does about exit nodes (s.mu).
//
// A node that chose an exit node (subspace exit NAME) sends its internet
// traffic into the tunnel (routed), and the daemon's own sockets are
// pinned to the physical interface so that they stay outside it. In the
// tunnel the traffic goes to the exit peer when the map has it (on). When
// it has not (the exit was taken away, the node's map lapsed), what
// happens is the choice's to say. Held (the default): the routes stay, no
// peer takes the traffic and it is dropped there, so a node that asked
// for an exit never sends its traffic out directly because the exit went
// away; only `subspace exit off` does that. Not held: the routes go, and
// the traffic leaves directly until the exit is back.
type exitState struct {
	// serving: the exit clients last given to the datapath (this node is
	// an exit node for them). serveErr: why it is not forwarding for the
	// clients the map names.
	serving  []netip.Addr
	serveErr string

	// name is the exit node chosen, and hold whether traffic is held to it
	// (the choice as last applied).
	name   string
	hold   bool
	routed bool // internet traffic goes into the tunnel
	on     bool // ... and the exit peer carries it
	// leave: the session ends for a tunnel that is to come back, and what
	// holds the traffic to the tunnel stays for that (closeExit).
	leave bool
	// The daemon's sockets are pinned to iface (pinned).
	pinned bool
	iface  bypass.Iface
	err    string // why the chosen exit is not in use
	warn   string // what is not covered while it is chosen
	// What the DNS stub's resolver filter was last set for: this stub,
	// with names held to the tunnel or not, from this mesh address, with
	// the exit in use or not.
	dnsStub *meshdns.Server
	dnsHeld bool
	dnsVia  netip.Addr
	dnsOn   bool
}

// exitIface finds the physical interface with the default route.
func (s *session) exitIface() (bypass.Iface, error) {
	if s.exitDefault != nil {
		return s.exitDefault(s.dp.Interface())
	}
	return bypass.Default(s.dp.Interface())
}

// pinExit pins the daemon's sockets to ifc, or unpins them.
func (s *session) pinExit(on bool, ifc bypass.Iface) error {
	if s.exitPin != nil {
		return s.exitPin(on, ifc)
	}
	return bypass.Set(on, ifc)
}

// exitChoice is the exit peer of a map for the node the user chose
// (want), and, when there is none, why. A choice names an exit node by its
// name or, where two exits share one, by its full name.
func exitChoice(m *api.NetMap, open bool, want string) (peer *api.Peer, why string) {
	if want == "" {
		return nil, ""
	}
	if !open {
		if m != nil && m.Quarantined {
			return nil, "this node is quarantined"
		}
		return nil, "this node has no current network map (the coordinator has not been reached)"
	}
	n := 0
	for i := range m.Peers {
		p := &m.Peers[i]
		if !p.Exit || p.Name == "" || !(p.Name == want || strings.EqualFold(p.FQDN, want)) {
			continue
		}
		if n++; n == 1 {
			peer = p
		}
	}
	switch n {
	case 0:
		return nil, "the map has no exit node " + want + " for this node (master node exit)"
	case 1:
		return peer, ""
	}
	return nil, "the map has more than one exit node called " + want + ": choose it by its full name (subspace peers)"
}

// applyExitLocked brings the exit side of the map into effect: as an exit
// node, the clients it forwards for (none: it is no exit node); as a
// client, internet traffic into the tunnel, to the exit peer the user
// chose (exitPeer is "" when the map has no such exit for this node, and
// why says why).
func (s *session) applyExitLocked(clients []netip.Addr, pick exitPick, exitPeer, why string, ranges []netip.Prefix, fail func(string, error)) {
	edp, ok := exitCapable(s.dp)
	changed := !slices.Equal(clients, s.exit.serving)
	s.exit.serveErr = ""
	switch {
	case !ok:
		if len(clients) > 0 {
			// Said in status; there is nothing to try again.
			s.exit.serveErr = "this node's tunnel runs on kernel WireGuard, which can't forward for the exit's clients (the daemon's -userspace)"
		}
		s.exit.serving = nil
	case len(clients) > 0 || len(s.exit.serving) > 0:
		// Every time, not only when the clients changed: the mesh ranges
		// and this host's own addresses are part of what an exit may
		// forward to, and the datapath does nothing where nothing changed.
		if err := edp.SetExitClients(clients, ranges); err != nil {
			fail("serving as an exit node", err)
			if len(clients) > 0 {
				s.exit.serveErr = err.Error()
			}
			clients = nil
		} else if changed {
			s.d.log.Info("exit node", "clients", len(clients))
		}
		s.exit.serving = slices.Clone(clients)
	}
	s.useExitLocked(pick, exitPeer, why, fail)
}

// useExitLocked is the client side of applyExitLocked: where this node's
// internet traffic goes. s.mu is held.
func (s *session) useExitLocked(pick exitPick, exitPeer, why string, fail func(string, error)) {
	st := &s.exit
	defer s.exitDNSLocked()
	want := pick.name
	st.name, st.hold = want, want != "" && pick.hold
	st.err, st.warn = "", ""
	edp, ok := exitCapable(s.dp)
	if !ok {
		if want != "" {
			st.err = noExitDatapath
		}
		return
	}
	if want == "" {
		s.unrouteExitLocked(edp, fail)
		return
	}
	ifc, perr := s.exitIface()
	if !st.hold && (exitPeer == "" || perr != nil) {
		// Not held, and the exit can't be used now: out directly, as
		// before it was chosen, and status says why.
		if exitPeer != "" {
			fail("using the exit node", perr)
			why = perr.Error()
		}
		s.unrouteExitLocked(edp, fail)
		if st.err == "" {
			st.err = why
		}
		return
	}
	wasRouted, wasOn := st.routed, st.on
	// The daemon's own sockets leave the tunnel's way first: once the
	// routes are in, an unpinned one leads into the tunnel it carries.
	if perr == nil && (!st.pinned || ifc != st.iface) {
		if err := s.pinExit(true, ifc); err != nil {
			s.d.log.Warn("pinning sockets to the physical interface", "err", err)
		}
		st.pinned, st.iface = true, ifc
	}
	warn, err := edp.SetExitRoute(true)
	if err != nil {
		// IPv4 is not routed into the tunnel, so it can be neither sent to
		// the exit nor held back: said loudly, and tried again.
		fail("routing internet traffic into the tunnel", err)
		s.unrouteExitLocked(edp, nil)
		if st.err == "" { // (unless what was added of them can't be removed)
			st.err = "internet traffic can't be routed into the tunnel: " + err.Error()
		}
		return
	}
	st.routed = true
	if warn != nil {
		st.warn = "not everything is held to the exit node: " + warn.Error()
	}
	st.on = exitPeer != "" && st.pinned && perr == nil
	switch {
	case perr != nil:
		// No way out but the tunnel, and no interface to pin to: nothing
		// leaves until the network has a default route (kick, or the next
		// try).
		fail("using the exit node", perr)
		st.err = perr.Error()
	case exitPeer == "":
		st.err = why
	}
	if !wasRouted || wasOn != st.on {
		s.d.log.Info("exit node", "chosen", want, "in use", st.on, "why not", st.err, "interface", st.iface.Name)
	}
	if !wasRouted {
		// Connections made before (to the coordinator, the relays) now
		// take the other path, where they lead nowhere: make them anew.
		go s.kick("internet traffic now goes into the tunnel, for the exit node")
	}
}

// unrouteExitLocked sends internet traffic out directly again: the exit
// routes go, then the daemon's sockets are unpinned. If a route can't be
// removed the sockets stay pinned (they would lead into the tunnel), and
// it is tried again. s.mu is held.
func (s *session) unrouteExitLocked(edp exitDatapath, fail func(string, error)) {
	st := &s.exit
	wasRouted := st.routed
	if _, err := edp.SetExitRoute(false); err != nil {
		if fail != nil {
			fail("removing the exit routes", err)
		}
		st.err = "internet traffic still goes into the tunnel: " + err.Error()
		return
	}
	if st.pinned {
		s.pinExit(false, bypass.Iface{})
	}
	st.routed, st.on, st.pinned, st.iface = false, false, false, bypass.Iface{}
	if wasRouted {
		s.d.log.Info("exit node: not in use; internet traffic goes out directly", "chosen", st.name)
		go s.kick("internet traffic goes out directly again")
	}
}

// holdExit puts a session that has no map yet under the user's choice of
// exit node: with one chosen, internet traffic goes into the tunnel from
// the start and waits there for the map that names the exit.
func (s *session) holdExit() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.holdExitLocked()
}

func (s *session) holdExitLocked() {
	if s.netmap != nil || s.ctx.Err() != nil {
		return
	}
	pick := s.d.chosenExit()
	_, why := exitChoice(nil, false, pick.name)
	s.useExitLocked(pick, "", why, func(what string, err error) {
		s.d.log.Warn(what, "err", err)
	})
}

// sourceFor is the address the system sends a packet to dst from: what a
// UDP socket "connected" to it is given as its own (nothing is sent). The
// socket follows the routing table, as the DNS stub's do.
func sourceFor(dst netip.AddrPort) netip.Addr {
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	a, _ := c.LocalAddr().(*net.UDPAddr)
	if a == nil {
		return netip.Addr{}
	}
	return a.AddrPort().Addr().Unmap()
}

// namesHeld reports whether names are looked up through the tunnel only:
// internet traffic goes into it, and is held to the exit node.
func (x *exitState) namesHeld() bool { return x.routed && x.hold }

// exitDNSLocked keeps the DNS stub's resolvers in line with where internet
// traffic goes. While it is held to an exit node, the stub asks only the
// resolvers the system reaches through the tunnel (those whose packets
// leave from the mesh address), so names are looked up where the traffic
// goes, or not at all: a resolver on the local network, reached by its own
// more specific route, would otherwise still see every name. s.mu is held.
func (s *session) exitDNSLocked() {
	st := &s.exit
	held := st.namesHeld()
	via := netip.Addr{}
	if held {
		via = s.addr
	}
	if st.dnsStub == s.dns && st.dnsHeld == held && st.dnsVia == via && st.dnsOn == st.on {
		return
	}
	st.dnsStub, st.dnsHeld, st.dnsVia, st.dnsOn = s.dns, held, via, st.on
	if s.dns == nil {
		return
	}
	if !held {
		s.dns.SetResolverFilter(nil)
		return
	}
	source := s.sourceFor
	if source == nil {
		source = sourceFor
	}
	// (Set anew when the exit comes into use or goes: what the resolvers
	// did while nothing left the tunnel says nothing about them now.)
	s.dns.SetResolverFilter(func(u netip.AddrPort) bool {
		return via.IsValid() && source(u) == via
	})
}

// resolverInTunnelLocked reports whether any resolver the stub may ask is
// reached through the tunnel (exitDNSLocked's filter). s.mu is held.
func (s *session) resolverInTunnelLocked() bool {
	source := s.sourceFor
	if source == nil {
		source = sourceFor
	}
	for _, u := range s.ownResolvers() {
		if s.addr.IsValid() && source(u) == s.addr {
			return true
		}
	}
	return false
}

// ownResolvers are the resolvers the daemon's own lookups ask while its
// sockets are pinned (bypass.SetResolvers): the system's own, then the
// map's. It takes no session lock: a connection is dialed wherever one is
// needed.
func (s *session) ownResolvers() []netip.AddrPort {
	var ups []netip.AddrPort
	if s.dnsHook != nil {
		ups = slices.Clone(s.dnsHook.Upstreams())
	}
	if fb := s.ownFallback.Load(); fb != nil {
		for _, u := range *fb {
			if !slices.Contains(ups, u) {
				ups = append(ups, u)
			}
		}
	}
	return ups
}

// repinExit follows the machine's default route to another interface
// (kick: the network changed).
func (s *session) repinExit() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.exit.routed {
		return
	}
	ifc, err := s.exitIface()
	if err != nil || (s.exit.pinned && ifc == s.exit.iface) {
		return
	}
	if err := s.pinExit(true, ifc); err != nil {
		s.d.log.Warn("pinning sockets to the physical interface", "err", err)
	}
	s.exit.pinned, s.exit.iface = true, ifc
	s.d.log.Info("exit node: the daemon's sockets follow the network", "interface", ifc.Name)
}

// closeExit takes the exit routes away and unpins the sockets (close). Before
// a restart of a node held to its exit, the datapath's guard stays (leave):
// until the next session has taken it over, or its short lease has ended,
// nothing goes out beside the exit but what might with the exit on.
func (s *session) closeExit() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.exit.routed && !s.exit.pinned {
		return
	}
	if edp, ok := exitCapable(s.dp); ok {
		if s.exit.leave && s.exit.routed && edp.LeaveExitGuard() {
			s.d.log.Info("exit node: internet traffic stays held until the tunnel is back, for a minute at most", "chosen", s.exit.name)
		}
		edp.SetExitRoute(false)
	}
	s.pinExit(false, bypass.Iface{})
	s.exit.routed, s.exit.on, s.exit.pinned = false, false, false
}

// SetExit chooses the exit node for this node's internet traffic ("off":
// none) and persists the choice. From then on the node's internet traffic
// goes through that exit and, while it is not available, nowhere (hold) or
// out directly (not hold); "off" sends it out directly again, and does so
// even if the choice can't be saved.
//
// A choice is taken only if it can be put into effect now: by a datapath
// that can use an exit node, and for an exit node the map has for this
// node. One that could not would hold the node's traffic back for a name
// that was mistyped, or leave it going out directly under a choice that
// says otherwise.
func (d *Daemon) SetExit(name string, hold bool) (Status, error) {
	if name == "off" {
		name = ""
	} else if err := validExitName(name); err != nil {
		return d.Status(), err
	}
	pick := exitPick{name: name, hold: hold && name != ""}
	d.mu.Lock()
	s := d.sess
	if name != "" {
		can, why := true, ""
		if s != nil {
			if _, can = exitCapable(s.dp); can {
				s.mu.Lock()
				_, why = exitChoice(s.netmap, s.netmap != nil && !s.lapsed && !s.netmap.Quarantined, name)
				s.mu.Unlock()
			}
		} else if u, _ := d.useUserspaceWith(pick); !u {
			// (The datapath of the session to come.)
			can = false
		}
		if !can {
			why = noExitDatapath
		}
		if why != "" {
			d.mu.Unlock()
			return d.Status(), errors.New("exit node " + name + " not chosen: " + why)
		}
	}
	// The node the name stands for now ("" with no session: the first map
	// that has the name says).
	id := ""
	if s != nil && name != "" {
		s.mu.Lock()
		if p, _ := exitChoice(s.netmap, s.netmap != nil && !s.lapsed && !s.netmap.Quarantined, name); p != nil {
			id = p.NodeID
		}
		s.mu.Unlock()
	}
	oldName, oldHold, oldID := d.st.ExitNode, d.st.ExitHold, d.st.ExitNodeID
	d.st.ExitNode, d.st.ExitHold, d.st.ExitNodeID = pick.name, pick.hold, id
	err := d.st.Save()
	if err != nil && name != "" {
		d.st.ExitNode, d.st.ExitHold, d.st.ExitNodeID = oldName, oldHold, oldID
		d.mu.Unlock()
		return d.Status(), fmt.Errorf("the choice of exit node could not be saved, and is not in effect: %w", err)
	}
	d.exitChoice.Store(&pick)
	d.exitID.Store(&id)
	d.mu.Unlock()
	if s != nil {
		s.mu.Lock()
		if s.netmap != nil {
			s.applyLocked(s.netmap)
		} else {
			s.holdExitLocked()
		}
		s.mu.Unlock()
	}
	if name == "" {
		d.releaseExit() // with no session, an earlier one's may still be there
	}
	return d.Status(), err
}

// validExitName checks the name of an exit node as the user gives it: a
// node's name, or its full name.
func validExitName(name string) error {
	if strings.Contains(name, ".") {
		if err := validate.Domain(name); err != nil {
			return fmt.Errorf("exit node %w", err)
		}
		return nil
	}
	if err := validate.Label(name); err != nil {
		return fmt.Errorf("exit node %w", err)
	}
	return nil
}

// exitStatusLocked fills the exit part of the status (s.mu held).
// serveErr and serveWarn are the datapath's word on its exit role
// (datapath.ExitErr, ExitWarning).
func (s *session) exitStatusLocked(st *Status, serveErr error, serveWarn string) {
	x := &s.exit
	// What is in effect, whatever the saved choice says.
	st.Exit, st.ExitHold = x.name, x.hold
	st.ExitActive, st.ExitBlocked = x.on, x.routed && !x.on
	st.ExitError, st.ExitWarning = x.err, x.warn
	if x.namesHeld() && !s.dnsAll {
		// The stub has not taken the system's DNS (it can't listen, or the
		// hook is not installed): the system's own resolvers are asked as
		// before, wherever they are.
		if st.ExitWarning != "" {
			st.ExitWarning += "; "
		}
		st.ExitWarning += "names may still be looked up outside the exit node: the mesh DNS stub has not taken over the system's DNS"
	} else if x.namesHeld() && x.on && !s.resolverInTunnelLocked() {
		// Held to resolvers that are reached through the tunnel, and there
		// is none: every name outside the mesh fails, which looks like the
		// exit node not working.
		if st.ExitWarning != "" {
			st.ExitWarning += "; "
		}
		st.ExitWarning += "names outside the mesh don't resolve: no resolver is reached through the exit node (the system's are on the local network; the network's own are set with master dns upstreams)"
	}
	st.ExitClients = len(x.serving)
	st.ExitServeError = x.serveErr
	if serveErr != nil && st.ExitServeError == "" && len(x.serving) > 0 {
		st.ExitServeError = serveErr.Error()
	}
	if st.ExitServeError == "" && len(x.serving) > 0 {
		st.ExitServeWarning = serveWarn
	}
}
