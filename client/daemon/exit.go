// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/team-mirae/subspace/client/bypass"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/validate"
)

// exitDatapath is a datapath that can use an exit node and be one (the
// userspace datapath).
type exitDatapath interface {
	SetExitClients(clients []netip.Addr, mesh []netip.Prefix) error
	SetExitRoute(on bool) error
}

// exitState is what a session does about exit nodes (s.mu).
type exitState struct {
	// serving: the exit clients last given to the datapath (this node is
	// an exit node for them).
	serving []netip.Addr
	// on: internet traffic goes to the exit peer (routes in place, the
	// daemon's sockets pinned to iface).
	on    bool
	iface bypass.Iface
	err   string // why the chosen exit is not in use
}

// applyExitLocked brings the exit side of the map into effect: as an exit
// node, the clients it forwards for; as a client, internet traffic to the
// exit peer the user chose (exitPeer is "" when the map has no such exit
// for this node). When the chosen exit is not available, traffic goes out
// directly as it did before, and status says why.
func (s *session) applyExitLocked(m *api.NetMap, open bool, want, exitPeer string, ranges []netip.Prefix, fail func(string, error)) {
	edp, ok := s.dp.(exitDatapath)
	var clients []netip.Addr
	if open && m.Self.Exit {
		clients = m.ExitClients
	}
	if !slices.Equal(clients, s.exit.serving) {
		switch {
		case !ok && len(clients) > 0:
			fail("serving as an exit node", errors.New("needs the userspace datapath"))
		case ok:
			if err := edp.SetExitClients(clients, ranges); err != nil {
				fail("serving as an exit node", err)
				clients = nil
			} else if len(clients) > 0 || len(s.exit.serving) > 0 {
				s.d.log.Info("exit node", "clients", len(clients))
			}
		}
		s.exit.serving = slices.Clone(clients)
	}

	use := open && exitPeer != ""
	s.exit.err = ""
	switch {
	case want == "":
	case !ok:
		s.exit.err = "this datapath can't use an exit node (it needs the userspace one)"
		use = false
	case exitPeer == "":
		s.exit.err = "the map has no exit node " + want + " for this node (master node exit)"
	}
	if !ok {
		return
	}
	if use {
		ifc, err := bypass.Default(s.dp.Interface())
		if err != nil {
			fail("using the exit node", err)
			s.exit.err = err.Error()
			use = false
		} else if !s.exit.on || ifc != s.exit.iface {
			if err := bypass.Set(true, ifc); err != nil {
				s.d.log.Warn("pinning sockets to the physical interface", "err", err)
			}
			s.exit.iface = ifc
		}
	}
	if use == s.exit.on {
		return
	}
	if err := edp.SetExitRoute(use); err != nil {
		fail("routing to the exit node", err)
		if use {
			s.exit.err = err.Error()
			edp.SetExitRoute(false)
			use = false
		}
	}
	if !use {
		bypass.Set(false, bypass.Iface{})
		s.exit.iface = bypass.Iface{}
	}
	s.exit.on = use
	s.d.log.Info("exit node", "via", exitPeer, "on", use, "interface", s.exit.iface.Name)
	// Connections made before (to the coordinator, the relays) now take
	// the other path, where they lead nowhere: make them anew.
	go s.kick("the exit node was turned " + map[bool]string{true: "on", false: "off"}[use])
}

// repinExit follows the machine's default route to another interface
// (kick: the network changed).
func (s *session) repinExit() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.exit.on {
		return
	}
	ifc, err := bypass.Default(s.dp.Interface())
	if err != nil || ifc == s.exit.iface {
		return
	}
	if err := bypass.Set(true, ifc); err != nil {
		s.d.log.Warn("pinning sockets to the physical interface", "err", err)
	}
	s.exit.iface = ifc
	s.d.log.Info("exit node: the daemon's sockets follow the network", "interface", ifc.Name)
}

// closeExit takes the exit routes away and unpins the sockets (close).
func (s *session) closeExit() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.exit.on {
		return
	}
	if edp, ok := s.dp.(exitDatapath); ok {
		edp.SetExitRoute(false)
	}
	bypass.Set(false, bypass.Iface{})
	s.exit.on = false
}

// SetExit chooses the exit node for this node's internet traffic ("off":
// none) and persists the choice.
func (d *Daemon) SetExit(name string) (Status, error) {
	if name == "off" {
		name = ""
	} else if err := validate.Label(name); err != nil {
		return d.Status(), fmt.Errorf("exit node %w", err)
	}
	d.mu.Lock()
	d.st.ExitNode = name
	err := d.st.Save()
	d.exitChoice.Store(&name)
	s := d.sess
	d.mu.Unlock()
	if err != nil {
		return d.Status(), err
	}
	if s != nil {
		s.mu.Lock()
		if s.netmap != nil {
			s.applyLocked(s.netmap)
		}
		s.mu.Unlock()
	}
	return d.Status(), nil
}

// exitStatusLocked fills the exit part of the status (s.mu held).
func (s *session) exitStatusLocked(st *Status) {
	st.ExitActive, st.ExitError, st.ExitClients = s.exit.on, s.exit.err, len(s.exit.serving)
}
