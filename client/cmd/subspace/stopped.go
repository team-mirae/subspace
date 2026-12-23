// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/datapath"
	"github.com/team-mirae/subspace/client/oshook"
	"github.com/team-mirae/subspace/client/state"
)

// serviceStoppedCmd is what the systemd unit runs once the daemon has
// stopped, whatever stopped it (ExecStopPost). Not for people: it is not
// in the usage text.
const serviceStoppedCmd = "service-stopped"

// cmdServiceStopped takes away what a daemon that did not stop cleanly
// (SIGKILL, a crash, the OOM killer) left behind, as a clean stop does
// itself: a kernel WireGuard interface goes on carrying traffic with the
// old peers and keys, and the policy table's lease only ended that ten
// minutes later; systemd-resolved kept sending the mesh domain to the
// interface, and /etc/resolv.conf kept pointing at the dead stub (finding
// #112). The unreachable routes beneath the mesh ranges stay, so that
// nothing leaks until the next start, and so does the table that holds the
// node's traffic to an exit node, for a minute at most (a daemon that stopped
// cleanly left it the same way). Under Restart=always this runs
// between the old process and the new one, which builds all of it again
// (it always replaced a leftover interface): a restart changes nothing it
// didn't already.
func cmdServiceStopped(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: subspace " + serviceStoppedCmd)
	}
	if os.Geteuid() != 0 {
		return errors.New(serviceStoppedCmd + " needs root")
	}
	// The unit's daemon is gone; one that answers is someone else's (run
	// by hand): its tunnel is its own.
	if _, err := daemon.CallTimeout(daemon.DefaultSocket, daemon.Request{Cmd: "status"}, 5*time.Second); err == nil {
		fmt.Println("a daemon answers on " + daemon.DefaultSocket + "; leaving its tunnel alone")
		return nil
	}
	return removeLeftovers(nil, daemon.SavedExitHeld(state.DefaultDir()))
}

// removeLeftovers removes the datapath's leftovers (with the mesh ranges
// given as backstops, the unreachable routes beneath them too; with held, not
// at once what holds the node to its exit: datapath.RemoveLeftovers) and puts
// the system's DNS back.
func removeLeftovers(backstops []netip.Prefix, held bool) error {
	done, err := datapath.RemoveLeftovers(backstops, held)
	if len(done) > 0 {
		fmt.Println("removed what the daemon left: " + strings.Join(done, ", "))
	}
	var errs []error
	if err != nil {
		errs = append(errs, fmt.Errorf("the daemon's interface, table or routes may still be there: %w", err))
	}
	// IPv4 forwarding that an exit node turned on and its daemon did not
	// live to turn off again.
	switch did, err := datapath.RestoreForwarding(filepath.Join(state.DefaultDir(), datapath.ForwardFileName)); {
	case err != nil:
		errs = append(errs, fmt.Errorf("IPv4 forwarding, which the exit node turned on, may still be on: %w", err))
	case did:
		fmt.Println("turned IPv4 forwarding off again, as it was before this node became an exit node")
	}
	if err := oshook.RestoreDNS(state.DefaultDir()); err != nil {
		errs = append(errs, fmt.Errorf("the system's DNS settings may still point at subspace: %w", err))
	}
	return errors.Join(errs...)
}
