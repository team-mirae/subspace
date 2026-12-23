// SPDX-License-Identifier: BSD-2-Clause

package db

import (
	"strings"

	"github.com/team-mirae/subspace/master/store"
)

// JournalBudget is the store's Options.JournalBudget for the control
// plane: it bounds how much one signed-in user can add to the audit log
// per day, so that replaying a cheap request (a key reorder rewrites every
// key of the user, and the audit row holds each before and after) can't
// push recent history out of the journal.
//
// Counted are commits made in a user's name without a node or the host
// behind them, what a browser session can ask for, in two budgets per user:
//
//   - what takes a fresh use of the user's key, or ends access (using a
//     key, signing in and out, removing a key), under a name of its own.
//     A session someone else got hold of can use up the user's other
//     changes for the day, but not the user's way back in or out;
//   - everything else, an action nobody listed here included.
//
// A third counts two things a user's nodes ask for under their own
// certificates, all of the user's nodes together: service certificates and
// renames. Each writes the node's row twice, with every certificate on
// record for it. The budget is the nodes' own: however busy they are, the
// user's browser session is refused nothing, and the other way round. It has
// nodeShares shares.
//
// Not counted: host commands (the operator must always be able to act);
// everything else nodes do under their own certificates (renewals, reports),
// which has its own limits and must not stop because the owner or another
// node was busy; the record of an SSH certificate, also when a user's touch
// approved it (the certificate is issued either way, and a refusal would
// leave it unrecorded); and the flag on a key whose counter went backwards.
func JournalBudget(a store.Actor, action string) (name string, shares int) {
	switch {
	case a.UserID == "":
		return "", 0
	case strings.HasPrefix(a.Host, "node:") && (action == "node.service-cert" || action == "node.rename"):
		return a.UserID + " nodes", nodeShares
	case a.Host != "", strings.HasPrefix(action, "ssh."), action == "credential.flag":
		return "", 0
	case strings.HasPrefix(action, "auth."), strings.HasPrefix(action, "session."), action == "credential.remove":
		return a.UserID + " key", 1
	}
	return a.UserID, 1
}

// nodeShares is the size of the budget for what a user's nodes ask for: a
// quarter of what the journal can take per day, about 8.5 MiB. A user may
// have a hundred nodes, and all their services may get new certificates on
// the same day of the week: that is about a thousand commits of 6 to 9 kB.
// And one node with as many certificates as it may have (master/coord,
// maxCertsPerNode), all of them issued in a day, takes about 7 MB: it doesn't
// use up what the others need. For longer than a day the bounds on the
// certificates on record hold a user's nodes below this.
const nodeShares = 4
