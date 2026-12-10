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
// behind them: what a browser session can ask for. Two budgets per user:
//
//   - what takes a fresh use of the user's key, or ends access (using a
//     key, signing in and out, removing a key), under a name of its own.
//     A session someone else got hold of can use up the user's other
//     changes for the day, but not the user's way back in or out;
//   - everything else, an action nobody listed here included.
//
// Not counted: host commands (the operator must always be able to act);
// what nodes do under their own certificates (renewals, reports), which
// has its own limits and must not stop because the owner was busy; the
// record of an SSH certificate, also when a user's touch approved it (the
// certificate is issued either way, and a refusal would leave it
// unrecorded); and the flag on a key whose counter went backwards.
func JournalBudget(a store.Actor, action string) string {
	if a.UserID == "" || a.Host != "" {
		return ""
	}
	switch {
	case strings.HasPrefix(action, "ssh."), action == "credential.flag":
		return ""
	case strings.HasPrefix(action, "auth."), strings.HasPrefix(action, "session."), action == "credential.remove":
		return a.UserID + " key"
	}
	return a.UserID
}
