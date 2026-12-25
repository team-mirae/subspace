// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// lostCommitsHint follows a store.ErrLostCommits refusal, whoever met it
// (the server at start, or a host command run without one).
const lostCommitsHint = `
The store will not open: its newest commits can't all be read back, and
this is not what an interrupted write leaves (the disk, or someone with
access to the store directory, changed a record that was already written).
Nothing has been changed. Either
  - restore the newest backup into an empty directory (master restore), or
  - keep this store and give up the commits it can't read:
        master repair -accept-lost-commits
    (stop the server first). The audit log will show what was given up.
`

// cmdRepair is the operator's one-time decision about a store that
// refuses to open with store.ErrLostCommits. Without the flag it only
// says what a start would find.
func cmdRepair(args []string) error {
	fs := flag.NewFlagSet("repair", flag.ExitOnError)
	data := fs.String("data", defaultData, "store directory")
	accept := fs.Bool("accept-lost-commits", false, "discard the commits that can't be read back, and record that in the audit log")
	fs.Parse(args)
	if fs.NArg() > 0 {
		return errors.New("usage: master repair [-data DIR] [-accept-lost-commits]")
	}
	// Run by root: continue as the store's owner, as a host command does.
	uid, gid, drop, err := storeOwner(os.Geteuid(), *data)
	if err != nil {
		return fmt.Errorf("the store directory can't be checked: %w", err)
	}
	if drop {
		if err := dropPrivileges(uid, gid); err != nil {
			return fmt.Errorf("running as root in %s, which uid %d owns, is refused, and switching to that user failed: %w (run the command as that user)", *data, uid, err)
		}
	}
	return repair(*data, *accept, store.Actor{Host: "host:" + caller()}, os.Stdout)
}

func repair(data string, accept bool, who store.Actor, out io.Writer) error {
	if err := checkRestored(data); err != nil {
		return err
	}
	var opts store.Options
	if accept {
		opts.AcceptLoss = &who
	}
	s, rep, err := store.Open(data, db.Schema, opts)
	if err != nil {
		return err
	}
	defer s.Close()
	if rep.TornTail {
		fmt.Fprintf(out, "An unfinished last log record (%d bytes; a commit that never completed) was discarded, as at any start.\n", rep.TornBytes)
	}
	l := rep.Lost
	if l == nil {
		fmt.Fprintf(out, "The store opens (last commit %d); there is nothing to repair.\n", rep.Seq)
		return nil
	}
	if l.LogBytes > 0 {
		fmt.Fprintf(out, "Discarded the log's last record (%d bytes), which failed its checksum.\n", l.LogBytes)
	}
	if l.JournalBytes > 0 {
		fmt.Fprintf(out, "Discarded the journal's last record (%d bytes), which failed its checksum.\n", l.JournalBytes)
	}
	if l.JournalSeq > 0 {
		fmt.Fprintf(out, "The journal holds commits up to %d that the log has lost: their audit rows remain, their changes are gone.\n", l.JournalSeq)
	}
	if l.To > 0 {
		fmt.Fprintf(out, "Given up: commit(s) %d to %d. Those numbers are not used again.\n", l.From, l.To)
	}
	fmt.Fprintf(out, "Recorded as audit row %d (%s). See `master audit` for what the lost commits were, redo what still applies, and start the server.\n",
		l.MarkSeq, store.LossAction)
	return nil
}
