// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/team-mirae/subspace/server/ca"
	"github.com/team-mirae/subspace/server/store"
)

// backupRef is what restore -newer-than compares a backup against: a store
// sequence (seq:N), a time, or a backup's file name, which carries both.
type backupRef struct {
	text    string
	time    time.Time // zero: not given
	seq     uint64    // seq:N
	haveSeq bool
	nameSeq uint64 // the sequence in a file name
	isName  bool
}

// backupName is how `hyperspace backup` names its files: the snapshot's
// time and store sequence.
var backupName = regexp.MustCompile(`^hyperspace-(\d{8}T\d{6}Z)-seq(\d+)\.ssbk$`)

// parseBackupRef reads a -newer-than reference: the name (or path) of a
// backup file as `hyperspace backup` named it, typically the newest object
// in the backup bucket; an RFC 3339 time or a YYYY-MM-DD date (UTC); or
// seq:N for a store sequence.
func parseBackupRef(s string) (backupRef, error) {
	ref := backupRef{text: s}
	if n, ok := strings.CutPrefix(s, "seq:"); ok {
		seq, err := strconv.ParseUint(n, 10, 64)
		if err != nil {
			return ref, fmt.Errorf("-newer-than %q: seq: wants a number", s)
		}
		ref.seq, ref.haveSeq = seq, true
		return ref, nil
	}
	if m := backupName.FindStringSubmatch(filepath.Base(s)); m != nil {
		t, err1 := time.Parse("20060102T150405Z", m[1])
		seq, err2 := strconv.ParseUint(m[2], 10, 64)
		if err1 != nil || err2 != nil {
			return ref, fmt.Errorf("-newer-than %q: the time or sequence in the name can't be read", s)
		}
		ref.time, ref.nameSeq, ref.isName = t, seq, true
		return ref, nil
	}
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		if t, err := time.Parse(layout, s); err == nil {
			ref.time = t.UTC()
			return ref, nil
		}
	}
	return ref, fmt.Errorf("-newer-than %q: give a backup file name (hyperspace-<time>-seq<N>.ssbk), a time (RFC 3339 or YYYY-MM-DD) or seq:N", s)
}

// backupSlack is how much older than a time reference a backup may be and
// still pass: up to v0.5.7 a backup's file name carried the time the
// command finished, a moment after the snapshot inside was taken, and such
// a file must pass when its own name is the reference.
const backupSlack = time.Minute

// olderThan reports whether a backup is older than the reference.
//
// Against a file name it is the time that decides, not the sequence: after
// a restore from an older backup the store's sequence starts again from an
// earlier number, so a later backup can carry a lower one. The sequence
// only settles what the time can't: two backups taken within the slack of
// each other, where the lower sequence is the older one.
func (r backupRef) olderThan(info store.BackupInfo) bool {
	switch {
	case r.haveSeq:
		return info.Seq < r.seq
	case r.time.IsZero():
		return false
	case info.Time.Before(r.time.Add(-backupSlack)):
		return true
	}
	// A name's time is cut to the second.
	return r.isName && info.Seq < r.nameSeq && info.Time.Before(r.time.Add(time.Second))
}

// openBackup decrypts a backup file and says which backup it is: the store
// sequence and time of the snapshot inside, which the KEK vouches for (in
// the sealed header since v0.5.8, inside the encrypted snapshot before).
// The file's name vouches for nothing: whoever can write to the backup
// bucket can put an older backup under the newest name, and restoring it
// would bring back revoked nodes, suspended users and removed keys
// (finding #69). So with a reference (newerThan), a backup older than it is
// refused unless allowOlder is set.
func openBackup(kek *ca.KEK, blob []byte, newerThan string, allowOlder bool, out io.Writer) ([]byte, store.BackupInfo, error) {
	var ref backupRef
	if newerThan != "" {
		var err error
		if ref, err = parseBackupRef(newerThan); err != nil {
			return nil, store.BackupInfo{}, err
		}
	} else if allowOlder {
		return nil, store.BackupInfo{}, errors.New("-allow-older goes with -newer-than: without a reference no backup is refused for its age")
	}
	plain, header, err := kek.OpenBackup(blob)
	if err != nil {
		return nil, store.BackupInfo{}, err
	}
	info, err := store.ReadBackupInfo(plain)
	if err != nil {
		return nil, store.BackupInfo{}, err
	}
	if header.Format >= 2 && (header.Seq != info.Seq || !header.Time.Equal(info.Time)) {
		return nil, store.BackupInfo{}, fmt.Errorf("the backup's header (seq %d, %s) does not describe the snapshot inside it (seq %d, %s)",
			header.Seq, header.Time.UTC().Format(time.RFC3339), info.Seq, info.Time.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(out, "Backup: store seq %d, snapshot taken %s (format %d).\n", info.Seq, info.Time.UTC().Format(time.RFC3339), header.Format)
	switch {
	case newerThan == "":
		fmt.Fprintf(out, "No -newer-than reference given: check that this is the newest backup you have. An older one brings back nodes, users and keys removed since.\n")
	case !ref.olderThan(info):
		fmt.Fprintf(out, "Not older than the reference %s.\n", ref.text)
	case allowOlder:
		fmt.Fprintf(out, "WARNING: this backup is OLDER than the reference %s; restoring it anyway (-allow-older). Nodes, users and keys removed since it was taken come back.\n", ref.text)
	default:
		return nil, store.BackupInfo{}, fmt.Errorf("this backup (store seq %d, taken %s) is older than the reference %s: restoring it would bring back nodes, users and keys removed since. If it is the one you mean, add -allow-older",
			info.Seq, info.Time.UTC().Format(time.RFC3339), ref.text)
	}
	return plain, info, nil
}
