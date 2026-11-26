// SPDX-License-Identifier: BSD-2-Clause

// Package hostenv loads the coordinator host's .env settings (docs/spec.md
// §0 "Host environment"). These are host-level security settings: only root
// on the coordinator can change them, never a signed-in admin.
package hostenv

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/team-mirae/subspace/core/dotenv"
)

// Variable names and defaults.
const (
	VarSunset = "HYPERSPACE_CLASSICAL_AUTH_SUNSET"
	VarKEK    = "HYPERSPACE_KEK_FILE"

	DefaultSunset  = "2027-06-30"
	DefaultKEKFile = "/etc/hyperspace/kek"
)

// Env is the parsed host environment.
type Env struct {
	// Sunset is the last UTC day on which classical hardware-key sign-in is
	// accepted, as written (YYYY-MM-DD).
	Sunset string
	// SunsetDefaulted is true when the variable was absent; the caller must
	// log this explicitly (spec §3b).
	SunsetDefaulted bool
	// Cutoff is the first instant at which classical auth is refused:
	// 00:00:00 UTC on the day after Sunset.
	Cutoff  time.Time
	KEKFile string
	// Unknown lists variables the file sets that hyperspace doesn't know,
	// so typos are reported instead of silently ignored.
	Unknown []string
}

// Load reads path. A missing file means all defaults. A malformed sunset
// date is an error: the server must refuse to start rather than fall back
// to "classical allowed" (spec §3b).
func Load(path string) (*Env, error) {
	vars, err := dotenv.ParseFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		vars, err = map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	return FromVars(vars)
}

// FromVars builds an Env from already-parsed variables.
func FromVars(vars map[string]string) (*Env, error) {
	e := &Env{Sunset: DefaultSunset, SunsetDefaulted: true, KEKFile: DefaultKEKFile}
	for k, v := range vars {
		switch k {
		case VarSunset:
			e.Sunset, e.SunsetDefaulted = v, false
		case VarKEK:
			if v == "" {
				return nil, fmt.Errorf("%s is empty", VarKEK)
			}
			e.KEKFile = v
		default:
			e.Unknown = append(e.Unknown, k)
		}
	}
	day, err := ParseSunset(e.Sunset)
	if err != nil {
		return nil, err
	}
	e.Cutoff = day.AddDate(0, 0, 1)
	return e, nil
}

// ParseSunset parses a YYYY-MM-DD calendar date as midnight UTC. There is no
// "disable" value: postponing means writing a later date.
func ParseSunset(s string) (time.Time, error) {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil || t.Format(time.DateOnly) != s {
		return time.Time{}, fmt.Errorf("%s=%q is not a valid YYYY-MM-DD calendar date; refusing to start", VarSunset, s)
	}
	return t.UTC(), nil
}

// ClassicalAllowed reports whether classical credentials may be used at now.
func (e *Env) ClassicalAllowed(now time.Time) bool { return now.Before(e.Cutoff) }

// clockSlack is how far the clock may read behind the newest record
// without ClockProblem calling it wrong (the record's own clock, a step
// by the time daemon).
const clockSlack = 2 * time.Minute

// ClockProblem returns what looks wrong with the host clock at startup, or
// "" if nothing does. now is the clock's reading; lastRecord is the time of
// the newest commit in the store (zero: none), and a clock that reads
// earlier than what it wrote itself has gone backwards. synced and known
// are ClockSynchronized's answer.
func ClockProblem(now, lastRecord time.Time, synced, known bool) string {
	if !lastRecord.IsZero() && now.Before(lastRecord.Add(-clockSlack)) {
		return fmt.Sprintf("the clock reads %s, before the store's newest record (%s): it has gone backwards",
			now.UTC().Format(time.RFC3339), lastRecord.UTC().Format(time.RFC3339))
	}
	if known && !synced {
		return "the kernel reports the clock as not synchronized (is chronyd or systemd-timesyncd running?)"
	}
	return ""
}

// CheckKEKFile verifies the key-encryption key file is mode 0400 and owned
// by the current (service) user, as spec §0 requires. hyperspace serve
// refuses to start otherwise: a KEK that others can read, or that another
// user can replace, protects nothing it seals.
func (e *Env) CheckKEKFile() error {
	st, err := os.Stat(e.KEKFile)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", e.KEKFile)
	}
	if st.Mode().Perm() != 0o400 {
		return fmt.Errorf("%s has mode %04o; it must be 0400 (chmod 0400 %s)", e.KEKFile, st.Mode().Perm(), e.KEKFile)
	}
	if uid, ok := fileUID(st); ok && uid != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not by the user hyperspace runs as (uid %d)", e.KEKFile, uid, os.Geteuid())
	}
	return nil
}

// CheckFile verifies that the .env file at path can be changed only by root
// or by the user hyperspace runs as: it must be a regular file owned by one
// of them and writable by nobody else. Its settings (the sunset date, where
// the KEK is) are host-level on purpose (spec §0); a file any local user
// can edit hands them to that user at the next start. A missing file is
// fine: every setting has a default.
func CheckFile(path string) error {
	st, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s has mode %04o: group or others may write to it; it must be writable by its owner only (chmod 0644 %s)", path, st.Mode().Perm(), path)
	}
	if uid, ok := fileUID(st); ok && uid != 0 && uid != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d: it must belong to root or to the user hyperspace runs as (uid %d)", path, uid, os.Geteuid())
	}
	return nil
}
