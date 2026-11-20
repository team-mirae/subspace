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

// CheckKEKFile verifies the key-encryption key file is mode 0400 and owned
// by the current (service) user, as spec §0 requires.
func (e *Env) CheckKEKFile() error {
	st, err := os.Stat(e.KEKFile)
	if err != nil {
		return err
	}
	if st.Mode().Perm() != 0o400 {
		return fmt.Errorf("%s has mode %v; must be 0400", e.KEKFile, st.Mode().Perm())
	}
	if uid, ok := fileUID(st); ok && uid != os.Getuid() {
		return fmt.Errorf("%s is owned by uid %d, not the service user (uid %d)", e.KEKFile, uid, os.Getuid())
	}
	return nil
}
