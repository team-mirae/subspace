// SPDX-License-Identifier: BSD-2-Clause

package hostenv

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	e, err := Load(filepath.Join(t.TempDir(), "missing.env"))
	if err != nil {
		t.Fatal(err)
	}
	if e.Sunset != DefaultSunset || !e.SunsetDefaulted || e.KEKFile != DefaultKEKFile {
		t.Fatalf("defaults: %+v", e)
	}
	// spec §3b: last classical sign-in 2027-06-30T23:59:59Z, cutoff at
	// 2027-07-01T00:00:00Z.
	if !e.Cutoff.Equal(time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("cutoff %v", e.Cutoff)
	}
	if !e.ClassicalAllowed(time.Date(2027, 6, 30, 23, 59, 59, 999999999, time.UTC)) {
		t.Fatal("classical refused before the cutoff")
	}
	if e.ClassicalAllowed(time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("classical allowed at the cutoff")
	}
	// Time zones don't matter: 09:00 KST on July 1 is 00:00 UTC.
	kst := time.FixedZone("KST", 9*3600)
	if e.ClassicalAllowed(time.Date(2027, 7, 1, 9, 0, 0, 0, kst)) {
		t.Fatal("cutoff must be compared in UTC")
	}
}

func TestMalformedSunsetRefuses(t *testing.T) {
	for _, v := range []string{"2027-6-30", "2027-02-30", "30/06/2027", "never", "", "2027-06-30T00:00:00Z", "disable"} {
		if _, err := FromVars(map[string]string{VarSunset: v}); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}

func TestFileAndUnknown(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".env")
	os.WriteFile(p, []byte("HYPERSPACE_CLASSICAL_AUTH_SUNSET=2027-12-31\nHYPERSPACE_KEK_FIEL=/x\n"), 0o600)
	e, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if e.SunsetDefaulted || e.Sunset != "2027-12-31" || len(e.Unknown) != 1 || e.Unknown[0] != "HYPERSPACE_KEK_FIEL" {
		t.Fatalf("%+v", e)
	}
}

func TestKEKFileMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "kek")
	os.WriteFile(p, make([]byte, 32), 0o600)
	e := &Env{KEKFile: p}
	if e.CheckKEKFile() == nil {
		t.Fatal("mode 0600 accepted")
	}
	for _, mode := range []os.FileMode{0o440, 0o404, 0o444, 0o500} {
		os.Chmod(p, mode)
		if e.CheckKEKFile() == nil {
			t.Fatalf("mode %04o accepted", mode)
		}
	}
	os.Chmod(p, 0o400)
	if err := e.CheckKEKFile(); err != nil {
		t.Fatal(err)
	}
	if (&Env{KEKFile: filepath.Join(t.TempDir(), "missing")}).CheckKEKFile() == nil {
		t.Fatal("a missing KEK file passed")
	}
	if (&Env{KEKFile: t.TempDir()}).CheckKEKFile() == nil {
		t.Fatal("a directory passed as the KEK file")
	}
}

// Finding #86: the .env file's owner and mode were never looked at. Its
// settings are host-level so that only root can change them; a file that
// others may write hands them to whoever does.
func TestEnvFileOwnerAndMode(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".env")
	if err := CheckFile(p); err != nil {
		t.Fatalf("a missing .env (all defaults): %v", err)
	}
	os.WriteFile(p, []byte("HYPERSPACE_CLASSICAL_AUTH_SUNSET=2027-12-31\n"), 0o644)
	for _, mode := range []os.FileMode{0o644, 0o640, 0o600, 0o444, 0o400} {
		os.Chmod(p, mode)
		if err := CheckFile(p); err != nil {
			t.Errorf("mode %04o, owned by the user hyperspace runs as: %v", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o664, 0o646, 0o666, 0o620, 0o602} {
		os.Chmod(p, mode)
		if CheckFile(p) == nil {
			t.Errorf("mode %04o accepted: group or others may write", mode)
		}
	}
	if CheckFile(dir) == nil {
		t.Error("a directory passed as .env")
	}
	// Owned by someone else (neither root nor us): only root can set that
	// up, so it is checked where the test runs as root.
	if os.Geteuid() == 0 {
		os.Chmod(p, 0o644)
		if err := os.Chown(p, 12345, 12345); err != nil {
			t.Fatal(err)
		}
		if CheckFile(p) == nil {
			t.Error(".env owned by an unrelated user accepted")
		}
		os.WriteFile(filepath.Join(dir, "kek"), make([]byte, 32), 0o400)
		os.Chown(filepath.Join(dir, "kek"), 12345, 12345)
		if (&Env{KEKFile: filepath.Join(dir, "kek")}).CheckKEKFile() == nil {
			t.Error("a KEK owned by another user accepted")
		}
	}
}

func TestClockProblem(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		last          time.Time
		synced, known bool
		want          bool
	}{
		"synced, records in the past":          {now.Add(-time.Hour), true, true, false},
		"new store, sync state unknown":        {time.Time{}, false, false, false},
		"a record a moment ahead (clock step)": {now.Add(time.Minute), true, true, false},
		"the clock went back a day":            {now.Add(24 * time.Hour), true, true, true},
		"the clock went back, state unknown":   {now.Add(24 * time.Hour), false, false, true},
		"kernel says unsynchronized":           {now.Add(-time.Hour), false, true, true},
	} {
		if got := ClockProblem(now, c.last, c.synced, c.known); (got != "") != c.want {
			t.Errorf("%s: %q, want a problem: %v", name, got, c.want)
		}
	}
	ClockSynchronized() // must not panic, whatever the platform says
}
