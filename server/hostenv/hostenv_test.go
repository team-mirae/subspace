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
	os.Chmod(p, 0o400)
	if err := e.CheckKEKFile(); err != nil {
		t.Fatal(err)
	}
}
