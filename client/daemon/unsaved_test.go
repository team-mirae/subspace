// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// enrolledDaemon is a daemon that enrolled with a coordinator of its own.
func enrolledDaemon(t *testing.T) *Daemon {
	t.Helper()
	fc := newFakeCoord(t)
	d := testDaemon(t)
	if _, err := d.Up(fc.srv.URL, fc.caFile, "core", "laptop", ""); err != nil {
		t.Fatal(err)
	}
	fc.approve(0)
	if !waitEnrolled(d, 5*time.Second) {
		t.Fatal("not enrolled")
	}
	return d
}

// noRoom makes every save in dir fail, as a full disk does: the temporary
// file can't be made, because a directory that isn't empty has its name.
func noRoom(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "state.json.tmp", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
}

// nextStart is what the next daemon process on the same state finds.
func nextStart(t *testing.T, d *Daemon) Status {
	t.Helper()
	n, err := New(Config{StateDir: d.cfg.StateDir, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return n.Status()
}

// Where the state can't be written, a logout still leaves no enrollment for
// the next start, and says so if it can't manage that either.
func TestLogoutThatCannotBeSaved(t *testing.T) {
	d := enrolledDaemon(t)
	noRoom(t, d.cfg.StateDir)
	st, err := d.Logout()
	if err != nil || st.Enrolled {
		t.Fatalf("logout with no room for the new state: enrolled %v, %v", st.Enrolled, err)
	}
	if st := nextStart(t, d); st.Enrolled || st.Up {
		t.Fatalf("the next start is enrolled=%v up=%v again", st.Enrolled, st.Up)
	}

	d = enrolledDaemon(t)
	noRoom(t, d.cfg.StateDir)
	p := filepath.Join(d.cfg.StateDir, "state.json")
	old, _ := os.ReadFile(p)
	os.Remove(p)
	if err := os.MkdirAll(filepath.Join(p, "x"), 0o700); err != nil { // stands for a file that can't be removed
		t.Fatal(err)
	}
	st, err = d.Logout()
	if err == nil || !strings.Contains(err.Error(), "NOT logged out") || !strings.Contains(err.Error(), d.cfg.StateDir) || st.Enrolled || st.Version == "" {
		t.Fatalf("a logout that left the old state on the disk: %v (enrolled %v, version %q)", err, st.Enrolled, st.Version)
	}
	os.RemoveAll(p)
	os.WriteFile(p, old, 0o600)
	if st := nextStart(t, d); !st.Enrolled {
		t.Fatal("test bug: what was left on the disk is not the enrollment")
	}
}

// So do down and the ssh server's switch: they take effect, and say that
// the next start doesn't know of it.
func TestSettingsThatCannotBeSaved(t *testing.T) {
	d := enrolledDaemon(t)
	noRoom(t, d.cfg.StateDir)
	if st, err := d.Down(); err == nil || !strings.Contains(err.Error(), "next start") || st.Up || st.Version == "" {
		t.Fatalf("down: %v, up %v", err, st.Up)
	}
	if st := nextStart(t, d); !st.Up {
		t.Fatal("test bug: the state was saved")
	}

	d, ts := runningSession(t)
	if _, err := d.SetSSHServer(true, false); err != nil {
		t.Fatal(err)
	}
	for len(ts.sshPoke) > 0 {
		<-ts.sshPoke
	}
	noRoom(t, d.cfg.StateDir)
	if _, err := d.SetSSHServer(false, false); err == nil || !strings.Contains(err.Error(), "next start") {
		t.Fatalf("ssh server off: %v", err)
	}
	if len(ts.sshPoke) == 0 {
		t.Fatal("ssh server off that can't be saved is not in effect: the running sshd wasn't told")
	}
}
