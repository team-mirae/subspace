// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
)

// fakeInfo is a file as writableBy sees it: owner, group and mode.
type fakeInfo struct {
	name     string
	uid, gid uint32
	mode     fs.FileMode
}

func (f fakeInfo) Name() string       { return f.name }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeInfo) Sys() any           { return &syscall.Stat_t{Uid: f.uid, Gid: f.gid} }

// fakeTree makes installFS see files: path -> info; links: dir -> target.
func fakeTree(t *testing.T, files map[string]fakeInfo, links map[string]string) {
	t.Helper()
	old := installFS
	t.Cleanup(func() { installFS = old })
	get := func(p string) (os.FileInfo, error) {
		if fi, ok := files[p]; ok {
			return fi, nil
		}
		return nil, os.ErrNotExist
	}
	installFS.lstat, installFS.stat = get, get
	installFS.evalSymlinks = func(p string) (string, error) {
		if to, ok := links[p]; ok {
			return to, nil
		}
		return p, nil
	}
}

func rootDir(mode fs.FileMode) fakeInfo { return fakeInfo{uid: 0, gid: 0, mode: fs.ModeDir | mode} }

// install refuses a binary path that someone other than root can change:
// the service runs that file as root (finding #90). The case it was found
// for: Homebrew on an Intel Mac, where /usr/local/bin belongs to the admin
// user who installed it.
func TestWritableBy(t *testing.T) {
	base := map[string]fakeInfo{
		"/":          rootDir(0o755),
		"/usr":       rootDir(0o755),
		"/usr/local": rootDir(0o755),
	}
	with := func(extra map[string]fakeInfo) map[string]fakeInfo {
		m := map[string]fakeInfo{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for _, c := range []struct {
		name  string
		files map[string]fakeInfo
		links map[string]string
		want  string // a part of the reason; empty: safe
	}{
		{"root's", with(map[string]fakeInfo{"/usr/local/bin": rootDir(0o755)}), nil, ""},
		{"root's, binary there", with(map[string]fakeInfo{"/usr/local/bin": rootDir(0o755), "/usr/local/bin/subspace": {mode: 0o755}}), nil, ""},
		{"wheel may write", with(map[string]fakeInfo{"/usr/local/bin": rootDir(0o775)}), nil, ""},
		{"homebrew on an Intel Mac", with(map[string]fakeInfo{"/usr/local/bin": {uid: 501, gid: 80, mode: fs.ModeDir | 0o775}}), nil, "/usr/local/bin belongs to uid 501"},
		{"admin group may write", with(map[string]fakeInfo{"/usr/local/bin": {uid: 0, gid: 80, mode: fs.ModeDir | 0o775}}), nil, "/usr/local/bin can be written by group 80"},
		{"everyone may write", with(map[string]fakeInfo{"/usr/local/bin": rootDir(0o777)}), nil, "can be written by every user"},
		{"sticky does not help", with(map[string]fakeInfo{"/usr/local/bin": rootDir(0o1777)}), nil, "can be written by every user"},
		{"a parent", with(map[string]fakeInfo{"/usr/local": {uid: 501, gid: 20, mode: fs.ModeDir | 0o755}, "/usr/local/bin": rootDir(0o755)}), nil, "/usr/local belongs to uid 501"},
		{"the binary", with(map[string]fakeInfo{"/usr/local/bin": rootDir(0o755), "/usr/local/bin/subspace": {uid: 501, mode: 0o755}}), nil, "/usr/local/bin/subspace belongs to uid 501"},
		{"the binary, group-writable", with(map[string]fakeInfo{"/usr/local/bin": rootDir(0o755), "/usr/local/bin/subspace": {gid: 20, mode: 0o775}}), nil, "/usr/local/bin/subspace can be written by group 20"},
		{"a link leads to a user's directory", with(map[string]fakeInfo{"/usr/local/bin": rootDir(0o755), "/opt": rootDir(0o755), "/opt/brew": {uid: 501, mode: fs.ModeDir | 0o755}, "/opt/brew/bin": rootDir(0o755)}),
			map[string]string{"/usr/local/bin": "/opt/brew/bin"}, "/opt/brew belongs to uid 501"},
		{"not there yet", base, nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			fakeTree(t, c.files, c.links)
			got := writableBy("/usr/local/bin/subspace")
			if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
				t.Fatalf("writableBy = %q, want %q", got, c.want)
			}
		})
	}
}

// The install says what the CLI group can do: act for the node, with its
// owner's SSH rights (finding #90).
func TestCLIReachSaysSSH(t *testing.T) {
	s := cliReach("the 'subspace' group")
	for _, want := range []string{"the 'subspace' group", "subspace ssh", "owner's SSH rights"} {
		if !strings.Contains(s, want) {
			t.Fatalf("%q doesn't say %q", s, want)
		}
	}
}

// The unit cleans up after a daemon that didn't stop cleanly (finding
// #112): ExecStopPost runs the command main knows by that name, and its
// "-" keeps a failure from failing the unit or holding up Restart=always.
// (A unit installed before differs, so refreshUnit replaces it on update.)
func TestUnitCleansUpAfterTheDaemon(t *testing.T) {
	want := "\nExecStopPost=-" + binPath + " " + serviceStoppedCmd + "\n"
	if !strings.Contains(unitText, want) {
		t.Fatalf("unit lacks %q:\n%s", want, unitText)
	}
	if strings.Count(unitText, "ExecStopPost=") != 1 || !strings.Contains(unitText, "\nRestart=always\n") {
		t.Fatalf("unit:\n%s", unitText)
	}
}

// A daemon that finds another one answering on its socket exits with the
// status the unit doesn't restart on; any other failure is restarted.
func TestOtherDaemonIsNotRestarted(t *testing.T) {
	if want := fmt.Sprintf("\nRestartPreventExitStatus=%d\n", exitOtherDaemon); !strings.Contains(unitText, want) {
		t.Fatalf("unit lacks %q:\n%s", want, unitText)
	}
	other := fmt.Errorf("starting: %w", &daemon.OtherDaemonError{Socket: "/var/run/subspace.sock"})
	if exitCode(other) != exitOtherDaemon || exitCode(errors.New("bind: address in use")) != 1 || exitOtherDaemon == 1 || exitOtherDaemon == 2 {
		t.Fatalf("exit codes: other daemon %d, else %d", exitCode(other), exitCode(errors.New("x")))
	}
}

// uninstall no longer says the routes go with the daemon: on Linux the
// unreachable routes beneath the mesh ranges outlive it, and uninstall
// removes them itself (finding #111).
func TestUninstallSaysWhatItRemoved(t *testing.T) {
	if s := uninstalled("linux"); strings.Contains(s, "go with the daemon") || !strings.Contains(s, "unreachable routes") {
		t.Fatalf("linux: %q", s)
	}
	if s := uninstalled("darwin"); strings.Contains(s, "routes") {
		t.Fatalf("darwin: %q", s)
	}
}
