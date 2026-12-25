// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/core/release"
)

// fakeDaemon answers the CLI socket's "cert" command with a fixed key and
// certificate, and counts the requests.
func fakeDaemon(t *testing.T) (socket string, requests *atomic.Int32) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ss") // a short path: socket names are limited
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket = filepath.Join(dir, "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	requests = new(atomic.Int32)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var req daemon.Request
			if json.NewDecoder(c).Decode(&req) == nil && req.Cmd == "cert" {
				requests.Add(1)
				json.NewEncoder(c).Encode(daemon.Response{Name: req.Name + ".n.core.mesh.test",
					CertPEM: []byte("-----BEGIN CERTIFICATE-----\n"), KeyPEM: []byte("-----BEGIN PRIVATE KEY-----\n")})
			}
			c.Close()
		}
	}()
	return socket, requests
}

// `subspace cert issue`, run as root in a directory someone else prepared
// (finding #54): a link under the key's name is replaced, not followed,
// and a directory others can write to is refused before a key is even
// asked for.
func TestCertIssueWritesSafely(t *testing.T) {
	socket, requests := fakeDaemon(t)
	out := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("precious\n"), 0o600)
	os.Symlink(victim, filepath.Join(out, "grafana.key"))
	os.WriteFile(filepath.Join(out, "grafana.crt"), []byte("stale\n"), 0o666)

	shown := captureStdout(t, func() {
		if err := cmdCert([]string{"issue", "grafana", "--socket", socket, "--out", out}); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(shown, "Issued grafana.n.core.mesh.test") {
		t.Fatalf("output:\n%s", shown)
	}
	if b, _ := os.ReadFile(victim); string(b) != "precious\n" {
		t.Fatalf("the key was written through a link: %q", b)
	}
	key, err := os.Lstat(filepath.Join(out, "grafana.key"))
	if err != nil || !key.Mode().IsRegular() || key.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", key, err)
	}
	if b, _ := os.ReadFile(filepath.Join(out, "grafana.key")); string(b) != "-----BEGIN PRIVATE KEY-----\n" {
		t.Fatalf("key contents %q", b)
	}
	if crt, _ := os.Stat(filepath.Join(out, "grafana.crt")); crt.Mode().Perm() != 0o644 {
		t.Fatalf("certificate mode %v", crt.Mode())
	}

	// The shared temporary directory (anyone can write there, and it is not
	// the caller's own): refused before a key is issued. Nothing is written
	// to it either way.
	before := requests.Load()
	t.Setenv("SUDO_UID", "") // whoever runs the tests is the calling user
	if fi, serr := os.Stat("/tmp"); serr == nil && fi.Mode().Perm()&0o002 != 0 {
		err = cmdCert([]string{"issue", "grafana", "--socket", socket, "--out", "/tmp"})
		if err == nil || !strings.Contains(err.Error(), "other users") {
			t.Fatalf("/tmp was accepted for a private key: %v", err)
		}
	}
	if requests.Load() != before {
		t.Fatal("a key was issued although there was nowhere safe to put it")
	}
	// A name that is a path is not a service name.
	for _, name := range []string{"../grafana", "a/b", ".hidden"} {
		if err := cmdCert([]string{"issue", name, "--socket", socket, "--out", out}); err == nil {
			t.Fatalf("%q was accepted as a service name", name)
		}
	}
	if requests.Load() != before {
		t.Fatal("a key was issued for a name that is a path")
	}
}

// recordSyncs records what is synced and renamed, in order, with what the
// target held at each sync.
func recordSyncs(t *testing.T, target string) *[]string {
	t.Helper()
	var steps []string
	old := syncFile
	t.Cleanup(func() { syncFile = old })
	syncFile = func(f *os.File) error {
		fi, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		at, _ := os.ReadFile(target)
		kind := "file"
		if fi.IsDir() {
			kind = "dir"
		}
		steps = append(steps, kind+" synced with target="+strings.TrimSpace(string(at)))
		return old(f)
	}
	return &steps
}

// A private key is never written into or through what is already at its
// path (finding #54): not into a world-readable file planted there, not
// through a link to somewhere else.
func TestReplaceWithIgnoresWhatIsInTheWay(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "authorized_keys")
	os.WriteFile(victim, []byte("the admin's keys\n"), 0o600)

	// A link where the key goes.
	key := filepath.Join(dir, "grafana.key")
	if err := os.Symlink(victim, key); err != nil {
		t.Fatal(err)
	}
	if err := replaceWith(key, strings.NewReader("PRIVATE KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "the admin's keys\n" {
		t.Fatalf("the key was written through the link: %q", b)
	}
	li, err := os.Lstat(key)
	if err != nil || li.Mode()&os.ModeSymlink != 0 || li.Mode().Perm() != 0o600 {
		t.Fatalf("the key file: %v %v", li, err)
	}
	if b, _ := os.ReadFile(key); string(b) != "PRIVATE KEY\n" {
		t.Fatalf("key contents %q", b)
	}

	// A file someone else can read, made beforehand under the key's name.
	planted := filepath.Join(dir, "db.key")
	os.WriteFile(planted, []byte("bait\n"), 0o666)
	os.Chmod(planted, 0o666)
	held, err := os.Open(planted) // the attacker keeps it open
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := replaceWith(planted, strings.NewReader("ANOTHER KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(planted); fi.Mode().Perm() != 0o600 {
		t.Fatalf("the key kept the planted file's mode: %v", fi.Mode())
	}
	seen := make([]byte, 64)
	n, _ := held.ReadAt(seen, 0)
	if strings.Contains(string(seen[:n]), "KEY") {
		t.Fatalf("the key went into the planted file: %q", seen[:n])
	}
	// The certificate beside it gets its own mode, and nothing is left over.
	crt := filepath.Join(dir, "grafana.crt")
	if err := replaceWith(crt, strings.NewReader("CERTIFICATE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(crt); fi.Mode().Perm() != 0o644 {
		t.Fatalf("certificate mode %v", fi.Mode())
	}
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"db.key", "grafana.crt", "grafana.key"}) {
		t.Fatalf("directory after the writes: %q", names)
	}
	// A directory that can't be written: an error, nothing half-made.
	if err := replaceWith(filepath.Join(dir, "missing", "x.key"), strings.NewReader("k"), 0o600); err == nil {
		t.Fatal("no error for a directory that isn't there")
	}
}

// Where a key may go: not into a directory other users can write to,
// unless it is the calling user's own.
func TestCheckOutDir(t *testing.T) {
	me := os.Getuid()
	private := t.TempDir() // 0700
	if err := checkOutDir(private, me); err != nil {
		t.Fatalf("a private directory: %v", err)
	}
	// Another user's directory, however closed: its owner could replace
	// what root writes there.
	if me != 0 {
		if err := checkOutDir(private, me+1); err == nil || !strings.Contains(err.Error(), "another user") {
			t.Fatalf("a directory of another user was accepted: %v", err)
		}
		if err := checkOutDir(private, 0); err == nil {
			t.Fatal("a non-root user's directory was accepted for root")
		}
	}
	// A directory of root's that only root may write is fine for anyone.
	if fi, err := os.Stat("/"); err == nil {
		if owner, _ := fileOwner(fi); owner == 0 && fi.Mode().Perm()&0o022 == 0 {
			if err := checkOutDir("/", me+1); err != nil {
				t.Fatalf("root's own closed directory: %v", err)
			}
		}
	}
	open := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	os.Chmod(open, 0o777)
	if me != 0 {
		if err := checkOutDir(open, me); err != nil {
			t.Fatalf("the caller's own directory, however open: %v", err)
		}
	}
	// Someone else's open directory, and any open directory for root itself.
	for _, invoker := range []int{me + 1, 0} {
		if err := checkOutDir(open, invoker); err == nil {
			t.Fatalf("a directory others can write to was accepted for uid %d: %v", invoker, err)
		}
	}
	os.Chmod(open, 0o775) // group-writable is as bad
	if err := checkOutDir(open, me+1); err == nil {
		t.Fatal("a group-writable directory of someone else was accepted")
	}
	// The shared temporary directory, where the planted file would be.
	if fi, err := os.Stat("/tmp"); err == nil && fi.Mode().Perm()&0o002 != 0 {
		if owner, _ := fileOwner(fi); owner != me || me == 0 {
			if err := checkOutDir("/tmp", me); err == nil {
				t.Fatal("/tmp was accepted")
			}
		}
	}
	file := filepath.Join(private, "file")
	os.WriteFile(file, nil, 0o600)
	if checkOutDir(file, me) == nil || checkOutDir(filepath.Join(private, "missing"), me) == nil {
		t.Fatal("a file or a missing path was accepted as a directory")
	}
}

// The updated binary is on disk before it replaces the running one, and
// the directory after (finding #76); the previous binary is kept.
func TestInstallBinaryIsSyncedBeforeTheSwap(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "subspace")
	if err := os.WriteFile(target, []byte("old\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	steps := recordSyncs(t, target)
	prev, err := installBinary(strings.NewReader("new\n"), releaseFile("new\n"), target, true)
	if err != nil {
		t.Fatal(err)
	}
	// The new file is synced while the old binary is still in place; the
	// directory once the new one is.
	want := []string{"file synced with target=old", "dir synced with target=new"}
	if !slices.Equal(*steps, want) {
		t.Fatalf("steps %q, want %q", *steps, want)
	}
	if b, _ := os.ReadFile(target); string(b) != "new\n" {
		t.Fatalf("target %q", b)
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o755 {
		t.Fatalf("target mode %v", fi.Mode())
	}
	if b, _ := os.ReadFile(prev); prev != target+".prev" || string(b) != "old\n" {
		t.Fatalf("previous binary at %s: %q", prev, b)
	}
	// A failed sync leaves the old binary where it was.
	syncFile = func(*os.File) error { return os.ErrInvalid }
	if _, err := installBinary(strings.NewReader("broken\n"), releaseFile("broken\n"), target, true); err == nil {
		t.Fatal("a failed sync was not reported")
	}
	if b, _ := os.ReadFile(target); string(b) != "new\n" {
		t.Fatalf("target after a failed install: %q", b)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Fatalf("leftovers after a failed install: %v", entries)
	}
}

// releaseFile is the manifest entry of a binary with these contents.
func releaseFile(b string) release.File {
	h := sha256.Sum256([]byte(b))
	return release.File{OS: "linux", Arch: "arm64", Name: "subspace", SHA256: hex.EncodeToString(h[:]), Size: int64(len(b))}
}

// What gets installed is the file the manifest lists, going by the bytes
// that were copied and not by an earlier look at the staged file: anything
// else leaves the binary that is there.
func TestInstallBinaryChecksWhatItCopies(t *testing.T) {
	const listed = "the release\n"
	for name, staged := range map[string]string{
		"other bytes":     "the Release\n",
		"a byte more":     listed + "x",
		"a byte less":     listed[:len(listed)-1],
		"nothing at all":  "",
		"the listed file": listed,
	} {
		dir := t.TempDir()
		target := filepath.Join(dir, "subspace")
		if err := os.WriteFile(target, []byte("running\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		want := "running\n"
		if staged == listed {
			want = listed
		}
		_, err := installBinary(strings.NewReader(staged), releaseFile(listed), target, true)
		if (err == nil) != (staged == listed) {
			t.Errorf("%s: %v", name, err)
		}
		if b, _ := os.ReadFile(target); string(b) != want {
			t.Errorf("%s: the target holds %q, want %q", name, b, want)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 2 { // the target and .prev
			t.Errorf("%s: left over: %v", name, entries)
		}
	}
}

// An update that was cut short once the new binary was in place, and is run
// again, keeps the one that worked. Installing the version that already runs
// again (--force) keeps that version, as does whatever else finds nothing
// better beside the target.
func TestInstallBinaryAgain(t *testing.T) {
	for _, c := range []struct {
		name, target, prev string // what is there before ("": nothing)
		upgrade            bool
		want               string // .prev afterwards
	}{
		{"an upgrade", "old\n", "older\n", true, "old\n"},
		{"the same upgrade again", "new\n", "old\n", true, "old\n"},
		{"again, with nothing kept", "new\n", "", true, "new\n"},
		{"again, with the new one kept", "new\n", "new\n", true, "new\n"},
		{"the version that runs, again", "new\n", "old\n", false, "new\n"},
	} {
		target := filepath.Join(t.TempDir(), "subspace")
		for path, b := range map[string]string{target: c.target, target + ".prev": c.prev} {
			if b == "" {
				continue
			}
			if err := os.WriteFile(path, []byte(b), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		prev, err := installBinary(strings.NewReader("new\n"), releaseFile("new\n"), target, c.upgrade)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if b, _ := os.ReadFile(target); string(b) != "new\n" {
			t.Errorf("%s: the target holds %q", c.name, b)
		}
		if b, _ := os.ReadFile(prev); string(b) != c.want {
			t.Errorf("%s: %s holds %q, want %q", c.name, filepath.Base(prev), b, c.want)
		}
	}
}

// The launchd service's log: the daemon is told the file launchd writes
// its stderr to, so it can keep it private and rotate it.
func TestPlistNamesTheLog(t *testing.T) {
	if !strings.Contains(plistText, "<string>daemon</string><string>-log</string><string>/var/log/subspace.log</string></array>") ||
		!strings.Contains(plistText, "<key>StandardErrorPath</key><string>/var/log/subspace.log</string>") {
		t.Fatalf("plist:\n%s", plistText)
	}
}
