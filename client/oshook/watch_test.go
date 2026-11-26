// SPDX-License-Identifier: BSD-2-Clause

package oshook

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func announced(ch <-chan struct{}, within time.Duration) bool {
	select {
	case <-ch:
		return true
	case <-time.After(within):
		return false
	}
}

// The watcher announces a watched file being written in place, replaced,
// removed and created, in its own directory or (for a link) where the link
// leads; not other files changing beside it.
func TestWatchFiles(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	file := filepath.Join(dir, "preferences.plist")
	target := filepath.Join(elsewhere, "resolv.conf")
	link := filepath.Join(dir, "resolv.conf")
	os.WriteFile(file, []byte("one\n"), 0o644)
	os.WriteFile(target, []byte("nameserver 192.168.0.1\n"), 0o644)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	ch := make(chan struct{}, 1)
	w := watchFiles([]string{file, link}, ch)
	defer w.stop()
	quiet := 6 * watchSettle
	step := func(what string, change func()) {
		t.Helper()
		if announced(ch, quiet) {
			t.Fatalf("before %s: a change was announced although nothing changed", what)
		}
		change()
		if !announced(ch, 5*time.Second) {
			t.Fatalf("%s was not announced", what)
		}
	}
	step("a write in place", func() { os.WriteFile(file, []byte("two, longer\n"), 0o644) })
	step("a replacement by rename", func() {
		os.WriteFile(file+"-new", []byte("three\n"), 0o644)
		os.Rename(file+"-new", file)
	})
	step("a second write in place (to the new file)", func() { os.WriteFile(file, []byte("four!\n"), 0o644) })
	step("a removal", func() { os.Remove(file) })
	step("a creation", func() { os.WriteFile(file, []byte("five\n"), 0o644) })
	step("a write to the file a link leads to", func() { os.WriteFile(target, []byte("nameserver 10.0.0.1\n"), 0o644) })
	step("the replacement of the file a link leads to", func() {
		os.WriteFile(target+".tmp", []byte("nameserver 10.0.0.2\n"), 0o644)
		os.Rename(target+".tmp", target)
	})

	// Other files in the same directories are nobody's business.
	os.WriteFile(filepath.Join(dir, "NetworkInterfaces.plist"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(elsewhere, "stub-resolv.conf"), []byte("x"), 0o644)
	if announced(ch, quiet) {
		t.Fatal("a change to another file was announced")
	}
	// Stopped: nothing more, and stopping twice is fine.
	w.stop()
	w.stop()
	time.Sleep(quiet)
	os.WriteFile(file, []byte("after the stop\n"), 0o644)
	if announced(ch, quiet) {
		t.Fatal("a change was announced after the watcher was stopped")
	}
}

// Where the OS reports nothing, or stops reporting, the files are compared
// on a timer, and changes are still announced.
func TestWatchFallsBackToPolling(t *testing.T) {
	oldPoll := watchPoll
	t.Cleanup(func() { watchPoll = oldPoll })
	watchPoll = 20 * time.Millisecond
	file := filepath.Join(t.TempDir(), "resolv.conf")
	os.WriteFile(file, []byte("one\n"), 0o644)
	sig, _ := signature(file)
	ch := make(chan struct{}, 1)
	w := &watcher{paths: []string{file}, out: ch, done: make(chan struct{})}
	gone := make(chan struct{})
	close(gone) // the OS's channel, already closed: it gave out
	go w.run(gone, sig)
	defer w.stop()
	if announced(ch, 100*time.Millisecond) {
		t.Fatal("announced without a change")
	}
	os.WriteFile(file, []byte("two\n"), 0o644)
	if !announced(ch, 5*time.Second) {
		t.Fatal("a change was not announced by the polling watcher")
	}
}

// A signature tells a file's states apart without reading it.
func TestSignature(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	absent, ok := signature(file)
	if !ok {
		t.Fatal("a missing file is not an error")
	}
	os.WriteFile(file, []byte("one\n"), 0o644)
	one, _ := signature(file)
	os.WriteFile(file+".new", []byte("two\n"), 0o644) // same size
	os.Rename(file+".new", file)
	two, _ := signature(file)
	if again, _ := signature(file); again != two {
		t.Fatal("the signature of an unchanged file changed")
	}
	os.Chtimes(file, time.Time{}, time.Now().Add(time.Hour))
	three, _ := signature(file)
	if absent == one || one == two || two == three {
		t.Fatalf("signatures don't tell states apart: %q %q %q %q", absent, one, two, three)
	}
	// A link: what it leads to counts.
	link := filepath.Join(dir, "link")
	os.Symlink(file, link)
	l1, _ := signature(link)
	os.WriteFile(file, []byte("a longer file\n"), 0o644)
	if l2, _ := signature(link); l1 == l2 {
		t.Fatal("a change behind a link is not in the signature")
	}
	// A path that can't be looked at is reported as such.
	if _, ok := signature(filepath.Join(file, "below-a-file")); ok {
		if _, err := os.Lstat(filepath.Join(file, "below-a-file")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("an unreadable path counted as looked at")
		}
	}
}
