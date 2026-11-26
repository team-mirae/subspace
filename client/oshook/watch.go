// SPDX-License-Identifier: BSD-2-Clause

package oshook

import (
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// watcher tells a hook's owner when a file the hook depends on was
// written, replaced, created or removed, so that nothing has to look every
// few seconds to find out (W1). The OS reports changes in the files'
// directories (kqueue on macOS, inotify on Linux); the files' signatures
// then say whether it was one of them. Where the OS can't be asked, the
// signatures are compared on a timer instead.
type watcher struct {
	paths []string
	out   chan<- struct{}
	done  chan struct{}
	once  sync.Once
}

// How long a burst of events (a temporary file, a rename) is given to
// finish before the files are looked at, and how often they are looked at
// where the OS reports nothing (vars: tests shorten them).
var (
	watchSettle = 50 * time.Millisecond
	watchPoll   = 2 * time.Second
)

// watchFiles starts a watcher for paths. A change is announced with one
// value on out, which is never blocked on: a buffered channel holds the
// news until it is read.
func watchFiles(paths []string, out chan<- struct{}) *watcher {
	w := &watcher{paths: slices.Clone(paths), out: out, done: make(chan struct{})}
	sig, _ := signature(w.paths...)
	events, err := osEvents(w.paths, w.done)
	if err != nil {
		events = pollEvents(w.done)
	}
	go w.run(events, sig)
	return w
}

// stop ends the watcher. It may be called more than once.
func (w *watcher) stop() { w.once.Do(func() { close(w.done) }) }

func (w *watcher) run(events <-chan struct{}, sig string) {
	for {
		select {
		case <-w.done:
			return
		case _, ok := <-events:
			if !ok { // the OS stopped reporting: look on a timer from here on
				events = pollEvents(w.done)
				continue
			}
		}
		select {
		case <-w.done:
			return
		case <-time.After(watchSettle):
		}
		select { // the rest of the burst
		case <-events:
		default:
		}
		if now, _ := signature(w.paths...); now != sig {
			sig = now
			select {
			case w.out <- struct{}{}:
			default:
			}
		}
	}
}

// pollEvents stands in for the OS's reports: a value every watchPoll.
func pollEvents(done <-chan struct{}) <-chan struct{} {
	ch := make(chan struct{}, 1)
	go func() {
		t := time.NewTicker(watchPoll)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				select {
				case ch <- struct{}{}:
				default:
				}
			}
		}
	}()
	return ch
}

// watchDirs lists the directories whose entries decide what paths are:
// each path's own, and for a symbolic link also that of the file it leads
// to (resolv.conf pointing into /run).
func watchDirs(paths []string) []string {
	var dirs []string
	add := func(d string) {
		if !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	for _, p := range paths {
		add(filepath.Dir(p))
		if li, err := os.Lstat(p); err == nil && li.Mode()&os.ModeSymlink != 0 {
			if t, err := filepath.EvalSymlinks(p); err == nil {
				add(filepath.Dir(t))
			}
		}
	}
	return dirs
}
