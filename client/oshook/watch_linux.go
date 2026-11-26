// SPDX-License-Identifier: BSD-2-Clause

package oshook

import (
	"errors"
	"os"
	"syscall"
)

// What inotify reports about a directory's entries: created, removed,
// renamed in or out, written, closed after writing, attributes changed.
const dirEvents = syscall.IN_CREATE | syscall.IN_DELETE | syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO |
	syscall.IN_MODIFY | syscall.IN_CLOSE_WRITE | syscall.IN_ATTRIB

// osEvents reports changes in the directories around paths with inotify: a
// value on the returned channel per batch of events, until done is closed.
// A directory's watch covers the files in it, written in place or
// replaced. The channel is closed when the inotify descriptor ends.
func osEvents(paths []string, done <-chan struct{}) (<-chan struct{}, error) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	// Watching a directory again is no error (the same watch comes back),
	// so this also serves after a link was pointed somewhere else.
	watch := func() int {
		n := 0
		for _, d := range watchDirs(paths) {
			if _, err := syscall.InotifyAddWatch(fd, d, dirEvents); err == nil {
				n++
			}
		}
		return n
	}
	if watch() == 0 {
		syscall.Close(fd)
		return nil, errors.New("no directory to watch")
	}
	// As a file the descriptor waits in the runtime's poller, and closing
	// it ends the read.
	f := os.NewFile(uintptr(fd), "inotify")
	out := make(chan struct{}, 1)
	go func() {
		<-done
		f.Close()
	}()
	go func() {
		defer close(out)
		buf := make([]byte, 4096)
		for {
			if _, err := f.Read(buf); err != nil {
				return
			}
			watch()
			select {
			case out <- struct{}{}:
			default:
			}
		}
	}()
	return out, nil
}
