// SPDX-License-Identifier: BSD-2-Clause

package oshook

import "syscall"

// What kqueue reports about a file or directory: written (for a directory:
// an entry created, removed or renamed), deleted, renamed, attributes
// changed, grown.
const vnodeEvents = syscall.NOTE_WRITE | syscall.NOTE_DELETE | syscall.NOTE_RENAME | syscall.NOTE_ATTRIB | syscall.NOTE_EXTEND

// osEvents reports changes to paths and to the directories around them
// with kqueue: a value on the returned channel per batch of events, until
// done is closed. The directories say when a file is replaced (configd
// writes preferences.plist under another name and renames it); the files
// themselves, when one is written in place. The channel is closed when
// the kqueue ends.
func osEvents(paths []string, done <-chan struct{}) (<-chan struct{}, error) {
	// A pipe ends the wait: a byte written to it makes its read end
	// readable. Neither it nor the kqueue may reach a child process (the
	// daemon starts sshd and the OS's tools), so they are made under the
	// fork lock, which keeps a fork from falling between a descriptor's
	// creation and its close-on-exec flag.
	var stop [2]int
	syscall.ForkLock.RLock()
	kq, err := syscall.Kqueue()
	if err == nil {
		syscall.CloseOnExec(kq)
		if err = syscall.Pipe(stop[:]); err == nil {
			syscall.CloseOnExec(stop[0])
			syscall.CloseOnExec(stop[1])
		} else {
			syscall.Close(kq)
		}
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, err
	}
	var dirs []int
	closeAll := func() {
		for _, fd := range dirs {
			syscall.Close(fd)
		}
		syscall.Close(stop[0])
		syscall.Close(kq)
	}
	add := func(fd int, filter int, fflags uint32) error {
		var ev syscall.Kevent_t
		syscall.SetKevent(&ev, fd, filter, syscall.EV_ADD|syscall.EV_CLEAR)
		ev.Fflags = fflags
		_, err := syscall.Kevent(kq, []syscall.Kevent_t{ev}, nil, nil)
		return err
	}
	open := func(path string) (int, error) {
		fd, err := syscall.Open(path, syscall.O_EVTONLY|syscall.O_CLOEXEC, 0)
		if err != nil {
			return -1, err
		}
		if err := add(fd, syscall.EVFILT_VNODE, vnodeEvents); err != nil {
			syscall.Close(fd)
			return -1, err
		}
		return fd, nil
	}
	if err := add(stop[0], syscall.EVFILT_READ, 0); err != nil {
		syscall.Close(stop[1])
		closeAll()
		return nil, err
	}
	for _, d := range watchDirs(paths) {
		fd, err := open(d)
		if err != nil {
			syscall.Close(stop[1])
			closeAll()
			return nil, err
		}
		dirs = append(dirs, fd)
	}
	out := make(chan struct{}, 1)
	go func() {
		<-done
		syscall.Write(stop[1], []byte{0})
		syscall.Close(stop[1])
	}()
	go func() {
		defer close(out)
		defer closeAll()
		var files []int
		defer func() {
			for _, fd := range files {
				syscall.Close(fd)
			}
		}()
		events := make([]syscall.Kevent_t, 8)
		for {
			// The files as they are now: one that was replaced is another
			// file. (Closing a descriptor ends its events.) A change between
			// an event and this is seen by whoever compares signatures after
			// the event; one after this is a new event.
			for _, fd := range files {
				syscall.Close(fd)
			}
			files = files[:0]
			for _, p := range paths {
				if fd, err := open(p); err == nil {
					files = append(files, fd)
				}
			}
			n, err := syscall.Kevent(kq, nil, events, nil)
			if err == syscall.EINTR {
				continue
			}
			if err != nil {
				return
			}
			for _, ev := range events[:n] {
				if ev.Filter == syscall.EVFILT_READ && int(ev.Ident) == stop[0] {
					return
				}
			}
			select {
			case out <- struct{}{}:
			default:
			}
		}
	}()
	return out, nil
}
