// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"io"
	"os"
	"os/user"
	"runtime"
	"strconv"
	"sync"
)

// The daemon's log file, where the daemon's stderr is a file: under
// launchd, whose StandardErrorPath creates it readable by everyone and
// never rotates it. The log names peers, owners, endpoints and what the
// coordinator said, for as far back as the node has run (finding #126).
// Under systemd the journal has both properties already, and nothing here
// applies.

// logMode: root writes; the CLI's group, who may ask the daemon for the
// same facts over its socket, reads; nobody else.
const logMode = 0o640

// logMax is the size at which the log is rotated; one earlier file
// (<path>.1) is kept, so at most twice this is on disk.
const logMax = 16 << 20

// redirectStderr makes descriptor 2 refer to f, so that what the Go
// runtime writes on its own (a panic, a fatal error) lands in the same
// file as the log. Tests replace it.
var redirectStderr = dupOnStderr

// logFile writes the daemon's log to a file it owns the handling of.
type logFile struct {
	path string
	max  int64

	mu   sync.Mutex
	out  *os.File
	size int64
}

// openLog opens (or creates) the log file at path and returns the writer
// for the daemon's log. The file gets logMode and the CLI's group, even
// if it was there before with more open permissions.
func openLog(path string, max int64) (*logFile, error) {
	l := &logFile{path: path, max: max}
	if err := l.open(); err != nil {
		return nil, err
	}
	return l, nil
}

// open opens the file at l.path for appending and makes it the output.
func (l *logFile) open() error {
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|noFollow, logMode)
	if err != nil {
		return err
	}
	restrictLog(f)
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if err := redirectStderr(f); err != nil {
		f.Close()
		return err
	}
	if l.out != nil {
		l.out.Close()
	}
	l.out, l.size = f, fi.Size()
	return nil
}

func (l *logFile) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.size > 0 && l.size+int64(len(p)) > l.max {
		// The file so far becomes <path>.1 (replacing the one before it),
		// and a new one takes its place. If that fails the old file simply
		// goes on growing: better than losing the log.
		if os.Rename(l.path, l.path+".1") == nil {
			if err := l.open(); err != nil {
				os.Rename(l.path+".1", l.path)
			}
		}
	}
	n, err := l.out.Write(p)
	l.size += int64(n)
	return n, err
}

// restrictLog takes a log file out of the reach of everyone but root and
// the CLI's group. Best effort: a failure leaves the file as it was.
func restrictLog(f *os.File) {
	f.Chmod(logMode)
	if os.Geteuid() != 0 {
		return
	}
	group := "subspace"
	if runtime.GOOS == "darwin" {
		group = "admin"
	}
	if g, err := user.LookupGroup(group); err == nil {
		if gid, err := strconv.Atoi(g.Gid); err == nil {
			f.Chown(0, gid)
		}
	}
}

// daemonLog returns where the daemon's log goes: the file at path if one
// is given (the macOS service), else stderr. A stderr that is itself a
// file (a service installed before -log existed, a redirection by hand)
// is at least taken out of everyone's reach.
func daemonLog(path string) (io.Writer, error) {
	if path != "" {
		l, err := openLog(path, logMax)
		if err != nil {
			return nil, err
		}
		return l, nil
	}
	if fi, err := os.Stderr.Stat(); err == nil && fi.Mode().IsRegular() {
		restrictLog(os.Stderr)
	}
	return os.Stderr, nil
}
