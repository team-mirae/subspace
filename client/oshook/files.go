// SPDX-License-Identifier: BSD-2-Clause

package oshook

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// signature describes the files at paths well enough to tell, with a stat
// or two each and no read, that one of them was written, replaced, created
// or removed since the last look: size, modification time, mode and file
// id, and for a symbolic link the same of what it points at. ok is false
// if a path couldn't be looked at for another reason than not being there
// (the signature then says nothing).
func signature(paths ...string) (sig string, ok bool) {
	var b strings.Builder
	ok = true
	for _, p := range paths {
		li, err := os.Lstat(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			b.WriteString("absent;")
			continue
		case err != nil:
			ok = false
			b.WriteString("?;")
			continue
		}
		fmt.Fprintf(&b, "%d.%d.%o.%d", li.Size(), li.ModTime().UnixNano(), li.Mode(), fileID(li))
		if li.Mode()&os.ModeSymlink != 0 {
			if fi, err := os.Stat(p); err == nil {
				fmt.Fprintf(&b, ">%d.%d.%d", fi.Size(), fi.ModTime().UnixNano(), fileID(fi))
			} else {
				b.WriteString(">absent")
			}
		}
		b.WriteByte(';')
	}
	return b.String(), ok
}

// writeFileAtomic writes content to path by way of a temporary file in the
// same directory: synced, renamed over path, and the directory synced.
// Readers see the old contents or the new, a crash leaves one of the two,
// and nothing is written through a link someone put at path.
func writeFileAtomic(path string, content []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".subspace-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(content)
	if err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync() // best effort: not every file system syncs directories
		d.Close()
	}
	return nil
}

// replaceFile gives the file at path new contents: atomically where that
// is possible (writeFileAtomic), else in place.
//
// If path is a symbolic link (resolv.conf pointing at systemd-resolved's
// or NetworkManager's file under /run), the file it points at is the one
// replaced, in its own directory; the link is resolved once, here, and
// nothing is opened for writing through it. A file that can't be replaced
// is written in place: /etc is read-only in the service's sandbox with
// only resolv.conf itself writable, and a bind-mounted file (containers)
// can't be renamed over. That write opens the file itself and nothing
// else (O_NOFOLLOW), starts with the first byte and cuts the old tail
// last, so a crash in the middle leaves a file that still begins with the
// new contents' first line.
func replaceFile(path string, content []byte, mode os.FileMode) error {
	target := path
	if li, err := os.Lstat(path); err == nil && li.Mode()&os.ModeSymlink != 0 {
		t, err := filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
		target = t
	}
	aerr := writeFileAtomic(target, content, mode)
	if aerr == nil {
		return nil
	}
	if err := writeInPlace(target, content); err != nil {
		return fmt.Errorf("%w (and it can't be replaced: %v)", err, aerr)
	}
	return nil
}

// writeInPlace overwrites the existing file at path, which must not be a
// symbolic link.
func writeInPlace(path string, content []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|noFollow, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteAt(content, 0)
	if err == nil {
		err = f.Truncate(int64(len(content)))
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
