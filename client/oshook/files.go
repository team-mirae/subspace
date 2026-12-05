// SPDX-License-Identifier: BSD-2-Clause

package oshook

import (
	"errors"
	"fmt"
	"io"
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

// maxLinkHops bounds the links resolveTarget follows.
const maxLinkHops = 8

// resolveTarget returns the regular file that path stands for: path
// itself, or the file its symbolic link leads to (resolv.conf pointing at
// systemd-resolved's or NetworkManager's file under /run). The caller
// resolves once and then reads and writes that one name, never path again:
// the directory a link leads into can belong to a service account
// (systemd-resolve owns /run/systemd/resolve), and a name resolved a
// second time could by then lead somewhere else.
//
// path's own link is followed. A further link is followed only where it
// sits in a directory that only root may change: a link in a service
// account's directory could otherwise send root's write to any file.
func resolveTarget(path string) (string, error) {
	cur := path
	for hops := 0; ; hops++ {
		li, err := os.Lstat(cur)
		if err != nil {
			return "", err
		}
		if li.Mode()&os.ModeSymlink == 0 {
			if !li.Mode().IsRegular() {
				return "", fmt.Errorf("%s is not a regular file", cur)
			}
			return cur, nil
		}
		if hops >= maxLinkHops {
			return "", fmt.Errorf("%s: too many links", path)
		}
		dir := filepath.Dir(cur)
		if hops > 0 && !rootOnlyDir(dir) {
			return "", fmt.Errorf("%s leads through the link %s, in a directory that others than root may change; not followed", path, cur)
		}
		l, err := os.Readlink(cur)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(l) {
			if d, err := filepath.EvalSymlinks(dir); err == nil {
				dir = d
			}
			l = filepath.Join(dir, l)
		}
		cur = l
	}
}

// maxManagedFile bounds what readNoFollow reads.
const maxManagedFile = 1 << 20

// readNoFollow reads the regular file at path, which must not be a link
// (any more): a name resolveTarget returned is read through this.
func readNoFollow(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxManagedFile+1))
	if err == nil && len(b) > maxManagedFile {
		err = fmt.Errorf("%s is too large", path)
	}
	return b, err
}

// readResolved resolves path once (resolveTarget) and reads that file.
func readResolved(path string) (target string, content []byte, err error) {
	if target, err = resolveTarget(path); err != nil {
		return "", nil, err
	}
	content, err = readNoFollow(target)
	return target, content, err
}

// replaceFile gives the file at path new contents, resolving path once
// (resolveTarget) and then replacing that file (replaceResolved).
func replaceFile(path string, content []byte, mode os.FileMode) error {
	target, err := resolveTarget(path)
	if err != nil {
		return err
	}
	return replaceResolved(target, content, mode)
}

// replaceResolved gives the regular file at target, a name resolveTarget
// returned, new contents: atomically where that is possible
// (writeFileAtomic: a rename replaces whatever is at the name and follows
// nothing), else in place. A file that can't be replaced is written in
// place: /etc is read-only in the service's sandbox with only resolv.conf
// itself writable, and a bind-mounted file (containers) can't be renamed
// over. That write opens the file itself and nothing else (O_NOFOLLOW),
// starts with the first byte and cuts the old tail last, so a crash in the
// middle leaves a file that still begins with the new contents' first line.
func replaceResolved(target string, content []byte, mode os.FileMode) error {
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
