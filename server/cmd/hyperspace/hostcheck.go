// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/team-mirae/subspace/server/hostenv"
)

// backupUpload is the name of the upload hook the backup unit runs, next
// to .env.
const backupUpload = "backup-upload"

// checkHostFiles refuses a .env, a KEK file or a backup upload hook whose
// owner or mode lets someone other than root or the service user change
// (or, for the KEK, read) it, or that sits in a directory they could
// change. See hostenv.CheckFile and Env.CheckKEKFile.
func checkHostFiles(envPath string) error {
	if err := hostenv.CheckFile(envPath); err != nil {
		return fmt.Errorf("refusing to start: %w", err)
	}
	if err := checkParents(envPath); err != nil {
		return fmt.Errorf("refusing to start: .env: %w", err)
	}
	env, err := hostenv.Load(envPath)
	if err != nil {
		return err
	}
	if err := env.CheckKEKFile(); err != nil {
		return fmt.Errorf("refusing to start: KEK file: %w", err)
	}
	if err := checkParents(env.KEKFile); err != nil {
		return fmt.Errorf("refusing to start: KEK file: %w", err)
	}
	if err := checkUploadHook(filepath.Join(filepath.Dir(envPath), backupUpload)); err != nil {
		return fmt.Errorf("refusing to start: %w", err)
	}
	return nil
}

// checkUploadHook checks the backup unit's upload hook, if there is one:
// a regular file that only root or the service user may change. The
// backup unit runs it with the service user's rights, and every backup
// passes through it.
func checkUploadHook(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return trusted(path, fi)
}

// checkParents checks every directory above path (after resolving links):
// each must belong to root or to the user hyperspace runs as, and be
// writable by nobody else unless it is sticky (as /tmp is). Otherwise
// whoever may write to one could put another file in path's place.
func checkParents(path string) error {
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // nothing there: the file checks say what is missing
		}
		return err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return err
	}
	for {
		fi, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		if err := trusted(dir, fi); err != nil {
			return err
		}
		up := filepath.Dir(dir)
		if up == dir {
			return nil
		}
		dir = up
	}
}

// trusted checks that fi (of path) belongs to root or the current user and
// that nobody else may write to it (a sticky directory excepted).
func trusted(path string, fi fs.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if uid := int(st.Uid); uid != 0 && uid != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d: it must belong to root or to the user hyperspace runs as (uid %d)", path, uid, os.Geteuid())
	}
	if fi.Mode().Perm()&0o022 != 0 && !(fi.IsDir() && fi.Mode()&fs.ModeSticky != 0) {
		return fmt.Errorf("%s has mode %04o: group or others may write to it", path, fi.Mode().Perm())
	}
	return nil
}
