// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// storeOwner decides who runs a host command against the store directory
// data when no server is running. Run by root, the command must not work
// as root in a directory the service user owns: that user could swap what
// root then reads, or point what root then creates at a file of its
// choice. drop says to switch to the directory's owner (uid, gid) first.
// A store directory that root owns, or a caller other than root, changes
// nothing.
func storeOwner(euid int, data string) (uid, gid int, drop bool, err error) {
	if euid != 0 {
		return 0, 0, false, nil
	}
	fi, err := os.Lstat(data)
	if err != nil {
		return 0, 0, false, err
	}
	if !fi.IsDir() {
		return 0, 0, false, fmt.Errorf("%s is not a directory", data)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false, errors.New("can't tell who owns " + data)
	}
	if st.Uid == 0 {
		return 0, 0, false, nil
	}
	return int(st.Uid), int(st.Gid), true, nil
}

// dropPrivileges switches the whole process to uid and gid, with no
// supplementary groups, and checks it can't switch back.
func dropPrivileges(uid, gid int) error {
	if err := syscall.Setgroups([]int{}); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("setgid %d: %w", gid, err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid %d: %w", uid, err)
	}
	if os.Geteuid() != uid || os.Getegid() != gid || syscall.Setuid(0) == nil {
		return errors.New("still privileged after switching user")
	}
	return nil
}

// asStoreOwner is what cmdHost does before it opens the store itself:
// when run as root, it continues as the user that owns the store
// directory, or refuses.
func asStoreOwner(data string) error {
	uid, gid, drop, err := storeOwner(os.Geteuid(), data)
	if err != nil {
		return fmt.Errorf("the server is not running, and the store directory can't be checked: %w", err)
	}
	if !drop {
		return nil
	}
	if err := dropPrivileges(uid, gid); err != nil {
		return fmt.Errorf("the server is not running; running as root in %s, which uid %d owns, is refused, and switching to that user failed: %w (run the command as that user)", data, uid, err)
	}
	return nil
}
