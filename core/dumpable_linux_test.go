// SPDX-License-Identifier: BSD-2-Clause

package core

import (
	"syscall"
	"testing"
)

func TestUndumpable(t *testing.T) {
	if err := Undumpable(); err != nil {
		t.Fatal(err)
	}
	r, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_GET_DUMPABLE, 0, 0)
	if e != 0 {
		t.Fatal(e)
	}
	if r != 0 {
		t.Fatalf("PR_GET_DUMPABLE = %d after Undumpable, want 0", r)
	}
}
