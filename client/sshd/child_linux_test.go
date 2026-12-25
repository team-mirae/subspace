// SPDX-License-Identifier: BSD-2-Clause

package sshd

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// sshd as the daemon's child ends when the daemon does, also when it is
// killed, and not when only the thread ends that the manager was called on.
func TestChildEndsWithTheDaemon(t *testing.T) {
	if dir := os.Getenv("SUBSPACE_TEST_DAEMON"); dir != "" {
		childTestDaemon(t, dir)
		return
	}
	fakeSSHD(t)
	dir := t.TempDir()
	d := exec.Command(os.Args[0], "-test.run=^TestChildEndsWithTheDaemon$")
	d.Env = append(os.Environ(), "SUBSPACE_TEST_DAEMON="+dir, "SUBSPACE_TEST_SSHD="+binaries[0])
	var out bytes.Buffer
	d.Stdout, d.Stderr = &out, &out
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	pid := 0
	for end := time.Now().Add(20 * time.Second); pid == 0 && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		b, _ := os.ReadFile(filepath.Join(dir, "sshd.pid"))
		pid, _ = strconv.Atoi(string(b))
	}
	d.Process.Kill()
	d.Wait()
	if pid == 0 {
		t.Fatalf("the daemon started no sshd that stayed:\n%s", out.String())
	}
	waitFor(t, "sshd to end with the daemon", func() bool { return !alive(pid) })
}

// childTestDaemon runs sshd from a thread that ends at once, and writes the
// pid of an sshd that is still there a while later.
func childTestDaemon(t *testing.T, dir string) {
	binaries = []string{os.Getenv("SUBSPACE_TEST_SSHD")}
	m := &Manager{Dir: filepath.Join(dir, "sshd"), Log: quietLog(), HostCert: (&coordinator{t: t, fqdn: "n.core.mesh.test"}).hostCert, Enrollment: "e1"}
	// A goroutine that ends without unlocking its thread takes the thread with
	// it, unless that is the process's first one, which is never used again.
	for first := true; first; {
		called := make(chan struct{})
		go func() {
			defer close(called)
			runtime.LockOSThread()
			if first = syscall.Gettid() == os.Getpid(); !first {
				m.Reconcile(context.Background(), Want{On: true, Addr: loopback, Tranche: "core", FQDN: "n.core.mesh.test"})
			}
		}()
		<-called
	}
	time.Sleep(300 * time.Millisecond)
	if in := m.Info(); in.State != "running" || !alive(m.proc.Pid) {
		t.Fatalf("sshd after the thread that asked for it is gone: %+v", in)
	}
	tmp := filepath.Join(dir, "tmp")
	if err := os.WriteFile(tmp, fmt.Append(nil, m.proc.Pid), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "sshd.pid")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Minute) // killed long before
}

// alive reports whether a process runs. (One that has ended and that nobody
// has waited for yet still has its pid.)
func alive(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	_, rest, _ := strings.Cut(string(b), ") ")
	return !strings.HasPrefix(rest, "Z") && !strings.HasPrefix(rest, "X")
}
