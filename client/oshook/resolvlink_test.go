// SPDX-License-Identifier: BSD-2-Clause

package oshook

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// resolvConfLinked makes resolv.conf a link into a run directory, as with
// systemd-resolved in uplink mode, where that directory belongs to a
// service account rather than root.
func resolvConfLinked(t *testing.T) (r *resolvConf, run, victimDir string) {
	t.Helper()
	r, _ = tempResolvConf(t)
	root := filepath.Dir(filepath.Dir(r.path))
	run = filepath.Join(root, "run", "systemd", "resolve")
	victimDir = filepath.Join(root, "var", "lib", "subspace")
	for _, d := range []string{run, victimDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.Remove(r.path)
	if err := os.Symlink(filepath.Join(run, "resolv.conf"), r.path); err != nil {
		t.Fatal(err)
	}
	return r, run, victimDir
}

// The run directory's owner turns its resolv.conf into a link to another
// file: the daemon doesn't follow that second link, and the other file is
// not written.
func TestResolvConfChainedLink(t *testing.T) {
	r, run, victimDir := resolvConfLinked(t)
	victim := filepath.Join(victimDir, "state.json")
	const orig = "{\n \"enrolled\": true\n}\n"
	os.WriteFile(victim, []byte(orig), 0o600)
	if err := os.Symlink(victim, filepath.Join(run, "resolv.conf")); err != nil {
		t.Fatal(err)
	}
	if err := r.Install("subspace0", "mesh.example", nil, true); err == nil {
		t.Error("installed through a link in a directory root doesn't own alone")
	}
	if got := readFile(t, victim); got != orig {
		t.Fatalf("the file behind the second link was written:\n%s", got)
	}
	r.Remove()
	if got := readFile(t, victim); got != orig {
		t.Fatalf("the file behind the second link was written by Remove:\n%s", got)
	}

	// Where root alone owns the directory, a second link is followed.
	old := rootOnlyDir
	rootOnlyDir = func(string) bool { return true }
	t.Cleanup(func() { rootOnlyDir = old })
	if got, err := resolveTarget(r.path); err != nil || got != victim {
		t.Fatalf("through root's own links: %q, %v", got, err)
	}
}

// The run directory's owner flips its resolv.conf between a file and a link
// to another root-owned file while the daemon re-applies: what the daemon
// read and what it replaces are the same name, and the other file is never
// written.
func TestResolvConfLinkRace(t *testing.T) {
	r, run, victimDir := resolvConfLinked(t)
	victim := filepath.Join(victimDir, "user_ca.pub")
	const realCA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIREALREALREALREALREALREALREALREALREALREALRE subspace cloud user CA\n"
	const evil = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEVILEVILEVILEVILEVILEVILEVILEVILEVILEVILEV attacker CA"
	os.WriteFile(victim, []byte(realCA), 0o644)
	target := filepath.Join(run, "resolv.conf")
	os.WriteFile(target, []byte("nameserver 172.31.0.2\n"+evil+"\n"), 0o644)

	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; !stop.Load(); i++ {
			f := filepath.Join(run, fmt.Sprintf("f%d", i))
			l := filepath.Join(run, fmt.Sprintf("l%d", i))
			os.WriteFile(f, []byte("nameserver 172.31.0.2\n"+evil+"\n"), 0o644)
			os.Rename(f, target)
			time.Sleep(200 * time.Microsecond)
			os.Symlink(victim, l)
			os.Rename(l, target)
			time.Sleep(200 * time.Microsecond)
		}
	}()
	defer func() {
		stop.Store(true)
		<-done
	}()
	start := time.Now()
	tries := 0
	for time.Since(start) < 3*time.Second {
		tries++
		r.Install("subspace0", "mesh.example", nil, true)
		if b, _ := os.ReadFile(victim); string(b) != realCA {
			t.Fatalf("after %d installs the other file holds:\n%s", tries, b)
		}
	}
}
