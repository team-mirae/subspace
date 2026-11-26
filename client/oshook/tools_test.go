// SPDX-License-Identifier: BSD-2-Clause

package oshook

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// recordCommands replaces the command runner: nothing is run, every
// command line is recorded, and reply (if not nil) gives the output.
func recordCommands(t *testing.T, reply func(stdin, name string, args []string) ([]byte, error)) *[]string {
	t.Helper()
	var ran []string
	old := command
	t.Cleanup(func() { command = old })
	command = func(stdin, name string, args ...string) ([]byte, error) {
		ran = append(ran, strings.TrimSpace(name+" "+strings.Join(args, " ")))
		if reply == nil {
			return nil, nil
		}
		return reply(stdin, name, args)
	}
	return &ran
}

// Tools are run by their path in a system directory, never looked up in
// PATH: under sudo that can be the calling user's (finding #126).
func TestSystemTool(t *testing.T) {
	sbin, bin, user := t.TempDir(), t.TempDir(), t.TempDir()
	old := systemDirs
	t.Cleanup(func() { systemDirs = old })
	systemDirs = []string{sbin, bin}
	write := func(dir, name string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(bin, "resolvectl", 0o755)
	write(sbin, "both", 0o755)
	write(bin, "both", 0o755)
	write(sbin, "notexec", 0o644)
	write(bin, "notexec", 0o755)
	write(user, "planted", 0o755)
	t.Setenv("PATH", user+string(os.PathListSeparator)+os.Getenv("PATH"))

	for name, want := range map[string]string{
		"resolvectl": filepath.Join(bin, "resolvectl"),
		"both":       filepath.Join(sbin, "both"),    // the first directory wins
		"notexec":    filepath.Join(bin, "notexec"),  // a file that can't be run is not the tool
		"planted":    filepath.Join(sbin, "planted"), // only in PATH: not found, and not run from there
		"missing":    filepath.Join(sbin, "missing"),
	} {
		if got := SystemTool(name); got != want {
			t.Errorf("SystemTool(%q) = %s, want %s", name, got, want)
		}
	}
	if !HasSystemTool("resolvectl") || HasSystemTool("planted") || HasSystemTool("missing") {
		t.Fatal("HasSystemTool disagrees with what is in the system directories")
	}
}

// The mesh root is trusted for TLS and the basic policy only, not for code
// signing or S/MIME (finding #53).
func TestMacTrustIsLimitedToTLS(t *testing.T) {
	args := macTrustArgs("/tmp/root.pem")
	want := []string{"add-trusted-cert", "-d", "-r", "trustRoot", "-p", "ssl", "-p", "basic", "-k", "/Library/Keychains/System.keychain", "/tmp/root.pem"}
	if !slices.Equal(args, want) {
		t.Fatalf("security arguments %q", args)
	}
	if runtime.GOOS != "darwin" {
		return // InstallTrust would work on this system's trust store
	}
	ran := recordCommands(t, nil)
	if err := InstallTrust([]byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n")); err != nil {
		t.Fatal(err)
	}
	if len(*ran) != 1 || !strings.HasPrefix((*ran)[0], "/usr/bin/security add-trusted-cert -d -r trustRoot -p ssl -p basic -k /Library/Keychains/System.keychain ") {
		t.Fatalf("commands %q", *ran)
	}
}
