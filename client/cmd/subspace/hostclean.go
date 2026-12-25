// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/oshook"
	"github.com/team-mirae/subspace/client/state"
)

// What this node made the host trust lives outside the node's state, which
// logout wipes: the mesh root in the system trust store (trust install) and
// the system sshd's trust in the tranche's user CA (ssh setup-host). Logout
// and uninstall take both away; a record of the installed root, kept beside
// the state, lets them (and trust uninstall) find it once the state no
// longer holds it.

// trustRecord is where trust install keeps the root it installed (a
// variable for tests).
var trustRecord = func() string { return filepath.Join(state.DefaultDir(), "trusted-root.pem") }

// The trust store, as the hooks reach it (variables for tests).
var (
	installTrust = oshook.InstallTrust
	removeTrust  = oshook.RemoveTrust
	trustPresent = oshook.TrustPresent
)

// recordTrust keeps the root just installed, for removing it later.
func recordTrust(certPEM []byte) error {
	return replaceWith(trustRecord(), bytes.NewReader(certPEM), 0o644)
}

// recordedTrust returns the root trust install recorded, and its name.
func recordedTrust() ([]byte, string, bool) {
	b, err := os.ReadFile(trustRecord())
	if err != nil {
		return nil, "", false
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, "", false
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, "", false
	}
	return b, c.Subject.CommonName, true
}

// untrustRoots removes from the system trust store the roots this node
// installed: the recorded one, and current (the daemon's, if known) when
// it is there. It forgets the record once that root is gone, and returns
// the names removed.
func untrustRoots(current []byte, currentName string) ([]string, error) {
	var removed []string
	var errs []error
	rec, recName, haveRec := recordedTrust()
	if haveRec {
		if err := removeTrust(rec, recName); err != nil {
			errs = append(errs, err)
		} else {
			removed = append(removed, recName)
			os.Remove(trustRecord())
		}
	}
	if len(current) > 0 && (!haveRec || !bytes.Equal(bytes.TrimSpace(rec), bytes.TrimSpace(current))) && trustPresent(currentName) {
		if err := removeTrust(current, currentName); err != nil {
			errs = append(errs, err)
		} else if !haveRec || recName != currentName {
			removed = append(removed, currentName)
		}
	}
	return removed, errors.Join(errs...)
}

// hostSetupDropIn is the system sshd drop-in setup-host writes (a variable
// for tests); reloadSSHD reloads the system sshd.
var (
	hostSetupDropIn = sshdDropIn
	reloadSSHD      = func() {
		for _, unit := range []string{"sshd", "ssh"} {
			if exec.Command(oshook.SystemTool("systemctl"), "reload", unit).Run() == nil {
				return
			}
		}
	}
)

// setupHostMarker begins every drop-in setup-host writes, in every version.
const setupHostMarker = "# Managed by subspace"

// removeHostSetup undoes `subspace ssh setup-host`: the drop-in, the user
// CA file and host certificate it names, then reloads sshd. It reports
// what it removed; a drop-in that setup-host didn't write is left alone.
func removeHostSetup() ([]string, error) {
	b, err := os.ReadFile(hostSetupDropIn)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(string(b), setupHostMarker) {
		return nil, nil
	}
	var files []string
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		switch strings.ToLower(k) {
		case "hostcertificate", "trustedusercakeys":
			v = strings.TrimSpace(v)
			if filepath.IsAbs(v) && filepath.Clean(v) == v {
				files = append(files, v)
			}
		}
	}
	if err := os.Remove(hostSetupDropIn); err != nil {
		return nil, err
	}
	removed := []string{hostSetupDropIn}
	for _, f := range files {
		if os.Remove(f) == nil {
			removed = append(removed, f)
		}
	}
	reloadSSHD()
	return removed, nil
}

// cleanHostTrust takes away what this node made the host trust, for logout
// and uninstall: the setup-host sshd configuration and the mesh root.
// rootPEM and rootName are the daemon's root, if it could be asked.
func cleanHostTrust(rootPEM []byte, rootName string) {
	if files, err := removeHostSetup(); err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not remove the system sshd's subspace configuration:", clean(err.Error()))
	} else if len(files) > 0 {
		fmt.Printf("Removed the system sshd's subspace configuration (%s) and reloaded sshd.\n", clean(strings.Join(files, ", ")))
	}
	names, err := untrustRoots(rootPEM, rootName)
	for _, n := range names {
		fmt.Printf("Removed %q from the system trust store.\n", clean(n))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not remove the mesh root from the system trust store:", clean(err.Error()))
	}
}

// daemonRoot asks the daemon for the mesh root (nil if it can't say).
func daemonRoot(socket string) ([]byte, string) {
	r, err := daemon.Call(socket, daemon.Request{Cmd: "root"})
	if err != nil || r.Error != "" {
		return nil, ""
	}
	return r.CertPEM, r.Name
}

// cmdLogout discards the node's identity, then what it made the host trust.
func cmdLogout(args []string) error {
	fs := flag.NewFlagSet("logout", flag.ExitOnError)
	socket := fs.String("socket", daemon.DefaultSocket, "CLI socket")
	fs.Parse(args)
	rootPEM, rootName := daemonRoot(*socket)
	was, _ := call(*socket, daemon.Request{Cmd: "status"})
	st, err := call(*socket, daemon.Request{Cmd: "logout"})
	if err != nil && st.Version == "" {
		return err // refused, or no daemon: nothing has changed
	}
	// (With an error and a status, the daemon has logged out and couldn't
	// save that: what the host trusts goes all the same.)
	printStatus(st)
	if os.Geteuid() == 0 {
		cleanHostTrust(rootPEM, rootName)
	}
	if err == nil {
		fmt.Print(stillListed(was.FQDN))
	}
	return err
}

// stillListed is what a logout can't do for the node that was fqdn: the
// coordinator isn't told, and goes by its own list.
func stillListed(fqdn string) string {
	name, _, ok := strings.Cut(fqdn, ".")
	if !ok {
		return "" // it wasn't enrolled
	}
	return fmt.Sprintf("The coordinator isn't told. Until %s is deleted there (master node delete %s), a copy of this device's old keys, in a backup or a disk image, is still that node.\n", fqdn, name)
}
