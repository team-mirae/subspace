// SPDX-License-Identifier: BSD-2-Clause

package sshd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// systemMarker opens every drop-in setup-host writes; a file without it at
// SystemDropIn is someone else's and is left alone.
const systemMarker = "# Managed by subspace (subspace ssh setup-host)"

// SystemCAFile is where setup-host puts the tranche's user CA for the
// system sshd (TrustedUserCAKeys).
const SystemCAFile = "/etc/ssh/subspace_user_ca.pub"

// SystemDropInContent is the drop-in setup-host writes, and the daemon
// rewrites when the node's name or tranche changes (SystemSync): the
// host certificate, the user CA file, certificate logins bound to fqdn,
// and, if listen is set, sshd listening there only (--mesh-only).
func SystemDropInContent(certFile, caFile, fqdn, listen string) string {
	conf := systemMarker + "\n" + strings.Join(SystemDirectives(certFile, caFile, fqdn), "\n") + "\n"
	if listen != "" {
		conf += "ListenAddress " + listen + "\n"
	}
	return conf
}

// systemSetup is what a setup-host drop-in says.
type systemSetup struct {
	certFile, caFile, fqdn, listen string
}

// parseSystemDropIn reads a drop-in setup-host wrote. ok is false for a
// file without the marker, without target-bound principals (one from
// before v0.3.0, reported as legacy instead), or with anything else in
// it: such a file is not rewritten.
func parseSystemDropIn(b []byte) (s systemSetup, ok bool) {
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) == 0 || lines[0] != systemMarker {
		return s, false
	}
	for _, l := range lines[1:] {
		k, v, _ := strings.Cut(l, " ")
		switch k {
		case "HostCertificate":
			s.certFile = v
		case "TrustedUserCAKeys":
			s.caFile = v
		case "AuthorizedPrincipalsCommand":
			_, arg, _ := strings.Cut(v, " ")
			fqdn, found := strings.CutPrefix(arg, sshcertLoginPrefix)
			if !found || !validFQDN(fqdn) {
				return s, false
			}
			s.fqdn = fqdn
		case "ListenAddress":
			s.listen = v
		case "AuthorizedPrincipalsFile", "AuthorizedPrincipalsCommandUser":
		default:
			return s, false
		}
	}
	for _, p := range []string{s.certFile, s.caFile} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, " \t") {
			return s, false
		}
	}
	return s, s.fqdn != ""
}

// sshcertLoginPrefix is what the principals command prints before the
// FQDN: "%u@" (sshcert.TargetPrincipal with the login placeholder).
const sshcertLoginPrefix = "%u@"

// SystemResult says what SystemSync.Sync did.
type SystemResult int

const (
	SystemNone      SystemResult = iota // no setup-host drop-in (or not one to manage)
	SystemCurrent                       // already bound to the node's name
	SystemRefreshed                     // rewritten for the node's new name and CA
	SystemDisabled                      // it trusts no user CA until a refresh works
)

// SystemSync keeps the system sshd that `subspace ssh setup-host`
// configured bound to the node as it is now. setup-host writes the FQDN
// (into the principals command) and the tranche's user CA once; after a
// rename or a move to another tranche that sshd would go on accepting
// certificates for the old name from the old tranche's CA, which another
// node can now hold. The managed sshd follows such changes on its own.
type SystemSync struct {
	DropIn   string       // SystemDropIn
	HostCert HostCertFunc // the coordinator's host certificate call
	// Owner is the uid every file and directory written must belong to
	// (root: 0); tests set their own.
	Owner int
	// Check validates the configuration (nil: sshd -t); Reload makes the
	// running sshd read it (nil: systemctl reload sshd, else ssh).
	Check  func() error
	Reload func()
}

// Sync compares the drop-in with fqdn, the node's name in its current
// map, and if they differ (or a previous Sync left it disabled) fetches a
// new host certificate and user CA and rewrites the drop-in for fqdn. addr
// replaces the ListenAddress of a --mesh-only setup. If that can't be done,
// the system sshd is left trusting no user CA (SystemDisabled) and the
// error says why: no certificate is accepted there until a Sync works or
// setup-host is run again.
func (s *SystemSync) Sync(ctx context.Context, fqdn string, addr netip.Addr) (SystemResult, error) {
	if !systemSupported {
		return SystemNone, nil
	}
	dir := filepath.Dir(s.DropIn)
	b, err := s.readOwned(s.DropIn)
	if errors.Is(err, fs.ErrNotExist) {
		return SystemNone, nil
	}
	if err != nil {
		return SystemNone, fmt.Errorf("system sshd drop-in: %w", err)
	}
	cur, ok := parseSystemDropIn(b)
	if !ok {
		return SystemNone, nil
	}
	ca, caErr := s.readOwned(cur.caFile)
	if cur.fqdn == fqdn && caErr == nil && strings.TrimSpace(string(ca)) != "" {
		return SystemCurrent, nil
	}
	if !validFQDN(fqdn) {
		return SystemNone, fmt.Errorf("bad host name %q in the network map", fqdn)
	}
	for _, d := range []string{dir, filepath.Dir(cur.caFile), filepath.Dir(cur.certFile)} {
		if err := s.ownedDir(d); err != nil {
			return SystemNone, err
		}
	}
	listen := cur.listen
	if listen != "" && addr.IsValid() {
		listen = addr.String()
	}
	// Whatever happens next, the old binding goes: first the CA, so a
	// failure below leaves sshd trusting none.
	disable := func(why error) (SystemResult, error) {
		if err := s.replace(cur.caFile, nil, 0o644); err != nil {
			return SystemDisabled, fmt.Errorf("%v; and the user CA file could not be emptied: %v (remove %s by hand)", why, err, s.DropIn)
		}
		if err := s.replace(s.DropIn, []byte(SystemDropInContent(cur.certFile, cur.caFile, fqdn, listen)), 0o644); err == nil && s.check() != nil {
			s.replace(s.DropIn, b, 0o644)
		}
		s.reload()
		return SystemDisabled, why
	}
	pub, err := s.readOwned(strings.TrimSuffix(cur.certFile, "-cert.pub") + ".pub")
	if err != nil || !strings.HasSuffix(cur.certFile, "-cert.pub") {
		return disable(fmt.Errorf("host key for %s: %v", cur.certFile, err))
	}
	r, err := s.HostCert(ctx, strings.TrimSpace(string(pub)))
	switch {
	case err != nil:
		return disable(fmt.Errorf("host certificate: %w", err))
	case r.FQDN != fqdn:
		return disable(fmt.Errorf("the coordinator named this host %q, the map %q", r.FQDN, fqdn))
	case strings.ContainsAny(r.Certificate+r.UserCA, "\n\r") || strings.TrimSpace(r.UserCA) == "":
		return disable(errors.New("malformed host certificate answer"))
	}
	if err := s.replace(cur.caFile, nil, 0o644); err != nil {
		return disable(err)
	}
	conf := []byte(SystemDropInContent(cur.certFile, cur.caFile, fqdn, listen))
	if err := s.replace(cur.certFile, []byte(r.Certificate+"\n"), 0o644); err != nil {
		return disable(err)
	}
	if err := s.replace(s.DropIn, conf, 0o644); err != nil {
		return disable(err)
	}
	if err := s.check(); err != nil {
		return disable(fmt.Errorf("sshd -t rejected the new configuration: %v", err))
	}
	// sshd reads the CA file at each login and the principals command at
	// a reload: the new CA only once the new name is loaded.
	s.reload()
	if err := s.replace(cur.caFile, []byte(r.UserCA+"\n"), 0o644); err != nil {
		return disable(err)
	}
	return SystemRefreshed, nil
}

func (s *SystemSync) check() error {
	if s.Check != nil {
		return s.Check()
	}
	bin, err := Find()
	if err != nil {
		return err
	}
	if out, err := exec.Command(bin, "-t").CombinedOutput(); err != nil {
		return fmt.Errorf("%s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *SystemSync) reload() {
	if s.Reload != nil {
		s.Reload()
		return
	}
	for _, unit := range []string{"sshd", "ssh"} {
		for _, sc := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
			if exec.Command(sc, "reload", unit).Run() == nil {
				return
			}
		}
	}
}

// ownedDir reports why dir is not a directory only s.Owner may change.
func (s *SystemSync) ownedDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fileOwner(fi) != s.Owner || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is not a directory that only uid %d may change; not writing there", dir, s.Owner)
	}
	return nil
}

// readOwned reads a regular file that is not a link, belongs to s.Owner
// and that no one else may write.
func (s *SystemSync) readOwned(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fileOwner(fi) != s.Owner || fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s is not a regular file only uid %d may write", path, s.Owner)
	}
	return io.ReadAll(io.LimitReader(f, 1<<16))
}

// replace gives path new contents by way of a temporary file in its
// directory (which ownedDir checked) renamed over it: nothing is written
// through a link at path, and sshd reads the old file or the new.
func (s *SystemSync) replace(path string, content []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".subspace-*")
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
	}
	return err
}
