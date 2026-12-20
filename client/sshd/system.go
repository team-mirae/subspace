// SPDX-License-Identifier: BSD-2-Clause

package sshd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/sshcert"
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

// CheckHostAnswer reports why a coordinator's answer to a host certificate
// request for hostKey (an authorized_keys line) must not be written into
// /etc/ssh: the certificate is to be one line, a host certificate for that
// key, and the user CA one line, a public key. A second line in the CA file
// would be one more CA the system sshd trusts.
func CheckHostAnswer(hostKey, certificate, userCA string) error {
	if strings.ContainsAny(certificate+userCA, "\n\r") {
		return errors.New("malformed host certificate answer: more than one line")
	}
	c, err := sshcert.Parse([]byte(certificate))
	if err != nil {
		return fmt.Errorf("malformed host certificate answer: %w", err)
	}
	if c.Type != sshcert.HostCert {
		return errors.New("malformed host certificate answer: not a host certificate")
	}
	pub, _, err := sshcert.ParseAuthorizedKey([]byte(hostKey))
	if err != nil {
		return fmt.Errorf("host key: %w", err)
	}
	want, err1 := sshcert.MarshalPublicKey(pub)
	got, err2 := sshcert.MarshalPublicKey(c.Key)
	if err1 != nil || err2 != nil || !bytes.Equal(want, got) {
		return errors.New("the host certificate answer is for another host key")
	}
	if _, _, err := sshcert.ParseAuthorizedKey([]byte(userCA)); err != nil {
		return fmt.Errorf("malformed user CA answer: %w", err)
	}
	return nil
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
	// SystemStillTrusted: the refresh failed, and so did emptying the user
	// CA file: sshd still trusts the CA it was bound with, and accepts
	// certificates for the old name, which another node may hold now. Only
	// an administrator can put that right (round-7 #202).
	SystemStillTrusted
	// SystemCertRenewed: bound to the node's name already, with a host
	// certificate that was due for renewal and now is renewed.
	SystemCertRenewed
)

// SystemSync keeps the system sshd that `subspace ssh setup-host`
// configured bound to the node as it is now. setup-host writes the FQDN
// (into the principals command) and the tranche's user CA once; after a
// rename or a move to another tranche that sshd would go on accepting
// certificates for the old name from the old tranche's CA, which another
// node can now hold. The managed sshd follows such changes on its own.
//
// It also renews the host certificate setup-host installed before it
// expires (Next says when that is due): host certificates last 30 days.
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
	// HasAddr says whether this host has addr on one of its interfaces
	// (nil: it is looked up). A --mesh-only sshd made to listen on an
	// address the host lacks fails to bind at its reload and exits.
	HasAddr func(addr netip.Addr) bool

	mu sync.Mutex
	// renewAt is when the host certificate as last read is due for
	// renewal (zero: unknown, or no setup-host drop-in).
	renewAt time.Time
}

// Next is when Sync next has something to do by the clock: the host
// certificate's renewal (zero: nothing known).
func (s *SystemSync) Next() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.renewAt
}

func (s *SystemSync) setNext(t time.Time) {
	s.mu.Lock()
	s.renewAt = t
	s.mu.Unlock()
}

// hostCertDue is when a host certificate is renewed: renewBefore before it
// ends, or at half its life if that is shorter (a certificate just issued
// is never due at once). ok is false for one that never ends.
func hostCertDue(c *sshcert.Certificate) (time.Time, bool) {
	if c.ValidBefore == sshcert.Forever || c.ValidBefore > 1<<40 || c.ValidAfter > c.ValidBefore {
		return time.Time{}, false
	}
	before := renewBefore
	if span := c.ValidBefore - c.ValidAfter; span < 1<<32 {
		before = min(before, time.Duration(span)*time.Second/2)
	}
	return time.Unix(int64(c.ValidBefore), 0).Add(-before), true
}

// hasAddr reports whether a is an address of this host.
func (s *SystemSync) hasAddr(a netip.Addr) bool {
	if s.HasAddr != nil {
		return s.HasAddr(a)
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, x := range addrs {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr().Unmap() == a.Unmap() {
			return true
		}
	}
	return false
}

// Sync compares the drop-in with fqdn, the node's name in its current
// map, and if they differ (or a previous Sync left it disabled) fetches a
// new host certificate and user CA and rewrites the drop-in for fqdn. addr
// is the mesh address configured on this host's interface (invalid: none
// yet): it replaces the ListenAddress of a --mesh-only setup. If that
// can't be done, the system sshd is left trusting no user CA
// (SystemDisabled) and the error says why: no certificate is accepted
// there until a Sync works or setup-host is run again. If even that fails,
// SystemStillTrusted.
//
// A --mesh-only drop-in is never rewritten for an address this host
// doesn't have: sshd -t passes it, but sshd exits at the reload when it
// can't bind. The user CA is emptied then all the same (sshd reads it at
// each login), and the drop-in and sshd are left as they are.
//
// Bound to fqdn already, its host certificate is renewed once due (Next).
func (s *SystemSync) Sync(ctx context.Context, fqdn string, addr netip.Addr) (SystemResult, error) {
	if !systemSupported {
		return SystemNone, nil
	}
	dir := filepath.Dir(s.DropIn)
	b, err := s.readOwned(s.DropIn)
	if errors.Is(err, fs.ErrNotExist) {
		s.setNext(time.Time{})
		return SystemNone, nil
	}
	if err != nil {
		s.setNext(time.Time{})
		return SystemNone, fmt.Errorf("system sshd drop-in: %w", err)
	}
	cur, ok := parseSystemDropIn(b)
	if !ok {
		s.setNext(time.Time{})
		return SystemNone, nil
	}
	ca, caErr := s.readOwned(cur.caFile)
	// Whether sshd trusts no user CA through this file now: it is empty,
	// or not there.
	caEmpty := (caErr == nil && strings.TrimSpace(string(ca)) == "") || errors.Is(caErr, fs.ErrNotExist)
	if cur.fqdn == fqdn && caErr == nil && !caEmpty {
		return s.renewIfDue(ctx, cur, fqdn)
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
	listenOK := true
	if listen != "" {
		la, err := netip.ParseAddr(listen)
		listenOK = err == nil && s.hasAddr(la)
	}
	// Whatever happens next, the old binding goes: first the CA, so a
	// failure below leaves sshd trusting none.
	disable := func(why error) (SystemResult, error) {
		if err := s.replace(cur.caFile, nil, 0o644); err != nil {
			if caEmpty {
				return SystemDisabled, fmt.Errorf("%v; and the user CA file could not be written: %v", why, err)
			}
			return SystemStillTrusted, fmt.Errorf("%v; and the user CA file %s could not be emptied: %v", why, cur.caFile, err)
		}
		if !listenOK {
			// Not pointed at an address the host lacks, and not reloaded:
			// the CA file, which is read at each login, is empty now.
			return SystemDisabled, why
		}
		if err := s.replace(s.DropIn, []byte(SystemDropInContent(cur.certFile, cur.caFile, fqdn, listen)), 0o644); err == nil && s.check() != nil {
			s.replace(s.DropIn, b, 0o644)
		}
		s.reload()
		return SystemDisabled, why
	}
	if !listenOK {
		return disable(fmt.Errorf("the mesh address %s is not configured on this host; not making sshd listen there", listen))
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
	s.noteCert([]byte(r.Certificate))
	return SystemRefreshed, nil
}

// noteCert sets Next from a host certificate line (zero if it can't be
// read).
func (s *SystemSync) noteCert(line []byte) {
	c, err := sshcert.Parse(line)
	if err != nil || c.Type != sshcert.HostCert {
		s.setNext(time.Time{})
		return
	}
	due, _ := hostCertDue(c)
	s.setNext(due)
}

// renewIfDue renews the host certificate of a setup that is bound to fqdn
// already, if it is due. A renewal that fails changes nothing: the
// certificate in place serves until it ends, and the binding is current.
// A certificate that can't be read is left alone, as before.
func (s *SystemSync) renewIfDue(ctx context.Context, cur systemSetup, fqdn string) (SystemResult, error) {
	line, err := s.readOwned(cur.certFile)
	if err != nil {
		s.setNext(time.Time{})
		return SystemCurrent, nil
	}
	old, err := sshcert.Parse(line)
	if err != nil || old.Type != sshcert.HostCert {
		s.setNext(time.Time{})
		return SystemCurrent, nil
	}
	due, ok := hostCertDue(old)
	s.setNext(due)
	if !ok || time.Now().Before(due) {
		return SystemCurrent, nil
	}
	end := time.Unix(int64(old.ValidBefore), 0).UTC().Format(time.RFC3339)
	fail := func(err error) (SystemResult, error) {
		return SystemCurrent, fmt.Errorf("renewing the host certificate %s (valid until %s): %w", cur.certFile, end, err)
	}
	if err := s.ownedDir(filepath.Dir(cur.certFile)); err != nil {
		return fail(err)
	}
	if !strings.HasSuffix(cur.certFile, "-cert.pub") {
		return fail(errors.New("not a -cert.pub file"))
	}
	pub, err := s.readOwned(strings.TrimSuffix(cur.certFile, "-cert.pub") + ".pub")
	if err != nil {
		return fail(fmt.Errorf("host key: %w", err))
	}
	r, err := s.HostCert(ctx, strings.TrimSpace(string(pub)))
	if err != nil {
		return fail(err)
	}
	if r.FQDN != fqdn {
		return fail(fmt.Errorf("the coordinator named this host %q, the map %q", r.FQDN, fqdn))
	}
	if strings.ContainsAny(r.Certificate, "\n\r") {
		return fail(errors.New("malformed host certificate answer"))
	}
	c, err := sshcert.Parse([]byte(r.Certificate))
	if err != nil || c.Type != sshcert.HostCert {
		return fail(fmt.Errorf("malformed host certificate answer: %v", err))
	}
	oldKey, err1 := sshcert.MarshalPublicKey(old.Key)
	newKey, err2 := sshcert.MarshalPublicKey(c.Key)
	switch {
	case err1 != nil || err2 != nil || !bytes.Equal(oldKey, newKey):
		return fail(errors.New("the new certificate is for another host key"))
	case c.ValidBefore <= old.ValidBefore:
		return fail(errors.New("the new certificate ends no later than the one in place"))
	}
	if err := s.replace(cur.certFile, []byte(r.Certificate+"\n"), 0o644); err != nil {
		return fail(err)
	}
	if err := s.check(); err != nil {
		s.replace(cur.certFile, line, 0o644)
		return fail(fmt.Errorf("sshd -t rejected it: %v", err))
	}
	s.reload()
	s.noteCert([]byte(r.Certificate))
	return SystemCertRenewed, nil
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
