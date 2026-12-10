// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bufio"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"

	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Where master install puts the two files master.service gives to
// master serve: the operator fills them in (docs/operations.md,
// "Hardware keys").
const (
	attestationRootsFile = "/etc/master/attestation-roots.pem"
	allowedAAGUIDsFile   = "/etc/master/allowed-aaguids"
)

// keyPolicy is what master serve was given to recognise hardware keys
// with: the vendors' attestation roots and the approved models.
type keyPolicy struct {
	Roots     *x509.CertPool // nil: none
	RootCount int
	Models    [][16]byte
}

// attestationPolicy reads the key attestation settings of master serve:
// rootsFile, a PEM file of the authenticator vendors' attestation root
// certificates; aaguids, a comma-separated list of authenticator models
// (AAGUIDs, as UUIDs); and aaguidsFile, a file of them, one per line. A new
// key whose "packed" attestation chains to one of the roots, whose
// attestation certificate names a listed model and which is not
// backup-eligible is a hardware key; any other key registers as a passkey. Who needs a hardware
// key is the network's rule (hardware_keys, master/auth).
//
// A file that is named must exist. One that holds nothing (as master
// install leaves them) configures nothing, and no key can then be
// recognised as a hardware key.
func attestationPolicy(rootsFile, aaguids, aaguidsFile string) (keyPolicy, error) {
	var kp keyPolicy
	if rootsFile == "" {
		if aaguids != "" || aaguidsFile != "" {
			return kp, errors.New("-allowed-aaguids and -allowed-aaguids-file need -attestation-roots: an AAGUID that no attestation vouches for is whatever the client says")
		}
		return kp, nil
	}
	b, err := os.ReadFile(rootsFile)
	if err != nil {
		return kp, fmt.Errorf("-attestation-roots: %w", err)
	}
	pool := x509.NewCertPool()
	for rest := b; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return kp, fmt.Errorf("-attestation-roots: certificate %d: %w", kp.RootCount+1, err)
		}
		pool.AddCert(cert)
		kp.RootCount++
	}
	if kp.RootCount > 0 {
		kp.Roots = pool
	}
	add := func(flagName, s string) error {
		id, err := parseAAGUID(s)
		if err != nil {
			return fmt.Errorf("%s: %w", flagName, err)
		}
		if !slices.Contains(kp.Models, id) {
			kp.Models = append(kp.Models, id)
		}
		return nil
	}
	for _, s := range strings.Split(aaguids, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		if err := add("-allowed-aaguids", s); err != nil {
			return kp, err
		}
	}
	if aaguidsFile != "" {
		f, err := os.Open(aaguidsFile)
		if err != nil {
			return kp, fmt.Errorf("-allowed-aaguids-file: %w", err)
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for line := 1; sc.Scan(); line++ {
			text, _, _ := strings.Cut(sc.Text(), "#")
			for _, s := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
				if err := add(fmt.Sprintf("-allowed-aaguids-file: %s line %d", aaguidsFile, line), s); err != nil {
					return kp, err
				}
			}
		}
		if err := sc.Err(); err != nil {
			return kp, fmt.Errorf("-allowed-aaguids-file: %w", err)
		}
	}
	return kp, nil
}

// parseAAGUID reads an AAGUID written as a UUID (dashes optional).
func parseAAGUID(s string) ([16]byte, error) {
	var id [16]byte
	h := strings.ReplaceAll(s, "-", "")
	if len(h) != 32 {
		return id, fmt.Errorf("%q is not an AAGUID (32 hex digits)", s)
	}
	if _, err := hex.Decode(id[:], []byte(h)); err != nil {
		return id, fmt.Errorf("%q is not an AAGUID: %w", s, err)
	}
	return id, nil
}

// cmdKeyPolicy reads the attestation settings as master serve would and
// says what they hold, without a store or a server: an install script
// runs it on new files before it puts them in place and restarts, because
// master serve does not start on a file it can't read.
func cmdKeyPolicy(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("key-policy", flag.ContinueOnError)
	roots := fs.String("attestation-roots", "", "PEM file of the security key vendors' attestation root certificates")
	models := fs.String("allowed-aaguids", "", "comma-separated authenticator models (AAGUIDs, as UUIDs)")
	modelsFile := fs.String("allowed-aaguids-file", "", "a file of authenticator models (AAGUIDs), one per line")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("key-policy: unexpected argument %q", fs.Arg(0))
	}
	kp, err := attestationPolicy(*roots, *models, *modelsFile)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "attestation roots: %d, approved models: %d\n", kp.RootCount, len(kp.Models))
	if kp.RootCount == 0 || len(kp.Models) == 0 {
		fmt.Fprintln(out, "no key can be recognised as a hardware key until there is at least one of each")
	}
	return nil
}

// checkKeyPolicyFiles reports (it does not refuse) a roots or models file
// that someone other than root or the service user could change: whoever
// writes them decides which keys count as hardware keys.
func checkKeyPolicyFiles(log *slog.Logger, paths ...string) {
	for _, p := range paths {
		if p == "" {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil {
			continue // attestationPolicy says what is missing
		}
		err = trusted(p, fi)
		if err == nil {
			err = checkParents(p)
		}
		if err != nil {
			log.Error("SECURITY: a file that decides which keys count as hardware keys can be changed by others", "problem", err)
		}
	}
}

// applyKeyPolicy sets the hardware-key rule up at the start of master
// serve. What a hardware key is comes from the flags; whether
// superadmins and admins are held to one is the network's hardware_keys
// setting. Then it says where the rule stands.
//
// A store that predates the setting gets it recorded now, as the rule
// stood, so that an upgrade changes nothing by itself. The rule used to be
// in force exactly where master serve had attestation roots; so with
// roots it is recorded as enforced, unless that would lock out every
// superadmin who can sign in today (none of them has a hardware key,
// which a network that enforced the rule would not show: this is one that
// was just given its roots, or a backup from before). Then, and without
// roots, it is recorded as not enforced, and the operator turns it on.
func applyKeyPolicy(a *auth.Service, actor store.Actor, log *slog.Logger, rootsFile, aaguids, aaguidsFile string) error {
	kp, err := attestationPolicy(rootsFile, aaguids, aaguidsFile)
	if err != nil {
		return err
	}
	checkKeyPolicyFiles(log, rootsFile, aaguidsFile)
	a.WA.AttestationRoots, a.HardwareAAGUIDs = kp.Roots, kp.Models
	if st := a.KeyRuleStatus(); st.Mode == "" {
		lockout := st.SuperadminsReady == 0 && st.SuperadminsSigningIn > 0
		mode, _, err := db.MigrateHardwareKeys(a.Store, actor, kp.Roots != nil && !lockout)
		if err != nil {
			return err
		}
		log.Warn("this store predates the hardware_keys setting: recorded it as the rule stood (enforced only where master serve had attestation roots and a superadmin had a hardware key)",
			"hardware_keys", mode, "attestation_roots", kp.Roots != nil)
	}
	reportKeyRule(log, a.KeyRuleStatus(), rootsFile, aaguidsFile)
	return nil
}

// reportKeyRule says at start where the hardware-key rule stands: loudly
// when it is not enforced, naming the superadmins and
// admins it would refuse, and when it is enforced but can't work.
func reportKeyRule(log *slog.Logger, st auth.KeyRuleStatus, rootsFile, modelsFile string) {
	without := strings.Join(st.WithoutHardware, ",")
	if !st.Enforced {
		log.Error("SECURITY: the hardware-key rule is NOT ENFORCED: superadmins and admins register and sign in with any key that verifies them, synced passkeys included",
			"hardware_keys", st.Mode, "would_be_refused", without, "attestation_roots", st.Roots, "models", st.Models,
			"to_enforce", "master config set hardware_keys enforce", "see", "docs/operations.md (Hardware keys)")
		return
	}
	log.Info("hardware keys are enforced for superadmins and admins", "attestation_roots", st.Roots, "models", st.Models)
	if !st.Roots || st.Models == 0 {
		log.Error("hardware keys are enforced, but this server can't recognise one: no superadmin or admin can register a key until it has attestation roots and approved models",
			"attestation_roots_file", orNone(rootsFile), "has_roots", st.Roots, "models_file", orNone(modelsFile), "models", st.Models,
			"see", "docs/operations.md (Hardware keys)")
	}
	if without != "" {
		log.Warn("superadmins and admins without a hardware key can't sign in until they register one",
			"accounts", without, "fix", "master recover NAME (prints a registration link)")
	}
	if st.SuperadminsReady == 0 && st.SuperadminsSigningIn > 0 {
		log.Error("NO SUPERADMIN CAN SIGN IN: hardware keys are enforced and none of them has one",
			"fix", "master recover NAME, or master config set hardware_keys "+db.HardwareKeysWarn)
	}
}

func orNone(s string) string {
	if s == "" {
		return "(not given)"
	}
	return s
}
