// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/team-mirae/subspace/server/webauthn"
)

// attestationPolicy reads the opt-in key attestation settings of
// hyperspace serve (round-8 #70): rootsFile, a PEM file of the
// authenticator vendors' attestation root certificates, and aaguids, a
// comma-separated list of authenticator models (AAGUIDs, as UUIDs). With
// neither, any key that verifies the user registers (synced passkeys and
// software authenticators included), as before. With roots, a new key
// must come with "packed" attestation that chains to one of them; with
// AAGUIDs as well, it must also be one of those models. Keys registered
// earlier are not affected.
func attestationPolicy(rootsFile, aaguids string, wa *webauthn.Config) error {
	if rootsFile == "" {
		if aaguids != "" {
			return errors.New("-allowed-aaguids needs -attestation-roots: an AAGUID that no attestation vouches for is whatever the client says")
		}
		return nil
	}
	b, err := os.ReadFile(rootsFile)
	if err != nil {
		return fmt.Errorf("-attestation-roots: %w", err)
	}
	pool := x509.NewCertPool()
	n := 0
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
			return fmt.Errorf("-attestation-roots: certificate %d: %w", n+1, err)
		}
		pool.AddCert(cert)
		n++
	}
	if n == 0 {
		return fmt.Errorf("-attestation-roots: no certificate in %s", rootsFile)
	}
	var models [][16]byte
	for _, s := range strings.Split(aaguids, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		id, err := parseAAGUID(s)
		if err != nil {
			return fmt.Errorf("-allowed-aaguids: %w", err)
		}
		models = append(models, id)
	}
	wa.AttestationRoots, wa.AllowedAAGUIDs = pool, models
	return nil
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
