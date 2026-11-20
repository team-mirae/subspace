// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"crypto/tls"
	"encoding/pem"
)

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TLSClientAuth configures a server tls.Config to accept node certificates
// without making browsers prompt: client certificates are requested only
// from the subspace root's issuers and verified if given; node endpoints
// then require them.
func (c *Coordinator) TLSClientAuth(cfg *tls.Config) {
	cfg.ClientAuth = tls.VerifyClientCertIfGiven
	cfg.ClientCAs = c.CA.RootPool()
}
