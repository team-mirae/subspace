// SPDX-License-Identifier: BSD-2-Clause

package sshd

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/sshcert"
)

// setup-host writes the coordinator's answer into /etc/ssh only as one
// host certificate line for this host's key and one user CA key line: an
// empty value, a second line (another CA sshd would trust) or a
// certificate of the wrong kind or key is refused.
func TestCheckHostAnswer(t *testing.T) {
	hostPub, _, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	caPub, ca, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, err := sshcert.MarshalAuthorizedKey(hostPub, "root@web")
	if err != nil {
		t.Fatal(err)
	}
	cert := func(pub ed25519.PublicKey, typ sshcert.CertType) string {
		c := &sshcert.Certificate{Key: pub, Serial: 1, Type: typ, KeyID: "test", ValidPrincipals: []string{"web.cloud.mesh.example"},
			ValidAfter: uint64(time.Now().Unix()), ValidBefore: uint64(time.Now().Add(time.Hour).Unix())}
		if err := sshcert.Sign(c, ca); err != nil {
			t.Fatal(err)
		}
		line, _ := c.Marshal()
		return strings.TrimSpace(string(line))
	}
	userCA, err := sshcert.TrustedUserCAKeysLine(caPub, "subspace cloud user CA")
	if err != nil {
		t.Fatal(err)
	}
	attackerCA, _ := sshcert.TrustedUserCAKeysLine(otherPub, "extra")
	good := cert(hostPub, sshcert.HostCert)
	if err := CheckHostAnswer(strings.TrimSpace(hostKey), good, userCA); err != nil {
		t.Fatalf("a well-formed answer was refused: %v", err)
	}
	for name, c := range map[string][2]string{
		"empty certificate":            {"", userCA},
		"empty user CA":                {good, ""},
		"blank user CA":                {good, " "},
		"two user CAs":                 {good, userCA + "\n" + attackerCA},
		"a CA after a carriage return": {good, userCA + "\r" + attackerCA},
		"two certificate lines":        {good + "\n" + good, userCA},
		"a user certificate":           {cert(hostPub, sshcert.UserCert), userCA},
		"another host's certificate":   {cert(otherPub, sshcert.HostCert), userCA},
		"a certificate as the CA":      {good, good},
	} {
		if err := CheckHostAnswer(strings.TrimSpace(hostKey), c[0], c[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
