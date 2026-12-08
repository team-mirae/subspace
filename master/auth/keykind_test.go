// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"crypto/x509"
	"testing"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/master/identity"
)

// With attestation configured, a superadmin signs in with hardware keys
// only, and an admin too unless passkeys are allowed for admins; users may
// use either. Without attestation the master can't tell, and every key counts.
func TestKeyKindAtSignIn(t *testing.T) {
	s := &Service{WA: &webauthn.Config{AttestationRoots: x509.NewCertPool()}}
	user := func(role string) model.User {
		return model.User{ID: role, Username: role, Status: model.UserActive, Roles: []string{role}}
	}
	hw := model.Credential{Kind: string(identity.HardwareKey)}
	pk := model.Credential{Kind: string(identity.Passkey)}
	cases := []struct {
		role  string
		cred  model.Credential
		admPK bool
		want  bool
	}{
		{model.RoleSuperadmin, hw, false, true},
		{model.RoleSuperadmin, pk, true, false},
		{model.RoleSuperadmin, model.Credential{}, false, false}, // registered before attestation was configured
		{model.RoleAdmin, pk, false, false},
		{model.RoleAdmin, pk, true, true},
		{model.RoleUser, pk, false, true},
		{model.RoleService, hw, false, false},
	}
	for _, c := range cases {
		s.KeyRules.AdminPasskeys = c.admPK
		if got := s.keyAllowed(c.cred, user(c.role)); got != c.want {
			t.Errorf("%s with %q key (admin passkeys %v): %v, want %v", c.role, c.cred.Kind, c.admPK, got, c.want)
		}
	}
	s.WA.AttestationRoots = nil
	if !s.keyAllowed(pk, user(model.RoleSuperadmin)) {
		t.Error("without attestation every key counts")
	}
}
