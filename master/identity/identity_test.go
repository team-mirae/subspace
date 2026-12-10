// SPDX-License-Identifier: BSD-2-Clause

package identity

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/crypto/suite"
	"github.com/team-mirae/subspace/core/webauthn"
)

func acct(id string, r Role) Account { return Account{ID: id, Name: id, Role: r, Status: Active} }

func TestClassify(t *testing.T) {
	yk := [16]byte{1}
	hw := &webauthn.Registration{AAGUID: yk, AttestationTrusted: true, AttestationNamesModel: true}
	if Classify(hw, [][16]byte{yk}) != HardwareKey {
		t.Error("attested, allowlisted, not backup-eligible: hardware")
	}
	synced := *hw
	synced.Flags = webauthn.FlagBE
	if Classify(&synced, [][16]byte{yk}) != Passkey {
		t.Error("backup-eligible key classified as hardware")
	}
	untrusted := *hw
	untrusted.AttestationTrusted = false
	if Classify(&untrusted, [][16]byte{yk}) != Passkey {
		t.Error("unattested key classified as hardware")
	}
	unnamed := *hw
	unnamed.AttestationNamesModel = false
	if Classify(&unnamed, [][16]byte{yk}) != Passkey {
		t.Error("a key whose attestation certificate names no model classified as hardware")
	}
	if Classify(hw, nil) != Passkey {
		t.Error("AAGUID not on the allowlist classified as hardware")
	}
}

func TestSignIn(t *testing.T) {
	cases := []struct {
		role     Role
		kind     KeyKind
		settings Settings
		want     error
	}{
		{Superadmin, HardwareKey, Settings{}, nil},
		{Superadmin, Passkey, Settings{AdminPasskeys: true}, ErrKeyKind},
		{Admin, HardwareKey, Settings{}, nil},
		{Admin, Passkey, Settings{}, ErrKeyKind},
		{Admin, Passkey, Settings{AdminPasskeys: true}, nil},
		{User, Passkey, Settings{}, nil},
		{User, HardwareKey, Settings{}, nil},
		{Service, HardwareKey, Settings{}, ErrNoSignIn},
	}
	for _, c := range cases {
		if err := SignInAllowed(acct("a", c.role), c.kind, c.settings); !errors.Is(err, c.want) && err != c.want {
			t.Errorf("%s with %s (%+v): %v, want %v", c.role, c.kind, c.settings, err, c.want)
		}
	}
	s := acct("a", User)
	s.Status = Suspended
	if !errors.Is(SignInAllowed(s, Passkey, Settings{}), ErrSuspended) {
		t.Error("suspended account signed in")
	}
}

func TestCan(t *testing.T) {
	allow := map[Role][]Action{
		Superadmin: {ManageNetwork, ManageAdmins, ApproveRelease, Recover, ManageUsers, ManageNodes, ManagePolicy, ManageEdges, EnrollOwn},
		Admin:      {ManageUsers, ManageNodes, ManagePolicy, ManageEdges, EnrollOwn},
		User:       {EnrollOwn},
		Service:    {},
	}
	all := []Action{ManageNetwork, ManageAdmins, ApproveRelease, Recover, ManageUsers, ManageNodes, ManagePolicy, ManageEdges, EnrollOwn, PublishRelease}
	for role, ok := range allow {
		for _, act := range all {
			want := false
			for _, a := range ok {
				want = want || a == act
			}
			if got := Can(acct("a", role), act, nil) == nil; got != want {
				t.Errorf("%s %s: %v, want %v", role, act, got, want)
			}
		}
	}
	bot := acct("release-bot", Service)
	if Can(bot, PublishRelease, Capabilities{PublishRelease}) != nil {
		t.Error("release bot can't publish")
	}
	if Can(bot, ManageNodes, Capabilities{PublishRelease}) == nil {
		t.Error("release bot can do more than publish")
	}
	if Can(acct("s", Superadmin), PublishRelease, Capabilities{PublishRelease}) == nil {
		t.Error("a person publishes without a touch")
	}
}

func TestRoleChanges(t *testing.T) {
	s1, s2, s3 := acct("s1", Superadmin), acct("s2", Superadmin), acct("s3", Superadmin)
	ad, us := acct("ad", Admin), acct("us", User)

	// One superadmin: can make an admin, can make a second superadmin alone.
	if err := CheckRoleChange(RoleChange{us, Admin}, []Account{s1}, 1); err != nil {
		t.Errorf("superadmin promotes user to admin: %v", err)
	}
	if err := CheckRoleChange(RoleChange{us, Superadmin}, []Account{s1}, 1); err != nil {
		t.Errorf("first superadmin creates the second: %v", err)
	}
	// Admins can't make admins.
	if !errors.Is(CheckRoleChange(RoleChange{us, Admin}, []Account{ad}, 1), ErrQuorum) {
		t.Error("admin promoted a user to admin")
	}
	// Admins manage users and service accounts.
	if err := CheckRoleChange(RoleChange{us, ""}, []Account{ad}, 2); err != nil {
		t.Errorf("admin removes a user: %v", err)
	}
	// With two superadmins, superadmin changes need both.
	if !errors.Is(CheckRoleChange(RoleChange{us, Superadmin}, []Account{s1}, 2), ErrQuorum) {
		t.Error("one approval made a superadmin while two exist")
	}
	if !errors.Is(CheckRoleChange(RoleChange{us, Superadmin}, []Account{s1, s1}, 2), ErrQuorum) {
		t.Error("the same superadmin counted twice")
	}
	if err := CheckRoleChange(RoleChange{us, Superadmin}, []Account{s1, s2}, 2); err != nil {
		t.Errorf("two superadmins make a third: %v", err)
	}
	// The target's own touch doesn't count toward a change to them.
	if !errors.Is(CheckRoleChange(RoleChange{s2, Admin}, []Account{s1, s2}, 3), ErrQuorum) {
		t.Error("a superadmin's own touch counted toward their demotion")
	}
	if err := CheckRoleChange(RoleChange{s2, Admin}, []Account{s1, s3}, 3); err != nil {
		t.Errorf("two others demote a superadmin: %v", err)
	}
	// The last superadmin stays.
	if !errors.Is(CheckRoleChange(RoleChange{s1, ""}, []Account{s1}, 1), ErrLastSuperadmin) {
		t.Error("removed the last superadmin")
	}
	// Suspended approvers don't count.
	sus := s2
	sus.Status = Suspended
	if !errors.Is(CheckRoleChange(RoleChange{us, Superadmin}, []Account{s1, sus}, 2), ErrQuorum) {
		t.Error("a suspended superadmin's approval counted")
	}
}

func TestSSH(t *testing.T) {
	if SSHNeedsTouch(acct("s", Superadmin), true) {
		t.Error("superadmin SSH asked for a touch")
	}
	if !SSHAllowedWithoutGrant(acct("s", Superadmin)) {
		t.Error("superadmin SSH needs a grant")
	}
	if !SSHNeedsTouch(acct("a", Admin), true) || SSHNeedsTouch(acct("u", User), false) {
		t.Error("others follow the policy")
	}
	if SSHAllowedWithoutGrant(acct("a", Admin)) {
		t.Error("admin SSH without a grant")
	}
}

func TestApprovalChallenge(t *testing.T) {
	s, _ := suite.Lookup(suite.SX1)
	exp := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	a := Approval{Change{"role", []byte(`{"target":"us","to":"admin"}`)}, []byte("nonce-1"), exp}
	c := a.Challenge(s)
	if len(c) != 32 {
		t.Fatalf("challenge %d bytes", len(c))
	}
	variants := []Approval{
		{Change{"role", []byte(`{"target":"us","to":"superadmin"}`)}, a.Nonce, exp},
		{Change{"policy", a.Change.Body}, a.Nonce, exp},
		{a.Change, []byte("nonce-2"), exp},
		{a.Change, a.Nonce, exp.Add(time.Second)},
	}
	for i, v := range variants {
		if bytes.Equal(v.Challenge(s), c) {
			t.Errorf("variant %d shares the challenge: a touch would approve another change", i)
		}
	}
	if !a.Live(exp.Add(-time.Second)) || a.Live(exp) {
		t.Error("Live")
	}
}
