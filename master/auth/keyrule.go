// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"errors"
	"slices"
	"sort"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/identity"
	"github.com/team-mirae/subspace/master/store"
)

// The hardware-key rule (spec §3a "Key policy"): superadmins and admins
// register and sign in with attested hardware keys only; users with any
// key. What makes a key a hardware key is decided once, when it registers
// (identity.Classify), and kept on the credential (model.Credential.Kind).
// Whether the rule refuses anything is the network's hardware_keys setting
// (db.HardwareKeys): under "enforce" it does; under "warn" it only
// reports who it would refuse.
//
// The rule used to follow from one thing, whether master serve was given
// attestation roots: with none it was off for everyone, and with some,
// ordinary users lost their passkeys too, because every registration then
// needed trusted attestation. Stores from then have no setting; master
// serve records one at its first start (db.MigrateHardwareKeys).

// Errors of the hardware-key rule, shown to the user. Both are told only
// to someone who holds a registration link, a session or a key of the
// account.
var (
	ErrHardwareKeyNeeded = errors.New("this account signs in with hardware security keys of an approved model only, and this key is not one (synced passkeys, keys built into a phone or computer and other models are not accepted)")
	ErrNoHardwareModels  = errors.New("this account needs a hardware security key of an approved model, and this server has no approved models yet; ask its operator")
)

// needsHardware reports whether u's role is held to hardware keys.
func (s *Service) needsHardware(u model.User) bool {
	return identity.NeedsHardwareKey(identity.Role(u.Role()), s.KeyRules)
}

// CanAttest reports whether this server can tell a hardware key at
// registration: it has attestation roots and at least one approved model.
func (s *Service) CanAttest() bool {
	return s.WA.AttestationRoots != nil && len(s.HardwareAAGUIDs) > 0
}

// enforced reports whether the rule refuses anything now.
func enforced(r store.Reader) bool {
	return db.HardwareKeys(r) == db.HardwareKeysEnforce
}

// keyRule reports whether a key of this kind falls short of what u's role
// asks for (short), and whether that is refused now (refused: only under
// "enforce").
func (s *Service) keyRule(r store.Reader, u model.User, kind string) (short, refused bool) {
	if !s.needsHardware(u) || identity.KeyKind(kind) == identity.HardwareKey {
		return false, false
	}
	return true, enforced(r)
}

// KeyRefused reports whether the hardware-key rule refuses key c for its
// owner u now: for what was approved earlier with a touch of c and is
// still being drawn on (an SSH touch window, master/coord).
func (s *Service) KeyRefused(r store.Reader, u model.User, c model.Credential) bool {
	_, refused := s.keyRule(r, u, c.Kind)
	return refused
}

// checkNewKey applies the rule to a key about to be stored for the user,
// in the transaction that stores it.
func (s *Service) checkNewKey(tx *store.Tx, cred model.Credential) error {
	u, ok := store.Get(tx, db.Users, cred.UserID)
	if !ok {
		return ErrLinkInvalid
	}
	short, refused := s.keyRule(tx, u, cred.Kind)
	if refused {
		return ErrHardwareKeyNeeded
	}
	if short && s.Log != nil {
		s.Log.Warn("a superadmin or admin registered a key that is not a hardware key (allowed: hardware_keys is not enforced)",
			"user", u.Username, "role", u.Role(), "key", cred.Label())
	}
	return nil
}

// mayBeginNewKey refuses, before the user touches anything, a
// registration that can only fail: the account needs a hardware key and
// this server can't recognise one.
func (s *Service) mayBeginNewKey(r store.Reader, u model.User) error {
	if s.needsHardware(u) && enforced(r) && !s.CanAttest() {
		return ErrNoHardwareModels
	}
	return nil
}

// LacksHardwareKey reports whether u is held to hardware keys and has none
// they could sign in with: the account page tells them while the rule is
// not enforced (once it is, they can't be signed in to read it).
func (s *Service) LacksHardwareKey(r store.Reader, u model.User) bool {
	if !s.needsHardware(u) {
		return false
	}
	for _, c := range s.credIndex(r).byUser[u.ID] {
		if c.Status == model.CredentialActive && c.Flagged == "" && identity.KeyKind(c.Kind) == identity.HardwareKey {
			return false
		}
	}
	return true
}

// excludedKeys are the keys a new registration for u is told not to be
// (excludeCredentials): every key the user ever registered, so that one
// authenticator is not registered twice. The exception is what lets a
// network turn the rule on: for an account held to hardware keys, on a
// server that can recognise one, a key on file that is not a hardware key
// may register again. A superadmin's security key from before the master
// checked attestation can prove what it is in no other way, and the
// authenticator would refuse to make a credential next to an excluded one.
func (s *Service) excludedKeys(r store.Reader, u model.User) []model.Credential {
	all := s.registeredKeys(r, u.ID)
	if !s.needsHardware(u) || !s.CanAttest() {
		return all
	}
	return slices.DeleteFunc(all, func(c model.Credential) bool { return identity.KeyKind(c.Kind) != identity.HardwareKey })
}

// usableBy reports whether key c can sign its owner u in right now: usable
// as a key, and not refused by the hardware-key rule.
func (s *Service) usableBy(r store.Reader, u model.User, c *model.Credential) bool {
	if !s.usable(c) {
		return false
	}
	_, refused := s.keyRule(r, u, c.Kind)
	return !refused
}

// KeyRuleAccount is a superadmin or admin as the hardware-key rule sees
// them.
type KeyRuleAccount struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	// Hardware and Other count the keys they could sign in with (active,
	// not flagged): hardware keys, and all others. The others stop
	// working for them when the rule is enforced.
	Hardware int `json:"hardware"`
	Other    int `json:"other"`
}

// KeyRuleStatus is where the hardware-key rule stands, for master serve's
// start-up report and master status.
type KeyRuleStatus struct {
	// Mode is the recorded setting: db.HardwareKeysEnforce,
	// db.HardwareKeysWarn, or "" on a store no server has started on
	// since the setting exists.
	Mode     string `json:"mode"`
	Enforced bool   `json:"enforced"`
	// Roots and Models say what this process was given to recognise
	// hardware keys with (flags of master serve; a host command run with
	// no server knows neither).
	Roots  bool `json:"roots"`
	Models int  `json:"models"`
	// Accounts are the active superadmins and admins, by name.
	Accounts []KeyRuleAccount `json:"accounts"`
	// WithoutHardware names those with no hardware key they could sign in
	// with: refused under "enforce", until they register one.
	WithoutHardware []string `json:"without_hardware"`
	// Superadmins counts the active ones; SuperadminsReady those with a
	// hardware key, and SuperadminsSigningIn those with any usable key.
	Superadmins          int `json:"superadmins"`
	SuperadminsReady     int `json:"superadmins_ready"`
	SuperadminsSigningIn int `json:"superadmins_signing_in"`
}

// KeyRuleStatus works out where the hardware-key rule stands.
func (s *Service) KeyRuleStatus() KeyRuleStatus {
	var st KeyRuleStatus
	s.Store.View(func(v *store.View) error { st = s.keyRuleStatus(v); return nil })
	return st
}

// KeyRuleStatusIn is KeyRuleStatus as a transaction sees the store.
func (s *Service) KeyRuleStatusIn(r store.Reader) KeyRuleStatus { return s.keyRuleStatus(r) }

func (s *Service) keyRuleStatus(r store.Reader) KeyRuleStatus {
	st := KeyRuleStatus{Mode: db.HardwareKeys(r), Roots: s.WA.AttestationRoots != nil, Models: len(s.HardwareAAGUIDs),
		Accounts: []KeyRuleAccount{}, WithoutHardware: []string{}}
	st.Enforced = st.Mode == db.HardwareKeysEnforce
	for _, u := range s.userIndex(r).all {
		if u.Status != model.UserActive || !s.needsHardware(*u) {
			continue
		}
		a := KeyRuleAccount{Username: u.Username, Role: u.Role()}
		for _, c := range s.credIndex(r).byUser[u.ID] {
			switch {
			case c.Status != model.CredentialActive || c.Flagged != "":
			case identity.KeyKind(c.Kind) == identity.HardwareKey:
				a.Hardware++
			default:
				a.Other++
			}
		}
		st.Accounts = append(st.Accounts, a)
		if a.Hardware == 0 {
			st.WithoutHardware = append(st.WithoutHardware, a.Username)
		}
		if a.Role == model.RoleSuperadmin {
			st.Superadmins++
			if a.Hardware > 0 {
				st.SuperadminsReady++
			}
			if a.Hardware+a.Other > 0 {
				st.SuperadminsSigningIn++
			}
		}
	}
	sort.Slice(st.Accounts, func(i, j int) bool { return st.Accounts[i].Username < st.Accounts[j].Username })
	sort.Strings(st.WithoutHardware)
	return st
}
