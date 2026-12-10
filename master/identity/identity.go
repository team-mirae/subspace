// SPDX-License-Identifier: BSD-2-Clause

// Package identity holds the master's rules about people and service
// accounts: the four roles, which keys may sign in for which role, who may do
// what, how roles change, and the touch approvals bound to one change.
//
// Everything here is a pure function of its arguments, so the rules can be
// tested on their own; master/db enforces them again at commit time.
package identity

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/team-mirae/subspace/core/crypto/suite"
	"github.com/team-mirae/subspace/core/webauthn"
)

// Role is what a user is allowed to be.
type Role string

// The roles, most powerful first.
const (
	Superadmin Role = "superadmin"
	Admin      Role = "admin"
	User       Role = "user"
	Service    Role = "service" // a service account: not a person, never signs in
)

func (r Role) rank() int {
	switch r {
	case Superadmin:
		return 3
	case Admin:
		return 2
	case User:
		return 1
	case Service:
		return 0
	}
	return -1
}

// Valid reports whether r is one of the four roles.
func (r Role) Valid() bool { return r.rank() >= 0 }

// Person reports whether the role belongs to a human who signs in.
func (r Role) Person() bool { return r == Superadmin || r == Admin || r == User }

// Status of an account.
type Status string

// Account statuses.
const (
	Active    Status = "active"
	Suspended Status = "suspended"
)

// Account is a user or service account.
type Account struct {
	ID     string
	Name   string
	Role   Role
	Status Status
}

// KeyKind says how much a sign-in credential can be trusted.
type KeyKind string

// Key kinds.
const (
	// HardwareKey: attestation chains to a configured root, its AAGUID is on
	// the allowlist, and the key says it can't be backed up (not a synced
	// passkey): the private key lives on that one device.
	HardwareKey KeyKind = "hardware"
	// Passkey: anything else WebAuthn accepts (synced passkeys, platform
	// authenticators, keys without attestation).
	Passkey KeyKind = "passkey"
)

// Classify decides the kind of a newly registered credential. A model
// counts only if it is listed: with no list, no key is a hardware key
// (a vendor's root also signs for models the operator never chose). And
// the model is the one the attestation certificate names, not only the one
// in the authenticator data: a certificate under the same root that names
// no model vouches for none.
func Classify(reg *webauthn.Registration, hardwareAAGUIDs [][16]byte) KeyKind {
	if reg.AttestationTrusted && reg.AttestationNamesModel && reg.Flags&webauthn.FlagBE == 0 && slices.Contains(hardwareAAGUIDs, reg.AAGUID) {
		return HardwareKey
	}
	return Passkey
}

// Settings are the network-wide choices that bend the rules.
type Settings struct {
	// AdminPasskeys lets admins sign in with passkeys too (a superadmin's
	// choice). Superadmins always need a hardware key.
	AdminPasskeys bool
}

// Errors.
var (
	ErrDenied         = errors.New("identity: not allowed")
	ErrSuspended      = errors.New("identity: account suspended")
	ErrKeyKind        = errors.New("identity: this role needs a hardware key")
	ErrNoSignIn       = errors.New("identity: service accounts don't sign in")
	ErrLastSuperadmin = errors.New("identity: the last superadmin can't be removed or demoted")
	ErrQuorum         = errors.New("identity: needs more approvals")
)

// NeedsHardwareKey reports whether accounts of this role register and sign
// in with hardware keys only: superadmins always, admins unless the network
// lets them use passkeys.
func NeedsHardwareKey(r Role, s Settings) bool {
	return r == Superadmin || (r == Admin && !s.AdminPasskeys)
}

// SignInAllowed checks that an account may sign in with a key of this kind,
// and may register one.
func SignInAllowed(a Account, kind KeyKind, s Settings) error {
	if a.Status != Active {
		return ErrSuspended
	}
	if !a.Role.Person() {
		return ErrNoSignIn
	}
	if NeedsHardwareKey(a.Role, s) && kind != HardwareKey {
		return ErrKeyKind
	}
	return nil
}

// Action is something an account asks the master to do.
type Action string

// Actions. The matrix below says which roles may do each.
const (
	ManageNetwork  Action = "network" // domains, crypto suite, settings
	ManageAdmins   Action = "admins"  // create, promote, demote, remove admins and superadmins
	ApproveRelease Action = "release" // approve a release for signing
	Recover        Action = "recover" // recovery kit, restore
	ManageUsers    Action = "users"   // users and service accounts
	ManageNodes    Action = "nodes"   // any node
	ManagePolicy   Action = "policy"  // policy, groups, tags
	ManageEdges    Action = "edges"   // relays, midways, routes, exits
	EnrollOwn      Action = "enroll"  // enroll and remove one's own devices
	PublishRelease Action = "publish" // push a release the master signs without a touch (release-bot)
)

var minRole = map[Action]Role{
	ManageNetwork:  Superadmin,
	ManageAdmins:   Superadmin,
	ApproveRelease: Superadmin,
	Recover:        Superadmin,
	ManageUsers:    Admin,
	ManageNodes:    Admin,
	ManagePolicy:   Admin,
	ManageEdges:    Admin,
	EnrollOwn:      User,
}

// Capabilities are rights given to one service account beyond its role; the
// only one so far is PublishRelease, for the release bot.
type Capabilities []Action

// Can reports whether an account may take an action.
func Can(a Account, act Action, caps Capabilities) error {
	if a.Status != Active {
		return ErrSuspended
	}
	if act == PublishRelease {
		// Only a service account holding the capability: a person approves
		// releases with a touch instead (ApproveRelease).
		if a.Role == Service && slices.Contains(caps, PublishRelease) {
			return nil
		}
		return fmt.Errorf("%w: %s", ErrDenied, act)
	}
	need, ok := minRole[act]
	if !ok || !a.Role.Person() || a.Role.rank() < need.rank() {
		return fmt.Errorf("%w: %s", ErrDenied, act)
	}
	return nil
}

// RoleChange is a request to give target a new role (or remove the account
// when To is empty).
type RoleChange struct {
	Target Account
	To     Role // "" removes the account
}

func (c RoleChange) touchesSuperadmin() bool {
	return c.Target.Role == Superadmin || c.To == Superadmin
}

// RequiredApprovals is how many distinct superadmins must approve a role
// change, given how many active superadmins there are now. Changes that make,
// unmake or remove a superadmin need two once two exist; others need one
// superadmin (for admins) or are ordinary admin work (users, service accounts).
func RequiredApprovals(c RoleChange, superadmins int) int {
	if c.touchesSuperadmin() && superadmins >= 2 {
		return 2
	}
	return 1
}

// CheckRoleChange decides whether approvers (each of whom touched a key bound
// to this change) suffice. superadmins counts the active superadmins now.
func CheckRoleChange(c RoleChange, approvers []Account, superadmins int) error {
	if c.To != "" && !c.To.Valid() {
		return fmt.Errorf("identity: unknown role %q", c.To)
	}
	if c.Target.Role == Superadmin && c.To != Superadmin && superadmins <= 1 {
		return ErrLastSuperadmin
	}
	// Whose approval counts: superadmins for anything about admins or
	// superadmins; admins or above for users and service accounts.
	need := Admin
	if c.touchesSuperadmin() || c.Target.Role == Admin || c.To == Admin {
		need = Superadmin
	}
	seen := map[string]bool{}
	for _, a := range approvers {
		if a.Status != Active || a.Role.rank() < need.rank() || !a.Role.Person() {
			continue
		}
		// A superadmin can't be the second approval of their own demotion
		// or removal: the target's own touch never counts toward a change
		// to them.
		if a.ID == c.Target.ID && c.touchesSuperadmin() {
			continue
		}
		seen[a.ID] = true
	}
	if len(seen) < RequiredApprovals(c, superadmins) {
		return fmt.Errorf("%w: %d of %d", ErrQuorum, len(seen), RequiredApprovals(c, superadmins))
	}
	return nil
}

// SSHNeedsTouch says whether an SSH certificate for this account needs a key
// touch. Superadmins never need one (fixed rule): their device identity is
// enough, on any node. Everyone else follows the policy rule.
func SSHNeedsTouch(a Account, policyRequiresTouch bool) bool {
	if a.Role == Superadmin {
		return false
	}
	return policyRequiresTouch
}

// SSHAllowedWithoutGrant says whether an account may SSH to a node without a
// policy grant: superadmins may, to any node, as any login.
func SSHAllowedWithoutGrant(a Account) bool {
	return a.Role == Superadmin && a.Status == Active
}

// ---------------------------------------------------------------- approvals

// Change is one thing that needs approving: its kind and a canonical encoding
// of exactly what will happen. Two different changes never share a Body.
type Change struct {
	Kind string
	Body []byte
}

// Approval is a pending request for touches on one change.
type Approval struct {
	Change  Change
	Nonce   []byte
	Expires time.Time
}

// ApprovalTTL is how long a touch request stays open.
const ApprovalTTL = 5 * time.Minute

// Challenge is the WebAuthn challenge for an approval: a hash of the change,
// a nonce and the expiry under the network's suite. An assertion over it
// approves this change and nothing else.
func (ap Approval) Challenge(s suite.Suite) []byte {
	exp := []byte(ap.Expires.UTC().Format(time.RFC3339Nano))
	return s.Hash("approval", []byte(ap.Change.Kind), ap.Change.Body, ap.Nonce, exp)[:32]
}

// Live reports whether the approval can still be answered.
func (ap Approval) Live(now time.Time) bool { return now.Before(ap.Expires) }
