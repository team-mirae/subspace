// SPDX-License-Identifier: BSD-2-Clause

package hostctl

import (
	"errors"
	"fmt"
	"strings"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// The hardware-key rule for superadmins and admins as host commands see
// it: master status, and master config set hardware_keys.

// keyRuleStatus prints where the hardware-key rule stands (master status).
func keyRuleStatus(e *env) {
	st := e.c.Auth.KeyRuleStatus()
	without := strings.Join(st.WithoutHardware, ", ")
	if without == "" {
		without = "nobody"
	}
	given := fmt.Sprintf("attestation roots: %v, approved models: %d", yesNo(st.Roots), st.Models)
	if e.offline {
		given = "attestation roots and approved models: unknown, no server is running (they are flags of master serve)"
	}
	switch {
	case st.Enforced:
		e.printf("hardware keys for superadmins and admins: enforced (%s)\n", given)
		if !e.offline && (!st.Roots || st.Models == 0) {
			e.printf("  NO KEY CAN REGISTER AS A HARDWARE KEY: the server needs attestation roots and approved models (docs/operations.md, Hardware keys)\n")
		}
		if len(st.WithoutHardware) > 0 {
			e.printf("  without a hardware key, can't sign in: %s (master recover NAME)\n", without)
		}
		if st.SuperadminsReady == 0 && st.SuperadminsSigningIn > 0 {
			e.printf("  CRITICAL: no superadmin has a hardware key; none can sign in\n")
		}
	default:
		mode := st.Mode
		if mode == "" {
			mode = "not recorded yet; master serve records it at its next start"
		}
		e.printf("hardware keys for superadmins and admins: NOT ENFORCED (hardware_keys: %s); any key that verifies them signs them in (%s)\n", mode, given)
		e.printf("  would be refused once enforced: %s\n  to enforce: master config set hardware_keys enforce (docs/operations.md, Hardware keys)\n", without)
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// setHardwareKeys turns the hardware-key rule for superadmins and admins
// on (enforce) or off (warn); it takes effect with the commit, sessions
// included. Enforcing is the operator's decision to refuse every key of
// theirs that is not a hardware key, so it says who that leaves outside;
// and when it would leave no superadmin able to sign in while some can
// today, it wants to be told so twice (-force).
func setHardwareKeys(e *env, mode string, force bool) error {
	if err := db.CheckHardwareKeys(mode); err != nil {
		return err
	}
	return e.update("config.set", func(tx *store.Tx) error {
		c, ok := store.Get(tx, db.Config, db.ConfigID)
		if !ok {
			return errors.New("the coordinator is not initialized")
		}
		st := e.c.Auth.KeyRuleStatusIn(tx)
		if c.HardwareKeys == mode {
			e.printf("hardware_keys is already %s\n", mode)
			return nil
		}
		if mode == db.HardwareKeysWarn {
			c.HardwareKeys = mode
			e.printf("hardware_keys = warn: the hardware-key rule is NOT enforced; superadmins and admins register and sign in with any key that verifies them. master serve says so at every start.\n")
			return store.Put(tx, db.Config, c)
		}
		if st.SuperadminsReady == 0 && st.SuperadminsSigningIn > 0 && !force {
			return fmt.Errorf("no superadmin has a hardware key: enforcing now locks every superadmin out (%s could sign in until now). "+
				"Have one add a hardware key on the account page first (master status lists who has none), "+
				"or enforce anyway with -force and let them back in with: master recover NAME", strings.Join(signingIn(st), ", "))
		}
		c.HardwareKeys = mode
		e.printf("hardware_keys = enforce: superadmins and admins register and sign in with attested hardware keys of approved models only, from now. Their sessions made with other keys have ended.\n")
		if len(st.WithoutHardware) > 0 {
			e.printf("Without a hardware key, and refused until they register one: %s\n  for each: master recover NAME   (prints a registration link)\n", strings.Join(st.WithoutHardware, ", "))
		}
		switch {
		case e.offline:
			e.printf("No server is running: whether master serve has attestation roots and approved models is in its command line (-attestation-roots, -allowed-aaguids-file); without both, nobody can register a hardware key.\n")
		case !st.Roots || st.Models == 0:
			e.printf("WARNING: this server has %s and %d approved model(s): nobody can register a hardware key until it has both (docs/operations.md, Hardware keys).\n", rootsWord(st.Roots), st.Models)
		}
		return store.Put(tx, db.Config, c)
	})
}

// signingIn names the superadmins who have a key they can use today.
func signingIn(st auth.KeyRuleStatus) []string {
	var out []string
	for _, a := range st.Accounts {
		if a.Role == model.RoleSuperadmin && a.Hardware+a.Other > 0 {
			out = append(out, a.Username)
		}
	}
	return out
}

func rootsWord(has bool) string {
	if has {
		return "attestation roots"
	}
	return "no attestation roots"
}
