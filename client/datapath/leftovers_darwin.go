// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package datapath

import "strings"

// RemoveLeftovers removes what a datapath whose process ended without
// closing it left on this host: the utun goes with the process, but the pf
// anchor and the process's reference on pf being enabled stay.
func RemoveLeftovers(bool) ([]string, error) {
	var done []string
	releaseStalePFToken()
	out, err := command(pfctl, "-a", pfAnchor, "-s", "rules")
	if err == nil && strings.TrimSpace(string(out)) != "" {
		if err := run(pfctl, "-a", pfAnchor, "-F", "rules"); err != nil {
			return done, err
		}
		done = append(done, "pf anchor "+PFAnchor)
	}
	return done, nil
}
