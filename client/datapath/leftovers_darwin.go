// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package datapath

import (
	"net/netip"
	"strings"
)

// RemoveLeftovers removes what a datapath whose process ended without
// closing it left on this host: the utun goes with the process, but the pf
// anchor and the process's reference on pf being enabled stay. There are
// no backstop routes on macOS.
func RemoveLeftovers([]netip.Prefix) ([]string, error) {
	var done []string
	releaseStalePFToken()
	out, err := query(pfctl, "-a", pfAnchor, "-s", "rules")
	if err == nil && strings.TrimSpace(string(out)) != "" {
		if err := run(pfctl, "-a", pfAnchor, "-F", "rules"); err != nil {
			return done, err
		}
		done = append(done, "pf anchor "+PFAnchor)
	}
	return done, nil
}
