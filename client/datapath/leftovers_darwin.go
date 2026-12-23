// SPDX-License-Identifier: BSD-2-Clause

//go:build darwin

package datapath

import "net/netip"

// RemoveLeftovers removes what a datapath whose process ended without
// closing it left on this host: the utun goes with the process, but the pf
// anchor (and an older build's, pfOldAnchors) and the process's reference
// on pf being enabled stay. There are no backstop routes on macOS, and the
// anchor's rules have no lease: nothing of them stays for a restart.
func RemoveLeftovers([]netip.Prefix, bool) ([]string, error) {
	var done []string
	releaseStalePFToken()
	for _, a := range append([]string{pfAnchor}, pfOldAnchors...) {
		emptied, err := emptyPFAnchor(a)
		if err != nil {
			return done, err
		}
		if emptied {
			done = append(done, "pf anchor "+a)
		}
	}
	return done, nil
}

// DropExitGuard has nothing to do here: an exit's rules go with the daemon
// that made them, or with its watchdog.
func DropExitGuard() error { return nil }
