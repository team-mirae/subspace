// SPDX-License-Identifier: BSD-2-Clause

package validate

import (
	_ "embed"
	"strings"
	"sync"
)

// tldList is the DNS root zone's list of top-level domains (tlds.txt, as
// IANA publishes it).
//
//go:embed tlds.txt
var tldList string

// privateTLDs are last labels that are in no root zone but end names all
// the same: the ones set aside for private networks and for special uses,
// and the ones private networks took for themselves.
var privateTLDs = []string{"internal", "lan", "home", "corp", "intranet", "private", "local", "localdomain", "localhost",
	"test", "example", "invalid", "onion", "alt"}

var tlds = sync.OnceValue(func() map[string]bool {
	m := make(map[string]bool, 1600)
	for _, l := range strings.Split(tldList, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			m[strings.ToLower(l)] = true
		}
	}
	for _, l := range privateTLDs {
		m[l] = true
	}
	return m
})

// IsTLD reports whether label is the last label of names outside the mesh:
// a top-level domain of the public DNS, or one in private or special use.
//
// A node by such a name is where the mesh's search domains lead a lookup
// of any name under it that failed as given: X.com, tried again as
// X.com.<tranche>.<mesh>, is a service name of the node "com".
func IsTLD(label string) bool { return tlds()[strings.ToLower(label)] }
