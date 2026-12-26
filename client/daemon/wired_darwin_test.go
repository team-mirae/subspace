// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"maps"
	"testing"
)

func TestParsePorts(t *testing.T) {
	got := parsePorts([]byte(`
Hardware Port: Ethernet
Device: en0
Ethernet Address: 02:00:00:00:00:01

Hardware Port: Wi-Fi
Device: en1
Ethernet Address: 02:00:00:00:00:02

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: 02:00:00:00:00:03

VLAN Configurations
===================
`))
	if !maps.Equal(got, map[string]bool{"en0": true, "en1": false, "bridge0": true}) {
		t.Fatal(got)
	}
}
