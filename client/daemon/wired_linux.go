// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"os"
	"path/filepath"
	"strings"
)

var sysNet = "/sys/class/net" // tests replace it

// wiredInterface reports whether an interface is an Ethernet one and no radio,
// nor a bridge with one in it.
func wiredInterface(name string) bool {
	if name == "" || name != filepath.Base(name) {
		return false
	}
	dir := filepath.Join(sysNet, name)
	const ether = "1" // ARPHRD_ETHER
	if b, err := os.ReadFile(filepath.Join(dir, "type")); err != nil || strings.TrimSpace(string(b)) != ether {
		return false
	}
	for _, radio := range []string{"wireless", "phy80211"} {
		if _, err := os.Stat(filepath.Join(dir, radio)); err == nil {
			return false
		}
	}
	ports, _ := os.ReadDir(filepath.Join(dir, "brif"))
	for _, p := range ports {
		if !wiredInterface(p.Name()) {
			return false
		}
	}
	return true
}
