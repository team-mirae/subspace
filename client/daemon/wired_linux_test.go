// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWiredInterface(t *testing.T) {
	was := sysNet
	sysNet = t.TempDir()
	t.Cleanup(func() { sysNet = was })
	add := func(name, kind string, dirs ...string) {
		for _, d := range append(dirs, ".") {
			if err := os.MkdirAll(filepath.Join(sysNet, name, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(sysNet, name, "type"), []byte(kind+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	add("eth0", "1")
	add("wlan0", "1", "wireless")
	add("wlan1", "1", "phy80211")
	add("tun0", "65534")
	add("br0", "1", "lower_eth0")
	add("br1", "1", "lower_eth0", "lower_wlan0")
	add("bond0", "1", "lower_wlan1", "bonding")
	for name, want := range map[string]bool{"eth0": true, "wlan0": false, "wlan1": false, "tun0": false, "br0": true, "br1": false, "bond0": false, "none": false, "": false, "..": false, "br0/lower_eth0": false} {
		if got := wiredInterface(name); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
}
