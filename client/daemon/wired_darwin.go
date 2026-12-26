// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"bufio"
	"bytes"
	"context"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// hardwarePorts are the Mac's interfaces that are hardware, and whether each is
// wired. They are asked for in the background, for that takes a program: until
// it has answered none is known.
var hardwarePorts struct {
	sync.Mutex
	wired  map[string]bool
	asked  time.Time
	asking bool
}

const (
	portsFor   = 5 * time.Minute  // how long they are taken for what they were
	portsAgain = 30 * time.Second // one that isn't among them has them asked for after this
)

func wiredInterface(name string) bool {
	h := &hardwarePorts
	h.Lock()
	defer h.Unlock()
	is, known := h.wired[name]
	if since := time.Since(h.asked); !h.asking && (h.asked.IsZero() || since > portsFor || !known && since > portsAgain) {
		h.asking = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, "/usr/sbin/networksetup", "-listallhardwareports").Output()
			h.Lock()
			defer h.Unlock()
			if h.asked, h.asking = time.Now(), false; err == nil {
				h.wired = parsePorts(out)
			}
		}()
	}
	return is
}

// parsePorts reads what networksetup -listallhardwareports says: for each a line
// with the port's name, "Hardware Port: Wi-Fi", and one with the interface's,
// "Device: en1".
func parsePorts(out []byte) map[string]bool {
	m := map[string]bool{}
	port := ""
	for s := bufio.NewScanner(bytes.NewReader(out)); s.Scan(); {
		if p, ok := strings.CutPrefix(s.Text(), "Hardware Port: "); ok {
			port = p
		} else if d, ok := strings.CutPrefix(s.Text(), "Device: "); ok && port != "" {
			m[d] = !strings.Contains(port, "Wi-Fi") && !strings.Contains(port, "AirPort") && !strings.Contains(port, "Bluetooth")
			port = ""
		}
	}
	return m
}
