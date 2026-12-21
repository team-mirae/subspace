// SPDX-License-Identifier: BSD-2-Clause

package bypass

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"syscall"
)

// bind sets IP_BOUND_IF and IPV6_BOUND_IF: a dual-stack socket takes
// either, and one family's option on the other's socket is refused, which
// is fine as long as one took.
func bind(fd int, ifc Iface) error {
	e4 := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_BOUND_IF, ifc.Index)
	e6 := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF, ifc.Index)
	if e4 != nil && e6 != nil {
		return fmt.Errorf("binding a socket to %s: %w", ifc.Name, e4)
	}
	return nil
}

func unbind(fd int) error { return bind(fd, Iface{Name: "any", Index: 0}) }

// CanMark: sockets are not marked on macOS (pf goes by who owns them).
func CanMark() error { return errors.New("bypass: sockets are not marked on this platform") }

// Default finds the interface of the IPv4 default route, skipping the
// tunnel interfaces (utun*): routes for 0/1 and 128/1 into the tunnel
// leave the default route in place.
func Default(skip string) (Iface, error) {
	out, err := exec.Command("/usr/sbin/netstat", "-rn", "-f", "inet").Output()
	if err != nil {
		return Iface{}, fmt.Errorf("netstat: %w", err)
	}
	return parseNetstat(out, skip)
}

func parseNetstat(out []byte, skip string) (Iface, error) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	netif := -1
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		if f[0] == "Destination" {
			for i, h := range f {
				if h == "Netif" {
					netif = i
				}
			}
			continue
		}
		if f[0] != "default" || netif < 0 || len(f) <= netif {
			continue
		}
		name := f[netif]
		if name == skip || strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "lo") {
			continue
		}
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			continue
		}
		return Iface{Name: name, Index: ifi.Index}, nil
	}
	return Iface{}, errors.New("no IPv4 default route outside the tunnel")
}
