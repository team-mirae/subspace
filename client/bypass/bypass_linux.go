// SPDX-License-Identifier: BSD-2-Clause

package bypass

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func bind(fd int, ifc Iface) error {
	if err := syscall.BindToDevice(fd, ifc.Name); err != nil {
		return fmt.Errorf("binding a socket to %s: %w", ifc.Name, err)
	}
	return nil
}

func unbind(fd int) error { return syscall.BindToDevice(fd, "") }

// Default finds the interface of the IPv4 default route with the lowest
// metric, skipping skip (the mesh interface).
func Default(skip string) (Iface, error) {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return Iface{}, err
	}
	return parseProcRoute(b, skip)
}

func parseProcRoute(b []byte, skip string) (Iface, error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	best, bestMetric := "", -1
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		// Iface Destination Gateway Flags RefCnt Use Metric Mask ...
		if len(f) < 8 || f[0] == "Iface" || f[1] != "00000000" || f[7] != "00000000" || f[0] == skip {
			continue
		}
		m, err := strconv.Atoi(f[6])
		if err != nil {
			continue
		}
		if bestMetric < 0 || m < bestMetric {
			best, bestMetric = f[0], m
		}
	}
	if best == "" {
		return Iface{}, errors.New("no IPv4 default route outside the tunnel")
	}
	ifi, err := net.InterfaceByName(best)
	if err != nil {
		return Iface{}, err
	}
	return Iface{Name: best, Index: ifi.Index}, nil
}
