// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
)

// sshdSockets asks lsof for the TCP sockets of sshd processes (sshd and
// sshd-session).
func sshdSockets() ([]sockInfo, error) {
	out, err := exec.Command("/usr/sbin/lsof", "-nP", "-a", "-c", "sshd", "-iTCP", "-F", "pfnT").Output()
	if err != nil && len(out) == 0 {
		return nil, nil // lsof exits 1 when nothing matches
	}
	return parseLsof(out), nil
}

// parseLsof parses lsof -F pfnT output.
func parseLsof(out []byte) []sockInfo {
	var res []sockInfo
	pid := 0
	var name, state string
	flush := func() {
		if name != "" {
			if s, ok := parseLsofName(name, state); ok {
				s.pid = pid
				res = append(res, s)
			}
		}
		name, state = "", ""
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		l := sc.Text()
		if l == "" {
			continue
		}
		switch v := l[1:]; l[0] {
		case 'p':
			flush()
			pid, _ = strconv.Atoi(v)
		case 'f':
			flush()
		case 'n':
			name = v
		case 'T':
			if s, ok := strings.CutPrefix(v, "ST="); ok {
				state = s
			}
		}
	}
	flush()
	return res
}

// parseLsofName parses "10.0.0.1:22->10.0.0.2:5555" (established) or
// "10.0.0.1:22" / "*:22" (listening).
func parseLsofName(name, state string) (sockInfo, bool) {
	l, r, conn := strings.Cut(name, "->")
	switch {
	case conn && state == "ESTABLISHED":
		local, err1 := netip.ParseAddrPort(l)
		remote, err2 := netip.ParseAddrPort(r)
		return sockInfo{local: local, remote: remote}, err1 == nil && err2 == nil
	case !conn && state == "LISTEN":
		i := strings.LastIndexByte(l, ':')
		port, err := strconv.ParseUint(l[i+1:], 10, 16)
		if i < 0 || err != nil {
			return sockInfo{}, false
		}
		a, err := netip.ParseAddr(strings.Trim(l[:i], "[]"))
		if err != nil {
			a = netip.IPv6Unspecified() // "*"
		}
		return sockInfo{local: netip.AddrPortFrom(a, uint16(port))}, true
	}
	return sockInfo{}, false
}

func parentPID(pid int) (int, error) {
	out, err := exec.Command("/bin/ps", "-o", "ppid=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, fmt.Errorf("ps: %w", err)
	}
	return strconv.Atoi(strings.TrimSpace(string(out)))
}

// procIdentity tells one process from any other that has or will have its
// pid: when it started and what it runs, as ps prints them.
func procIdentity(pid int) (string, error) {
	out, err := exec.Command("/bin/ps", "-o", "lstart=,comm=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return "", fmt.Errorf("ps: %w", err)
	}
	id := strings.Join(strings.Fields(string(out)), " ")
	if id == "" {
		return "", fmt.Errorf("no process %d", pid)
	}
	return id, nil
}
