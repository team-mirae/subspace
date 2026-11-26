// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// sshdSockets reads /proc: the TCP sockets (listening and established) and
// the sshd processes holding them.
func sshdSockets() ([]sockInfo, error) {
	type ent struct{ local, remote netip.AddrPort }
	byInode := map[string]ent{}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if err := readProcTCP(f, func(inode string, local, remote netip.AddrPort, listen bool) {
			e := ent{local: local}
			if !listen {
				e.remote = remote
			}
			byInode[inode] = e
		}); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	var out []sockInfo
	for _, d := range dirs {
		comm, err := os.ReadFile(d + "/comm")
		if err != nil || !strings.HasPrefix(string(comm), "sshd") {
			continue
		}
		pid, _ := strconv.Atoi(filepath.Base(d))
		fds, _ := os.ReadDir(d + "/fd")
		for _, fd := range fds {
			l, err := os.Readlink(d + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			if e, ok := byInode[strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")]; ok {
				out = append(out, sockInfo{pid: pid, local: e.local, remote: e.remote})
			}
		}
	}
	return out, nil
}

// readProcTCP calls fn for each established or listening socket in a
// /proc/net/tcp{,6} table.
func readProcTCP(file string, fn func(inode string, local, remote netip.AddrPort, listen bool)) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 10 || (fl[3] != "01" && fl[3] != "0A") { // ESTABLISHED, LISTEN
			continue
		}
		local, err1 := parseProcAddr(fl[1])
		remote, err2 := parseProcAddr(fl[2])
		if err1 != nil || err2 != nil {
			continue
		}
		fn(fl[9], local, remote, fl[3] == "0A")
	}
	return sc.Err()
}

// parseProcAddr parses "0100007F:0016": the address as 32-bit words in
// host byte order, the port in hex.
func parseProcAddr(s string) (netip.AddrPort, error) {
	a, p, ok := strings.Cut(s, ":")
	raw, err := hex.DecodeString(a)
	if !ok || err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, fmt.Errorf("bad address %q", s)
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	b := make([]byte, len(raw))
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	addr, _ := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(addr, uint16(port)), nil
}

func parentPID(pid int) (int, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	// pid (comm) state ppid ...; comm may contain spaces and parentheses.
	i := strings.LastIndexByte(string(b), ')')
	f := strings.Fields(string(b[i+1:]))
	if i < 0 || len(f) < 2 {
		return 0, fmt.Errorf("bad stat for %d", pid)
	}
	return strconv.Atoi(f[1])
}

// procIdentity tells one process from any other that has or will have its
// pid: the command name and the time the process started (in clock ticks
// since boot), from /proc/<pid>/stat.
func procIdentity(pid int) (string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", err
	}
	return parseProcIdentity(string(b))
}
