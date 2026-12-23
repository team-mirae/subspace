// SPDX-License-Identifier: BSD-2-Clause

package hostmem

import (
	"errors"
	"testing"
)

func TestTotal(t *testing.T) {
	files := map[string]string{}
	read := func(name string) ([]byte, error) {
		if s, ok := files[name]; ok {
			return []byte(s), nil
		}
		return nil, errors.New("no such file")
	}
	if n := total(read); n != 0 {
		t.Fatalf("no files: %d", n)
	}
	files["/proc/meminfo"] = "MemTotal:        1900000 kB\nMemFree:          100000 kB\n"
	if n := total(read); n != 1900000<<10 {
		t.Fatalf("host: %d", n)
	}
	files["/proc/self/cgroup"] = "0::/system.slice/midway.service\n"
	files["/sys/fs/cgroup/system.slice/midway.service/memory.max"] = "max\n"
	if n := total(read); n != 1900000<<10 {
		t.Fatalf("no limit on the group: %d", n)
	}
	files["/sys/fs/cgroup/system.slice/midway.service/memory.max"] = "536870912\n"
	if n := total(read); n != 512<<20 {
		t.Fatalf("a limit on the group: %d", n)
	}
	files["/sys/fs/cgroup/system.slice/midway.service/memory.max"] = "4294967296\n"
	if n := total(read); n != 1900000<<10 {
		t.Fatalf("a limit over what the host has: %d", n)
	}
}
