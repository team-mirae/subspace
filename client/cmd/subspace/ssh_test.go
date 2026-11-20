// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseSSHArgs(t *testing.T) {
	for _, c := range []struct {
		args          string
		login, target string
		opts, command []string
	}{
		{"thinkpad", "", "thinkpad", nil, nil},
		{"root@public-edge", "root", "public-edge", nil, nil},
		{"-l root public-edge", "root", "public-edge", nil, nil},
		{"--user root public-edge", "root", "public-edge", nil, nil},
		{"--user=root public-edge", "root", "public-edge", nil, nil},
		{"public-edge -l root", "root", "public-edge", nil, nil},
		{"-lroot public-edge", "root", "public-edge", nil, nil},
		{"root@n -l root", "root", "n", nil, nil},
		{"-A -p 2222 n -o BatchMode=yes uptime -l x", "", "n", []string{"-A", "-p", "2222", "-o", "BatchMode=yes"}, []string{"uptime", "-l", "x"}},
		{"n -- ls -la", "", "n", nil, []string{"ls", "-la"}},
		{"--socket /tmp/s -l me n fastfetch", "me", "n", nil, []string{"fastfetch"}},
	} {
		inv, err := parseSSHArgs(strings.Fields(c.args))
		if err != nil {
			t.Errorf("%q: %v", c.args, err)
			continue
		}
		if inv.login != c.login || inv.target != c.target || !reflect.DeepEqual(inv.sshOpts, c.opts) || !reflect.DeepEqual(inv.command, c.command) {
			t.Errorf("%q: got login %q target %q opts %q command %q", c.args, inv.login, inv.target, inv.sshOpts, inv.command)
		}
	}
	for _, bad := range []string{"", "-l", "-l root", "a@n -l b", "@n", "root@", "-l a --user b n"} {
		if _, err := parseSSHArgs(strings.Fields(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
