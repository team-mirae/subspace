// SPDX-License-Identifier: BSD-2-Clause

package oshook

import (
	"net/netip"
	"testing"
)

type fakeHook struct{ installs int }

func (f *fakeHook) Name() string                           { return "fake" }
func (f *fakeHook) Listen() netip.AddrPort                 { return netip.AddrPort{} }
func (f *fakeHook) Install(string, string, []string) error { f.installs++; return nil }
func (f *fakeHook) Upstreams() []netip.AddrPort            { return nil }
func (f *fakeHook) Remove() error                          { return nil }
func (f *fakeHook) Intact() bool                           { return true }

func TestCheckedRejectsUnsafeDomains(t *testing.T) {
	f := &fakeHook{}
	h := checked{f}
	if err := h.Install("subspace0", "subspace.teammirae.dev", []string{"core.subspace.teammirae.dev"}); err != nil || f.installs != 1 {
		t.Fatalf("valid domain refused: %v", err)
	}
	for _, bad := range []struct {
		domain string
		search []string
	}{
		{"../../etc/sudoers.d/x", nil},
		{"mesh.example/evil", nil},
		{"-x.example", nil},
		{"mesh.example\nnameserver 6.6.6.6", nil},
		{"localhost", nil},
		{"", nil},
		{"mesh.example", []string{"ok.example", "evil.example\noptions ndots:15"}},
		{"mesh.example", []string{"--interface=x"}},
	} {
		if err := h.Install("subspace0", bad.domain, bad.search); err == nil {
			t.Errorf("accepted %q %q", bad.domain, bad.search)
		}
	}
	if f.installs != 1 {
		t.Fatalf("unsafe domain reached the hook (%d installs)", f.installs)
	}
}

func TestResolvedInPath(t *testing.T) {
	for _, c := range []struct {
		name, rc, ns string
		want         bool
	}{
		{"stub", "nameserver 127.0.0.53\noptions edns0\n", "hosts: files dns\n", true},
		{"uplink (Amazon Linux 2023)", "nameserver 172.31.0.2\nsearch ap-northeast-2.compute.internal\n", "hosts:      files dns myhostname\n", false},
		{"uplink with nss-resolve", "nameserver 172.31.0.2\n", "hosts: mymachines resolve [!UNAVAIL=return] files myhostname dns\n", true},
		{"dns before resolve", "nameserver 10.0.0.1\n", "hosts: files dns resolve\n", false},
		{"comment mentions the stub", "# not 127.0.0.53\nnameserver 1.1.1.1\n", "hosts: files dns\n", false},
	} {
		if got := resolvedInPath([]byte(c.rc), []byte(c.ns)); got != c.want {
			t.Errorf("%s: resolvedInPath = %v, want %v", c.name, got, c.want)
		}
	}
}
