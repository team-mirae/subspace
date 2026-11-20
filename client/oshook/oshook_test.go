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
