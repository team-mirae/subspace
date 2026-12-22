// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux

package netlink

import (
	"errors"
	"testing"
)

func TestUnsupportedPlatform(t *testing.T) {
	if _, err := Open(); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("Open: %v", err)
	}
	if _, err := new(Client).RulesetChanges(); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("RulesetChanges: %v", err)
	}
	if _, err := new(Client).LinkChanges(); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("LinkChanges: %v", err)
	}
	s := Supported()
	if s.OK() || !errors.Is(s.WireGuardErr, ErrNotSupported) || !errors.Is(s.NFTablesErr, ErrNotSupported) {
		t.Fatalf("Supported: %+v", s)
	}
}
