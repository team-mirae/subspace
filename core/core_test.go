// SPDX-License-Identifier: BSD-2-Clause

package core

import "testing"

func TestVersionSet(t *testing.T) {
	if Version == "" {
		t.Fatal("Version must not be empty")
	}
}
