// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"testing"
)

// A gate is told the origin the coordinator's sign-in page posts from, so
// it can refuse sign-in callbacks posted from anywhere else.
func TestGateConfigNamesCallbackOrigin(t *testing.T) {
	w := setup(t)
	mw, _ := w.enrollGate("mw1")
	cfg, code := w.gatePoll(mw, nil)
	if code != 200 || cfg.CallbackOrigin == "" || cfg.CallbackOrigin != w.c.Origin || cfg.SignInURL != w.c.Origin+"/midway/authorize" {
		t.Fatalf("gate config: %d, callback origin %q, sign-in %q, coordinator origin %q", code, cfg.CallbackOrigin, cfg.SignInURL, w.c.Origin)
	}
}
