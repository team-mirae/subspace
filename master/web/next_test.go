// SPDX-License-Identifier: BSD-2-Clause

package web

import "testing"

// Finding #16: only this site's pages, as plain absolute paths.
func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/home":                            "/home",
		"/device?code=ABCD-EFGH":           "/device?code=ABCD-EFGH",
		"/ssh-approve?id=x":                "/ssh-approve?id=x",
		"/midway/authorize?host=a&state=b": "/midway/authorize?host=a&state=b",
		"":                                 "",
		"/\t/evil.com":                     "",
		"/%09/evil.com":                    "", // not a known page
		"/home\t":                          "",
		"/\n/evil.com":                     "",
		"/\r/evil.com":                     "",
		"/\x7f/evil.com":                   "",
		"/\x00":                            "",
		"//evil.com":                       "",
		"/\\evil.com":                      "",
		"\\\\evil.com":                     "",
		"https://evil.com/home":            "",
		"evil.com":                         "",
		"/home#frag":                       "",
		"/%2Fevil.com":                     "",
		"/register/abc":                    "",
		"/api/logout":                      "",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}
