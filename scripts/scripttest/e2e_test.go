// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"encoding/json"
	"regexp"
	"testing"
)

// Every version of Playwright wants a browser build of its own. The browser
// test names one version, so that a machine with that browser keeps working,
// and the lock file has the same.
func TestBrowserTestNamesOnePlaywright(t *testing.T) {
	type versions struct {
		Version         string
		DevDependencies map[string]string
	}
	var pkg versions
	if err := json.Unmarshal([]byte(readFile(t, "../../master/web/e2e/package.json")), &pkg); err != nil {
		t.Fatal(err)
	}
	want := pkg.DevDependencies["playwright"]
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(want) {
		t.Fatalf("package.json asks for Playwright %q, want one version", want)
	}
	var lock struct{ Packages map[string]versions }
	if err := json.Unmarshal([]byte(readFile(t, "../../master/web/e2e/package-lock.json")), &lock); err != nil {
		t.Fatal(err)
	}
	if got := lock.Packages[""].DevDependencies["playwright"]; got != want {
		t.Errorf("package-lock.json was made for Playwright %q, package.json asks for %s", got, want)
	}
	for _, p := range []string{"node_modules/playwright", "node_modules/playwright-core"} {
		if got := lock.Packages[p].Version; got != want {
			t.Errorf("package-lock.json has %s %q, want %s", p, got, want)
		}
	}
}
