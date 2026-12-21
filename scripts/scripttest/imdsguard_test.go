// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Round 11: the units were kept from the instance metadata service one by
// one, and every other user of the host still reached it, and with it the
// instance role's credentials. The install scripts load a rule that
// refuses it to everyone but root, and on the master host the user the
// backup uploads as, and a unit that loads it again at boot.
func TestInstallScriptsKeepOtherUsersFromIMDS(t *testing.T) {
	guard := func(b *hostBox) (rules, unit string) {
		r, _ := os.ReadFile(filepath.Join(b.root, "etc/imds-guard.nft"))
		u, _ := os.ReadFile(filepath.Join(b.root, "etc/systemd/system/imds-guard.service"))
		return string(r), string(u)
	}
	check := func(what string, b *hostBox, uids string) {
		t.Helper()
		rules, unit := guard(b)
		for _, want := range []string{
			"delete table inet imds_guard\n",
			"type filter hook output priority filter; policy accept;",
			"ip daddr 169.254.169.254 meta skuid != { " + uids + " } counter reject\n",
			"ip6 daddr fd00:ec2::254 meta skuid != { " + uids + " } counter reject\n",
		} {
			if !strings.Contains(rules, want) {
				t.Errorf("%s: the rules lack %q:\n%s", what, want, rules)
			}
		}
		if !regexp.MustCompile(`(?m)^ExecStart=/.*/nft -f `+regexp.QuoteMeta(b.root)+`/etc/imds-guard\.nft$`).MatchString(unit) ||
			!strings.Contains(unit, "WantedBy=sysinit.target") || !strings.Contains(unit, "Before=network-pre.target") {
			t.Errorf("%s: imds-guard.service:\n%s", what, unit)
		}
		l := b.log()
		if !strings.Contains(l, "nft -f "+b.root+"/etc/imds-guard.nft") || !strings.Contains(l, "systemctl enable imds-guard.service") {
			t.Errorf("%s: the rule is not loaded, or not at boot:\n%s", what, l)
		}
	}

	m := masterBox(t)
	m.touch("mounted")
	m.touch("var/lib/master/log") // a store: an upgrade, no new network
	if out, err := m.run("install-master.sh", masterArgs, "SUMS_SHA256="+sha([]byte(m.sums))); err != nil {
		t.Fatalf("install-master.sh: %v\n%s", err, out)
	}
	check("master", m, "0, 993") // root, and master for the backup's upload

	r := newHostBox(t, map[string]string{"linux-arm64/relay": builtTool})
	r.touch("mounted")
	rargs := []string{"bucket", "v1", "master.example.com", "aws", "10GB", "56E1-2AAB-A489-8E06"}
	if out, err := r.run("install-relay.sh", rargs, "SUMS_SHA256="+sha([]byte(r.sums))); err != nil {
		t.Fatalf("install-relay.sh: %v\n%s", err, out)
	}
	check("relay", r, "0")

	// A host where the rule can't be loaded, or that has no nft and can't
	// get one, is installed all the same, and says so.
	r2 := newHostBox(t, map[string]string{"linux-arm64/relay": builtTool})
	r2.touch("mounted")
	r2.touch("nft-fails")
	out, err := r2.run("install-relay.sh", rargs, "SUMS_SHA256="+sha([]byte(r2.sums)))
	if err != nil || !strings.Contains(out, "could not be loaded") || !strings.Contains(r2.log(), "built-relay install") {
		t.Errorf("install-relay.sh where nft fails: %v\n%s", err, out)
	}
	r3 := newHostBox(t, map[string]string{"linux-arm64/relay": builtTool})
	r3.touch("mounted")
	os.Remove(filepath.Join(r3.root, "stubs/nft"))
	writeExec(t, filepath.Join(r3.root, "stubs/dnf"), "#!/bin/sh\necho \"dnf $*\" >> \"$ROOT/log\"\nexit 1\n")
	out, err = r3.run("install-relay.sh", rargs, "SUMS_SHA256="+sha([]byte(r3.sums)))
	if _, lookErr := os.Stat("/usr/sbin/nft"); lookErr == nil {
		t.Skip("this machine has nft: the case without one can't be made here")
	}
	if err != nil || !strings.Contains(out, "no nft on this host") || !strings.Contains(r3.log(), "dnf -y -q install nftables") {
		t.Errorf("install-relay.sh without nft: %v\n%s\n%s", err, out, r3.log())
	}
	if rules, _ := guard(r3); rules != "" {
		t.Error("rules were written on a host that can't load them")
	}
}

// The three install scripts carry the same guard.
func TestInstallScriptsShareOneIMDSGuard(t *testing.T) {
	var fns []string
	for _, f := range []string{"install-master.sh", "install-relay.sh", "install-midway.sh"} {
		text := readFile(t, "../../deploy/next/"+f)
		i, j := strings.Index(text, "# imds_guard [USER...]"), strings.Index(text, "\n}\n")
		for j >= 0 && j < i {
			k := strings.Index(text[j+1:], "\n}\n")
			if k < 0 {
				j = -1
				break
			}
			j += 1 + k
		}
		if i < 0 || j < 0 {
			t.Fatalf("%s has no imds_guard", f)
		}
		fns = append(fns, text[i:j])
		if !regexp.MustCompile(`(?m)^imds_guard( master)?$`).MatchString(text) {
			t.Errorf("%s doesn't call imds_guard", f)
		}
	}
	if fns[0] != fns[1] || fns[1] != fns[2] {
		t.Error("the install scripts' imds_guard functions differ")
	}
	if mw := readFile(t, "../../deploy/next/install-midway.sh"); !strings.Contains(mw, "/etc/systemd/system/subspace.service.d/no-imds.conf") {
		t.Error("install-midway.sh doesn't keep the subspace daemon from the metadata service")
	}
}
