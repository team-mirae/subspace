// SPDX-License-Identifier: BSD-2-Clause

// Package scripttest runs the release shell scripts against stand-ins for
// the aws CLI, ykman and date, to check what they hand to whom.
package scripttest

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fakeAWS answers the calls release-mfa.sh makes and logs each one (its
// arguments, any --cli-input-json file's contents, and whether it ran with
// the MFA session).
const fakeAWS = `#!/bin/sh
log=$FAKE/aws.log
input=""
prev=""
for a in "$@"; do
	[ "$prev" = --cli-input-json ] && input=${a#file://}
	prev=$a
done
printf 'ARGV %s\n' "$*" >>"$log"
[ -z "$input" ] || printf 'INPUT %s\n' "$(cat "$input")" >>"$log"
[ -z "${AWS_SESSION_TOKEN:-}" ] || printf 'SESSION %s\n' "$AWS_SESSION_TOKEN" >>"$log"
case "$1 $2" in
"iam get-user") echo alice ;;
"cloudformation describe-stacks") echo arn:aws:iam::111122223333:role/hyperspace-ReleaseRole ;;
"configure get") [ "$3" = mfa_serial ] && [ -n "${FAKE_OLD:-}" ] && echo "$FAKE_OLD" || exit 1 ;;
"configure set") ;;
"sts get-session-token") echo "AKFAKE SKFAKE TOKFAKE" ;;
"sts assume-role") echo arn:aws:sts::111122223333:assumed-role/hyperspace-ReleaseRole/x ;;
"iam create-virtual-mfa-device")
	out=""
	prev=""
	for a in "$@"; do
		[ "$prev" = --outfile ] && out=$a
		prev=$a
	done
	printf 'OUTFILE %s\n' "$out" >>"$log"
	printf JBSWY3DPEHPK3PXP >"$out"
	echo arn:aws:iam::111122223333:mfa/new
	;;
"iam enable-mfa-device" | "iam deactivate-mfa-device" | "iam delete-virtual-mfa-device") ;;
"iam list-mfa-devices")
	case "$*" in
	*length*) echo 1 ;;
	*) echo arn:aws:iam::111122223333:mfa/new ;;
	esac
	;;
*) echo "fake aws: unexpected $*" >&2; exit 1 ;;
esac
`

const fakeYkman = `#!/bin/sh
case "$*" in
"list --serials") echo 111 ;;
*"oath info") echo "Password protection: disabled" ;;
*"oath accounts list") echo AWS:subspace-release ;;
*"oath accounts add"*) cat >>"$FAKE/loaded" ;;
*"oath accounts code"*)
	n=$(cat "$FAKE/codes" 2>/dev/null || echo 0)
	n=$((n + 1))
	echo $n >"$FAKE/codes"
	echo "98765$n"
	;;
*) echo "fake ykman: unexpected $*" >&2; exit 1 ;;
esac
`

// fakeDate moves 31 seconds on with every +%s, so no TOTP-period wait
// sleeps.
const fakeDate = `#!/bin/sh
case "$*" in
*%s*)
	n=$(cat "$FAKE/clock" 2>/dev/null || echo 1800000000)
	n=$((n + 31))
	echo $n >"$FAKE/clock"
	echo $n
	;;
*) echo 20261206T000000Z ;;
esac
`

func TestReleaseMFAReplace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	fake := t.TempDir()
	bin := filepath.Join(fake, "bin")
	os.Mkdir(bin, 0o755)
	for name, body := range map[string]string{"aws": fakeAWS, "ykman": fakeYkman, "date": fakeDate} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The script takes aws and ykman from PATH and every other tool from the
	// system's directories; the stand-in for date is put before those, in a copy.
	const system = "\nPATH=/usr/bin:/bin:/usr/sbin:/sbin\n"
	text := readFile(t, "../release-mfa.sh")
	if strings.Count(text, system) != 1 {
		t.Fatal("release-mfa.sh does not set PATH to the system's directories")
	}
	script := filepath.Join(t.TempDir(), "scripts/release-mfa.sh")
	writeExec(t, script, strings.Replace(text, system, "\nPATH="+bin+":/usr/bin:/bin:/usr/sbin:/sbin\n", 1))
	cmd := exec.Command("/bin/sh", script, "--replace")
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + fake, "FAKE=" + fake, "TMPDIR=" + fake, "AWS_REGION=us-west-2",
		"FAKE_OLD=arn:aws:iam::111122223333:mfa/old"}
	cmd.Stdin = strings.NewReader("done\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("release-mfa.sh --replace: %v\n%s", err, out)
	}
	logb, _ := os.ReadFile(filepath.Join(fake, "aws.log"))
	log := string(logb)

	// The secret reached the YubiKey, and was never a file of its own.
	if loaded, _ := os.ReadFile(filepath.Join(fake, "loaded")); strings.TrimSpace(string(loaded)) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("the YubiKey was loaded with %q", loaded)
	}
	if !strings.Contains(log, "OUTFILE /dev/fd/3\n") {
		t.Fatalf("the secret went to a file:\n%s", log)
	}
	// No code on a command line: they come in --cli-input-json files.
	for _, l := range strings.Split(log, "\n") {
		if strings.HasPrefix(l, "ARGV ") && strings.Contains(l, "98765") {
			t.Errorf("an MFA code on the aws command line: %s", l)
		}
	}
	for _, want := range []string{
		`INPUT {"SerialNumber":"arn:aws:iam::111122223333:mfa/old","TokenCode":"987651"`,
		`"AuthenticationCode1":"987652","AuthenticationCode2":"987653"`,
		`"SerialNumber":"arn:aws:iam::111122223333:mfa/new","TokenCode":"987654"`,
	} {
		if !strings.Contains(log, want) {
			t.Errorf("missing %s in:\n%s", want, log)
		}
	}
	// The IAM changes ran with the MFA session; the old device was
	// deactivated and deleted after the new one was checked.
	lines := strings.Split(log, "\n")
	idx := func(prefix string) int {
		for i, l := range lines {
			if strings.HasPrefix(l, prefix) {
				return i
			}
		}
		return -1
	}
	check, deact, del := idx("ARGV sts assume-role"), idx("ARGV iam deactivate-mfa-device --user-name alice --serial-number arn:aws:iam::111122223333:mfa/old"),
		idx("ARGV iam delete-virtual-mfa-device --serial-number arn:aws:iam::111122223333:mfa/old")
	if check < 0 || deact < check || del < deact {
		t.Fatalf("old device not removed after the check (check %d, deactivate %d, delete %d):\n%s", check, deact, del, log)
	}
	for _, i := range []int{idx("ARGV iam create-virtual-mfa-device"), idx("ARGV iam enable-mfa-device"), deact, del} {
		if i < 0 || i+1 >= len(lines) || !strings.Contains(strings.Join(lines[i:min(i+3, len(lines))], "\n"), "SESSION TOKFAKE") {
			t.Errorf("an IAM change without the MFA session at line %d:\n%s", i, log)
		}
	}
	// Leftovers: nothing but the fakes' own files.
	ents, _ := os.ReadDir(fake)
	for _, e := range ents {
		switch e.Name() {
		case "bin", "aws.log", "loaded", "codes", "clock":
		default:
			t.Errorf("left behind: %s", e.Name())
		}
	}
}
