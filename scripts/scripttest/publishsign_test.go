// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/release"
)

// publishBox is a repository of one commit with a copy of publish.sh, a
// stand-in for scripts/release-docker.sh that "builds" two clients and runs
// the real releasetool, and an aws that keeps every message it is asked to
// sign and every command it is asked to send. after holds a shell line to
// run in the release directory after a releasetool command: what something
// else on the machine, or in the image, might do there.
type publishBox struct {
	t        *testing.T
	root     string // the repository
	out      string // where the stand-ins write
	commit   string
	after    map[string]string
	moveHead bool
}

func newPublishBox(t *testing.T) *publishBox {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}
	for _, tool := range []string{"/usr/bin/git", "/usr/bin/shasum"} {
		if _, err := os.Stat(tool); err != nil {
			t.Skip("no " + tool) // publish.sh works with the system's own tools
		}
	}
	b := &publishBox{t: t, root: t.TempDir(), out: t.TempDir()}
	if out, err := exec.Command("go", "build", "-o", filepath.Join(b.out, "releasetool"), "../releasetool").CombinedOutput(); err != nil {
		t.Fatalf("releasetool: %v\n%s", err, out)
	}
	writeExec(t, filepath.Join(b.root, "scripts/publish.sh"), readFile(t, "../publish.sh"))
	// This machine's own toolchain, unless the test took it away.
	writeExec(t, filepath.Join(b.root, "scripts/release.sh"), `#!/bin/sh
[ "$1" = --check-env ] && [ ! -f "$BOX/no-go" ] || { echo "release: no Go toolchain" >&2; exit 1; }
`)
	writeExec(t, filepath.Join(b.root, "scripts/release-docker.sh"), `#!/bin/sh
echo "$*" >> "$BOX/builds"
[ "$1" != -r ] || [ "$3" != -o ] || echo "$SUBSPACE_RELEASE_CROSSCHECK" > "$BOX/crosscheck"
[ "$1" = -r ] && shift 2
case $1 in
--image) ;;
-o)
	for p in linux_arm64 darwin_arm64; do mkdir -p "$2/$p"; echo "the client for $p" > "$2/$p/subspace"; done
	[ ! -f "$BOX/move-head" ] || git -c user.name=t -c user.email=t@example.test -c commit.gpgsign=false commit -q --allow-empty -m "made during the build"
	;;
--releasetool)
	shift
	[ "$1" != verify ] || exit 0 # nothing here holds the release keys
	"$BOX/releasetool" "$@" || exit $?
	[ ! -f "$BOX/after-$1" ] || (cd dist/release/v1.2.3 && . "$BOX/after-$1")
	;;
esac
`)
	writeExec(t, filepath.Join(b.root, "scripts/release-commit.sh"), readFile(t, "../release-commit.sh"))
	g := &dockerBox{t, b.root}
	g.git("init", "-q")
	g.git("add", "scripts")
	g.commit("one")
	b.release()
	writeExec(t, filepath.Join(b.out, "bin/docker"), "#!/bin/sh\nexit 1\n")
	writeExec(t, filepath.Join(b.out, "bin/aws"), `#!/bin/sh
case "$1 $2" in
"cloudformation describe-stacks") case "$*" in *BucketName*) echo bucket ;; *InstanceId*) echo i-00000000000000000 ;; esac ;;
"kms sign")
	while [ $# -gt 0 ]; do case $1 in --message) m=${2#fileb://} ;; --signing-algorithm) a=$2 ;; esac; shift; done
	cat "$m" > "$BOX/signed-$a"
	printf 'signature' | base64
	;;
"ssm send-command")
	while [ $# -gt 0 ]; do case $1 in --parameters) cp "${2#file://}" "$BOX/params" ;; esac; shift; done
	echo 0123 ;;
"ssm get-command-invocation") case "$*" in *Status*) echo Success ;; esac ;;
esac
`)
	return b
}

// release makes HEAD what is published: on origin's main, with the signed tag
// of the version.
func (b *publishBox) release() {
	b.t.Helper()
	g := &dockerBox{b.t, b.root}
	g.publish()
	g.tag("v1.2.3", "v1.2.3", sshSignature)
	g.pushTag("v1.2.3")
	b.commit = b.head()
}

func (b *publishBox) head() string {
	b.t.Helper()
	cmd := exec.Command("git", "rev-parse", "HEAD")
	cmd.Dir = b.root
	id, err := cmd.Output()
	if err != nil {
		b.t.Fatal(err)
	}
	return strings.TrimSpace(string(id))
}

func (b *publishBox) run(env []string, args ...string) (string, error) {
	b.t.Helper()
	for _, f := range []string{"signed-ED25519_SHA_512", "signed-ML_DSA_SHAKE_256", "builds", "params", "move-head", "after-manifest", "after-show", "after-add"} {
		os.Remove(filepath.Join(b.out, f))
	}
	for cmd, line := range b.after {
		writeExec(b.t, filepath.Join(b.out, "after-"+cmd), line+"\n")
	}
	if b.moveHead {
		writeExec(b.t, filepath.Join(b.out, "move-head"), "")
	}
	cmd := exec.Command("/bin/sh", append([]string{filepath.Join(b.root, "scripts/publish.sh"), "v1.2.3"}, args...)...)
	cmd.Env = append([]string{"PATH=" + filepath.Join(b.out, "bin") + ":/usr/bin:/bin", "HOME=" + b.out, "BOX=" + b.out, "TMPDIR=" + b.t.TempDir(),
		"RELEASE_YUBIKEY=no", "AWS_REGION=us-west-2", "GIT_CONFIG_GLOBAL=/dev/null"}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// signed is the text both release keys were asked to sign, or "" if neither
// was asked.
func (b *publishBox) signed() string {
	b.t.Helper()
	ed, _ := os.ReadFile(filepath.Join(b.out, "signed-ED25519_SHA_512"))
	ml, _ := os.ReadFile(filepath.Join(b.out, "signed-ML_DSA_SHAKE_256"))
	if string(ed) != string(ml) {
		b.t.Errorf("the two keys were asked to sign different texts:\n%s\n%s", ed, ml)
	}
	return string(ed)
}

// What the release keys are asked to sign is the manifest publish.sh
// checked, of the commit it started from, with the hashes the files have on
// this machine. A manifest that is anything else is not signed.
func TestPublishSignsTheManifestItChecked(t *testing.T) {
	b := newPublishBox(t)
	b.moveHead = true // HEAD moves while the build runs
	out, err := b.run(nil, "--no-upload")
	if err != nil {
		t.Fatalf("publish.sh --no-upload: %v\n%s", err, out)
	}
	var m release.Manifest
	if err := json.Unmarshal([]byte(b.signed()), &m); err != nil {
		t.Fatalf("what was signed is no manifest: %v\n%s\n%s", err, b.signed(), out)
	}
	if m.Version != "v1.2.3" || m.Commit != b.commit || len(m.Files) != 2 || m.Files[0].SHA256 != sha([]byte("the client for darwin_arm64\n")) ||
		m.Files[1].SHA256 != sha([]byte("the client for linux_arm64\n")) || !m.Expires.Equal(m.Created.Add(release.DefaultManifestLife)) {
		t.Errorf("signed %s\ncommit %s", b.signed(), b.commit)
	}
	if got := readFile(t, filepath.Join(b.root, "dist/release/v1.2.3/manifest.json")); got != b.signed() {
		t.Errorf("the manifest in the release directory is not the one signed:\n%s", got)
	}
	for _, l := range strings.Split(strings.TrimSpace(readFile(t, filepath.Join(b.out, "builds"))), "\n") {
		if l != "--image" && !strings.HasPrefix(l, "-r "+b.commit+" ") {
			t.Errorf("a step that was not told the commit: %s", l)
		}
	}
	b.moveHead = false
	b.release()

	// The file is changed after its hashes were shown, while the operator
	// reaches for the key: what was checked is signed, not that.
	b.after = map[string]string{"show": `sed 's/"version":"v1.2.3"/"version":"v9.9.9"/' manifest.json > m && mv m manifest.json`}
	if out, err := b.run(nil, "--no-upload"); err != nil || !strings.Contains(b.signed(), `"version":"v1.2.3"`) {
		t.Errorf("a manifest changed after it was shown: %v\nsigned %s\n%s", err, b.signed(), out)
	}

	// Manifests that are not of this release.
	shifted := func(by time.Duration) string {
		at := time.Now().UTC().Truncate(time.Second).Add(by)
		s := m
		s.Commit, s.Created, s.Expires, s.Sequence = b.commit, at, at.Add(release.DefaultManifestLife), uint64(at.Unix())
		j, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return "printf %s '" + string(j) + "' > manifest.json"
	}
	const other, clock = "is not the manifest of what is in", "the clock where releasetool ran"
	hash := sha([]byte("the client for linux_arm64\n"))
	for name, c := range map[string]struct{ after, want string }{
		"another hash":       {"sed 's/" + hash[:8] + "/00000000/' manifest.json > m && mv m manifest.json", other},
		"another binary":     {"echo changed > linux-arm64/subspace", other},
		"a binary left out":  {"mkdir -p linux-amd64 && echo another > linux-amd64/subspace", other},
		"another commit":     {"sed 's/" + b.commit[:8] + "/00000000/' manifest.json > m && mv m manifest.json", other},
		"another version":    {"sed 's/v1.2.3/v1.2.4/' manifest.json > m && mv m manifest.json", other},
		"something added":    {`sed 's/}$/,"more":1}/' manifest.json > m && mv m manifest.json`, other},
		"no sequence":        {`sed 's/"sequence":[0-9]*,//' manifest.json > m && mv m manifest.json`, other},
		"a clock ahead":      {shifted(2 * time.Hour), clock},
		"a clock behind":     {shifted(-2 * time.Hour), clock},
		"no manifest at all": {": > manifest.json", "no manifest in"},
	} {
		b.after = map[string]string{"manifest": c.after}
		out, err := b.run(nil, "--no-upload")
		if err == nil || !strings.Contains(out, c.want) || b.signed() != "" {
			t.Errorf("%s: %v\nsigned %q\n%s", name, err, b.signed(), out)
		}
	}
	// (The shifted manifest is refused for its time and nothing else.)
	b.after = map[string]string{"manifest": shifted(0)}
	if out, err := b.run(nil, "--no-upload"); err != nil {
		t.Errorf("the same manifest made now: %v\n%s", err, out)
	}

	// A client built elsewhere is the one whose hash was given, by this
	// machine's reading too.
	elsewhere := filepath.Join(b.out, "subspace.exe")
	writeExec(t, elsewhere, "a client built elsewhere\n")
	entry := "EXTRA_BINARIES=windows-amd64=" + elsewhere + "@" + strings.ToUpper(sha([]byte("a client built elsewhere\n")))
	b.after = nil
	if out, err := b.run([]string{entry}, "--no-upload"); err != nil || !strings.Contains(b.signed(), sha([]byte("a client built elsewhere\n"))) {
		t.Errorf("a client built elsewhere: %v\nsigned %s\n%s", err, b.signed(), out)
	}
	b.after = map[string]string{"add": "echo changed > windows-amd64/subspace"}
	if out, err := b.run([]string{entry}, "--no-upload"); err == nil || !strings.Contains(out, "not the file with the hash given for it") || b.signed() != "" {
		t.Errorf("another file than the one given: %v\nsigned %s\n%s", err, b.signed(), out)
	}
}

// On the master host root changes nothing inside the master user's own
// directory: that user makes and removes the staging directory. (The text
// of the script that would be sent is read here; it is not run.)
func TestPublishStagesAsTheMasterUser(t *testing.T) {
	b := newPublishBox(t)
	if out, err := b.run(nil); err != nil {
		t.Fatalf("publish.sh: %v\n%s", err, out)
	}
	params := readFile(t, filepath.Join(b.out, "params"))
	m := regexp.MustCompile("echo ([A-Za-z0-9+/=]+) \\| base64 -d \\| sh").FindStringSubmatch(params)
	if m == nil {
		t.Fatalf("the command sent: %s", params)
	}
	script, err := base64.StdEncoding.DecodeString(m[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nrunuser -u master -- mkdir -p -m 0750 \"$incoming\"\n",
		"\ndir=$(runuser -u master -- mktemp -d \"$incoming/publish.XXXXXXXX\")\n",
		"|| runuser -u master -- rm -rf \"$dir\"' EXIT\n",
		"\nrunuser -u master -- tar -xzf - -C \"$dir\" <\"$tgz\"\n",
		"*[!A-Za-z0-9]*", // the staging directory's name holds no slash
	} {
		if !strings.Contains(string(script), want) {
			t.Errorf("the host's script lacks %q:\n%s", want, script)
		}
	}
	for _, l := range strings.Split(string(script), "\n") {
		if (strings.Contains(l, "$incoming") || strings.Contains(l, "$dir")) && !strings.Contains(l, "runuser -u master -- ") &&
			!strings.HasPrefix(l, "case ") && !strings.HasPrefix(l, "master release publish ") {
			t.Errorf("root works in the master user's directory: %s", l)
		}
	}
}

// A release is built twice, in the image and by this machine's own
// toolchain, unless the operator says otherwise.
func TestPublishRequiresTheSecondBuild(t *testing.T) {
	b := newPublishBox(t)
	asked := func() string {
		s, _ := os.ReadFile(filepath.Join(b.out, "crosscheck"))
		os.Remove(filepath.Join(b.out, "crosscheck"))
		return strings.TrimSpace(string(s))
	}
	if out, err := b.run(nil, "--no-upload"); err != nil || asked() != "require" {
		t.Errorf("the default: %v\n%s", err, out)
	}
	for _, v := range []string{"auto", "no"} {
		if out, err := b.run([]string{"SUBSPACE_RELEASE_CROSSCHECK=" + v}, "--no-upload"); err != nil || asked() != v {
			t.Errorf("SUBSPACE_RELEASE_CROSSCHECK=%s: %v\n%s", v, err, out)
		}
	}
	// Without a toolchain here that is found out before the image builds.
	writeExec(t, filepath.Join(b.out, "no-go"), "")
	out, err := b.run(nil, "--no-upload")
	if err == nil || asked() != "" || b.signed() != "" || !strings.Contains(out, "SUBSPACE_RELEASE_CROSSCHECK=auto goes on without") {
		t.Errorf("no toolchain here: %v\n%s", err, out)
	}
	if out, err := b.run([]string{"SUBSPACE_RELEASE_CROSSCHECK=auto"}, "--no-upload"); err != nil || asked() != "auto" {
		t.Errorf("no toolchain here, SUBSPACE_RELEASE_CROSSCHECK=auto: %v\n%s", err, out)
	}
}
