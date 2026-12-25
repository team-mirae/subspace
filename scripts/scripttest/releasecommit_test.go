// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// ---- scripts/release-commit.sh: a build is of a commit of the public history ----

// gitOut is git's answer in the repository of b, with stdin as its input.
func (b *dockerBox) gitOut(stdin string, args ...string) string {
	b.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = b.root
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.Output()
	if err != nil {
		b.t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

func (b *dockerBox) commit(message string) string {
	b.t.Helper()
	b.git("-c", "user.name=test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", message)
	return b.gitOut("", "rev-parse", "HEAD")
}

// publish gives the repository a remote named origin, once, and puts HEAD on
// that remote's main branch.
func (b *dockerBox) publish() {
	b.t.Helper()
	if b.gitOut("", "remote") == "" {
		bare := b.t.TempDir()
		b.git("init", "-q", "--bare", bare)
		b.git("remote", "add", "origin", bare)
	}
	b.git("push", "-q", "origin", "HEAD:refs/heads/main")
}

const sshSignature = "-----BEGIN SSH SIGNATURE-----\nbm90IGEgc2lnbmF0dXJl\n-----END SSH SIGNATURE-----\n"

// tag makes the tag object name of HEAD, which ends in the text signature,
// and points refs/tags/<ref> here at it.
func (b *dockerBox) tag(ref, name, signature string) {
	b.t.Helper()
	id := b.gitOut("object "+b.gitOut("", "rev-parse", "HEAD")+"\ntype commit\ntag "+name+"\ntagger test <test@example.test> 1700000000 +0000\n\n"+name+"\n"+signature,
		"hash-object", "-t", "tag", "-w", "--stdin")
	b.git("update-ref", "refs/tags/"+ref, id)
}

func (b *dockerBox) pushTag(version string) {
	b.t.Helper()
	b.git("push", "-q", "-f", "origin", "refs/tags/"+version)
}

func (b *dockerBox) releaseCommit(env []string, args ...string) (string, error) {
	b.t.Helper()
	cmd := exec.Command("/bin/sh", append([]string{filepath.Join(b.root, "scripts/release-commit.sh")}, args...)...)
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=" + b.root, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func newCommitBox(t *testing.T) *dockerBox {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}
	if _, err := os.Stat("/usr/bin/git"); err != nil {
		t.Skip("no /usr/bin/git") // the script works with the system's own tools
	}
	b := &dockerBox{t, t.TempDir()}
	writeExec(t, filepath.Join(b.root, "scripts/release-commit.sh"), readFile(t, "../release-commit.sh"))
	b.git("init", "-q")
	b.git("add", "scripts")
	b.commit("one")
	b.publish()
	return b
}

// forgeParent has a commit-graph file (gitformat-commit-graph(5)) say that
// parent is a parent of commit, its second.
func forgeParent(t *testing.T, path, commit, parent string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	chunk := map[string]int{}
	for i := range int(b[6]) {
		e := b[8+12*i:]
		chunk[string(e[:4])] = int(binary.BigEndian.Uint64(e[4:]))
	}
	at := func(id string) int {
		n := int(binary.BigEndian.Uint32(b[chunk["OIDF"]+4*255:]))
		for i := range n {
			if hex.EncodeToString(b[chunk["OIDL"]+20*i:][:20]) == id {
				return i
			}
		}
		t.Fatalf("commit %s is not in the commit-graph file", id)
		return 0
	}
	binary.BigEndian.PutUint32(b[chunk["CDAT"]+36*at(commit)+24:], uint32(at(parent)))
	sum := sha1.Sum(b[:len(b)-20])
	copy(b[len(b)-20:], sum[:])
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseCommitIsOnMain(t *testing.T) {
	b := newCommitBox(t)
	takes := func(why, commit string, says ...string) {
		t.Helper()
		out, err := b.releaseCommit(nil, commit)
		if err != nil {
			t.Errorf("%s: refused: %v\n%s", why, err, out)
		}
		if len(says) == 0 && out != "" {
			t.Errorf("%s: nothing to say, but it says:\n%s", why, out)
		}
		for _, s := range says {
			if !strings.Contains(out, s) {
				t.Errorf("%s: doesn't say %q:\n%s", why, s, out)
			}
		}
	}
	refuses := func(why, commit, says string) {
		t.Helper()
		if out, err := b.releaseCommit(nil, commit); err == nil || !strings.Contains(out, says) {
			t.Errorf("%s: %v\n%s", why, err, out)
		}
	}
	first := b.gitOut("", "rev-parse", "HEAD")
	takes("the commit on main", first)
	second := b.commit("two")
	refuses("a commit that is only here", second, "is not on origin/main")
	takes("one before main's newest", first)

	// Pushed from elsewhere: this repository learns of it by asking.
	b.publish()
	b.git("update-ref", "refs/remotes/origin/main", first)
	takes("a commit on main that was not fetched yet", second)

	// A replacement ref is this repository's own story of the history.
	third := b.commit("three")
	b.git("replace", "--graft", second, third)
	refuses("a commit that only a replacement ref puts on main", third, "is not on origin/main")
	b.git("replace", "-d", second)
	// So is a file of grafts.
	grafts := filepath.Join(b.root, ".git", "info", "grafts")
	if err := os.MkdirAll(filepath.Dir(grafts), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(grafts, []byte(second+" "+third+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	refuses("a commit that only a graft puts on main", third, "is not on origin/main")
	os.Remove(grafts)
	// And git's cache of what each commit's parents are, if it is wrong.
	b.git("commit-graph", "write", "--reachable")
	forgeParent(t, filepath.Join(b.root, ".git", "objects", "info", "commit-graph"), second, third)
	refuses("a commit that only the commit-graph file puts on main", third, "is not on origin/main")
	takes("a commit on main, with a commit-graph file that is wrong", second)
	os.Remove(filepath.Join(b.root, ".git", "objects", "info", "commit-graph"))

	// Without the remote: what was fetched last answers, and the script says so.
	b.git("remote", "set-url", "origin", filepath.Join(b.root, "nothing-here"))
	takes("offline, a commit that was on main", second, "can't fetch from origin", "as it was fetched last")
	refuses("offline, a commit that was not", third, "is not on origin/main")
	b.git("update-ref", "-d", "refs/remotes/origin/main")
	refuses("offline, and main was never fetched", first, "knows no origin/main")

	// The way around it says what it costs.
	out, err := b.releaseCommit([]string{"SUBSPACE_RELEASE_ANY_COMMIT=1"}, third)
	if err != nil || !strings.Contains(out, "REFUSED: ") || !strings.Contains(out, "What it gives up: ") {
		t.Errorf("SUBSPACE_RELEASE_ANY_COMMIT=1: %v\n%s", err, out)
	}
	if out, err := b.releaseCommit([]string{"SUBSPACE_RELEASE_ANY_COMMIT=no"}, third); err == nil {
		t.Errorf("SUBSPACE_RELEASE_ANY_COMMIT=no: %s", out)
	}
}

func TestReleaseCommitHasASignedTag(t *testing.T) {
	b := newCommitBox(t)
	const v = "v1.2.3"
	check := func(why string, ok bool, says string) string {
		t.Helper()
		out, err := b.releaseCommit(nil, "HEAD", v)
		if (err == nil) != ok || !strings.Contains(out, says) {
			t.Errorf("%s: %v\n%s", why, err, out)
		}
		return out
	}
	check("no tag", false, "no tag "+v+" here")
	b.git("update-ref", "refs/tags/"+v, "HEAD")
	b.pushTag(v)
	check("a lightweight tag", false, "holds no signature")
	b.tag(v, v, "")
	b.pushTag(v)
	check("an annotated tag without a signature", false, "is not signed")
	b.tag(v, "v1.2.2", sshSignature)
	b.pushTag(v)
	check("another version's tag under this name", false, "the tag of another version")

	b.tag(v, v, sshSignature)
	check("a tag origin has another one of", false, "is another one than the tag here")
	b.git("push", "-q", "origin", ":refs/tags/"+v)
	check("a tag that was not pushed", false, "origin has no tag "+v)
	b.pushTag(v)
	check("a signed tag, no list of keys to check it with", true, "NOT checked")

	b.commit("two")
	b.publish()
	check("the tag of another commit", false, "is another commit")
	b.git("checkout", "-q", "HEAD~1")

	url := b.gitOut("", "remote", "get-url", "origin")
	b.git("remote", "set-url", "origin", filepath.Join(b.root, "nothing-here"))
	check("offline", true, "whether origin has the tag "+v+" was NOT checked")
	b.git("remote", "set-url", "origin", url)

	// With a list of the keys to take, the signature has to be one of theirs.
	if _, err := os.Stat("/usr/bin/ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	signers := filepath.Join(t.TempDir(), "signers")
	key := func(name string) string {
		k := filepath.Join(t.TempDir(), name)
		if out, err := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", k).CombinedOutput(); err != nil {
			t.Skipf("ssh-keygen: %v\n%s", err, out)
		}
		return k
	}
	mine, other := key("mine"), key("other")
	b.git("config", "gpg.ssh.allowedSignersFile", signers)
	check("a list of keys that is not there", true, "NOT checked")
	os.WriteFile(signers, []byte("test@example.test "+readFile(t, other+".pub")), 0o600)
	check("a signature that is none", false, "doesn't pass git verify-tag")
	b.git("-c", "gpg.format=ssh", "-c", "user.signingkey="+mine, "-c", "user.name=test", "-c", "user.email=test@example.test", "tag", "-s", "-f", "-m", v, v)
	b.pushTag(v)
	check("signed with a key that is not on the list", false, "doesn't pass git verify-tag")
	os.WriteFile(signers, []byte("test@example.test "+readFile(t, mine+".pub")), 0o600)
	if out := check("signed with a key that is", true, ""); strings.Contains(out, "NOT checked") {
		t.Errorf("a signature that was checked is called unchecked:\n%s", out)
	}
}

// Neither script builds anything of a commit that is not public.
func TestBuildsAreOfThePublicHistory(t *testing.T) {
	b := newPublishBox(t)
	if out, err := b.run(nil, "--no-upload"); err != nil {
		t.Fatalf("a release of the public history: %v\n%s", err, out)
	}
	(&dockerBox{t, b.root}).commit("not pushed")
	for _, mode := range []string{"--no-upload", "--manifest-only"} {
		out, err := b.run(nil, mode)
		builds, _ := os.ReadFile(filepath.Join(b.out, "builds"))
		if err == nil || !strings.Contains(out, "is not on origin/main") || !strings.Contains(out, "is another commit") || b.signed() != "" || strings.Contains(string(builds), " -o ") {
			t.Errorf("publish.sh %s of a commit that was not pushed: %v\n%s\nbuilds: %s", mode, err, out, builds)
		}
	}
	if out, err := b.run([]string{"SUBSPACE_RELEASE_ANY_COMMIT=1"}, "--no-upload"); err != nil || !strings.Contains(out, "What it gives up: ") || b.signed() == "" {
		t.Errorf("publish.sh with SUBSPACE_RELEASE_ANY_COMMIT=1: %v\n%s", err, out)
	}

	for _, env := range [][]string{nil, {"SUBSPACE_RELEASE_BUILD=native"}} {
		local := append([]string{"NOT_PUSHED=1"}, env...)
		if out, calls, _, err := deployNext(t, false, local, "build"); err == nil || strings.Contains(calls, "release") || !strings.Contains(out, "is not on origin/main") {
			t.Errorf("deploy-next.sh build %v of a commit that was not pushed: %v\n%s", env, err, out)
		}
		if out, _, _, err := deployNext(t, false, append(local, "SUBSPACE_RELEASE_ANY_COMMIT=1"), "build"); err != nil || !strings.Contains(out, "What it gives up: ") {
			t.Errorf("deploy-next.sh build %v with SUBSPACE_RELEASE_ANY_COMMIT=1: %v\n%s", env, err, out)
		}
		// A release has its tag; a commit after one needs none.
		if out, calls, _, err := deployNext(t, false, append([]string{"VERSION=v1.2.3"}, env...), "build"); err == nil || strings.Contains(calls, "release") || !strings.Contains(out, "no tag v1.2.3 here") {
			t.Errorf("deploy-next.sh build %v of a release without a tag: %v\n%s", env, err, out)
		}
		if out, _, _, err := deployNext(t, false, append([]string{"VERSION=v1.2.3-4-gabc"}, env...), "build"); err != nil {
			t.Errorf("deploy-next.sh build %v of a commit on main: %v\n%s", env, err, out)
		}
	}
	// A native build is of what is on disk: a VERSION set by hand doesn't
	// make that the commit.
	if out, calls, _, err := deployNext(t, false, []string{"SUBSPACE_RELEASE_BUILD=native", "ON_DISK=1"}, "build"); err == nil || strings.Contains(calls, "release") || !strings.Contains(out, "uncommitted changes") {
		t.Errorf("a native build of changed files: %v\n%s", err, out)
	}
}
