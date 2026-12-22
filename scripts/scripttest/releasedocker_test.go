// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"archive/tar"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// goVersion reads "1.27.5" as numbers, for comparing.
func goVersion(t *testing.T, s string) [3]int {
	t.Helper()
	var v [3]int
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		t.Fatalf("Go version %q", s)
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			t.Fatalf("Go version %q", s)
		}
		v[i] = n
	}
	return v
}

// The image a release can be built in (deploy/build/Dockerfile) is the same
// wherever it is built only while everything it is made of is named by hash:
// the base image by digest, the Go archives by the SHA-256 go.dev publishes.
// And its Go is not older than the go line of go.mod, which the release
// build refuses to go below: the two are raised together.
func TestBuildImageIsPinned(t *testing.T) {
	text := readFile(t, "../../deploy/build/Dockerfile")
	// Instructions, with continuation lines joined and comments dropped; the
	// body of a here-document is a file's text, not instructions.
	var ins []string
	cur, heredoc := "", ""
	for _, line := range strings.Split(text, "\n") {
		if heredoc != "" {
			if line == heredoc {
				heredoc = ""
			}
			continue
		}
		if strings.HasPrefix(line, "# syntax=") {
			t.Error("a syntax line fetches a Dockerfile frontend that is not pinned")
		}
		if cur == "" && strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		cur += strings.TrimSuffix(line, "\\")
		if strings.HasSuffix(line, "\\") {
			continue
		}
		if m := regexp.MustCompile(`<<-?'?([A-Z]+)'?`).FindStringSubmatch(cur); m != nil {
			heredoc = m[1]
		}
		if strings.TrimSpace(cur) != "" {
			ins = append(ins, strings.Join(strings.Fields(cur), " "))
		}
		cur = ""
	}
	digest := regexp.MustCompile(`^[^ @]+:[^ @]+@sha256:[0-9a-f]{64}$`)
	archive := regexp.MustCompile(`^ADD --checksum=sha256:([0-9a-f]{64}) https://go\.dev/dl/go([0-9.]+)\.linux-(amd64|arm64)\.tar\.gz /go\.tar\.gz$`)
	stages := map[string]bool{}
	sums := map[string]string{}     // arch -> checksum
	versions := map[string]string{} // arch -> Go version
	stage := ""
	for _, in := range ins {
		f := strings.Fields(in)
		switch f[0] {
		case "FROM":
			from := f[1]
			switch {
			case stages[from]:
			case from == "go-${TARGETARCH}":
				if !stages["go-amd64"] || !stages["go-arm64"] {
					t.Error("go-${TARGETARCH} needs the stages go-amd64 and go-arm64")
				}
			case !digest.MatchString(from):
				t.Errorf("%q: the base image is not named by version and digest", in)
			}
			stage = ""
			if len(f) == 4 && f[2] == "AS" {
				stage = f[3]
				stages[stage] = true
			}
		case "ADD":
			m := archive.FindStringSubmatch(in)
			if m == nil {
				t.Errorf("%q: not a Go archive from go.dev with its checksum", in)
				continue
			}
			if stage != "go-"+m[3] {
				t.Errorf("%q is in stage %q, not go-%s", in, stage, m[3])
			}
			sums[m[3]], versions[m[3]] = m[1], m[2]
		case "RUN":
			// busybox has wget; nothing is fetched by a build step.
			if regexp.MustCompile(`\b(wget|curl|nc|apk|apt|apt-get|git|go (get|install|mod))\b`).MatchString(in) {
				t.Errorf("%q: a build step that could fetch something", in)
			}
		}
	}
	if len(sums) != 2 || sums["amd64"] == sums["arm64"] {
		t.Fatalf("want one Go archive each for amd64 and arm64, with checksums of their own: %v", sums)
	}
	if versions["amd64"] != versions["arm64"] {
		t.Errorf("two Go versions: %v", versions)
	}
	m := regexp.MustCompile(`(?m)^go ([0-9.]+)$`).FindStringSubmatch(readFile(t, "../../go.mod"))
	if m == nil {
		t.Fatal("no go line in go.mod")
	}
	have, want := goVersion(t, versions["arm64"]), goVersion(t, m[1])
	for i := range have {
		if have[i] != want[i] {
			if have[i] < want[i] {
				t.Errorf("the image has Go %s, and go.mod asks for at least %s: raise the version and both checksums in deploy/build/Dockerfile", versions["arm64"], m[1])
			}
			break
		}
	}
	if !strings.Contains(text, "\nUSER 65534:65534\n") {
		t.Error("the build in the image runs as root")
	}
}

// dockerBox is a tree of its own with a copy of release-docker.sh, a git
// repository (one commit, then an uncommitted change and an untracked file)
// and a stand-in for docker, first on PATH, that keeps what it was called
// with and the tree it was given, and "builds" the files of built/. Its
// images are files: images/<name> holds the id that name stands for, ids
// lists the ids there are; an image it builds gets the next number as id.
type dockerBox struct {
	t    *testing.T
	root string
}

func newDockerBox(t *testing.T) *dockerBox {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	root, _ := filepath.EvalSymlinks(t.TempDir())
	b := &dockerBox{t, root}
	writeExec(t, filepath.Join(root, "scripts/release-docker.sh"), readFile(t, "../release-docker.sh"))
	writeExec(t, filepath.Join(root, "deploy/build/Dockerfile"), "FROM scratch\n")
	writeExec(t, filepath.Join(root, "committed.txt"), "as committed\n")
	b.git("init", "-q")
	b.git("add", "scripts", "deploy", "committed.txt")
	b.git("-c", "user.name=test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "one")
	writeExec(t, filepath.Join(root, "committed.txt"), "changed since\n")
	writeExec(t, filepath.Join(root, "untracked.txt"), "never added\n")
	writeExec(t, filepath.Join(root, "stubs/docker"), `#!/bin/sh
echo "docker $*" >> "`+root+`/calls"
cd "`+root+`"
case $1 in
build)
	while [ $# -gt 0 ]; do
		case $1 in --iidfile) iid=$2 ;; --tag) tag=$2 ;; esac
		shift
	done
	cat > /dev/null
	n=$(($(cat ids 2>/dev/null | wc -l) + 1))
	printf 'sha256:%064d\n' $n | tee -a ids > "$iid"
	mkdir -p images && cp "$iid" "images/$tag"
	;;
image) # image inspect --format {{.Id}} NAME
	case $5 in
	sha256:*) grep -x "$5" ids 2>/dev/null ;;
	*) cat "images/$5" 2>/dev/null ;;
	esac
	;;
run)
	case "$*" in *"env GOVERSION"*) cat goversion 2>/dev/null || echo go1.99.9; exit 0 ;; esac
	case "$*" in *" releasetool "*) # --releasetool: what it was given, and what the test laid out to give back
		cat > "`+root+`/tool-given.tar"
		cd "`+root+`/tool-out" && tar -cf - .
		exit 0 ;;
	esac
	cat > "`+root+`/given.tar"
	cd "`+root+`/built" && tar -cf - .
	;;
esac
`)
	b.built("the client\n")
	return b
}

func (b *dockerBox) git(args ...string) {
	b.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = b.root
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		b.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// built sets what the stand-in builds: two binaries and their SHA256SUMS,
// which names client as the hash of the client binary.
func (b *dockerBox) built(client string) {
	b.t.Helper()
	dir := filepath.Join(b.root, "built")
	os.RemoveAll(dir)
	writeExec(b.t, filepath.Join(dir, "linux_arm64/subspace"), "the client\n")
	writeExec(b.t, filepath.Join(dir, "linux_arm64/master"), "the master\n")
	writeExec(b.t, filepath.Join(dir, "SHA256SUMS"),
		sha([]byte("the master\n"))+"  ./linux_arm64/master\n"+sha([]byte(client))+"  ./linux_arm64/subspace\n")
}

func (b *dockerBox) run(args ...string) (string, error) {
	b.t.Helper()
	return b.runWith([]string{"PATH=" + filepath.Join(b.root, "stubs") + ":" + os.Getenv("PATH")}, args...)
}

// runWith is run with this PATH (and whatever else env holds) in place of
// the one that has the stand-in docker first.
func (b *dockerBox) runWith(env []string, args ...string) (string, error) {
	b.t.Helper()
	cmd := exec.Command("/bin/sh", append([]string{filepath.Join(b.root, "scripts/release-docker.sh")}, args...)...)
	cmd.Dir = b.t.TempDir() // not the repository: the script finds it from its own path
	cmd.Env = append([]string{"HOME=" + b.t.TempDir(), "TMPDIR=" + b.t.TempDir(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// toolOut lays out what the stand-in gives back for a --releasetool run:
// files under rel/, and the tool's stdout, stderr and exit status.
func (b *dockerBox) toolOut(rc int, stdout, stderr string, rel map[string]string) {
	b.t.Helper()
	dir := filepath.Join(b.root, "tool-out")
	os.RemoveAll(dir)
	writeExec(b.t, filepath.Join(dir, "stdout"), stdout)
	writeExec(b.t, filepath.Join(dir, "stderr"), stderr)
	writeExec(b.t, filepath.Join(dir, "rc"), strconv.Itoa(rc)+"\n")
	os.MkdirAll(filepath.Join(dir, "rel"), 0o755)
	for name, text := range rel {
		writeExec(b.t, filepath.Join(dir, "rel", name), text)
	}
}

// tarFiles reads the regular files of a tar stream, names without a leading "./".
func tarFiles(t *testing.T, r io.Reader) map[string]string {
	t.Helper()
	files := map[string]string{}
	for tr := tar.NewReader(r); ; {
		h, err := tr.Next()
		if err == io.EOF {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			body, _ := io.ReadAll(tr)
			files[strings.TrimPrefix(h.Name, "./")] = string(body)
		}
	}
}

func (b *dockerBox) calls() string {
	c, _ := os.ReadFile(filepath.Join(b.root, "calls"))
	return string(c)
}

// The build in the container gets the commit and nothing else from this
// machine, and its result goes to a new directory under dist: nothing that
// is already there is emptied or replaced.
func TestReleaseDockerBuildsTheCommitIntoANewDirectory(t *testing.T) {
	b := newDockerBox(t)
	keep := filepath.Join(b.root, "dist/next/v1/SHA256SUMS")
	writeExec(t, keep, "another build\n")

	out, err := b.run("v0-test")
	if err != nil || !strings.Contains(out, "uncommitted changes") {
		t.Fatalf("a build: %v\n%s", err, out)
	}
	sums := readFile(t, filepath.Join(b.root, "dist/docker/v0-test/SHA256SUMS"))
	if !strings.Contains(out, sums) || strings.Count(sums, "\n") != 2 {
		t.Errorf("SHA256SUMS was not printed as built:\n%s", out)
	}
	if got := readFile(t, filepath.Join(b.root, "dist/docker/v0-test/linux_arm64/subspace")); got != "the client\n" {
		t.Errorf("the binary in dist is %q", got)
	}
	if readFile(t, keep) != "another build\n" {
		t.Error("another directory of dist was touched")
	}
	// What the container was started with: no network, nothing mounted, and
	// never an image fetched in place of the one built here.
	var run string
	for _, c := range strings.Split(b.calls(), "\n") {
		if strings.HasPrefix(c, "docker run ") && strings.Contains(c, " -i ") { // the build: it reads the tree
			run = c
		}
	}
	for _, want := range []string{" --network none ", " --pull never ", " --rm ", " --cap-drop ALL "} {
		if !strings.Contains(run, want) {
			t.Errorf("the build container runs without%s:\n%s", want, run)
		}
	}
	for _, bad := range []string{" -v ", " --volume", " --mount", " --privileged", " --network host"} {
		if strings.Contains(run, bad) {
			t.Errorf("the build container runs with%s:\n%s", bad, run)
		}
	}
	// The tree it was given is the commit: not the change made since, not the
	// untracked file, not dist.
	given := map[string]string{}
	f, err := os.Open(filepath.Join(b.root, "given.tar"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for tr := tar.NewReader(f); ; {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(tr)
		given[h.Name] = string(body)
	}
	if given["committed.txt"] != "as committed\n" || given["scripts/release-docker.sh"] == "" {
		t.Errorf("the container was not given the commit: %q", given["committed.txt"])
	}
	for name := range given {
		if name == "untracked.txt" || strings.HasPrefix(name, "dist") || strings.HasPrefix(name, "stubs") {
			t.Errorf("the container was given %s, which is not in the commit", name)
		}
	}

	// A directory that is there is refused before anything is built, whether
	// the default or one the caller named, and stays as it was.
	before := b.calls()
	for _, args := range [][]string{{"v0-test"}, {"-o", "dist/next/v1", "v0-test"}, {"-o", "dist/next", "v0-test"}} {
		out, err := b.run(args...)
		if err == nil || !strings.Contains(out, "already there") {
			t.Errorf("%v into a directory that exists: %v\n%s", args, err, out)
		}
	}
	if b.calls() != before || readFile(t, keep) != "another build\n" {
		t.Error("docker ran, or the directory changed, for a build that was refused")
	}
	// Nor is anything outside dist, dist itself, or a path that leaves it.
	for _, d := range []string{"dist", "/tmp/elsewhere", "../dist/x", "dist/../x", "distx", "dist/a//b", "dist/./a"} {
		if out, err := b.run("-o", d, "v0-test"); err == nil || !strings.Contains(out, "under dist") || b.calls() != before {
			t.Errorf("-o %s: %v\n%s", d, err, out)
		}
	}
	// A version becomes a directory name and an argument of release.sh.
	for _, v := range []string{"../v1", "v1 x", "v1'x", ".hidden", "--check-env"} {
		if out, err := b.run("-o", "dist/x", v); err == nil || b.calls() != before {
			t.Errorf("version %q was accepted:\n%s", v, out)
		}
	}
	if _, err := os.Stat(filepath.Join(b.root, "dist/x")); err == nil {
		t.Error("a refused build left a directory")
	}
}

// What comes out of the container is checked against the SHA256SUMS that
// came with it before any of it is put under dist.
func TestReleaseDockerChecksWhatTheContainerBuilt(t *testing.T) {
	b := newDockerBox(t)
	b.built("another client\n")
	out, err := b.run("v0-test")
	if err == nil || !strings.Contains(out, "does not match its line in SHA256SUMS") {
		t.Fatalf("a binary that is not the one SHA256SUMS names: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(b.root, "dist")); err == nil {
		t.Error("a build that failed its check left something in dist")
	}
	b.built("the client\n")
	if err := os.Symlink("subspace", filepath.Join(b.root, "built/linux_arm64/link")); err != nil {
		t.Fatal(err)
	}
	out, err = b.run("v0-test")
	if err == nil || !strings.Contains(out, "neither a file nor a directory") {
		t.Fatalf("a link among the files: %v\n%s", err, out)
	}
	os.Remove(filepath.Join(b.root, "built/linux_arm64/link"))
	writeExec(t, filepath.Join(b.root, "built/linux_arm64/extra"), "not listed\n")
	out, err = b.run("v0-test")
	if err == nil || !strings.Contains(out, "not the ones SHA256SUMS lists") {
		t.Fatalf("a file SHA256SUMS does not list: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(b.root, "dist")); err == nil {
		t.Error("a build that failed its check left something in dist")
	}
}

// Two lists of hashes are compared by file, whichever way the directories
// are named (release.sh: ./linux_arm64/, deploy-next.sh: linux-arm64/); a
// file that differs or is missing is shown and fails.
func TestReleaseDockerCompare(t *testing.T) {
	b := newDockerBox(t)
	a, c := sha([]byte("a")), sha([]byte("c"))
	write := func(name, text string) string {
		p := filepath.Join(b.root, "lists", name)
		writeExec(t, p, text)
		return p
	}
	ours := write("ours", a+"  ./linux_arm64/subspace\n"+c+"  ./darwin_arm64/subspace\n")
	same := write("same", c+"  darwin-arm64/subspace\n"+a+"  linux-arm64/subspace\n"+a+"  install-master.sh\n")
	out, err := b.run("--compare", ours, same)
	if err != nil || !strings.Contains(out, "all 2 files") || !strings.Contains(out, "only there "+a+"  install-master.sh") {
		t.Errorf("the same binaries under other names: %v\n%s", err, out)
	}
	other := write("other", a+"  linux-arm64/subspace\n"+a+"  darwin-arm64/subspace\n")
	out, err = b.run("--compare", ours, other)
	var exit *exec.ExitError
	if !asExit(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(out, "DIFFERENT  "+c+"  darwin_arm64/subspace") ||
		!strings.Contains(out, a+"  in ") || !strings.Contains(out, "1 of 2 files differ") {
		t.Errorf("one binary differs: %v\n%s", err, out)
	}
	fewer := write("fewer", a+"  linux-arm64/subspace\n")
	out, err = b.run("--compare", ours, fewer)
	if !asExit(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(out, "MISSING    "+c+"  darwin_arm64/subspace") {
		t.Errorf("one binary is missing: %v\n%s", err, out)
	}
	for _, text := range []string{"", "not a list\n", a[:60] + "  ./linux_arm64/subspace\n"} {
		if out, err := b.run("--compare", ours, write("bad", text)); err == nil || strings.Contains(out, "all ") {
			t.Errorf("compared with %q: %v\n%s", text, err, out)
		}
		if out, err := b.run("--compare", write("bad", text), ours); err == nil || strings.Contains(out, "all ") {
			t.Errorf("compared %q: %v\n%s", text, err, out)
		}
	}
	// A build compared with the list of another: the result stays, and the
	// exit status says whether they agree.
	b.built("the client\n")
	out, err = b.run("-c", filepath.Join(b.root, "built/SHA256SUMS"), "v0-same")
	if err != nil || !strings.Contains(out, "all 2 files") {
		t.Errorf("a build compared with its own list: %v\n%s", err, out)
	}
	out, err = b.run("-c", other, "v0-other")
	if !asExit(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(out, "DIFFERENT") {
		t.Errorf("a build compared with another's list: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(b.root, "dist/docker/v0-other/SHA256SUMS")); err != nil {
		t.Error("the build that differed is not there to look at")
	}
	if out, err := b.run("-c", filepath.Join(b.root, "no-such-file"), "v0-none"); err == nil || strings.Contains(b.calls(), "v0-none") {
		t.Errorf("a list that is not there was found after the build, not before:\n%s", out)
	}
}

func asExit(err error, target **exec.ExitError) bool {
	e, ok := err.(*exec.ExitError)
	if ok {
		*target = e
	}
	return ok
}

// scripts/releasetool runs in the image too: it is given the commit and a
// copy of the release directory, with no network and nothing mounted, and
// only the one file a command writes comes back into the directory.
func TestReleaseDockerRunsReleasetoolInTheImage(t *testing.T) {
	b := newDockerBox(t)
	rel := filepath.Join(b.root, "dist/release/v1")
	client := filepath.Join(rel, "linux-arm64/subspace")
	writeExec(t, client, "the client\n")
	writeExec(t, filepath.Join(rel, "manifest.sig.ed25519"), "a signature\n")
	const manifest = "{\"version\":\"v1\"}"

	// manifest: the manifest comes back; a binary the container changed does not.
	b.toolOut(0, "", "", map[string]string{"manifest.json": manifest, "linux-arm64/subspace": "changed in the container\n"})
	out, err := b.run("--releasetool", "manifest", "v1", rel, "0123abc")
	if err != nil {
		t.Fatalf("releasetool manifest: %v\n%s", err, out)
	}
	if readFile(t, filepath.Join(rel, "manifest.json")) != manifest || readFile(t, client) != "the client\n" ||
		readFile(t, filepath.Join(rel, "manifest.sig.ed25519")) != "a signature\n" {
		t.Error("after manifest, the release directory is not what it was plus the manifest")
	}
	// The last call, whole: what the container runs is a script of many lines.
	calls := b.calls()
	run := strings.TrimSpace(calls[strings.LastIndex(calls, "\ndocker run ")+1:])
	if !strings.HasSuffix(run, " releasetool manifest v1 /tmp/w/rel 0123abc") {
		t.Errorf("the tool was not asked for the manifest of its copy:\n%s", run)
	}
	for _, want := range []string{" --network none ", " --pull never ", " --rm ", " --cap-drop ALL "} {
		if !strings.Contains(run, want) {
			t.Errorf("the tool's container runs without%s:\n%s", want, run)
		}
	}
	for _, bad := range []string{" -v ", " --volume", " --mount", " --privileged", b.root + "/dist"} {
		if strings.Contains(run, bad) {
			t.Errorf("the tool's container runs with%s:\n%s", bad, run)
		}
	}
	f, err := os.Open(filepath.Join(b.root, "tool-given.tar"))
	if err != nil {
		t.Fatal(err)
	}
	given := tarFiles(t, f)
	f.Close()
	src, dir := tarFiles(t, strings.NewReader(given["src.tar"])), tarFiles(t, strings.NewReader(given["rel.tar"]))
	if src["committed.txt"] != "as committed\n" || src["untracked.txt"] != "" || dir["linux-arm64/subspace"] != "the client\n" || len(given) != 2 {
		t.Errorf("the tool was given %d files; the commit's committed.txt is %q, the release's client %q", len(given), src["committed.txt"], dir["linux-arm64/subspace"])
	}

	// show: what the tool prints is printed; nothing is written.
	b.toolOut(0, "release v1, SHA-256 of each client:\n", "", map[string]string{"manifest.json": "another"})
	out, err = b.run("--releasetool", "show", rel)
	if err != nil || !strings.Contains(out, "release v1, SHA-256 of each client:") || readFile(t, filepath.Join(rel, "manifest.json")) != manifest {
		t.Errorf("releasetool show: %v\n%s", err, out)
	}
	// verify that fails: its words and its exit status, and nothing written.
	b.toolOut(1, "", "releasetool: signature does not verify\n", map[string]string{"manifest.json": "another"})
	out, err = b.run("--releasetool", "verify", rel)
	var exit *exec.ExitError
	if !asExit(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(out, "signature does not verify") ||
		readFile(t, filepath.Join(rel, "manifest.json")) != manifest {
		t.Errorf("releasetool verify that fails: %v\n%s", err, out)
	}
	// add: the file its entry names goes in with the rest, and the client it
	// becomes comes back.
	other := filepath.Join(b.root, "elsewhere/subspace@v1.exe")
	writeExec(t, other, "a client built elsewhere\n")
	hash := sha([]byte("a client built elsewhere\n"))
	b.toolOut(0, "", "", map[string]string{"windows-amd64/subspace": "a client built elsewhere\n"})
	out, err = b.run("--releasetool", "add", rel, "windows-amd64="+other+"@"+hash)
	if err != nil || readFile(t, filepath.Join(rel, "windows-amd64/subspace")) != "a client built elsewhere\n" {
		t.Fatalf("releasetool add: %v\n%s", err, out)
	}
	if !strings.Contains(b.calls(), " releasetool add /tmp/w/rel windows-amd64=/tmp/w/extra@"+hash+"\n") {
		t.Errorf("add was not asked for the copy of the file:\n%s", b.calls())
	}
	f, _ = os.Open(filepath.Join(b.root, "tool-given.tar"))
	given = tarFiles(t, f)
	f.Close()
	if given["extra"] != "a client built elsewhere\n" {
		t.Errorf("the file to add was not given to the tool: %q", given["extra"])
	}

	// Refused before anything runs: commands that are not for the image, a
	// directory that is not there, a file to add that is not there.
	before := b.calls()
	for _, args := range [][]string{{"testsign", "keys", rel}, {"manifest", "v1"}, {"show", filepath.Join(b.root, "dist/release/none")},
		{"show"}, {"add", rel, "windows-amd64"}, {"add", rel, "windows-amd64=" + filepath.Join(b.root, "no-such-file") + "@" + hash}} {
		if out, err := b.run(append([]string{"--releasetool"}, args...)...); err == nil || strings.Contains(b.calls()[len(before):], "docker run -i") {
			t.Errorf("--releasetool %v: %v\n%s", args, err, out)
		}
	}
}

// planted gives the image name a build would use to an image with this id,
// as a compose file or a docker load could, and returns the name.
func (b *dockerBox) planted(id string) string {
	b.t.Helper()
	out, err := b.run("--image")
	name, _, _ := strings.Cut(out[strings.LastIndex(strings.TrimSpace(out), "\n")+1:], " ")
	if err != nil || !strings.HasPrefix(name, "subspace-build:") {
		b.t.Fatalf("--image: %v\n%s", err, out)
	}
	writeExec(b.t, filepath.Join(b.root, "images", name), id+"\n")
	ids, _ := os.ReadFile(filepath.Join(b.root, "ids"))
	writeExec(b.t, filepath.Join(b.root, "ids"), string(ids)+id+"\n")
	return name
}

// The image is run by the id it had when the script built it, never by its
// name: another image that has the name is not used.
func TestReleaseDockerRunsTheImageItBuilt(t *testing.T) {
	b := newDockerBox(t)
	const first, other = "sha256:0000000000000000000000000000000000000000000000000000000000000001", "sha256:00000000000000000000000000000000000000000000000000000000000000ff"
	builds := func() int { return strings.Count(b.calls(), "docker build ") }
	// Nothing is run by name, and nothing but the image given.
	ranOnly := func(when, calls, id string) {
		t.Helper()
		n := 0
		for _, c := range strings.Split(calls, "\n") {
			if strings.HasPrefix(c, "docker run ") {
				n++
				if !strings.Contains(c, " "+id+" ") || strings.Contains(c, "subspace-build:") {
					t.Errorf("%s: a container of another image:\n%s", when, c)
				}
			}
		}
		if n == 0 {
			t.Errorf("%s: nothing ran", when)
		}
	}

	// An image that has the name before the script ever built one.
	name := b.planted(other)
	os.Remove(filepath.Join(b.root, ".git/subspace-build-image"))
	os.Remove(filepath.Join(b.root, "ids"))
	os.Remove(filepath.Join(b.root, "calls"))
	writeExec(t, filepath.Join(b.root, "images", name), other+"\n")
	out, err := b.run("v0-first")
	if err != nil || !strings.Contains(out, "("+other+") is not one this script built") || builds() != 1 {
		t.Fatalf("a name that was there first: %v, %d builds\n%s", err, builds(), out)
	}
	ranOnly("a name that was there first", b.calls(), first)
	if !strings.Contains(b.calls(), "docker build --no-cache ") {
		t.Error("the image was built from Docker's cache")
	}

	// Built and recorded: not built again.
	if out, err := b.run("v0-second"); err != nil || builds() != 1 {
		t.Errorf("a second build: %v, %d builds of the image\n%s", err, builds(), out)
	}
	// The name moved to another image afterwards: said, and not used.
	b.planted(other)
	before := len(b.calls())
	out, err = b.run("v0-third")
	if err != nil || builds() != 1 || !strings.Contains(out, "named "+name+" now ("+other+") is not one this script built") {
		t.Errorf("a name that moved: %v, %d builds\n%s", err, builds(), out)
	}
	ranOnly("a name that moved", b.calls()[before:], first)
	before = len(b.calls())
	b.toolOut(0, "shown\n", "", nil)
	writeExec(t, filepath.Join(b.root, "dist/release/v1/linux-arm64/subspace"), "the client\n")
	if out, err := b.run("--releasetool", "show", filepath.Join(b.root, "dist/release/v1")); err != nil {
		t.Errorf("releasetool: %v\n%s", err, out)
	}
	ranOnly("releasetool, a name that moved", b.calls()[before:], first)

	// The image is gone (docker rmi), or the record is not an id: built again.
	os.Remove(filepath.Join(b.root, "ids"))
	if out, err := b.run("v0-fourth"); err != nil || builds() != 2 {
		t.Errorf("after the image was removed: %v, %d builds\n%s", err, builds(), out)
	}
	writeExec(t, filepath.Join(b.root, ".git/subspace-build-image"), name+" "+name+"\n")
	before = len(b.calls())
	if out, err := b.run("v0-fifth"); err != nil || builds() != 3 {
		t.Errorf("a record that is not an id: %v, %d builds\n%s", err, builds(), out)
	}
	ranOnly("a record that is not an id", b.calls()[before:], "sha256:0000000000000000000000000000000000000000000000000000000000000002")
	if rec := readFile(t, filepath.Join(b.root, ".git/subspace-build-image")); strings.Count(rec, "\n") != 1 {
		t.Errorf("the record holds more than the one image:\n%s", rec)
	}
}

// The tree the container gets is the commit's, whatever this repository's
// own settings make of it: attributes and filters in .git, a replacement
// for the commit, an object file whose content was changed.
func TestReleaseDockerExportsTheCommitItself(t *testing.T) {
	b := newDockerBox(t)
	given := func(version string) string {
		t.Helper()
		if out, err := b.run(version); err != nil {
			t.Fatalf("%s: %v\n%s", version, err, out)
		}
		f, err := os.Open(filepath.Join(b.root, "given.tar"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		return tarFiles(t, f)["committed.txt"]
	}
	b.git("config", "filter.x.smudge", "sed s/committed/filtered/")
	b.git("config", "filter.x.clean", "cat")
	writeExec(t, filepath.Join(b.root, ".git/info/attributes"), "committed.txt filter=x\n")
	if got := given("v0-filter"); got != "as committed\n" {
		t.Errorf("with a filter in .git the container was given %q", got)
	}
	os.Remove(filepath.Join(b.root, ".git/info/attributes"))

	b.git("-c", "user.name=test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false", "commit", "-q", "-am", "two")
	b.git("replace", "HEAD~1", "HEAD")
	b.git("reset", "-q", "--soft", "HEAD~1")
	if got := given("v0-replaced"); got != "as committed\n" {
		t.Errorf("with a replacement for the commit the container was given %q", got)
	}
	b.git("replace", "-d", "HEAD")

	// An object file is named by the hash of its content; one that is not
	// what its name says is refused.
	object := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = b.root
		id, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return filepath.Join(b.root, ".git/objects", string(id[:2]), strings.TrimSpace(string(id[2:])))
	}
	writeExec(t, filepath.Join(b.root, "committed.txt"), "changed since\n")
	changed, err := os.ReadFile(object("hash-object", "-w", "committed.txt"))
	if err != nil {
		t.Fatal(err)
	}
	was := object("rev-parse", "HEAD:committed.txt")
	os.Chmod(was, 0o644)
	if err := os.WriteFile(was, changed, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := b.run("v0-object"); err == nil || !strings.Contains(out, "can't copy commit") {
		t.Errorf("an object that is not what its name says: %v\n%s", err, out)
	}
}

// What the image built is compared with a build by this machine's own
// toolchain, where it has one scripts/release.sh takes, before any of it is
// put under dist.
func TestReleaseDockerChecksTheImageAgainstThisMachine(t *testing.T) {
	b := newDockerBox(t)
	goBin := fakeToolchain(t, "same")
	writeExec(t, filepath.Join(b.root, "scripts/release.sh"), readFile(t, "../release.sh"))
	writeExec(t, filepath.Join(b.root, "go.mod"), "module example.test\n\ngo 1.99.9\n")
	b.git("add", "scripts/release.sh", "go.mod")
	b.git("-c", "user.name=test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "release.sh")
	writeExec(t, filepath.Join(b.root, "goversion"), "go1.0.0\n") // as the toolchain's
	path := "PATH=" + filepath.Join(b.root, "stubs") + ":" + os.Getenv("PATH")
	env := []string{path, "SUBSPACE_RELEASE_GO=" + goBin, "SUBSPACE_RELEASE_GO_OWNER=self"}
	inDist := func(version string) bool {
		_, err := os.Stat(filepath.Join(b.root, "dist/docker", version))
		return err == nil
	}

	// The image gives what this machine builds.
	native, out, err := runRelease(t, goBin, "v0-test")
	if err != nil {
		t.Fatalf("release.sh: %v\n%s", err, out)
	}
	os.RemoveAll(filepath.Join(b.root, "built"))
	if err := os.CopyFS(filepath.Join(b.root, "built"), os.DirFS(filepath.Join(native, "dist"))); err != nil {
		t.Fatal(err)
	}
	if out, err := b.runWith(env, "v0-same"); err != nil || !strings.Contains(out, "cross-checked: ") || !inDist("v0-same") {
		t.Errorf("the same files from both: %v\n%s", err, out)
	}

	// The image gives something else, with a list of hashes to match.
	b.built("the client\n")
	out, err = b.runWith(env, "v0-other")
	if err == nil || !strings.Contains(out, "built different files") || !strings.Contains(out, "DIFFERENT") || inDist("v0-other") {
		t.Errorf("other files from the image: %v\n%s", err, out)
	}
	if out, err := b.runWith(append(env, "SUBSPACE_RELEASE_CROSSCHECK=no"), "v0-unasked"); err != nil || strings.Contains(out, "cross-checked") {
		t.Errorf("SUBSPACE_RELEASE_CROSSCHECK=no: %v\n%s", err, out)
	}

	// Without a toolchain of the image's version, or for a commit with
	// another release.sh, there is nothing to compare with: said, and
	// refused if the comparison was asked for.
	left := func(why, version string, env []string, args ...string) {
		t.Helper()
		if out, err := b.runWith(env, append(args, version)...); err != nil || !strings.Contains(out, "NOT cross-checked") || !strings.Contains(out, why) {
			t.Errorf("%s: %v\n%s", why, err, out)
		}
		out, err := b.runWith(append(env, "SUBSPACE_RELEASE_CROSSCHECK=require"), append(args, version+"-required")...)
		if err == nil || !strings.Contains(out, why) || inDist(version+"-required") {
			t.Errorf("%s, SUBSPACE_RELEASE_CROSSCHECK=require: %v\n%s", why, err, out)
		}
	}
	left("not this checkout's", "v0-older-commit", env, "-r", "HEAD~1")
	left("no toolchain", "v0-no-go", []string{path, "SUBSPACE_RELEASE_GO=" + filepath.Join(b.root, "no-go")})
	writeExec(t, filepath.Join(b.root, "goversion"), "go1.0.1\n")
	left("another version", "v0-other-go", env)
	if out, err := b.runWith(append(env, "SUBSPACE_RELEASE_CROSSCHECK=yes"), "v0-bad"); err == nil || !strings.Contains(out, "auto, require or no") {
		t.Errorf("SUBSPACE_RELEASE_CROSSCHECK=yes: %v\n%s", err, out)
	}
}

// SUBSPACE_DOCKER names the docker to run when PATH has none (publish.sh
// works with the system's own tools and names it this way).
func TestReleaseDockerRunsTheDockerItIsTold(t *testing.T) {
	b := newDockerBox(t)
	path := "PATH=/usr/bin:/bin:/usr/sbin:/sbin"
	if out, err := b.runWith([]string{path}, "--image"); err == nil || !strings.Contains(out, "no docker") {
		t.Skipf("this machine has a docker in the system's own directories: %v\n%s", err, out)
	}
	out, err := b.runWith([]string{path, "SUBSPACE_DOCKER=" + filepath.Join(b.root, "stubs/docker")}, "--image")
	if err != nil || !strings.Contains(out, "go1.99.9") || !strings.Contains(b.calls(), "docker info") {
		t.Errorf("with SUBSPACE_DOCKER: %v\n%s", err, out)
	}
	for _, bad := range []string{"stubs/docker", filepath.Join(b.root, "stubs/none")} {
		if out, err := b.runWith([]string{path, "SUBSPACE_DOCKER=" + bad}, "--image"); err == nil || !strings.Contains(out, "SUBSPACE_DOCKER") {
			t.Errorf("SUBSPACE_DOCKER=%s: %v\n%s", bad, err, out)
		}
	}
}

// publish.sh builds and runs releasetool in the image unless told to build
// natively, and names the docker it looked up once.
func TestPublishBuildsInTheImage(t *testing.T) {
	text := readFile(t, "../publish.sh")
	for _, want := range []string{
		"build=$" + "{SUBSPACE_RELEASE_BUILD:-docker}",
		"for tool in aws ykman subspace docker; do",
		"SUBSPACE_DOCKER=$" + "{docker_bin:?",
		"release_docker -r \"$commit\" --releasetool \"$@\"",
		"scripts/release.sh --releasetool \"$@\"",
		"release_docker -r \"$commit\" -o \"$built\" \"$version\"",
		"built=dist/release/.build-$version",
		"release_docker --image",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("publish.sh lacks %q", want)
		}
	}
}
