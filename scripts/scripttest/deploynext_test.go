// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// ---- deploy/next templates ----

// The KEK and the backups are read by the master's instance role or by a
// session signed in with MFA, whatever IAM policy the caller has; nothing
// in either policy allows, and nothing in the way of the stack's own
// updates is refused unless the switch for it is on.
func TestNextKekAndBackupPolicies(t *testing.T) {
	tmpl := readFile(t, "../../deploy/next/base.yaml")
	role := `- !Sub "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/${MasterStack}-InstanceRole-*"`
	mfa := `BoolIfExists: { "aws:MultiFactorAuthPresent": "false" }`

	kek := resource(t, tmpl, "KekPolicy")
	st := statements(t, kek)
	read := st["ReadByMasterHostOrMfa"]
	for _, want := range []string{"Effect: Deny", `Principal: "*"`, "Action: secretsmanager:GetSecretValue\n", "ArnNotLike:", `"aws:PrincipalArn":`, role, mfa} {
		if !strings.Contains(read, want) {
			t.Errorf("KekPolicy ReadByMasterHostOrMfa: no %q", want)
		}
	}
	replicas, _, _ := strings.Cut(st["NoReplicas"], "\n          #")
	if !hasAction(replicas, "secretsmanager:ReplicateSecretToRegions") || strings.Contains(replicas, "Condition") {
		t.Error("KekPolicy NoReplicas must refuse replicas to everyone")
	}
	if strings.Contains(kek, "Effect: Allow") {
		t.Error("KekPolicy must only deny")
	}
	for _, want := range []string{"DeletionPolicy: RetainExceptOnCreate", "SecretId: !Ref Kek", "BlockPublicPolicy: true"} {
		if !strings.Contains(kek, want) {
			t.Errorf("KekPolicy: no %q", want)
		}
	}
	// What would stop a stack update made without MFA is behind the switch,
	// which is off unless asked for.
	strict, _, ok := strings.Cut(kek, "            - Sid: ChangesNeedMfa\n")
	if !ok || !strings.HasSuffix(strict, "          - !If\n            - StrictKek\n") {
		t.Error("KekPolicy ChangesNeedMfa must sit inside !If StrictKek")
	}
	for _, a := range []string{"PutResourcePolicy", "DeleteResourcePolicy", "PutSecretValue", "DeleteSecret"} {
		if strings.Contains(strict, "secretsmanager:"+a) {
			t.Errorf("KekPolicy refuses %s outside the StrictKek switch", a)
		}
	}
	if !strings.Contains(tmpl, "  KekChangesNeedMfa:\n    Type: String\n    Default: \"false\"\n") {
		t.Error("KekChangesNeedMfa must default to false")
	}

	bucket := resource(t, tmpl, "BucketPolicy")
	bs := statements(t, bucket)
	back := bs["BackupsReadByMasterHostOrMfa"]
	for _, want := range []string{"Effect: Deny", `Action: "s3:GetObject*"`, `Resource: !Sub "${Bucket.Arn}/backups/*"`, role, mfa} {
		if !strings.Contains(back, want) {
			t.Errorf("BucketPolicy BackupsReadByMasterHostOrMfa: no %q", want)
		}
	}
	keep := bs["BackupVersionsStay"]
	if !hasAction(keep, "s3:DeleteObjectVersion") || !strings.Contains(keep, `Resource: !Sub "${Bucket.Arn}/backups/*"`) || !strings.Contains(keep, mfa) {
		t.Error("BucketPolicy BackupVersionsStay must refuse deleting backup versions without MFA")
	}
	if _, ok := bs["TLSOnly"]; !ok || len(bs) != 3 {
		t.Errorf("BucketPolicy has %d statements, want TLSOnly and the two for backups", len(bs))
	}
	// Uploads (the backup timer, `push`), listing and artifacts/ stay as
	// the callers' IAM policies have them.
	for _, s := range []string{back, keep} {
		for _, no := range []string{"PutObject", "ListBucket", "artifacts", "s3:*", "PutBucketPolicy", "DeleteBucketPolicy"} {
			if strings.Contains(s, no) {
				t.Errorf("a backup statement of BucketPolicy mentions %s", no)
			}
		}
	}
	if strings.Contains(bucket, "Effect: Allow") || !strings.Contains(bucket, "DeletionPolicy: Retain\n") {
		t.Error("BucketPolicy must only deny, and stay with the bucket when the stack goes")
	}
	// The value of the secret is tied to these properties: they are as
	// they were when the first stack was made.
	for _, want := range []string{"PasswordLength: 64", "ExcludeUppercase: true", "ExcludePunctuation: true", "IncludeSpace: false",
		"RequireEachIncludedType: false", "ExcludeCharacters: ghijklmnopqrstuvwxyz"} {
		if !strings.Contains(resource(t, tmpl, "Kek"), "        "+want+"\n") {
			t.Errorf("Kek GenerateSecretString: %q changed", want)
		}
	}
}

// Only the master's role reads the KEK and the backups; every role is the
// "InstanceRole" the base stack's policies name, and none reads Parameter
// Store.
func TestNextHostRoles(t *testing.T) {
	tmpl := readFile(t, "../../deploy/next/host.yaml")
	role := resource(t, tmpl, "InstanceRole")
	common, master, ok := strings.Cut(role, "          - IsMaster\n")
	if !ok {
		t.Fatal("InstanceRole has no IsMaster part")
	}
	for _, no := range []string{"secretsmanager", "backups/", "s3:PutObject", "s3:ListBucket", "kms:"} {
		if strings.Contains(common, no) {
			t.Errorf("every host's role mentions %s: only the master's may", no)
		}
	}
	if !strings.Contains(master, "Action: secretsmanager:GetSecretValue\n") || !strings.Contains(master, `"arn:${AWS::Partition}:s3:::${B}/backups/*"`) {
		t.Error("the master's role no longer reads the KEK and the backups")
	}
	deny, _, _ := strings.Cut(common[strings.Index(common, "PolicyName: no-parameter-store"):], "        - !If")
	for _, want := range []string{"Effect: Deny", "ssm:GetParameter,", "ssm:GetParameters,", "ssm:GetParametersByPath,", "ssm:GetParameterHistory]", `Resource: "*"`} {
		if !strings.Contains(deny, want) {
			t.Errorf("no-parameter-store: no %q", want)
		}
	}
	if strings.Count(role, "Effect: Allow") != 5 || strings.Contains(role, `Action: "*"`) || strings.Contains(role, "iam:PassRole") {
		t.Error("InstanceRole's allow statements changed: check them against deploy/next/base.yaml's policies")
	}
}

// With the new parameters left empty the kept stack's template says what
// it said before: every use of them sits behind its condition.
func TestOldStackNamesTheNewKekAndBucketOnlyWhenAsked(t *testing.T) {
	tmpl := readFile(t, "../../deploy/aws/hyperspace.yaml")
	_, res, _ := strings.Cut(tmpl, "\nResources:\n")
	lines := strings.Split(res, "\n")
	uses := 0
	for i, l := range lines {
		cond := ""
		switch {
		case strings.Contains(l, "NextKekArn") || strings.Contains(l, "NextKekNamePrefix"):
			cond = "HasNextKek"
		case strings.Contains(l, "NextBucketName"):
			cond = "HasNextBucket"
		default:
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		uses++
		if !strings.Contains(l, "!If ["+cond+",") && (i == 0 || strings.TrimSpace(lines[i-1]) != "- "+cond) {
			t.Errorf("hyperspace.yaml uses a deploy/next name outside !If %s: %s", cond, strings.TrimSpace(l))
		}
	}
	if uses < 10 {
		t.Errorf("only %d uses of the deploy/next names: trail, guard and four alert rules are expected", uses)
	}
	for _, def := range []string{"  NextKekArn:\n    Type: String\n    Default: \"\"\n", "  NextBucketName:\n    Type: String\n    Default: \"\"\n",
		"  ReleaseKeyChangesNeedMfa:\n    Type: String\n    Default: \"false\"\n", "  NextKekNamePrefix:\n    Type: String\n    Default: \"Kek-\"\n"} {
		if !strings.Contains(tmpl, def) {
			t.Errorf("hyperspace.yaml: parameter default changed, want %q", def)
		}
	}
	// "Kek-" is how CloudFormation starts the name of deploy/next's secret.
	if !strings.Contains(readFile(t, "../../deploy/next/base.yaml"), "\n  Kek:\n    Type: AWS::SecretsManager::Secret\n") {
		t.Error("deploy/next/base.yaml no longer calls the secret Kek: NextKekNamePrefix's default is wrong")
	}
	guard := statements(t, resource(t, tmpl, "OperatorIamGuard"))
	for _, sid := range []string{"NoTamperWithoutMfa", "NoTamperWithStaleMfa"} {
		for _, want := range []string{"- !If [HasNextKek, !Ref NextKekArn, !Ref AWS::NoValue]",
			`- !If [HasNextBucket, !Sub "arn:${AWS::Partition}:s3:::${NextBucketName}", !Ref AWS::NoValue]`,
			"secretsmanager:PutResourcePolicy", "secretsmanager:DeleteResourcePolicy", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy"} {
			if !strings.Contains(guard[sid], want) {
				t.Errorf("OperatorIamGuard %s: no %q", sid, want)
			}
		}
	}
	// The release keys' own rule: in both key policies, behind its switch.
	for _, key := range []string{"ReleaseKeyEd25519", "ReleaseKeyMLDSA"} {
		k := resource(t, tmpl, key)
		before, after, ok := strings.Cut(k, "            - Sid: PolicyAndStateChangesNeedMfa\n")
		if !ok || !strings.HasSuffix(before, "          - !If\n            - ReleaseKeysStrict\n") {
			t.Errorf("%s: PolicyAndStateChangesNeedMfa must sit inside !If ReleaseKeysStrict", key)
			continue
		}
		for _, want := range []string{"Effect: Deny", `Principal: { AWS: "*" }`, "Action: [kms:PutKeyPolicy, kms:ScheduleKeyDeletion, kms:DisableKey]",
			`BoolIfExists: { "aws:MultiFactorAuthPresent": "false" }`, "- !Ref AWS::NoValue"} {
			if !strings.Contains(after, want) {
				t.Errorf("%s PolicyAndStateChangesNeedMfa: no %q", key, want)
			}
		}
		if strings.Contains(after, "kms:Sign") {
			t.Errorf("%s: the MFA statement must not touch signing (a role session carries no MFA)", key)
		}
	}
}

// Every name a template refers to is defined in it: a !Ref, a !GetAtt, a
// ${} inside !Sub, the condition of an !If or of a resource. (A check of
// the text, not a YAML parser: it catches the misspelled name, which
// CloudFormation would refuse only when the stack is updated.)
func TestTemplateReferences(t *testing.T) {
	section := regexp.MustCompile(`(?m)^([A-Z][A-Za-z]+):`)
	entry := regexp.MustCompile(`(?m)^  ([A-Za-z0-9]+):`)
	ref := regexp.MustCompile(`!Ref "?([A-Za-z0-9:]+)|!GetAtt "?([A-Za-z0-9]+)\.|\$\{([A-Za-z0-9:]+)[.}]`)
	cond := regexp.MustCompile(`!If \[([A-Za-z0-9]+),|!If\n\s+- ([A-Za-z0-9]+)\n|\n    Condition: ([A-Za-z0-9]+)\n|!Condition ([A-Za-z0-9]+)`)
	for _, f := range []string{"../../deploy/next/base.yaml", "../../deploy/next/host.yaml", "../../deploy/aws/hyperspace.yaml",
		"../../deploy/aws/instance-guard.yaml", "../../deploy/aws/iam-alerts.yaml"} {
		tmpl := readFile(t, f)
		if strings.Contains(tmpl, "\t") {
			t.Errorf("%s: a tab", f)
		}
		defined := map[string]map[string]bool{}
		heads := section.FindAllStringSubmatchIndex(tmpl, -1)
		for i, h := range heads {
			end := len(tmpl)
			if i+1 < len(heads) {
				end = heads[i+1][0]
			}
			names := map[string]bool{}
			for _, m := range entry.FindAllStringSubmatch(tmpl[h[1]:end], -1) {
				names[m[1]] = true
			}
			defined[tmpl[h[2]:h[3]]] = names
		}
		if len(defined["Resources"]) == 0 {
			t.Errorf("%s: no resources", f)
			continue
		}
		known := func(n string) bool {
			return strings.HasPrefix(n, "AWS::") || defined["Parameters"][n] || defined["Resources"][n]
		}
		for _, m := range ref.FindAllStringSubmatchIndex(tmpl, -1) {
			name, local := "", false
			for g := 1; g <= 3; g++ {
				if m[2*g] >= 0 {
					name = tmpl[m[2*g]:m[2*g+1]]
					local = g == 3
				}
			}
			if known(name) {
				continue
			}
			// A variable of the !Sub it stands in: given a few lines below.
			rest := tmpl[m[1]:]
			if len(rest) > 400 {
				rest = rest[:400]
			}
			if local && (strings.Contains(rest, "{ "+name+": ") || strings.Contains(rest, "- "+name+": ")) {
				continue
			}
			line := 1 + strings.Count(tmpl[:m[0]], "\n")
			if l := strings.Split(tmpl, "\n")[line-1]; strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			t.Errorf("%s:%d refers to %q, which the template doesn't define", f, line, name)
		}
		for _, m := range cond.FindAllStringSubmatch(tmpl, -1) {
			for _, name := range m[1:] {
				if name != "" && !defined["Conditions"][name] {
					t.Errorf("%s: condition %q is not defined", f, name)
				}
			}
		}
		if strings.Count(tmpl, "[") != strings.Count(tmpl, "]") || strings.Count(tmpl, "{") != strings.Count(tmpl, "}") {
			t.Errorf("%s: unbalanced brackets or braces", f)
		}
	}
}

// ---- the install scripts, run against a directory tree of their own ----

type hostBox struct {
	t    *testing.T
	root string
	sums string // SHA256SUMS as built
}

func writeExec(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
}

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// newHostBox makes a host: a root directory the script's absolute paths are
// moved under, a bucket holding a build (the files given, plus SHA256SUMS),
// and stand-ins first on PATH for every command that would change a real
// host. Each stand-in appends what it was asked to $ROOT/log.
func newHostBox(t *testing.T, artifacts map[string]string) *hostBox {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}
	root := t.TempDir()
	b := &hostBox{t: t, root: root}
	var names []string
	for name := range artifacts {
		names = append(names, name)
	}
	for _, name := range names {
		writeExec(t, filepath.Join(root, "bucket/artifacts/v1", name), artifacts[name])
		b.sums += sha([]byte(artifacts[name])) + "  " + name + "\n"
	}
	writeExec(t, filepath.Join(root, "bucket/artifacts/v1/SHA256SUMS"), b.sums)
	for _, d := range []string{"var/lib/master", "var/lib/relay", "var/lib/midway", "usr/local/bin", "etc/systemd/system", "var/log"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	log := `echo "$(basename "$0") $*" >> "$ROOT/log"` + "\n"
	stubs := map[string]string{
		"aws": log + `case "$1 $2" in
"s3 cp") key=${4#s3://*/}; cp "$ROOT/bucket/$key" "$5" ;;
"secretsmanager get-secret-value") printf '%064d\n' 0 ;;
*) exit 1 ;;
esac
`,
		"sha256sum":  `exec shasum -a 256 "$@"` + "\n",
		"mountpoint": log + `[ -f "$ROOT/mounted" ]` + "\n",
		// install [-m MODE] [-o USER] [-g GROUP] SRC DST
		"install": log + `for a; do src=${dst:-}; dst=$a; done; cat "$src" > "$dst"` + "\n",
		"master": log + `case $1 in
init) printf 'Initialized.\n\nRegister the security key (works once):\n\n  https://master.example.com/register/TOKEN123\n\n'; [ ! -f "$ROOT/init-fails" ] ;;
status) echo "master: running" ;;
esac
`,
		"subspace": log + `[ "$1" = status ] && echo "node midway, tranche gate"; exit 0` + "\n",
		// A user's id where it is asked for (imds_guard); whether there is
		// such a user is the system's to say, as before.
		"id":  `[ "$1" = -u ] && { echo 993; exit 0; }; exec /usr/bin/id "$@"` + "\n",
		"nft": log + `[ ! -f "$ROOT/nft-fails" ]` + "\n",
	}
	for _, name := range []string{"systemctl", "chgrp", "chown", "useradd", "groupadd", "getent", "sleep", "systemd-run"} {
		stubs[name] = log
	}
	for name, body := range stubs {
		writeExec(t, filepath.Join(root, "stubs", name), "#!/bin/sh\n"+body)
	}
	return b
}

// run runs deploy/next/<script> in the box with these arguments and
// environment and returns what it printed and whether it succeeded.
func (b *hostBox) run(script string, args []string, env ...string) (string, error) {
	b.t.Helper()
	text := readFile(b.t, "../../deploy/next/"+script)
	for _, p := range []string{"/var/lib/", "/etc/master", "/etc/relay", "/etc/systemd/", "/etc/imds-guard", "/usr/local/bin/", "/var/log/"} {
		text = strings.ReplaceAll(text, p, b.root+p)
	}
	path := filepath.Join(b.root, script)
	writeExec(b.t, path, text)
	cmd := exec.Command("/bin/sh", append([]string{path}, args...)...)
	cmd.Env = append([]string{"PATH=" + filepath.Join(b.root, "stubs") + ":/usr/bin:/bin:/usr/sbin:/sbin", "ROOT=" + b.root,
		"TMPDIR=" + b.t.TempDir()}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (b *hostBox) log() string {
	l, _ := os.ReadFile(filepath.Join(b.root, "log"))
	return string(l)
}

func (b *hostBox) touch(rel string) {
	b.t.Helper()
	writeExec(b.t, filepath.Join(b.root, rel), "")
}

// The master a build holds: it logs how it was run; "install" makes the
// directories master install makes.
const builtMaster = `#!/bin/sh
echo "built-master $*" >> "$ROOT/log"
[ "$1" = install ] && mkdir -p "$ROOT/etc/master"
exit 0
`

var masterArgs = []string{"bucket", "v1", "arn:kek", "master.example.com", "subspace.example.com", "midway.example.net", "10.96.0.0/12", "alice"}

func masterBox(t *testing.T) *hostBox {
	return newHostBox(t, map[string]string{"linux-arm64/master": builtMaster})
}

// Nothing is installed, and no network made, on a host whose data volume
// is not mounted.
func TestInstallMasterNeedsTheDataVolume(t *testing.T) {
	b := masterBox(t)
	out, err := b.run("install-master.sh", masterArgs, "SUMS_SHA256="+sha([]byte(b.sums)), "NEW_NETWORK=yes")
	if err == nil || !strings.Contains(out, "not a mount point") {
		t.Fatalf("install-master.sh ran without the data volume: %v\n%s", err, out)
	}
	if l := b.log(); strings.Contains(l, "built-master") || strings.Contains(l, "master init") || strings.Contains(l, "systemctl") {
		t.Errorf("it changed the host first:\n%s", l)
	}
}

// A host without a store gets a new network only when the caller asked for
// one by name, and the registration link stays out of what is printed.
func TestInstallMasterNewNetworkOnlyWhenAsked(t *testing.T) {
	b := masterBox(t)
	b.touch("mounted")
	sums := "SUMS_SHA256=" + sha([]byte(b.sums))
	for _, env := range [][]string{{sums}, {sums, "NEW_NETWORK=no"}, {sums, "NEW_NETWORK="}} {
		out, err := b.run("install-master.sh", masterArgs, env...)
		if err == nil || !strings.Contains(out, "--new-network") {
			t.Fatalf("%v: an empty store was not refused: %v\n%s", env, err, out)
		}
	}
	if l := b.log(); strings.Contains(l, "built-master") || strings.Contains(l, "master init") {
		t.Fatalf("a refused run changed the host:\n%s", l)
	}

	out, err := b.run("install-master.sh", masterArgs, sums, "NEW_NETWORK=yes")
	if err != nil {
		t.Fatalf("install-master.sh with NEW_NETWORK=yes: %v\n%s", err, out)
	}
	l := b.log()
	for _, want := range []string{"built-master install", "master init -chown master", "-admin alice", "master tranche add gate -level 3 -gate",
		"systemctl enable --now master master-backup.timer"} {
		if !strings.Contains(l, want) {
			t.Errorf("no %q in what ran:\n%s", want, l)
		}
	}
	if strings.Contains(out, "TOKEN123") || strings.Contains(out, "/register/") {
		t.Errorf("the registration link was printed:\n%s", out)
	}
	if !strings.Contains(out, "link withheld") || !strings.Contains(out, "Initialized.") || !strings.Contains(out, "master: running") {
		t.Errorf("the rest of the output is missing:\n%s", out)
	}
	conf, _ := os.ReadFile(filepath.Join(b.root, "etc/systemd/system/master.service.d/no-imds.conf"))
	if string(conf) != "[Service]\nIPAddressDeny=169.254.169.254 fd00:ec2::254\n" {
		t.Errorf("no-imds.conf: %q", conf)
	}
	if _, err := os.Stat(filepath.Join(b.root, "etc/systemd/system/master-backup.service.d")); err == nil {
		t.Error("the backup unit, which uploads with the instance role, was cut off from it")
	}
}

// When master init fails, what it printed is still shown, still without
// the link.
func TestInstallMasterFailedInitHidesTheLink(t *testing.T) {
	b := masterBox(t)
	b.touch("mounted")
	b.touch("init-fails")
	out, err := b.run("install-master.sh", masterArgs, "SUMS_SHA256="+sha([]byte(b.sums)), "NEW_NETWORK=yes")
	if err == nil {
		t.Fatalf("a failed init was not reported:\n%s", out)
	}
	if strings.Contains(out, "TOKEN123") || !strings.Contains(out, "Initialized.") || !strings.Contains(out, "link withheld") {
		t.Errorf("after a failed init:\n%s", out)
	}
	if strings.Contains(b.log(), "systemctl enable --now master") {
		t.Error("the server was started after a failed init")
	}
}

// A host with a store is upgraded and never initialized, whatever was
// asked.
func TestInstallMasterUpgradeNeverInits(t *testing.T) {
	b := masterBox(t)
	b.touch("mounted")
	b.touch("var/lib/master/log")
	sums := "SUMS_SHA256=" + sha([]byte(b.sums))
	if out, err := b.run("install-master.sh", masterArgs, sums, "NEW_NETWORK=yes"); err == nil || !strings.Contains(out, "not making a new network") {
		t.Fatalf("--new-network over a store was not refused: %v\n%s", err, out)
	}
	if l := b.log(); strings.Contains(l, "built-master") || strings.Contains(l, "master init") {
		t.Fatalf("a refused run changed the host:\n%s", l)
	}
	out, err := b.run("install-master.sh", masterArgs, sums)
	if err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	l := b.log()
	if strings.Contains(l, "master init") || !strings.Contains(l, "systemctl restart master") || !strings.Contains(l, "systemctl start master-backup.service") {
		t.Errorf("an upgrade ran:\n%s", l)
	}
}

// The attestation roots, uploaded apart from the build, are installed only
// when they are the file whose hash came with the command: one replaced in
// the bucket, or given without a hash, is refused and the file on the host
// left as it was.
func TestInstallMasterChecksTheRootsItWasGiven(t *testing.T) {
	const roots = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	const other = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n"
	for _, c := range []struct {
		name, inBucket, hash string
		ok                   bool
	}{
		{"no hash", roots, "", false},
		{"not a hash", roots, "zz" + sha([]byte(roots))[2:], false},
		{"replaced in the bucket", other, sha([]byte(roots)), false},
		{"the uploaded file", roots, sha([]byte(roots)), true},
	} {
		b := masterBox(t)
		b.touch("mounted")
		b.touch("var/lib/master/log")
		writeExec(t, filepath.Join(b.root, "bucket/artifacts/v1/attestation-roots.pem"), c.inBucket)
		args := append(append([]string{}, masterArgs...), "enforce", "", "attestation-roots.pem", c.hash)
		out, err := b.run("install-master.sh", args, "SUMS_SHA256="+sha([]byte(b.sums)))
		gotInstalled := strings.Contains(b.log(), "attestation-roots.pem "+b.root+"/etc/master/attestation-roots.pem")
		if c.ok {
			if err != nil || !gotInstalled {
				t.Errorf("%s: not installed: %v\n%s\n%s", c.name, err, out, b.log())
			}
			continue
		}
		if err == nil || gotInstalled {
			t.Errorf("%s: installed (err %v):\n%s\n%s", c.name, err, out, b.log())
		}
		if c.hash != sha([]byte(roots)) && strings.Contains(b.log(), "built-master") {
			t.Errorf("%s: the host was changed before the arguments were checked:\n%s", c.name, b.log())
		}
	}
}

const builtTool = "#!/bin/sh\necho \"built-$(basename \"$0\") $*\" >> \"$ROOT/log\"\n[ \"$(basename \"$0\")\" = relay ] && mkdir -p \"$ROOT/etc/relay\"\nexit 0\n"

// Each install script believes the bucket's SHA256SUMS only if it is the
// list whose hash came with the command, and stops before it changes
// anything otherwise.
func TestInstallScriptsCheckTheSumsTheyWereGiven(t *testing.T) {
	unit := readFile(t, "../../deploy/midway.service")
	for script, c := range map[string]struct {
		files map[string]string
		args  []string
	}{
		"install-master.sh": {map[string]string{"linux-arm64/master": builtMaster}, masterArgs},
		"install-relay.sh":  {map[string]string{"linux-arm64/relay": builtTool}, []string{"bucket", "v1", "master.example.com", "aws", "10GB"}},
		"install-midway.sh": {map[string]string{"linux-arm64/subspace": builtTool, "linux-arm64/midway": builtTool, "midway.service": unit},
			[]string{"bucket", "v1", "master.example.com", "midway"}},
	} {
		b := newHostBox(t, c.files)
		b.touch("mounted")
		for _, env := range [][]string{{"NEW_NETWORK=yes"}, {"NEW_NETWORK=yes", "SUMS_SHA256="}, {"NEW_NETWORK=yes", "SUMS_SHA256=" + sha([]byte("another list"))}} {
			out, err := b.run(script, c.args, env...)
			if err == nil {
				t.Errorf("%s %v: ran with a list it was not given the hash of:\n%s", script, env, out)
			}
		}
		if l := b.log(); strings.Contains(l, "built-") || strings.Contains(l, "systemctl") || strings.Contains(l, "install ") {
			t.Errorf("%s changed the host before checking:\n%s", script, l)
		}
		// A file swapped in the bucket after the list was made.
		writeExec(t, filepath.Join(b.root, "bucket/artifacts/v1", "linux-arm64", strings.TrimSuffix(strings.TrimPrefix(script, "install-"), ".sh")), "#!/bin/sh\necho swapped >> \"$ROOT/log\"\n")
		if out, err := b.run(script, c.args, "NEW_NETWORK=yes", "SUMS_SHA256="+sha([]byte(b.sums))); err == nil || strings.Contains(b.log(), "swapped") {
			t.Errorf("%s ran a file that is not in the list:\n%s", script, out)
		}
	}
}

// The relay and midway scripts need the data volume too, keep their service
// from the instance metadata service, and midway gets the committed unit.
func TestInstallRelayAndMidway(t *testing.T) {
	unit := readFile(t, "../../deploy/midway.service")
	deny := "[Service]\nIPAddressDeny=169.254.169.254 fd00:ec2::254\n"

	r := newHostBox(t, map[string]string{"linux-arm64/relay": builtTool})
	const fp = "56E1-2AAB-A489-8E06"
	rargs := []string{"bucket", "v1", "master.example.com", "aws", "10GB"}
	sums := "SUMS_SHA256=" + sha([]byte(r.sums))
	if out, err := r.run("install-relay.sh", rargs, sums); err == nil || !strings.Contains(out, "not a mount point") || strings.Contains(r.log(), "built-relay") {
		t.Fatalf("install-relay.sh without the data volume: %v\n%s", err, out)
	}
	r.touch("mounted")
	// A first enrollment is made only with the coordinator whose
	// fingerprint came with the command (round 11): without one, or with
	// something that is none, nothing is enrolled.
	for _, none := range [][]string{nil, {"x; touch /tmp/pwned"}} {
		r0 := newHostBox(t, map[string]string{"linux-arm64/relay": builtTool})
		r0.touch("mounted")
		if out, err := r0.run("install-relay.sh", append(slices.Clone(rargs), none...), "SUMS_SHA256="+sha([]byte(r0.sums))); err == nil ||
			!strings.Contains(out, "fingerprint") || strings.Contains(r0.log(), "relay-enroll") {
			t.Fatalf("install-relay.sh enrolled with the fingerprint %q: %v\n%s", none, err, out)
		}
	}
	rargs = append(rargs, fp)
	if out, err := r.run("install-relay.sh", rargs, sums); err != nil {
		t.Fatalf("install-relay.sh: %v\n%s", err, out)
	}
	if conf, _ := os.ReadFile(filepath.Join(r.root, "etc/systemd/system/relay.service.d/no-imds.conf")); string(conf) != deny {
		t.Errorf("relay no-imds.conf: %q", conf)
	}
	if l := r.log(); !strings.Contains(l, "built-relay install") || !strings.Contains(l, "systemd-run --unit relay-enroll") ||
		!strings.Contains(l, "relay enroll --server https://master.example.com --fingerprint "+fp+" ") {
		t.Errorf("install-relay.sh ran:\n%s", l)
	}

	m := newHostBox(t, map[string]string{"linux-arm64/subspace": builtTool, "linux-arm64/midway": builtTool, "midway.service": unit})
	margs := []string{"bucket", "v1", "master.example.com", "midway"}
	sums = "SUMS_SHA256=" + sha([]byte(m.sums))
	if out, err := m.run("install-midway.sh", margs, sums); err == nil || !strings.Contains(out, "not a mount point") || strings.Contains(m.log(), "built-subspace") {
		t.Fatalf("install-midway.sh without the data volume: %v\n%s", err, out)
	}
	m.touch("mounted")
	if out, err := m.run("install-midway.sh", margs, sums); err != nil { // an upgrade: no enrollment, no fingerprint needed
		t.Fatalf("install-midway.sh: %v\n%s", err, out)
	}
	if got, _ := os.ReadFile(filepath.Join(m.root, "etc/systemd/system/midway.service")); string(got) != unit {
		t.Errorf("the installed midway.service is not deploy/midway.service:\n%s", got)
	}
	if conf, _ := os.ReadFile(filepath.Join(m.root, "etc/systemd/system/midway.service.d/no-imds.conf")); string(conf) != deny {
		t.Errorf("midway no-imds.conf: %q", conf)
	}
	if strings.Contains(readFile(t, "../../deploy/next/install-midway.sh"), "[Service]\nUser=") {
		t.Error("install-midway.sh writes a unit of its own again")
	}
}

// midway's enrollment log holds the code that makes whoever enters it first
// the gate node's owner: it is written readable by root alone, under
// systemd's default umask and over a log an earlier run left readable by
// everyone.
func TestInstallMidwayEnrollLogIsRootsAlone(t *testing.T) {
	unit := readFile(t, "../../deploy/midway.service")
	m := newHostBox(t, map[string]string{"linux-arm64/subspace": builtTool, "linux-arm64/midway": builtTool, "midway.service": unit})
	m.touch("mounted")
	// A host not enrolled yet, and a systemd-run that runs the command here
	// with the umask of a transient unit.
	asked := filepath.Join(m.root, "subspace-asked")
	writeExec(t, filepath.Join(m.root, "stubs/subspace"), "#!/bin/sh\necho \"$*\" >> \""+asked+"\"\n[ \"$1\" = up ] && echo 'code ABCD-EFGH'\nexit 0\n")
	writeExec(t, filepath.Join(m.root, "stubs/systemd-run"), `#!/bin/sh
while :; do case $1 in --unit) shift 2 ;; --*) shift ;; *) break ;; esac; done
umask 022
exec "$@"
`)
	log := filepath.Join(m.root, "var/log/midway-enroll.log")
	if err := os.WriteFile(log, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(log, 0o644)
	// A first enrollment is made only with the coordinator whose
	// fingerprint came with the command (round 11).
	if out, err := m.run("install-midway.sh", []string{"bucket", "v1", "master.example.com", "midway"}, "SUMS_SHA256="+sha([]byte(m.sums))); err == nil ||
		!strings.Contains(out, "no coordinator fingerprint") || strings.Contains(readFile(t, asked), "up ") {
		t.Fatalf("install-midway.sh enrolled without a fingerprint: %v\n%s", err, out)
	}
	if out, err := m.run("install-midway.sh", []string{"bucket", "v1", "master.example.com", "midway", "56E1-2AAB-A489-8E06"}, "SUMS_SHA256="+sha([]byte(m.sums))); err != nil {
		t.Fatalf("install-midway.sh: %v\n%s", err, out)
	}
	if got := readFile(t, asked); !strings.Contains(got, "up --server https://master.example.com --fingerprint 56E1-2AAB-A489-8E06 --tranche gate --name midway") {
		t.Errorf("the enrollment was started as:\n%s", got)
	}
	fi, err := os.Stat(log)
	if err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, log); !strings.Contains(got, "code ABCD-EFGH") {
		t.Fatalf("the enrollment did not write its log: %q", got)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("the enrollment log has mode %v, want 0600", fi.Mode().Perm())
	}
}

// deploy/midway.service: the sandbox of the relay's unit, the gate socket
// and the state directory.
func TestMidwayUnit(t *testing.T) {
	unit := "\n" + readFile(t, "../../deploy/midway.service")
	for _, want := range []string{"User=midway", "ExecStart=/usr/local/bin/midway serve -data /var/lib/midway -socket /var/run/subspace-gate.sock",
		"StateDirectory=midway", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE", "NoNewPrivileges=yes", "LimitCORE=0", "LimitNOFILE=65536", "UMask=0077",
		"ProtectSystem=strict", "PrivateDevices=yes", "ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectControlGroups=yes",
		"RestrictSUIDSGID=yes", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "LockPersonality=yes", "MemoryDenyWriteExecute=yes",
		"SystemCallFilter=@system-service", "SystemCallArchitectures=native"} {
		if !strings.Contains(unit, "\n"+want+"\n") {
			t.Errorf("deploy/midway.service has no line %q", want)
		}
	}
}

// ---- scripts/deploy-next.sh, with a stand-in aws ----

// deployNext runs a copy of scripts/deploy-next.sh in a tree of its own
// (so that dist/ is the test's), with an aws that records what it was asked
// and answers like a deployed account, and returns the output, what aws was
// asked, and the error.
func deployNext(t *testing.T, built bool, env []string, args ...string) (string, string, string, error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell scripts")
	}
	for _, tool := range []string{"python3", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	root := t.TempDir()
	writeExec(t, filepath.Join(root, "scripts/deploy-next.sh"), readFile(t, "../deploy-next.sh"))
	// The two builds: each says how it was called and leaves a client per
	// platform where it was told to build, marked with which of them it was.
	platforms := `for p in linux_arm64 linux_amd64 darwin_arm64; do mkdir -p "$out/$p"; echo "$kind" > "$out/$p/subspace"; done` + "\n"
	writeExec(t, filepath.Join(root, "scripts/release.sh"), "#!/bin/sh\necho \"release.sh $*\" >> \""+root+"/calls\"\n"+
		"kind=native out=${SUBSPACE_RELEASE_DIST:-}\n[ -z \"$out\" ] && exit 0\n"+platforms)
	writeExec(t, filepath.Join(root, "scripts/release-docker.sh"), "#!/bin/sh\necho \"release-docker.sh $*\" >> \""+root+"/calls\"\n"+
		"kind=image out=\nwhile [ $# -gt 1 ]; do [ \"$1\" = -o ] && out=$2; shift; done\n[ -z \"$out\" ] && exit 0\n"+platforms)
	for _, f := range []string{"deploy/next/install-master.sh", "deploy/next/install-relay.sh", "deploy/next/install-midway.sh", "deploy/midway.service"} {
		writeExec(t, filepath.Join(root, f), "as committed: "+f+"\n")
	}
	(&dockerBox{t, root}).git("init", "-q")
	(&dockerBox{t, root}).git("add", "scripts", "deploy")
	(&dockerBox{t, root}).git("-c", "user.name=test", "-c", "user.email=test@example.test", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "one")
	writeExec(t, filepath.Join(root, "deploy/next/install-relay.sh"), "on disk, not committed\n")
	writeExec(t, filepath.Join(root, "stubs/docker"), "#!/bin/sh\nexit 1\n")
	// Not to be run: the tools are the system's, whatever comes first on PATH.
	for _, tool := range []string{"git", "shasum", "python3", "sed", "cp"} {
		writeExec(t, filepath.Join(root, "stubs", tool), "#!/bin/sh\necho '"+tool+" from PATH' >&2\nexit 1\n")
	}
	writeExec(t, filepath.Join(root, "env"), `REGION=REGION VPC_ID=vpc-0 SUBNET_ID=subnet-0 IMAGE_ID=ami-0
CONTROL_HOST=master.example.com MESH_DOMAIN=subspace.example.com GATE_DOMAIN=midway.example.net
MESH_CIDR=10.96.0.0/12 ADMIN=alice RELAY_DOMAIN=relay.example.com RELAY_NAME=aws
EIP_MASTER=eipalloc-0 EIP_RELAY=eipalloc-1
`)
	dist := filepath.Join(root, "dist/next/v1")
	if built {
		writeExec(t, filepath.Join(dist, "install-master.sh"), "the master script as built\n")
		writeExec(t, filepath.Join(dist, "install-relay.sh"), "the relay script as built\n")
		writeExec(t, filepath.Join(dist, "SHA256SUMS"), "the list as built\n")
	}
	writeExec(t, filepath.Join(root, "stubs/aws"), `#!/bin/sh
echo "aws $*" >> "`+root+`/calls"
case "$1 $2" in
"cloudformation describe-stacks")
	case "$*" in *BucketName*) echo bucket ;; *KekArn*) echo arn:kek ;; *InstanceId*) echo i-00000000000000000 ;; esac ;;
"ssm send-command") case "$*" in *'"master fingerprint"'*) echo fp ;; *) echo other ;; esac > "`+root+`/asked"; echo cid ;;
"ssm get-command-invocation") case "$*" in *Status*) echo Success ;; *StandardOutput*)
	if [ "$(cat "`+root+`/asked")" = fp ]; then echo "$MASTER_FINGERPRINT"; else echo "approval code 1234"; fi ;; esac ;;
esac
`)
	cmd := exec.Command("/bin/sh", append([]string{filepath.Join(root, "scripts/deploy-next.sh")}, args...)...)
	cmd.Env = append([]string{"PATH=" + filepath.Join(root, "stubs") + ":" + os.Getenv("PATH"), "DEPLOY_ENV=" + filepath.Join(root, "env"), "VERSION=v1",
		"HOME=" + root, "MASTER_FINGERPRINT=56E1-2AAB-A489-8E06"}, env...)
	out, err := cmd.CombinedOutput()
	calls, _ := os.ReadFile(filepath.Join(root, "calls"))
	return string(out), string(calls), dist, err
}

// What a host runs is decided on the machine that built it: the command
// carries the hash of the install script, which the host checks before it
// runs the script, and the hash of SHA256SUMS for the script to check.
func TestDeployNextPinsInstallScripts(t *testing.T) {
	out, calls, _, err := deployNext(t, true, nil, "install-master")
	if err != nil {
		t.Fatalf("install-master: %v\n%s", err, out)
	}
	script := sha([]byte("the master script as built\n"))
	sums := sha([]byte("the list as built\n"))
	fetch := "aws s3 cp --only-show-errors s3://bucket/artifacts/v1/install-master.sh /root/install-master.sh && { echo '" + script +
		"  /root/install-master.sh' | sha256sum -c - >/dev/null || {"
	run := "} && SUMS_SHA256=" + sums + " NEW_NETWORK=no sh /root/install-master.sh 'bucket' 'v1' 'arn:kek' 'master.example.com'"
	if !strings.Contains(calls, fetch) || !strings.Contains(calls, run) {
		t.Errorf("the command sent to the master doesn't check the script it runs:\n%s", calls)
	}
	if strings.Contains(calls, "/root/install-master.sh && sh /root/install-master.sh") {
		t.Errorf("an install script was run unchecked:\n%s", calls)
	}

	_, calls, _, err = deployNext(t, true, nil, "install-master", "--new-network")
	if err != nil || !strings.Contains(calls, " NEW_NETWORK=yes sh /root/install-master.sh ") {
		t.Errorf("--new-network did not reach the host script: %v\n%s", err, calls)
	}
	if out, calls, _, err := deployNext(t, true, nil, "install-master", "--new"); err == nil || strings.Contains(calls, "send-command") {
		t.Errorf("an unknown flag was accepted:\n%s", out)
	}
	_, calls, _, err = deployNext(t, true, nil, "install-relay")
	if err != nil || !strings.Contains(calls, "echo '"+sha([]byte("the relay script as built\n"))+"  /root/install-relay.sh' | sha256sum -c -") ||
		!strings.Contains(calls, "SUMS_SHA256="+sums+" NEW_NETWORK=no sh /root/install-relay.sh 'bucket' 'v1' 'master.example.com' 'aws' '10GB' '56E1-2AAB-A489-8E06'") {
		t.Errorf("install-relay: %v\n%s", err, calls)
	}
	// The relay enrolls with the fingerprint the master host gives; a
	// master that gives none gets no relay installed.
	if out, calls, _, err := deployNext(t, true, []string{"MASTER_FINGERPRINT=not one"}, "install-relay"); err == nil || strings.Contains(calls, "install-relay.sh") ||
		!strings.Contains(out, "no coordinator fingerprint") {
		t.Errorf("install-relay without a fingerprint from the master: %v\n%s\n%s", err, out, calls)
	}

	// Without this machine's build there is nothing to check against: no
	// command is sent.
	out, calls, _, err = deployNext(t, false, nil, "install-master")
	if err == nil || strings.Contains(calls, "send-command") || !strings.Contains(out, "no build of v1") {
		t.Errorf("install-master without a build: %v\n%s\n%s", err, out, calls)
	}
	// Nor is an install script run by hand through `run`.
	out, calls, _, err = deployNext(t, true, nil, "run", "master", "sh /root/install-master.sh bucket v1")
	if err == nil || strings.Contains(calls, "send-command") {
		t.Errorf("run started an install script: %v\n%s", err, out)
	}
}

// A command whose output is a sign-in link is not sent through `run`,
// whose output is kept; `link` asks for one over an interactive session.
func TestDeployNextKeepsLinksOutOfCommandOutput(t *testing.T) {
	for _, c := range []string{"master user register-link alice", "master user reset-keys bob", "master recover alice", "master user add carol"} {
		out, calls, _, err := deployNext(t, true, nil, "run", "master", c)
		if err == nil || strings.Contains(calls, "send-command") || !strings.Contains(out, "deploy-next.sh link") {
			t.Errorf("run %q: %v\n%s", c, err, out)
		}
	}
	if out, calls, _, err := deployNext(t, true, nil, "run", "master", "master status"); err != nil || !strings.Contains(calls, "send-command") {
		t.Errorf("run master status: %v\n%s", err, out)
	}
	out, calls, _, err := deployNext(t, true, nil, "link")
	if err != nil || strings.Contains(calls, "send-command") ||
		!strings.Contains(calls, `ssm start-session --target i-00000000000000000 --document-name AWS-StartInteractiveCommand --parameters {"command": ["sudo master user register-link alice"]}`) {
		t.Errorf("link: %v\n%s\n%s", err, out, calls)
	}
	if out, calls, _, err := deployNext(t, true, nil, "link", "x; reboot"); err == nil || strings.Contains(calls, "start-session") {
		t.Errorf("link took a user name that is a command:\n%s", out)
	}
}

// The hosts' build is the release build of what is committed, and the base
// stack is told which stack the master is.
func TestDeployNextBuildAndBase(t *testing.T) {
	out, calls, _, err := deployNext(t, false, []string{"VERSION=v1-3-gabc-dirty"}, "build")
	if err == nil || strings.Contains(calls, "release") || !strings.Contains(out, "uncommitted changes") {
		t.Errorf("a dirty tree was built: %v\n%s", err, out)
	}
	// The build is the release build in the image, of the commit, into a
	// directory of its own; the binaries end up named as the hosts ask for
	// them, beside the install scripts and the list of hashes.
	out, calls, dist, err := deployNext(t, false, nil, "build")
	if err != nil || !regexp.MustCompile("(?m)^release-docker\\.sh -r [0-9a-f]{40} -o dist/next/v1/\\.build v1$").MatchString(calls) || strings.Contains(calls, "release.sh ") {
		t.Fatalf("build: %v\n%s\n%s", err, out, calls)
	}
	sums := readFile(t, filepath.Join(dist, "SHA256SUMS"))
	if readFile(t, filepath.Join(dist, "linux-arm64/subspace")) != "image\n" || !strings.Contains(sums, "  darwin-arm64/subspace\n") ||
		!strings.Contains(sums, "  install-master.sh\n") || strings.Contains(sums, ".build") {
		t.Errorf("what the build left in %s:\n%s", dist, sums)
	}
	if _, err := os.Stat(filepath.Join(dist, ".build")); err == nil {
		t.Error("the build's own directory was left behind")
	}
	// What root runs on the hosts is the commit's too, not what is on disk.
	if got := readFile(t, filepath.Join(dist, "install-relay.sh")); got != "as committed: deploy/next/install-relay.sh\n" ||
		!strings.Contains(sums, sha([]byte(got))+"  install-relay.sh\n") {
		t.Errorf("the relay's install script is %q, which is not the commit's", got)
	}
	// SUBSPACE_RELEASE_BUILD=native: scripts/release.sh on this machine, as before.
	native := []string{"SUBSPACE_RELEASE_BUILD=native"}
	out, calls, dist, err = deployNext(t, false, native, "build")
	if err != nil || !strings.Contains(calls, "release.sh v1\n") || strings.Contains(calls, "release-docker.sh") ||
		readFile(t, filepath.Join(dist, "linux-arm64/subspace")) != "native\n" ||
		readFile(t, filepath.Join(dist, "install-relay.sh")) != "on disk, not committed\n" {
		t.Fatalf("native build: %v\n%s\n%s", err, out, calls)
	}
	// The image is given the commit, so what is on disk and not committed is
	// built natively or not at all.
	dirty := []string{"VERSION=v1-3-gabc-dirty", "ALLOW_DIRTY=1"}
	if out, calls, _, err := deployNext(t, false, dirty, "build"); err == nil || strings.Contains(calls, "release") || !strings.Contains(out, "built natively only") {
		t.Errorf("a dirty tree was built in the image: %v\n%s", err, out)
	}
	if out, calls, _, err := deployNext(t, false, append(dirty, native...), "build"); err != nil || !strings.Contains(calls, "release.sh v1-3-gabc-dirty\n") {
		t.Errorf("a dirty tree, natively, when asked: %v\n%s", err, out)
	}
	if out, calls, _, err := deployNext(t, false, []string{"SUBSPACE_RELEASE_BUILD=podman"}, "build"); err == nil || calls != "" || !strings.Contains(out, "docker or native") {
		t.Errorf("SUBSPACE_RELEASE_BUILD=podman: %v\n%s", err, out)
	}
	// check looks at what will build: the image, or this machine's toolchain.
	if out, calls, _, err := deployNext(t, false, nil, "check"); err != nil || !strings.Contains(calls, "release-docker.sh --image\n") || strings.Contains(calls, "release.sh ") {
		t.Errorf("check: %v\n%s\n%s", err, out, calls)
	}
	if out, calls, _, err := deployNext(t, false, native, "check"); err != nil || !strings.Contains(calls, "release.sh --check-env\n") {
		t.Errorf("check, native: %v\n%s\n%s", err, out, calls)
	}
	for _, v := range []string{"../v1", "v1 x", "v1'x", ".hidden"} {
		if out, calls, _, err := deployNext(t, false, []string{"VERSION=" + v}, "status"); err == nil || calls != "" {
			t.Errorf("VERSION=%q was accepted:\n%s", v, out)
		}
	}
	text := readFile(t, "../deploy-next.sh")
	if !strings.Contains(text, `SUBSPACE_RELEASE_DIST="dist/next/$VERSION/.build" scripts/release.sh "$VERSION"`) ||
		!strings.Contains(text, `release_docker -r "$commit" -o "dist/next/$VERSION/.build" "$VERSION"`) || strings.Contains(text, "go build") {
		t.Error("deploy-next.sh build doesn't go through scripts/release.sh, in the image or on this machine")
	}
	if !strings.Contains(text, "deploy/midway.service; do\n") || !strings.Contains(sums, "  midway.service\n") {
		t.Error("deploy-next.sh build doesn't ship deploy/midway.service")
	}
	_, calls, _, err = deployNext(t, false, []string{"MASTER_STACK=net2-master"}, "base")
	if err != nil || !strings.Contains(calls, "--parameter-overrides MasterStack=net2-master\n") && !strings.Contains(calls, "--parameter-overrides MasterStack=net2-master ") {
		t.Errorf("base: %v\n%s", err, calls)
	}
}

// release.sh builds into dist or a directory under it, and nowhere else.
func TestReleaseDistStaysUnderDist(t *testing.T) {
	goBin := realGo(t)
	script, _ := filepath.Abs("../release.sh")
	for _, d := range []string{"/tmp/elsewhere", "../dist", "dist/../..", "distx", "dist/a//b"} {
		cmd := exec.Command("/bin/sh", script, "v0-test")
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "SUBSPACE_RELEASE_GO=" + goBin, "SUBSPACE_RELEASE_GO_OWNER=self", "SUBSPACE_RELEASE_DIST=" + d}
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "SUBSPACE_RELEASE_DIST must be") {
			t.Errorf("SUBSPACE_RELEASE_DIST=%s: %v\n%s", d, err, out)
		}
	}
}
