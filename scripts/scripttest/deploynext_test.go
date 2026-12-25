// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

// Who the tests ask as. A request made with credentials that know nothing of
// MFA (an access key, an instance role) doesn't carry the key at all; one of
// a session made without MFA may say false.
var (
	masterRole  = caller{whoKey: "arn:aws:iam::123456789012:role/net1-master-InstanceRole-AbC123"}
	relayRole   = caller{whoKey: "arn:aws:iam::123456789012:role/net1-relay-InstanceRole-AbC123"}
	accessKey   = caller{whoKey: "arn:aws:iam::123456789012:user/alice"}
	noMfa       = caller{whoKey: "arn:aws:iam::123456789012:role/admin", mfaKey: "false"}
	withMfa     = caller{whoKey: "arn:aws:iam::123456789012:role/admin", mfaKey: "true"}
	readerRole  = caller{whoKey: "arn:aws:iam::123456789012:role/ops/reader"}
	root        = caller{whoKey: "arn:aws:iam::123456789012:root"}
	rootWithMfa = caller{whoKey: "arn:aws:iam::123456789012:root", mfaKey: "true"}
	everybody   = map[string]caller{"master role": masterRole, "relay role": relayRole, "access key": accessKey, "session without MFA": noMfa,
		"session with MFA": withMfa, "reader role": readerRole, "root without MFA": root, "root with MFA": rootWithMfa}
)

// refusedTo checks that a policy refuses the action to all but the callers
// named, and to none of those.
func refusedTo(t *testing.T, policy any, action, resource string, except ...string) {
	t.Helper()
	for name, who := range everybody {
		sid, refused := refuses(t, policy, action, resource, who)
		if refused == slices.Contains(except, name) {
			t.Errorf("%s on %s by %s: refused %v (%s)", action, resource, name, refused, sid)
		}
	}
}

var all = []string{"master role", "relay role", "access key", "session without MFA", "session with MFA", "reader role", "root without MFA", "root with MFA"}

const nextBackup, nextArtifact, nextBucket = "arn:aws:s3:::bucket/backups/m.age", "arn:aws:s3:::bucket/artifacts/v1/subspace", "arn:aws:s3:::bucket"

// basePolicies are the two resource policies of the base stack, as made with
// the parameters given.
func basePolicies(t *testing.T, params map[string]string) (kek, bucket any) {
	t.Helper()
	tm := loadTemplate(t, "../../deploy/next/base.yaml", params)
	return at(t, tm.resource("KekPolicy"), "Properties", "ResourcePolicy"), at(t, tm.resource("BucketPolicy"), "Properties", "PolicyDocument")
}

// The KEK and the backups are read by the master's instance role, by its
// exact name, or by a session signed in with MFA, whatever IAM policy the
// caller has; nothing in either policy allows, and nothing in the way of the
// stack's own updates is refused unless the switch for it is on.
func TestNextKekAndBackupPolicies(t *testing.T) {
	const secret = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:Kek-abc123-XyZ987"
	mfa := []string{"session with MFA", "root with MFA"}
	name := strings.TrimPrefix(masterRole[whoKey], "arn:aws:iam::123456789012:role/")
	for _, c := range []struct {
		params  map[string]string
		readers []string
	}{
		{nil, mfa},
		{map[string]string{"MasterRoleName": name}, append([]string{"master role"}, mfa...)},
		{map[string]string{"ReaderRoleArn": readerRole[whoKey]}, append([]string{"reader role"}, mfa...)},
		{map[string]string{"MasterRoleName": name, "ReaderRoleArn": readerRole[whoKey]}, append([]string{"master role", "reader role"}, mfa...)},
	} {
		kek, bucket := basePolicies(t, c.params)
		refusedTo(t, kek, "secretsmanager:GetSecretValue", secret, c.readers...)
		for _, a := range []string{"s3:GetObject", "s3:GetObjectVersion"} {
			refusedTo(t, bucket, a, nextBackup, c.readers...)
		}
		refusedTo(t, kek, "secretsmanager:ReplicateSecretToRegions", secret)
		refusedTo(t, bucket, "s3:DeleteObjectVersion", nextBackup, mfa...)
		// Uploads (the backup timer, `push`), listing and artifacts/ stay as
		// the callers' IAM policies have them; so do changes of the policies
		// while the switch is off.
		for _, a := range []string{"s3:PutObject", "s3:DeleteObject"} {
			refusedTo(t, bucket, a, nextBackup, all...)
			refusedTo(t, bucket, a, nextArtifact, all...)
		}
		refusedTo(t, bucket, "s3:GetObject", nextArtifact, all...)
		for _, a := range []string{"s3:ListBucket", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutLifecycleConfiguration", "s3:PutBucketVersioning"} {
			refusedTo(t, bucket, a, nextBucket, all...)
		}
		for _, a := range []string{"PutResourcePolicy", "DeleteResourcePolicy", "PutSecretValue", "DeleteSecret", "DescribeSecret"} {
			refusedTo(t, kek, "secretsmanager:"+a, secret, all...)
		}
		// A role whose name only looks like the master's is not the master.
		for _, who := range []string{"role/" + name + "x", "role/net1-master-InstanceRole-Other", "role/x/" + name, "user/" + name} {
			for _, p := range []struct {
				doc         any
				action, res string
			}{{kek, "secretsmanager:GetSecretValue", secret}, {bucket, "s3:GetObject", nextBackup}} {
				if _, refused := refuses(t, p.doc, p.action, p.res, caller{whoKey: "arn:aws:iam::123456789012:" + who}); !refused {
					t.Errorf("%s may %s", who, p.action)
				}
			}
		}
		for what, doc := range map[string]any{"KekPolicy": kek, "BucketPolicy": bucket} {
			for _, s := range at(t, doc, "Statement").([]any) {
				st := s.(map[string]any)
				if st["Effect"] != "Deny" {
					t.Errorf("%s %v: must only deny", what, st["Sid"])
				}
				// No pattern among those a statement leaves out.
				if cond, ok := st["Condition"].(map[string]any); ok {
					for op, keys := range cond {
						for key, v := range keys.(map[string]any) {
							for _, p := range anyOf(v) {
								if strings.ContainsAny(p, "*?") {
									t.Errorf("%s %v: %s %s names a pattern: %s", what, st["Sid"], op, key, p)
								}
							}
						}
					}
				}
			}
		}
	}
	// Nor is a pattern taken as the name of a role.
	defs := at(t, loadedDoc(t, "../../deploy/next/base.yaml"), "Parameters")
	for param, values := range map[string][]string{
		"MasterRoleName": {"*", "net1-*", "net1-InstanceRole-?", "a/b", "arn:aws:iam::123456789012:role/x", strings.Repeat("a", 65)},
		"ReaderRoleArn":  {"*", "arn:aws:iam::123456789012:role/*", "arn:aws:iam::123456789012:role/a?", "arn:aws:iam::*:role/a", "arn:aws:iam::123456789012:user/a"},
	} {
		re := regexp.MustCompile("^(?:" + at(t, defs, param, "AllowedPattern").(string) + ")$")
		for _, v := range values {
			if re.MatchString(v) {
				t.Errorf("%s takes %q", param, v)
			}
		}
	}

	tm := loadTemplate(t, "../../deploy/next/base.yaml", nil)
	for name, want := range map[string]string{"Bucket": "Retain", "BucketPolicy": "Retain", "Kek": "Retain", "KekPolicy": "RetainExceptOnCreate"} {
		if r := tm.resource(name); r["DeletionPolicy"] != want || r["UpdateReplacePolicy"] != "Retain" {
			t.Errorf("%s: DeletionPolicy %v, UpdateReplacePolicy %v", name, r["DeletionPolicy"], r["UpdateReplacePolicy"])
		}
	}
	if at(t, tm.resource("KekPolicy"), "Properties", "BlockPublicPolicy") != true || at(t, tm.resource("KekPolicy"), "Properties", "SecretId") != tm.ref("Kek") {
		t.Error("KekPolicy: BlockPublicPolicy or SecretId changed")
	}
	// The value of the secret is tied to these properties: they are as
	// they were when the first stack was made.
	got, _ := json.Marshal(at(t, tm.resource("Kek"), "Properties"))
	if string(got) != `{"Description":"subspace master KEK (64 hex characters)","GenerateSecretString":{"ExcludeCharacters":"ghijklmnopqrstuvwxyz",`+
		`"ExcludePunctuation":true,"ExcludeUppercase":true,"IncludeSpace":false,"PasswordLength":"64","RequireEachIncludedType":false}}` {
		t.Errorf("Kek changed: CloudFormation would make a new value:\n%s", got)
	}
}

// With KekChangesNeedMfa the KEK, its policy and what keeps the backups are
// changed by a session with MFA or by root, and by nobody else; everything
// else is as without it.
func TestNextChangesNeedMfa(t *testing.T) {
	const secret = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:Kek-abc123-XyZ987"
	keep := []string{"session with MFA", "root without MFA", "root with MFA"}
	params := map[string]string{"MasterRoleName": "net1-master-InstanceRole-AbC123", "ReaderRoleArn": readerRole[whoKey]}
	oldKek, oldBucket := basePolicies(t, params)
	params["KekChangesNeedMfa"] = "true"
	kek, bucket := basePolicies(t, params)
	changes := map[string]bool{}
	for _, a := range []string{"PutResourcePolicy", "DeleteResourcePolicy", "PutSecretValue", "UpdateSecret", "UpdateSecretVersionStage", "DeleteSecret", "RotateSecret"} {
		refusedTo(t, kek, "secretsmanager:"+a, secret, keep...)
		changes["secretsmanager:"+a] = true
	}
	for _, a := range []string{"PutBucketPolicy", "DeleteBucketPolicy", "PutLifecycleConfiguration", "PutBucketVersioning"} {
		refusedTo(t, bucket, "s3:"+a, nextBucket, keep...)
		changes["s3:"+a] = true
	}
	for name, who := range everybody {
		for _, a := range []string{"GetSecretValue", "DescribeSecret", "GetResourcePolicy", "ReplicateSecretToRegions", "TagResource"} {
			_, was := refuses(t, oldKek, "secretsmanager:"+a, secret, who)
			if _, is := refuses(t, kek, "secretsmanager:"+a, secret, who); is != was {
				t.Errorf("%s by %s: refused %v, without the setting %v", a, name, is, was)
			}
		}
		for _, a := range []string{"GetObject", "GetObjectVersion", "PutObject", "DeleteObject", "DeleteObjectVersion", "ListBucket", "GetBucketPolicy", "GetLifecycleConfiguration"} {
			for _, res := range []string{nextBucket, nextBackup, nextArtifact} {
				_, was := refuses(t, oldBucket, "s3:"+a, res, who)
				if _, is := refuses(t, bucket, "s3:"+a, res, who); is != was {
					t.Errorf("%s on %s by %s: refused %v, without the setting %v", a, res, name, is, was)
				}
			}
		}
	}
	// A stack that exists stays as it is until its operator says so; the
	// settings file for a new network says so.
	if at(t, loadedDoc(t, "../../deploy/next/base.yaml"), "Parameters", "KekChangesNeedMfa", "Default") != "false" {
		t.Error("KekChangesNeedMfa must default to false")
	}
	if !strings.Contains(readFile(t, "../../deploy/next/deploy-next.env.example"), "\nKEK_CHANGES_NEED_MFA=true\n") {
		t.Error("deploy-next.env.example doesn't set KEK_CHANGES_NEED_MFA=true")
	}
}

// Only the master's role reads the KEK and the backups; it is the
// "InstanceRole" deploy-next.sh looks up for the base stack's policies, and
// no role reads Parameter Store.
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
	for _, f := range append([]string{"../../deploy/aws/hyperspace.yaml"}, nextTemplates...) {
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
"secretsmanager get-secret-value") if [ -f "$ROOT/secret" ]; then cat "$ROOT/secret"; exit "$(cat "$ROOT/secret-exit")"; fi; printf '%064d\n' 0 ;;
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
	// The store may have come to a new instance, whose next boot has to start
	// the server, and which has to make backups.
	if !strings.Contains(l, "systemctl enable --now master master-backup.timer") {
		t.Errorf("the units were not turned on:\n%s", l)
	}
}

// The KEK is written when it came whole, and otherwise nothing is: no file
// stands where the key should be, no network is made and no server started.
func TestInstallMasterWritesOnlyAWholeKEK(t *testing.T) {
	key := strings.Repeat("0123456789abcdef", 4)
	for _, c := range []struct {
		name, answer, exit string
		ok                 bool
	}{
		{"the key", key + "\n", "0", true},
		{"the call failed", "", "254", false},
		{"the call failed half way", key + "\n", "255", false},
		{"nothing", "", "0", false},
		{"no string in the secret", "None\n", "0", false},
		{"part of a key", key[:40] + "\n", "0", false},
	} {
		b := masterBox(t)
		b.touch("mounted")
		writeExec(t, filepath.Join(b.root, "secret"), c.answer)
		writeExec(t, filepath.Join(b.root, "secret-exit"), c.exit)
		out, err := b.run("install-master.sh", masterArgs, "SUMS_SHA256="+sha([]byte(b.sums)), "NEW_NETWORK=yes")
		kek, statErr := os.ReadFile(filepath.Join(b.root, "etc/master/kek"))
		if strings.Contains(out, key) || strings.Contains(b.log(), key) {
			t.Errorf("%s: the key was printed or given as an argument:\n%s\n%s", c.name, out, b.log())
		}
		if c.ok {
			if err != nil || string(kek) != key+"\n" {
				t.Errorf("%s: %v, and the file holds %q\n%s", c.name, err, kek, out)
			}
			continue
		}
		if err == nil || statErr == nil {
			t.Errorf("%s: err %v, and a file of %d bytes stands in the key's place\n%s", c.name, err, len(kek), out)
		}
		if strings.Contains(b.log(), "master init") || strings.Contains(b.log(), "systemctl enable --now master") {
			t.Errorf("%s: the install went on:\n%s", c.name, b.log())
		}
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

// An install step that is run again keeps the binary from before the first run
// as .prev: that is the one to go back to.
func TestInstallAgainKeepsThePreviousBinary(t *testing.T) {
	const old = "#!/bin/sh\n# the version before\n"
	unit := readFile(t, "../../deploy/midway.service")
	for script, c := range map[string]struct {
		files map[string]string
		args  []string
	}{
		"install-master.sh": {map[string]string{"linux-arm64/master": builtMaster}, masterArgs},
		"install-relay.sh":  {map[string]string{"linux-arm64/relay": builtTool}, []string{"bucket", "v1", "master.example.com", "aws", "10GB", "56E1-2AAB-A489-8E06"}},
		"install-midway.sh": {map[string]string{"linux-arm64/subspace": builtTool, "linux-arm64/midway": builtTool, "midway.service": unit},
			[]string{"bucket", "v1", "master.example.com", "midway"}},
	} {
		b := newHostBox(t, c.files)
		b.touch("mounted")
		b.touch("var/lib/master/log")
		var names []string
		for f := range c.files {
			if n, ok := strings.CutPrefix(f, "linux-arm64/"); ok {
				names = append(names, n)
				writeExec(t, filepath.Join(b.root, "usr/local/bin", n), old)
			}
		}
		for run := 1; run <= 2; run++ {
			if out, err := b.run(script, c.args, "SUMS_SHA256="+sha([]byte(b.sums))); err != nil {
				t.Fatalf("%s, run %d: %v\n%s", script, run, err, out)
			}
			for _, n := range names {
				if got := readFile(t, filepath.Join(b.root, "usr/local/bin", n+".prev")); got != old {
					t.Errorf("%s, run %d: %s.prev is not the version before:\n%s", script, run, n, got)
				}
				// What the tool's own install command does.
				writeExec(t, filepath.Join(b.root, "usr/local/bin", n), c.files["linux-arm64/"+n])
			}
			os.Remove(filepath.Join(b.root, "etc/relay/relay.env")) // a second run edits it with sed -i, which a Mac's sed takes otherwise
		}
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
	writeExec(t, filepath.Join(root, "scripts/release-commit.sh"), readFile(t, "../release-commit.sh"))
	repo := &dockerBox{t, root}
	repo.git("init", "-q")
	repo.git("add", "scripts", "deploy")
	repo.commit("one")
	repo.publish()
	if slices.Contains(env, "NOT_PUSHED=1") {
		repo.commit("two")
	}
	if !slices.Contains(env, "SUBSPACE_RELEASE_BUILD=native") || slices.Contains(env, "ON_DISK=1") {
		writeExec(t, filepath.Join(root, "deploy/next/install-relay.sh"), "on disk, not committed\n")
	}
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
# As the real one: an option that takes values doesn't go without.
case "$*" in *--parameter-overrides) exit 252 ;; esac
case "$1 $2" in
"cloudformation describe-stacks")
	[ -z "${STACKS_FAIL:-}" ] || { echo "An error occurred: $STACKS_FAIL" >&2; exit 254; }
	case " ${NO_STACKS:-} " in *" $4 "*) echo "An error occurred (ValidationError) when calling the DescribeStacks operation: Stack with id $4 does not exist" >&2; exit 254 ;; esac
	case "$*" in *TrailBucketName*) echo logs ;; *OperatorGuardArn*) echo arn:policy:OperatorGuard ;; *OperatorInstanceGuardArn*) echo arn:policy:OperatorInstanceGuard ;;
	*OperatorDiskCopyGuardArn*) echo arn:policy:OperatorDiskCopyGuard ;; *AlertTopicArn*) echo "arn:aws:sns:region:123456789012:$4" ;; *AlertEmail*) echo "${OLD_EMAIL-None}" ;; *BucketName*) echo bucket ;; *KekArn*) echo arn:kek ;; *InstanceId*) echo i-00000000000000000 ;;
	*MasterRoleName*) echo "${BASE_ROLE-None}" ;; *) echo CREATE_COMPLETE ;; esac ;;
"sns list-subscriptions-by-topic") echo "${SUBS-arn:aws:sns:region:123456789012:topic:1 alice@example.com}" ;;
"sns get-subscription-attributes") echo "${AUTHENTICATED-true}" ;;
"cloudtrail describe-trails") echo "${TRAILS-None}" ;;
"cloudtrail get-trail-status") echo "${LOGGING-True}" ;;
"cloudformation describe-stack-resource")
	[ -z "${NO_ROLE:-}" ] || { echo "An error occurred (ValidationError) when calling the DescribeStackResource operation: $NO_ROLE" >&2; exit 254; }
	echo "${MASTER_ROLE-net1-master-InstanceRole-AbC123}" ;;
"cloudformation deploy") case "$*" in *base.yaml*) [ -z "${BASE_FAILS:-}" ] || exit 255 ;; esac ;;
"ssm describe-instance-information") echo Online ;;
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
		readFile(t, filepath.Join(dist, "linux-arm64/subspace")) != "native\n" {
		t.Fatalf("native build: %v\n%s\n%s", err, out, calls)
	}
	// What is on disk and not committed is built when asked for, and only then.
	_, _, dist, err = deployNext(t, false, append([]string{"ON_DISK=1", "ALLOW_DIRTY=1"}, native...), "build")
	if err != nil || readFile(t, filepath.Join(dist, "install-relay.sh")) != "on disk, not committed\n" {
		t.Errorf("a native build of what is on disk: %v", err)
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
}

// The base stack is told the master's instance role by its name, which only
// the master's stack knows: `base` looks it up there, `host master` passes on
// the one it made, and nothing is passed that isn't known.
func TestDeployNextNamesTheMastersRole(t *testing.T) {
	const deploy = "cloudformation deploy --stack-name subspace-base --template-file deploy/next/base.yaml --no-fail-on-empty-changeset"
	const role = "net1-master-InstanceRole-AbC123"
	const gone = "NO_ROLE=Stack 'subspace-master' does not exist"
	line := func(calls string) string {
		for _, l := range strings.Split(calls, "\n") {
			if strings.HasPrefix(l, "aws cloudformation deploy --stack-name subspace-base ") {
				return strings.TrimPrefix(l, "aws ")
			}
		}
		return ""
	}
	run := func(want string, env []string, args ...string) string {
		t.Helper()
		out, calls, _, err := deployNext(t, false, env, args...)
		if err != nil || line(calls) != want {
			t.Errorf("%v %v: %v\n%s\nbase stack: %q\nwant:       %q", env, args, err, out, line(calls), want)
		}
		return out
	}
	out, calls, _, err := deployNext(t, false, []string{"MASTER_STACK=net2-master"}, "base")
	if err != nil || !strings.Contains(calls, "describe-stack-resource --stack-name net2-master --logical-resource-id InstanceRole ") ||
		line(calls) != deploy+" --parameter-overrides MasterRoleName="+role {
		t.Errorf("base: %v\n%s\n%s", err, out, calls)
	}
	reader := "KEK_READER_ROLE_ARN=arn:aws:iam::123456789012:role/reader"
	run(deploy+" --parameter-overrides MasterRoleName="+role+" ReaderRoleArn=arn:aws:iam::123456789012:role/reader", []string{reader}, "base")
	// Before there is a master: no name, not an empty one, which would take
	// away the one an existing stack has.
	if out := run(deploy, []string{gone}, "base"); !strings.Contains(out, "no role yet") || !strings.Contains(out, "`host master` makes it") {
		t.Errorf("base without a master doesn't say who reads the KEK, or what makes the role:\n%s", out)
	}
	// `host master` names the role it made, once.
	run(deploy+" --parameter-overrides MasterRoleName="+role, nil, "host", "master")
	run(deploy+" --parameter-overrides MasterRoleName="+role, []string{"BASE_ROLE=net1-master-InstanceRole-Older"}, "host", "master")
	run("", []string{"BASE_ROLE=" + role}, "host", "master")
	run("", nil, "host", "relay")
	if out, _, _, err := deployNext(t, false, []string{"BASE_FAILS=1"}, "host", "master"); err == nil || !strings.Contains(out, "run deploy-next.sh base") {
		t.Errorf("a base stack that could not be told of the role: %v\n%s", err, out)
	}
	// KEK_CHANGES_NEED_MFA is passed on as it is set, and not at all when it
	// isn't. Turned on, it waits for the role.
	strict := "KEK_CHANGES_NEED_MFA=true"
	named := deploy + " --parameter-overrides MasterRoleName=" + role
	run(named+" KekChangesNeedMfa=true", []string{strict}, "base")
	run(named+" KekChangesNeedMfa=true", []string{strict}, "host", "master")
	run(named+" KekChangesNeedMfa=false", []string{"KEK_CHANGES_NEED_MFA=false"}, "base")
	if out := run(deploy, []string{strict, gone}, "base"); !strings.Contains(out, "takes effect when `host master`") {
		t.Errorf("base without a master doesn't say that KEK_CHANGES_NEED_MFA waits:\n%s", out)
	}
	if out, calls, _, err := deployNext(t, false, []string{"KEK_CHANGES_NEED_MFA=yes"}, "base"); err == nil || calls != "" {
		t.Errorf("KEK_CHANGES_NEED_MFA=yes: %v\n%s", err, out)
	}
	// Not knowing is not the same as there being none.
	for _, env := range [][]string{{"NO_ROLE=AccessDenied"}, {"MASTER_ROLE=None"}, {"MASTER_ROLE="}, {"MASTER_ROLE=net1-*"}} {
		if out, calls, _, err := deployNext(t, false, env, "base"); err == nil || line(calls) != "" {
			t.Errorf("base with %v: %v\n%s", env, err, out)
		}
	}
}

// Each host is of the type its setting names, a t4g.small without one.
func TestDeployNextHostTypes(t *testing.T) {
	const deploy = "aws cloudformation deploy --stack-name subspace-%s --template-file deploy/next/host.yaml --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset" +
		" --parameter-overrides Role=%[1]s BaseStack=subspace-base VpcId=vpc-0 SubnetId=subnet-0 ImageId=ami-0 InstanceType=%s\n"
	for _, c := range []struct{ role, env, want string }{
		{"master", "RELAY_TYPE=t4g.micro", "t4g.small"},
		{"relay", "RELAY_TYPE=t4g.micro", "t4g.micro"},
		{"midway", "RELAY_TYPE=t4g.micro", "t4g.small"},
		{"master", "MASTER_TYPE=t4g.medium", "t4g.medium"},
		{"midway", "MIDWAY_TYPE=t4g.nano", "t4g.nano"},
	} {
		out, calls, _, err := deployNext(t, false, []string{c.env}, "host", c.role)
		if want := fmt.Sprintf(deploy, c.role, c.want); err != nil || !strings.Contains(calls, want) {
			t.Errorf("host %s with %s: %v\n%s\n%s\nwant %s", c.role, c.env, err, out, calls, want)
		}
	}
	if out, calls, _, err := deployNext(t, false, nil, "host", "coordinator"); err == nil || strings.Contains(calls, "cloudformation deploy") || !strings.Contains(out, "master, relay or midway") {
		t.Errorf("host with a role there isn't: %v\n%s\n%s", err, out, calls)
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
