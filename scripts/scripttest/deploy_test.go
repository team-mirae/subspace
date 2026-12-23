// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func readFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// resource returns the text of a top-level resource of a CloudFormation
// template: from "  Name:" to the next line indented by two spaces.
func resource(t *testing.T, tmpl, name string) string {
	t.Helper()
	lines := strings.Split(tmpl, "\n")
	for i, l := range lines {
		if l != "  "+name+":" {
			continue
		}
		j := i + 1
		for j < len(lines) && (lines[j] == "" || strings.HasPrefix(lines[j], "   ") || strings.HasPrefix(lines[j], "  #")) {
			j++
		}
		return strings.Join(lines[i:j], "\n")
	}
	t.Fatalf("no resource %s", name)
	return ""
}

// statements splits a policy resource into its statements by Sid.
func statements(t *testing.T, res string) map[string]string {
	t.Helper()
	out := map[string]string{}
	parts := strings.Split(res, "\n          - Sid: ")
	for _, p := range parts[1:] {
		sid, body, _ := strings.Cut(p, "\n")
		out[sid] = body
	}
	if len(out) == 0 {
		t.Fatal("no statements")
	}
	return out
}

func hasAction(stmt, action string) bool {
	return strings.Contains(stmt+"\n", "              - "+action+"\n") ||
		strings.Contains(stmt, "Action: "+action+"\n")
}

// checkPairs checks that each base names two Deny statements, one for a
// session without MFA and one for MFA older than AccessMfaMaxAge, and that both
// refuse every one of its actions.
func checkPairs(t *testing.T, st map[string]string, pairs map[string][]string) {
	t.Helper()
	for base, actions := range pairs {
		for _, variant := range []string{"WithoutMfa", "WithStaleMfa"} {
			s, ok := st[base+variant]
			if !ok {
				t.Fatalf("no statement %s%s", base, variant)
			}
			if !strings.Contains(s, "Effect: Deny") || strings.Contains(s, "Effect: Allow") {
				t.Errorf("%s%s is not a Deny", base, variant)
			}
			cond := `BoolIfExists: { "aws:MultiFactorAuthPresent": "false" }`
			if variant == "WithStaleMfa" {
				cond = `NumericGreaterThanIfExists: { "aws:MultiFactorAuthAge": !Ref AccessMfaMaxAge }`
			}
			if !strings.Contains(s, cond) {
				t.Errorf("%s%s: condition %s missing", base, variant, cond)
			}
			for _, a := range actions {
				if !hasAction(s, a) {
					t.Errorf("%s%s does not refuse %s", base, variant, a)
				}
			}
		}
	}
}

// Every way to root on an instance or to its disk, or to take a copy of the
// disk out of the account, is refused to a session without fresh MFA, by both
// statements of the pair, and so are the KEK's copies in any region, the alert
// alarms and queues and the volume key.
func TestOperatorInstanceGuard(t *testing.T) {
	tmpl := readFile(t, "../../deploy/aws/hyperspace.yaml")
	st := statements(t, resource(t, tmpl, "OperatorInstanceGuard"))
	pairs := map[string][]string{
		"NoInstanceOrDiskAccess": {
			"ec2:CreateSnapshot", "ec2:CreateSnapshots", "ec2:CopySnapshot", "ec2:CreateImage",
			"ec2:CreateVolume", "ec2:AttachVolume", "ec2:DetachVolume", "ec2:CreateReplaceRootVolumeTask",
			// volume clones, which may re-encrypt under a key another account can use, and
			// the shares and keys that take a copy out of the account
			"ec2:CopyVolumes", "ram:CreateResourceShare", "ram:AssociateResourceShare*",
			"ram:UpdateResourceShare", "ram:ReplacePermissionAssociations", "kms:CreateKey",
			"ec2:CopyImage", "ec2:ModifyImageAttribute", "ec2:ExportImage",
			"ec2:AssociateAddress", "ec2:DisassociateAddress",
			"ec2:ModifyInstanceAttribute", "ec2:ModifyInstanceMetadataOptions",
			"ec2:AssociateIamInstanceProfile", "ec2:ReplaceIamInstanceProfileAssociation",
			"ec2:StopInstances", "ec2:StartInstances", "ec2:EnableSerialConsoleAccess", "ebs:*",
			"ssm:CreateAssociation", "ssm:CreateAssociationBatch", "ssm:UpdateAssociation",
			"ssm:StartAutomationExecution", "ssm:StartChangeRequestExecution", "ssm:CreateMaintenanceWindow",
			"ssm:RegisterTaskWithMaintenanceWindow", "ssm:UpdateMaintenanceWindowTask",
			"ssm:UpdateServiceSetting", "iam:PassRole",
		},
		"NoEscrowOrAlarmChanges": {
			"secretsmanager:ReplicateSecretToRegions", "secretsmanager:StopReplicationToReplica",
			"secretsmanager:RemoveRegionsFromReplication", "secretsmanager:PutResourcePolicy",
			"secretsmanager:DeleteResourcePolicy", "secretsmanager:GetSecretValue",
			"cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions", "cloudwatch:PutMetricAlarm",
			"cloudwatch:SetAlarmState", "sqs:SetQueueAttributes", "sqs:PurgeQueue", "sqs:DeleteQueue",
			"kms:PutKeyPolicy", "kms:DisableKey", "kms:ScheduleKeyDeletion",
		},
	}
	checkPairs(t, st, pairs)
	esc := st["NoEscrowOrAlarmChangesWithoutMfa"]
	for _, r := range []string{":secretsmanager:*:", ":cloudwatch:*:", ":sqs:*:", "VolumeKey.Arn"} {
		if !strings.Contains(esc, r) {
			t.Errorf("NoEscrowOrAlarmChanges: no resource %s", r)
		}
	}
	if !strings.Contains(tmpl, "  OperatorInstanceGuardArn:\n") {
		t.Error("no OperatorInstanceGuardArn output")
	}
}

// A copy of a disk that comes into being, or back, without a copy call (a
// Recycle Bin restore, a lifecycle policy or backup plan the account already
// had) can't be registered as an image or launched by a session without fresh
// MFA, and neither can the automation be set up or redirected. Launches from
// images and snapshots of other owners (Amazon Linux) stay open.
func TestOperatorDiskCopyGuard(t *testing.T) {
	tmpl := readFile(t, "../../deploy/aws/hyperspace.yaml")
	st := statements(t, resource(t, tmpl, "OperatorDiskCopyGuard"))
	checkPairs(t, st, map[string][]string{
		"NoDiskCopyRecovery": {
			"ec2:RegisterImage", "ec2:Restore*FromRecycleBin", // snapshots, images and volumes
			"ec2:CreateRestoreImageTask", "rbin:CreateRule", "rbin:UpdateRule",
			"dlm:CreateLifecyclePolicy", "dlm:UpdateLifecyclePolicy",
			"backup:CreateBackupPlan", "backup:UpdateBackupPlan", "backup:CreateBackupSelection",
			"backup:StartBackupJob", "backup:StartCopyJob", "backup:StartRestoreJob",
		},
		"NoOwnImageLaunch": {"ec2:RunInstances"},
	})
	for _, sid := range []string{"NoDiskCopyRecoveryWithoutMfa", "NoDiskCopyRecoveryWithStaleMfa"} {
		if !strings.Contains(st[sid], `Resource: "*"`) {
			t.Errorf("%s is not on every resource", sid)
		}
	}
	for _, sid := range []string{"NoOwnImageLaunchWithoutMfa", "NoOwnImageLaunchWithStaleMfa"} {
		s := st[sid]
		for _, want := range []string{
			`- !Sub "arn:${AWS::Partition}:ec2:*::image/*"`,
			`- !Sub "arn:${AWS::Partition}:ec2:*::snapshot/*"`,
			`StringEquals: { "ec2:Owner": !Ref AWS::AccountId }`,
		} {
			if !strings.Contains(s, want) {
				t.Errorf("%s: no %s", sid, want)
			}
		}
		// Only images and snapshots: a deny on instance/*, subnet/* or "*" would stop
		// every launch, Amazon Linux included.
		if strings.Contains(s, `Resource: "*"`) || strings.Count(s, "              - !Sub ") != 2 {
			t.Errorf("%s refuses more than launches from the account's own images and snapshots:\n%s", sid, s)
		}
	}
	if !strings.Contains(tmpl, "  OperatorDiskCopyGuardArn:\n") {
		t.Error("no OperatorDiskCopyGuardArn output")
	}
}

// policyBlock returns the PolicyDocument of a managed policy resource.
func policyBlock(t *testing.T, tmpl, name string) string {
	t.Helper()
	res := resource(t, tmpl, name)
	i := strings.Index(res, "      PolicyDocument:\n")
	if i < 0 {
		t.Fatalf("%s has no PolicyDocument", name)
	}
	lines := strings.Split(res[i:], "\n")
	for len(lines) > 0 && (lines[len(lines)-1] == "" || strings.HasPrefix(lines[len(lines)-1], "  #")) {
		lines = lines[:len(lines)-1] // the blank lines and comments before the next resource
	}
	return strings.Join(lines, "\n")
}

// policySize over-estimates the size IAM counts for a policy document (JSON
// without whitespace) from its YAML: every line gains quotes and a separator,
// a resource reference becomes a long ARN, and a ${} a long account or region.
func policySize(block string) int {
	refs := regexp.MustCompile(`!(GetAtt|Ref)[A-Za-z0-9.:]+`)
	subs := regexp.MustCompile(`\$\{[^}]*\}`)
	ws := regexp.MustCompile(`\s`)
	n := 0
	for _, l := range strings.Split(block, "\n")[1:] {
		l = ws.ReplaceAllString(l, "")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		l = strings.NewReplacer("!RefAccessMfaMaxAge", "12345", "!RefAWS::NoValue", "").Replace(l)
		l = refs.ReplaceAllString(l, strings.Repeat("x", 90))
		l = subs.ReplaceAllString(l, strings.Repeat("x", 20))
		n += len(l) + 3
	}
	return n
}

// Both guards stay under the 6144 characters IAM allows a managed policy, by
// an estimate that errs high; split one into a third policy before this fails.
func TestGuardPolicySize(t *testing.T) {
	tmpl := readFile(t, "../../deploy/aws/hyperspace.yaml")
	for _, name := range []string{"OperatorIamGuard", "OperatorInstanceGuard", "OperatorDiskCopyGuard"} {
		if n := policySize(policyBlock(t, tmpl, name)); n > 6144 {
			t.Errorf("%s: about %d characters, over the 6144 of a managed policy", name, n)
		}
	}
}

// The stand-alone guard stack is the master stack's OperatorInstanceGuard
// and OperatorDiskCopyGuard, statement for statement, but for the root volume
// key it has no use for.
func TestInstanceGuardStack(t *testing.T) {
	tmpl := readFile(t, "../../deploy/aws/hyperspace.yaml")
	alone := readFile(t, "../../deploy/aws/instance-guard.yaml")
	for _, name := range []string{"OperatorInstanceGuard", "OperatorDiskCopyGuard"} {
		var kept []string
		for _, l := range strings.Split(policyBlock(t, tmpl, name), "\n") {
			if !strings.Contains(l, "VolumeKey") {
				kept = append(kept, l)
			}
		}
		got := policyBlock(t, alone, name)
		if got != strings.Join(kept, "\n") {
			t.Errorf("deploy/aws/instance-guard.yaml's %s differs from hyperspace.yaml's:\n%s", name, got)
		}
		if n := policySize(got); n > 6144 {
			t.Errorf("instance-guard.yaml %s: about %d characters, over the 6144 of a managed policy", name, n)
		}
		if !strings.Contains(alone, "  "+name+"Arn:\n") {
			t.Errorf("no %sArn output", name)
		}
	}
	if strings.Count(alone, "AWS::IAM::ManagedPolicy") != 2 || strings.Contains(alone, "AWS::EC2::") {
		t.Error("the stand-alone guard stack must hold the two policies and nothing else")
	}
}

// Volume clones and image copies are reported with the other disk copies, and
// a resource share or a new KMS key by a rule of its own.
func TestDiskCopyAlerts(t *testing.T) {
	tmpl := readFile(t, "../../deploy/aws/hyperspace.yaml")
	tamper := resource(t, tmpl, "AlertInstanceTamper")
	for _, e := range []string{"CopyVolumes", "CreateSnapshot", "CopySnapshot", "CopyImage", "ModifyImageAttribute",
		"ExportImage", "AssociateAddress", "DisassociateAddress",
		"RegisterImage", "RestoreSnapshotFromRecycleBin", "RestoreImageFromRecycleBin", "RestoreVolumeFromRecycleBin"} {
		if !strings.Contains(tamper, "            - "+e+"\n") {
			t.Errorf("AlertInstanceTamper doesn't report %s", e)
		}
	}
	share := resource(t, tmpl, "AlertDiskShare")
	for _, want := range []string{"source: [aws.ram, aws.kms]", "eventSource: [ram.amazonaws.com, kms.amazonaws.com]",
		"State: ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS", "DeadLetterConfig: { Arn: !GetAtt AlertDeadLetters.Arn }"} {
		if !strings.Contains(share, want) {
			t.Errorf("AlertDiskShare: no %q", want)
		}
	}
	for _, e := range []string{"CreateResourceShare", "AssociateResourceShare", "AssociateResourceSharePermission",
		"UpdateResourceShare", "ReplacePermissionAssociations", "CreateKey"} {
		if !strings.Contains(share, "            - "+e+"\n") {
			t.Errorf("AlertDiskShare doesn't report %s", e)
		}
	}
}

// The alert topics can't be cut by taking the publish permissions out of their
// policies, and nobody may replicate the KEK.
func TestOperatorIamGuardAndKekPolicy(t *testing.T) {
	tmpl := readFile(t, "../../deploy/aws/hyperspace.yaml")
	st := statements(t, resource(t, tmpl, "OperatorIamGuard"))
	for _, sid := range []string{"NoShellOrAlertChangesWithoutMfa", "NoShellOrAlertChangesWithStaleMfa"} {
		for _, a := range []string{"sns:RemovePermission", "sns:AddPermission", "sns:SetTopicAttributes"} {
			if !hasAction(st[sid], a) {
				t.Errorf("%s does not refuse %s", sid, a)
			}
		}
	}
	kek := statements(t, resource(t, tmpl, "KekSecretPolicy"))
	if s := kek["NoReplicas"]; !strings.Contains(s, "Effect: Deny") || !strings.Contains(s, `Principal: "*"`) ||
		!hasAction(s, "secretsmanager:ReplicateSecretToRegions") {
		t.Errorf("KEK policy doesn't refuse replicas to everyone: %q", s)
	}
}

// Neither template resolves the "latest" image alias on an update, and both
// mask the Systems Manager agent at first boot when built hardened; the
// coordinator's hardened root volume is on the stack's key and outlives the
// instance. The default (not hardened) launch templates are what they were.
func TestInstanceTemplates(t *testing.T) {
	for _, f := range []string{"../../deploy/aws/hyperspace.yaml", "../../deploy/aws/relay.yaml"} {
		tmpl := readFile(t, f)
		img := resource(t, tmpl, "ImageId")
		if !strings.Contains(img, "Type: AWS::EC2::Image::Id") || strings.Contains(img, "Default:") {
			t.Errorf("%s: ImageId must be a plain image id without a default:\n%s", f, img)
		}
		if strings.Contains(tmpl, "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>") {
			t.Errorf("%s: an SSM image alias parameter is back", f)
		}
		if !strings.Contains(tmpl, `Hardened: !Equals [!Ref HardenedInstance, "true"]`) ||
			!strings.Contains(resource(t, tmpl, "HardenedInstance"), `Default: "false"`) {
			t.Errorf("%s: HardenedInstance must exist and default to false", f)
		}
		lt := "LaunchTemplate"
		if strings.Contains(f, "relay") {
			lt = "RelayLaunchTemplate"
		}
		ud := resource(t, tmpl, lt)
		i := strings.Index(ud, "UserData:")
		parts := strings.Split(ud[max(i, 0):], "              - |\n")
		if i < 0 || len(parts) != 3 || !strings.HasSuffix(parts[0], "Fn::If:\n              - Hardened\n") {
			t.Fatalf("%s: user data is not If [Hardened, ..., ...]:\n%s", f, ud)
		}
		hardened, legacy := parts[1], parts[2]
		if !strings.Contains(hardened, "systemctl mask amazon-ssm-agent") || strings.Contains(legacy, "amazon-ssm-agent") {
			t.Errorf("%s: only the hardened user data masks the agent", f)
		}
		// The mask is a cloud-config bootcmd, which runs in cloud-init's network stage,
		// before network-online.target and so before the agent (After=network-online.target)
		// starts, not a user-data script, which runs in cloud-final.
		const in = "                "
		boot := in + "bootcmd:\n" + in + "  - systemctl mask amazon-ssm-agent\n" +
			in + "  - systemctl stop --no-block amazon-ssm-agent || true\n" + in + "runcmd:\n"
		if !strings.HasPrefix(hardened, in+"#cloud-config\n") || !strings.Contains(hardened, boot) {
			t.Errorf("%s: the hardened user data doesn't mask the agent in bootcmd:\n%s", f, hardened)
		}
		for _, l := range strings.Split(strings.TrimRight(hardened, "\n"), "\n")[1:] {
			if !strings.HasPrefix(l, in+"#") && !strings.HasPrefix(l, in+"bootcmd:") &&
				!strings.HasPrefix(l, in+"runcmd:") && !strings.HasPrefix(l, in+"  - ") && !strings.HasPrefix(l, in+"  #") {
				t.Errorf("%s: hardened user data line is not a comment, a section or a command: %q", f, l)
			}
			if c, ok := strings.CutPrefix(l, in+"  - "); ok && (strings.Contains(c, ": ") || strings.Contains(c, " #")) {
				t.Errorf("%s: %q would not be a plain YAML string in the cloud-config", f, c)
			}
		}
	}
	lt := resource(t, readFile(t, "../../deploy/aws/hyperspace.yaml"), "LaunchTemplate")
	if !strings.Contains(lt, "KmsKeyId: !GetAtt VolumeKey.Arn, DeleteOnTermination: false }") ||
		!strings.Contains(lt, "{ VolumeSize: 20, VolumeType: gp3, Encrypted: true, DeleteOnTermination: true }") {
		t.Errorf("coordinator volume branches changed:\n%s", lt)
	}
}

// The relay image has no default uid: an image built without one fails.
func TestRelayImageUid(t *testing.T) {
	df := readFile(t, "../../deploy/relay-container/Dockerfile")
	if !regexp.MustCompile(`(?m)^ARG RELAY_UID$`).MatchString(df) {
		t.Error("RELAY_UID must have no default")
	}
	if !strings.Contains(df, `case "${RELAY_UID}" in "" | 0 |`) {
		t.Error("the build doesn't refuse an empty or zero RELAY_UID")
	}
}

// Committed deployment files name no real AWS resources: the instance has no
// default in publish.sh, and every account or instance id is a documentation
// placeholder.
func TestNoRealAwsIds(t *testing.T) {
	if s := readFile(t, "../publish.sh"); !strings.Contains(s, "instance=${MASTER_INSTANCE:-}\n") {
		t.Error("publish.sh: MASTER_INSTANCE must have no default")
	}
	ids := regexp.MustCompile(`\bi-[0-9a-f]{8,17}\b|\b[0-9]{12}\b|\beipalloc-[0-9a-f]{8,}\b|\bkey/[0-9a-f-]{36}\b`)
	allowed := map[string]bool{"i-00000000000000000": true, "111122223333": true, "123456789012": true, "000000000000": true}
	for _, f := range []string{"../publish.sh", "../release-mfa.sh", "../release.sh", "../../deploy/aws/hyperspace.yaml",
		"../../deploy/aws/relay.yaml", "../../deploy/aws/iam-alerts.yaml", "../../deploy/aws/instance-guard.yaml", "../../deploy/relay-container/Dockerfile",
		"../../core/release/keys.go", "../deploy-next.sh", "../release-commit.sh", "../../deploy/next/deploy-next.env.example",
		"../../deploy/next/base.yaml", "../../deploy/next/host.yaml", "../../deploy/next/alerts.yaml", "../../deploy/next/guard.yaml"} {
		for _, m := range ids.FindAllString(readFile(t, f), -1) {
			if !allowed[m] {
				t.Errorf("%s: %s looks like a real AWS id; use a placeholder", f, m)
			}
		}
	}
}

// The hardware-key rule for superadmins and admins needs the server to be
// given its attestation settings, and once no install path did. Both do
// now, with the same two files;
// a new network enforces the rule unless the operator's settings say
// otherwise, and an upgrade passes no setting at all (the network keeps
// its own).
func TestInstallPathsTurnTheHardwareKeyRuleOn(t *testing.T) {
	const files = " -attestation-roots /etc/master/attestation-roots.pem -allowed-aaguids-file /etc/master/allowed-aaguids"
	sh := readFile(t, "../../deploy/next/install-master.sh")
	var exec []string
	for _, l := range strings.Split(sh, "\n") {
		if strings.HasPrefix(l, "ExecStart=/") {
			exec = append(exec, l)
		}
	}
	if len(exec) != 1 || !strings.Contains(exec[0], "master serve ") || !strings.Contains(exec[0], files) {
		t.Errorf("install-master.sh: the server's command line %q does not name the two files", exec)
	}
	goSrc := readFile(t, "../../master/cmd/master/install.go") + readFile(t, "../../master/cmd/master/attestation.go")
	for _, want := range []string{
		`attestationRootsFile = "/etc/master/attestation-roots.pem"`,
		`allowedAAGUIDsFile   = "/etc/master/allowed-aaguids"`,
		`" -attestation-roots " + attestationRootsFile + " -allowed-aaguids-file " + allowedAAGUIDsFile`,
		"ExecStart=` + serveCommand + `",
	} {
		if !strings.Contains(goSrc, want) {
			t.Errorf("master install: no %s", want)
		}
	}
	for _, want := range []string{
		"HARDWARE_KEYS=${9:-enforce}",
		`-hardware-keys "$HARDWARE_KEYS"`,
		"install -m 0640 -o root -g master attestation-roots.pem /etc/master/attestation-roots.pem",
		"install -m 0640 -o root -g master allowed-aaguids /etc/master/allowed-aaguids",
	} {
		if !strings.Contains(sh, want) {
			t.Errorf("install-master.sh: no %s", want)
		}
	}
	// The files the server will be given are read by the new binary before
	// any is put in place and before the restart: master serve does not
	// start on one it can't read, and an upgrade must not end there.
	checkAt := strings.Index(sh, `./master key-policy -attestation-roots "$roots_file" -allowed-aaguids-file "$models_file" || {`)
	if checkAt < 0 {
		t.Fatal("install-master.sh does not check the attestation files with master key-policy")
	}
	for _, later := range []string{
		"install -m 0640 -o root -g master attestation-roots.pem /etc/master/attestation-roots.pem",
		"install -m 0640 -o root -g master allowed-aaguids /etc/master/allowed-aaguids",
		"/etc/systemd/system/master.service.d/next.conf",
		"systemctl restart master",
		"systemctl enable --now master",
	} {
		if at := strings.Index(sh, later); at < checkAt {
			t.Errorf("install-master.sh: %q comes before the check of the attestation files", later)
		}
	}
	if !strings.Contains(sh[checkAt:checkAt+400], "exit 1") {
		t.Error("install-master.sh goes on after a failed check of the attestation files")
	}
	// The setting is given only to master init, which runs only on a host
	// without a store.
	if n := strings.Count(sh, "$HARDWARE_KEYS"); n != 3 { // the check of its value (twice on one line), and init
		t.Errorf("install-master.sh uses $HARDWARE_KEYS %d times: an upgrade must not change the network's setting", n)
	}
	initAt, upgradeAt := strings.Index(sh, `-hardware-keys "$HARDWARE_KEYS"`), strings.Index(sh, "\nelse\n\tsystemctl restart master")
	if initAt < 0 || upgradeAt < 0 || initAt > upgradeAt || !strings.Contains(sh[:initAt], "if [ $upgrade = no ]; then") {
		t.Error("install-master.sh: -hardware-keys is not inside the new-network branch")
	}
	deploy := readFile(t, "../../scripts/deploy-next.sh")
	for _, want := range []string{
		"HARDWARE_KEYS=${HARDWARE_KEYS:-enforce}",
		`'$ADMIN' '$HARDWARE_KEYS' '$ALLOWED_AAGUIDS' '$roots' '$roots_sha'"`,
	} {
		if !strings.Contains(deploy, want) {
			t.Errorf("deploy-next.sh: no %s", want)
		}
	}
	// What goes into the remote command line is checked first.
	if !strings.Contains(deploy, "case $ALLOWED_AAGUIDS in *[!0-9a-fA-F,-]*) die") || !strings.Contains(deploy, "case $HARDWARE_KEYS in enforce | warn) ;; *) die") {
		t.Error("deploy-next.sh passes HARDWARE_KEYS or ALLOWED_AAGUIDS to the host unchecked")
	}
	// The example settings can't be used as they are: the operator names
	// their own vendors and models.
	example := readFile(t, "../../deploy/next/deploy-next.env.example")
	if !regexp.MustCompile(`(?m)^ALLOWED_AAGUIDS=x`).MatchString(example) || strings.Contains(example, "BEGIN CERTIFICATE") {
		t.Error("deploy-next.env.example: a usable model or a certificate in the example")
	}
}
