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

// Every way to root on an instance or to its disk is refused to a session
// without fresh MFA, by both statements of the pair, and so are the KEK's
// copies in any region, the alert alarms and queues and the volume key.
func TestOperatorInstanceGuard(t *testing.T) {
	tmpl := readFile(t, "../../deploy/aws/hyperspace.yaml")
	st := statements(t, resource(t, tmpl, "OperatorInstanceGuard"))
	pairs := map[string][]string{
		"NoInstanceOrDiskAccess": {
			"ec2:CreateSnapshot", "ec2:CreateSnapshots", "ec2:CopySnapshot", "ec2:CreateImage",
			"ec2:CreateVolume", "ec2:AttachVolume", "ec2:DetachVolume", "ec2:CreateReplaceRootVolumeTask",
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
	if s := readFile(t, "../publish.sh"); !strings.Contains(s, "instance=${HYPERSPACE_INSTANCE:-}\n") {
		t.Error("publish.sh: HYPERSPACE_INSTANCE must have no default")
	}
	ids := regexp.MustCompile(`\bi-[0-9a-f]{8,17}\b|\b[0-9]{12}\b|\beipalloc-[0-9a-f]{8,}\b|\bkey/[0-9a-f-]{36}\b`)
	allowed := map[string]bool{"i-00000000000000000": true, "111122223333": true, "123456789012": true, "000000000000": true}
	for _, f := range []string{"../publish.sh", "../release-mfa.sh", "../release.sh", "../../deploy/aws/hyperspace.yaml",
		"../../deploy/aws/relay.yaml", "../../deploy/aws/iam-alerts.yaml", "../../deploy/relay-container/Dockerfile",
		"../../core/release/keys.go"} {
		for _, m := range ids.FindAllString(readFile(t, f), -1) {
			if !allowed[m] {
				t.Errorf("%s: %s looks like a real AWS id; use a placeholder", f, m)
			}
		}
	}
}
