// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// ---- deploy/next/guard.yaml ----

// The guard refuses a session without MFA, or whose MFA sign-in is old, what
// undoes the account's other rules, and refuses a fresh one nothing.
func TestNextOperatorGuard(t *testing.T) {
	const ageKey = "aws:MultiFactorAuthAge"
	who := map[string]caller{
		"an access key":            {},
		"a session without MFA":    {mfaKey: "false"},
		"a stale MFA session":      {mfaKey: "true", ageKey: "3601"},
		"a session with new MFA":   {mfaKey: "true", ageKey: "60"},
		"one that is just in time": {mfaKey: "true", ageKey: "3600"},
	}
	tm := loadTemplate(t, "../../deploy/next/guard.yaml", map[string]string{"KekArn": alertKek, "BucketName": "bucket", "TrailBucketName": "logs"})
	doc := at(t, tm.resource("OperatorGuard"), "Properties", "PolicyDocument")
	check := func(action, resource string, guarded bool) {
		t.Helper()
		for name, c := range who {
			fresh := c[ageKey] == "60" || c[ageKey] == "3600"
			if sid, refused := refuses(t, doc, action, resource, c); refused != (guarded && !fresh) {
				t.Errorf("%s on %s by %s: refused %v (%s)", action, resource, name, refused, sid)
			}
		}
	}
	const role, topic = "arn:aws:iam::123456789012:role/net1-master-InstanceRole-ABC", "arn:aws:sns:us-east-1:123456789012:subspace-alerts-iam"
	for _, a := range []string{"iam:EnableMFADevice", "iam:CreateVirtualMFADevice", "iam:DeactivateMFADevice", "iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy", "iam:AttachRolePolicy",
		"iam:DetachUserPolicy", "iam:CreatePolicyVersion", "iam:CreateAccessKey", "iam:CreateRole", "ssm:StartSession", "ssm:SendCommand", "cloudtrail:StopLogging", "events:DisableRule"} {
		check(a, role, true)
	}
	check("sns:Unsubscribe", topic, true)
	for _, a := range []string{"secretsmanager:PutResourcePolicy", "secretsmanager:DeleteResourcePolicy"} {
		check(a, alertKek, true)
		check(a, "arn:aws:secretsmanager:eu-west-1:123456789012:secret:website-XyZ987", false)
	}
	for _, a := range []string{"s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutBucketVersioning", "s3:PutLifecycleConfiguration", "s3:PutReplicationConfiguration"} {
		check(a, "arn:aws:s3:::bucket", true)
		check(a, "arn:aws:s3:::logs", true)
		check(a, "arn:aws:s3:::website", false)
	}
	for _, a := range []string{"iam:GetRole", "iam:ListMFADevices", "sts:AssumeRole", "s3:PutObject", "cloudformation:CreateChangeSet", "ec2:RunInstances", "sns:ConfirmSubscription", "events:DescribeRule"} {
		check(a, "arn:aws:s3:::bucket", false)
	}

	// Deny only, in twos, and small enough for a managed policy.
	actions := map[string]string{}
	for _, s := range at(t, doc, "Statement").([]any) {
		st := s.(map[string]any)
		if st["Effect"] != "Deny" {
			t.Errorf("%v: a guard only denies", st["Sid"])
		}
		actions[st["Sid"].(string)] = strings.Join(anyOf(st["Action"]), " ") + " on " + strings.Join(anyOf(st["Resource"]), " ")
	}
	for sid, a := range actions {
		if name, ok := strings.CutSuffix(sid, "WithoutMfa"); ok && actions[name+"WithStaleMfa"] != a || !ok && !strings.HasSuffix(sid, "WithStaleMfa") {
			t.Errorf("%s has no counterpart for an old MFA sign-in", sid)
		}
	}
	if size, _ := json.Marshal(doc); len(size) > 5600 {
		t.Errorf("about %d characters, near or over the 6144 of a managed policy", len(size))
	}

	// What the older stack's guard refuses, this one does.
	older := at(t, loadedDoc(t, "../../deploy/aws/hyperspace.yaml"), "Resources", "OperatorIamGuard", "Properties", "PolicyDocument", "Statement").([]any)
	for _, s := range older {
		sid := at(t, s, "Sid").(string)
		mine, _, _ := strings.Cut(actions[sid], " on ")
		for _, a := range anyOf(at(t, s, "Action")) {
			if !slices.Contains(strings.Fields(mine), a) && !strings.HasPrefix(a, "kms:") {
				t.Errorf("%s refuses %s in deploy/aws/hyperspace.yaml and not in deploy/next/guard.yaml", sid, a)
			}
		}
	}

	// Without the alert stack there is no trail bucket to name.
	tm = loadTemplate(t, "../../deploy/next/guard.yaml", map[string]string{"KekArn": alertKek, "BucketName": "bucket"})
	for _, s := range at(t, tm.resource("OperatorGuard"), "Properties", "PolicyDocument", "Statement").([]any) {
		if r := fmt.Sprint(at(t, s, "Resource")); strings.Contains(r, ":::]") || strings.Contains(r, "::: ") {
			t.Errorf("%v names a bucket without a name: %s", at(t, s, "Sid"), r)
		}
	}
}

// `guard` makes the policies, says how to attach them and attaches nothing.
func TestDeployNextGuard(t *testing.T) {
	const own = "aws cloudformation deploy --stack-name subspace-guard --template-file deploy/next/guard.yaml --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset --parameter-overrides KekArn=arn:kek BucketName=bucket"
	const hosts = "aws cloudformation deploy --stack-name subspace-guard-hosts --template-file deploy/aws/instance-guard.yaml --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset --parameter-overrides KekSecret=arn:kek"
	for _, c := range []struct {
		env        []string
		own, hosts string
	}{
		{nil, own + " TrailBucketName=logs", hosts},
		{[]string{"NO_STACKS=subspace-alerts"}, own, hosts},
		{[]string{"GUARD_MFA_MAX_AGE=7200"}, own + " TrailBucketName=logs AccessMfaMaxAge=7200", hosts + " AccessMfaMaxAge=7200"},
	} {
		out, calls, _, err := deployNext(t, false, c.env, "guard")
		if err != nil || !strings.Contains(calls, c.own+"\n") || !strings.Contains(calls, c.hosts+"\n") || strings.Contains(calls, "aws iam ") ||
			strings.Count(out, "aws iam attach-user-policy --user-name USER --policy-arn arn:policy:Operator") != 3 {
			t.Errorf("guard with %q: %v\n%s\n%s", c.env, err, out, calls)
		}
	}
}
