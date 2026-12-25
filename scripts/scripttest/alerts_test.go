// SPDX-License-Identifier: BSD-2-Clause

package scripttest

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// ---- deploy/next/alerts.yaml and deploy/aws/iam-alerts.yaml ----

const alertKek = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:Kek-abc123-XyZ987"

func alertStacks(t *testing.T, management string) (main, iam *template) {
	t.Helper()
	main = loadTemplate(t, "../../deploy/next/alerts.yaml", map[string]string{"KekArn": alertKek, "BucketName": "bucket", "AlertEmail": "alice@example.com", "ManagementEvents": management})
	return main, loadTemplate(t, "../../deploy/aws/iam-alerts.yaml", map[string]string{"AlertEmail": "alice@example.com"})
}

// alertRules are the names of a template's EventBridge rules that match events.
func alertRules(tm *template) (names []string) {
	for name, r := range tm.doc["Resources"].(map[string]any) {
		if p, _ := r.(map[string]any)["Properties"].(map[string]any); r.(map[string]any)["Type"] == "AWS::Events::Rule" && p["EventPattern"] != nil {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// event is what CloudTrail hands EventBridge for a call.
func event(service, name string, params map[string]any, more ...map[string]any) map[string]any {
	detail := map[string]any{"eventSource": service + ".amazonaws.com", "eventName": name, "requestParameters": params, "readOnly": strings.HasPrefix(name, "Get") || strings.HasPrefix(name, "List")}
	for _, m := range more {
		for k, v := range m {
			detail[k] = v
		}
	}
	source := map[string]string{"monitoring": "cloudwatch"}[service]
	if source == "" {
		source = service
	}
	return map[string]any{"source": "aws." + source, "detail-type": "AWS API Call via CloudTrail", "detail": detail}
}

// Who reads the KEK or a backup, copies a disk, or changes what guards them or the
// alerts, is reported by one rule; what isn't theirs by none.
func TestNextAlertsReportWhatTheyShould(t *testing.T) {
	type m = map[string]any
	main, iam := alertStacks(t, "true")
	check := func(tm *template, want string, e map[string]any) {
		t.Helper()
		var got []string
		for _, name := range alertRules(tm) {
			if matches(t, at(t, tm.resource(name), "Properties", "EventPattern"), e) {
				got = append(got, name)
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s %v is reported by %v, want %q", at(t, e, "detail", "eventName"), at(t, e, "detail", "requestParameters"), got, want)
		}
	}
	for _, id := range []string{alertKek, "Kek-abc123", "Kek-abc123-XyZ987", "arn:aws:secretsmanager:eu-west-1:123456789012:secret:Kek-abc123"} {
		for _, a := range []string{"GetSecretValue", "PutSecretValue", "PutResourcePolicy", "DeleteResourcePolicy", "DeleteSecret", "ReplicateSecretToRegions"} {
			check(main, "AlertKekRead", event("secretsmanager", a, m{"secretId": id}))
		}
	}
	check(main, "AlertKekRead", event("secretsmanager", "UpdateSecret", m{"secretId": "?"}, m{"responseElements": m{"arn": alertKek}}))
	check(main, "AlertKekRead", event("secretsmanager", "UpdateSecret", m{"secretId": "?"}, m{"responseElements": m{"aRN": alertKek}}))
	check(main, "AlertKekRead", event("secretsmanager", "BatchGetSecretValue", m{"filters": []any{}}))
	check(main, "", event("secretsmanager", "GetSecretValue", m{"secretId": "website-password"}))
	check(main, "", event("secretsmanager", "DescribeSecret", m{"secretId": alertKek}))

	for _, a := range []string{"GetObject", "SelectObjectContent"} {
		check(main, "AlertBackupRead", event("s3", a, m{"bucketName": "bucket", "key": "backups/m.ssbk"}))
	}
	copied := m{"resources": []any{m{"ARN": "arn:aws:s3:::elsewhere"}, m{"ARN": "arn:aws:s3:::bucket/backups/m.ssbk"}}}
	check(main, "AlertBackupRead", event("s3", "CopyObject", m{"bucketName": "elsewhere", "key": "x"}, copied))
	check(main, "AlertBackupRead", event("s3", "UploadPartCopy", m{"bucketName": "elsewhere", "key": "x"}, copied))
	check(main, "", event("s3", "GetObject", m{"bucketName": "bucket", "key": "artifacts/v1/subspace"}))
	check(main, "", event("s3", "GetObject", m{"bucketName": "other", "key": "backups/m.ssbk"}))
	check(main, "", event("s3", "PutObject", m{"bucketName": "bucket", "key": "backups/m.ssbk"}))
	check(main, "AlertBackupDelete", event("s3", "DeleteObject", m{"bucketName": "bucket", "key": "backups/m.ssbk"}))
	check(main, "AlertBackupDelete", event("s3", "DeleteObjects", m{"bucketName": "bucket", "delete": ""}))
	check(main, "", event("s3", "DeleteObject", m{"bucketName": "bucket", "key": "artifacts/v1/subspace"}))

	for _, b := range []string{"bucket", main.ref("TrailBucket")} {
		for _, a := range []string{"PutBucketPolicy", "DeleteBucketPolicy", "PutBucketLifecycle", "PutBucketLifecycleConfiguration", "DeleteBucketLifecycle", "PutBucketVersioning", "PutBucketReplication", "DeleteBucket"} {
			check(main, "AlertBucketChange", event("s3", a, m{"bucketName": b}))
		}
	}
	check(main, "", event("s3", "PutBucketPolicy", m{"bucketName": "other"}))

	// A copy of the master's disk holds the KEK too, and a shell reads it: what the
	// older stack reports of both, this one does.
	older := at(t, loadedDoc(t, "../../deploy/aws/hyperspace.yaml"), "Resources")
	for rule, service := range map[string]string{"AlertInstanceTamper": "ec2", "AlertInstanceConnect": "ec2-instance-connect", "AlertDiskShare": "ram"} {
		names := anyOf(at(t, older, rule, "Properties", "EventPattern", "detail", "eventName"))
		if len(names) == 0 {
			t.Errorf("no calls in %s", rule)
		}
		for _, a := range names {
			s := service
			if a == "CreateKey" {
				s = "kms"
			}
			check(main, rule, event(s, a, m{"volumeId": "vol-0"}))
		}
	}
	check(main, "", event("ec2", "RunInstances", m{}))
	check(main, "", event("ec2", "DescribeSnapshots", m{}))
	check(main, "", event("kms", "Decrypt", m{}))

	for _, a := range []string{"StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"} {
		check(main, "AlertAuditTamper", event("cloudtrail", a, m{"name": "test-stack-trail"}))
	}
	for _, tm := range []*template{main, iam} {
		check(tm, "AlertRuleTamper", event("events", "DisableRule", m{"name": "test-stack-AlertKekRead-ABC"}))
		check(tm, "AlertRuleTamper", event("events", "RemoveTargets", m{"rule": "test-stack-AlertAlive-ABC", "ids": []any{"sns"}}))
		check(tm, "", event("events", "DisableRule", m{"name": "nightly"}))
		check(tm, "AlertTopicTamper", event("sns", "Unsubscribe", m{"subscriptionArn": tm.ref("AlertTopic") + ":1234"}))
		check(tm, "AlertTopicTamper", event("sns", "SetTopicAttributes", m{"topicArn": tm.ref("AlertTopic")}))
		check(tm, "", event("sns", "DeleteTopic", m{"topicArn": "arn:aws:sns:eu-west-1:123456789012:other"}))
		check(tm, "AlertPathTamper", event("sqs", "PurgeQueue", m{"queueUrl": tm.ref("AlertDeadLetters")}))
		check(tm, "AlertPathTamper", event("monitoring", "DeleteAlarms", m{"alarmNames": []any{"other", "test-stack-AlertUndelivered-ABC"}}))
	}

	for _, a := range []string{"CreateVirtualMFADevice", "EnableMFADevice", "DeactivateMFADevice", "DeleteVirtualMFADevice"} {
		check(iam, "AlertMfaDevice", event("iam", a, m{"userName": "alice"}))
	}
	for _, a := range []string{"PutRolePolicy", "UpdateAssumeRolePolicy", "AttachRolePolicy", "DetachUserPolicy", "CreateAccessKey", "CreatePolicyVersion", "AddRoleToInstanceProfile"} {
		check(iam, "AlertIamChange", event("iam", a, m{"roleName": "net1-master-InstanceRole-ABC"}))
	}
	check(iam, "", event("iam", "GetRole", m{"roleName": "net1-master-InstanceRole-ABC"}))
}

// An alert gets from its rule to a mail: the rule sees reads as well, the topic
// and the queue for what fails let it in, and its text names only what the rule
// takes from the event.
func TestNextAlertsArrive(t *testing.T) {
	placeholder := regexp.MustCompile("<([^<>]+)>")
	main, iam := alertStacks(t, "true")
	for _, tm := range []*template{main, iam} {
		topic, queue := tm.ref("AlertTopic"), tm.getAtt("AlertDeadLetters.Arn")
		queuePrefix := ""
		for name, r := range tm.doc["Resources"].(map[string]any) {
			if doc, ok := r.(map[string]any)["Properties"].(map[string]any)["PolicyDocument"]; ok {
				for _, s := range at(t, tm.resolve(doc), "Statement").([]any) {
					st := s.(map[string]any)
					if st["Effect"] != "Allow" {
						continue
					}
					// Only services, and only for this account.
					who, _ := st["Principal"].(map[string]any)
					if who["Service"] == nil || len(who) != 1 || st["Condition"] == nil {
						t.Errorf("%s %s %v allows %v", tm.file, name, st["Sid"], st["Principal"])
					}
					if st["Sid"] == "AlertRulesDeadLetters" {
						queuePrefix = at(t, st, "Condition", "ArnLike", "aws:SourceArn").(string)
					}
				}
			}
			if r.(map[string]any)["Type"] != "AWS::Events::Rule" {
				continue
			}
			props := at(t, tm.resource(name), "Properties").(map[string]any)
			if !strings.HasPrefix(name, "Alert") || props["Name"] != nil {
				t.Errorf("%s %s: the queue's policy and AlertRuleTamper know the rules by <stack>-Alert", tm.file, name)
			}
			target := at(t, props, "Targets").([]any)[0]
			if at(t, target, "Arn") != topic || at(t, target, "DeadLetterConfig", "Arn") != queue {
				t.Errorf("%s %s: target %v", tm.file, name, target)
			}
			paths := at(t, target, "InputTransformer", "InputPathsMap").(map[string]any)
			text := at(t, target, "InputTransformer", "InputTemplate").(string)
			for _, m := range placeholder.FindAllStringSubmatch(text, -1) {
				if paths[m[1]] == nil && !strings.HasPrefix(m[1], "aws.events.") {
					t.Errorf("%s %s: the text names <%s>, which the rule doesn't take from the event", tm.file, name, m[1])
				}
			}
			for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
				if len(l) < 2 || l[0] != '"' || l[len(l)-1] != '"' || strings.Count(l, "\"") != 2 {
					t.Errorf("%s %s: a line of the text is no JSON string: %s", tm.file, name, l)
				}
			}
			// Without this state EventBridge leaves out calls that only read.
			// Reads of objects are data events, which it doesn't leave out.
			all := props["State"] == "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
			if !all && (props["State"] != "ENABLED" || name == "AlertKekRead") {
				t.Errorf("%s %s: State %v", tm.file, name, props["State"])
			}
		}
		if want := "arn:aws:events:eu-west-1:123456789012:rule/test-stack-Alert*"; queuePrefix != want {
			t.Errorf("%s: the queue takes from %q, want %q", tm.file, queuePrefix, want)
		}
		if tm.resource("AlertTopic")["Properties"].(map[string]any)["KmsMasterKeyId"] != nil {
			t.Errorf("%s: EventBridge can't publish to a topic encrypted with the AWS managed key", tm.file)
		}
		if at(t, tm.resource("AlertSubscription"), "Properties", "Endpoint") != "alice@example.com" {
			t.Errorf("%s: the subscription is not AlertEmail's", tm.file)
		}
	}
	if len(alertRules(main)) != 11 || len(alertRules(iam)) != 5 {
		t.Errorf("rules: %v and %v", alertRules(main), alertRules(iam))
	}
}

// An hour in which the instances send more than they should is reported: the
// sum over all of them, those made later among them, so no instance is named.
func TestNextEgressAlarm(t *testing.T) {
	main, _ := alertStacks(t, "true")
	p := at(t, main.resource("AlertEgress"), "Properties").(map[string]any)
	queries := at(t, p, "Metrics").([]any)
	if len(queries) != 1 || at(t, queries[0], "Expression") != `SELECT SUM(NetworkOut) FROM SCHEMA("AWS/EC2", InstanceId)` || fmt.Sprint(at(t, queries[0], "Period")) != "3600" {
		t.Errorf("the alarm watches %v", queries)
	}
	if p["Threshold"] != "5000000000" || p["ComparisonOperator"] != "GreaterThanThreshold" || fmt.Sprint(p["EvaluationPeriods"]) != "1" {
		t.Errorf("the alarm goes off at %v %v, after %v hours", p["ComparisonOperator"], p["Threshold"], p["EvaluationPeriods"])
	}
	if to := at(t, p, "AlarmActions").([]any); len(to) != 1 || to[0] != main.ref("AlertTopic") {
		t.Errorf("the alarm tells %v", to)
	}
	if p["AlarmName"] != nil { // AlertPathTamper knows the alarms by <stack>-Alert
		t.Errorf("the alarm has a name of its own: %v", p["AlarmName"])
	}
	off := loadTemplate(t, "../../deploy/next/alerts.yaml", map[string]string{"KekArn": alertKek, "BucketName": "bucket", "AlertEmail": "alice@example.com", "EgressAlarmBytesPerHour": "0"})
	if r := off.resource("AlertEgress"); r != nil {
		t.Errorf("an alarm that wasn't wanted: %v", r)
	}
}

// The trail records the backups' reads and writes, in every region the
// account's management events unless another trail does, and it may write to
// its own bucket.
func TestNextTrail(t *testing.T) {
	for _, management := range []string{"true", "false"} {
		tm, _ := alertStacks(t, management)
		trail := at(t, tm.resource("Trail"), "Properties").(map[string]any)
		sel := at(t, trail, "EventSelectors").([]any)
		if trail["IsLogging"] != true || trail["IsMultiRegionTrail"] != true || trail["IncludeGlobalServiceEvents"] != true || len(sel) != 1 ||
			at(t, sel[0], "ReadWriteType") != "All" || at(t, sel[0], "IncludeManagementEvents") != (management == "true") {
			t.Errorf("ManagementEvents=%s: %v", management, trail)
		}
		data := at(t, sel[0], "DataResources").([]any)
		if len(data) != 1 || at(t, data[0], "Type") != "AWS::S3::Object" || strings.Join(anyOf(at(t, data[0], "Values")), " ") != "arn:aws:s3:::bucket/backups/" {
			t.Errorf("data events of %v", data)
		}
		arn := "arn:aws:cloudtrail:eu-west-1:123456789012:trail/" + trail["TrailName"].(string)
		for _, s := range at(t, tm.resource("TrailBucketPolicy"), "Properties", "PolicyDocument", "Statement").([]any) {
			if st := s.(map[string]any); st["Effect"] == "Allow" && at(t, st, "Condition", "StringEquals", "aws:SourceArn") != arn {
				t.Errorf("%v is not for the trail %s", st["Sid"], arn)
			}
		}
		// A log file that somebody deleted stays as an old version, which goes
		// with MFA only. CloudTrail writes as before.
		policy, log := at(t, tm.resource("TrailBucketPolicy"), "Properties", "PolicyDocument"), tm.getAtt("TrailBucket.Arn")+"/AWSLogs/123456789012/log.json.gz"
		refusedTo(t, policy, "s3:DeleteObjectVersion", log, "session with MFA", "root with MFA")
		for _, a := range []string{"s3:DeleteObject", "s3:PutObject", "s3:GetObject", "s3:GetObjectVersion"} {
			refusedTo(t, policy, a, log, all...)
		}
		if r := tm.resource("TrailBucket"); r["DeletionPolicy"] != "RetainExceptOnCreate" || r["UpdateReplacePolicy"] != "Retain" {
			t.Error("the trail's bucket goes with the stack")
		}
	}
}

// `alerts` asks who gets them, makes both stacks, and asks before it makes a
// trail that costs money.
func TestDeployNextAlerts(t *testing.T) {
	const main = "aws cloudformation deploy --stack-name subspace-alerts --template-file deploy/next/alerts.yaml --no-fail-on-empty-changeset" +
		" --parameter-overrides KekArn=arn:kek BucketName=bucket AlertEmail=alice@example.com"
	const iam = "aws cloudformation deploy --region us-east-1 --stack-name subspace-alerts-iam --template-file deploy/aws/iam-alerts.yaml --no-fail-on-empty-changeset" +
		" --parameter-overrides AlertEmail=alice@example.com"
	mail, none := "ALERT_EMAIL=alice@example.com", "NO_STACKS=subspace-alerts subspace-alerts-iam"
	const gb5 = " EgressAlarmBytesPerHour=5000000000" // said also when nothing is set, for a stack that has another one
	for _, c := range []struct {
		env  []string
		main string // the main stack's deployment, or none
		says string
	}{
		{[]string{mail, none}, main + gb5, ""},
		{[]string{none}, "", "ALERT_EMAIL"},
		{[]string{"ALERT_EMAIL=none", none}, "", "ALERT_EMAIL=none"},
		{[]string{"ALERT_EMAIL=alice", none}, "", "not a mail address"},
		{[]string{"ALERT_EMAIL=a@example.com x@example.com", none}, "", "not a mail address"},
		// The address a stack has stays without the setting, and so does its trail.
		{[]string{"OLD_EMAIL=alice@example.com", "TRAILS=org"}, main + gb5, ""},
		{[]string{mail, none, "TRAILS=org"}, "", "ALERT_TRAIL=data-only"},
		{[]string{mail, none, "TRAILS=org", "ALERT_TRAIL=data-only"}, main + " ManagementEvents=false" + gb5, ""},
		{[]string{mail, none, "TRAILS=org", "ALERT_TRAIL=full"}, main + " ManagementEvents=true" + gb5, ""},
		{[]string{mail, none, "ALERT_TRAIL=data-only"}, "", "no other trail"},
		{[]string{mail, none, "ALERT_TRAIL=some"}, "", "full or data-only"},
		{[]string{mail, none, "ALERT_EGRESS_GB=20"}, main + " EgressAlarmBytesPerHour=20000000000", ""},
		{[]string{mail, none, "ALERT_EGRESS_GB=2.5"}, "", "a whole number of GB"},
		{[]string{mail, none, "ALERT_EGRESS_GB=0"}, "", "a whole number of GB"},
		{[]string{mail, none, "ALERT_EGRESS_GB=none"}, main + " EgressAlarmBytesPerHour=0", ""},
		{[]string{mail, none, "ALERTS_STACK=a-name-that-is-too-long-for-the-rules"}, "", "at most 28"},
		{[]string{mail, "STACKS_FAIL=AccessDenied"}, "", "AccessDenied"},
	} {
		out, calls, _, err := deployNext(t, false, c.env, "alerts")
		made := strings.Contains(calls, c.main+"\n") && strings.Contains(calls, iam+"\n")
		if c.main == "" {
			made = strings.Contains(calls, "cloudformation deploy")
		}
		if made != (c.main != "") || (err == nil) != (c.main != "") || !strings.Contains(out, c.says) {
			t.Errorf("alerts with %q: %v\n%s\n%s", c.env, err, out, calls)
		}
	}
}

// Alerts that reach nobody are not a quiet matter: `status`, `check` and
// `alerts` say so.
func TestDeployNextSaysWhenAlertsReachNobody(t *testing.T) {
	const banner = "deploy-next: ####"
	for _, cmd := range []string{"status", "check"} {
		for _, c := range []struct {
			env  string
			loud bool
			says []string
		}{
			{"", false, []string{"subspace-alerts (REGION) mails alice@example.com", "subspace-alerts-iam (us-east-1) mails alice@example.com"}},
			{"ALERT_EMAIL=none", false, []string{"none from here"}},
			{"NO_STACKS=subspace-alerts subspace-alerts-iam", true, []string{"NO ALERTS", "deploy-next.sh alerts"}},
			{"NO_STACKS=subspace-alerts-iam", true, []string{"NO ALERTS FROM IAM", "subspace-alerts (REGION) mails"}},
			{"SUBS=PendingConfirmation bob@example.com", true, []string{"NOT CONFIRMED: bob@example.com", "confirm-subscription --region us-east-1", "--authenticate-on-unsubscribe true"}},
			{"SUBS=Deleted bob@example.com", true, []string{"NOT CONFIRMED: bob@example.com"}},
			{"SUBS=", true, []string{"NOBODY GETS THE ALERTS", "sns subscribe --region us-east-1"}},
			{"SUBS=None", true, []string{"NOBODY GETS THE ALERTS"}},
			{"LOGGING=False", true, []string{"records nothing", "start-logging"}},
			{"AUTHENTICATED=false", false, []string{"confirmed by its link"}},
		} {
			env := []string{}
			if c.env != "" {
				env = append(env, c.env)
			}
			out, _, _, err := deployNext(t, false, env, cmd)
			if err != nil || strings.Contains(out, banner) != c.loud {
				t.Errorf("%s with %s: %v\n%s", cmd, c.env, err, out)
			}
			for _, s := range c.says {
				if !strings.Contains(out, s) {
					t.Errorf("%s with %s doesn't say %q:\n%s", cmd, c.env, s, out)
				}
			}
		}
	}
	if out, _, _, err := deployNext(t, false, []string{"ALERT_EMAIL=bob@example.com", "SUBS=PendingConfirmation bob@example.com"}, "alerts"); err != nil || !strings.Contains(out, "NOT CONFIRMED: bob@example.com") {
		t.Errorf("alerts doesn't say that the address has to confirm: %v\n%s", err, out)
	}
}
