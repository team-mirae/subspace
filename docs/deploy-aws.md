# Deploying hyperspace on AWS (and enrolling the first nodes)

This runbook takes a fresh AWS account to a working mesh: the coordinator on a dedicated
Graviton instance (spec §3d), then nodes on Amazon Linux 2023, another Linux host, and a Mac.
It is the detailed reference; for the step-by-step overview start with [`setup.md`](setup.md),
for day-to-day upkeep see [`operations.md`](operations.md), and for prices
[`cost-aws.md`](cost-aws.md).

Placeholders: `CONTROL_HOST` (e.g. `hyperspace.teammirae.dev`), `MESH_CIDR` (must not overlap
`100.64.0.0/10` or your LANs, e.g. `10.96.0.0/12`), `ADMIN` (your username), `REGION`.

## 0. Build

On the dev Mac:

```sh
scripts/release.sh v0.1.0          # dist/linux_*/{hyperspace,relay,zeropoint}, dist/*/subspace, SHA256SUMS
scripts/test.sh all                # local tests (Docker, mini-companion, public)
```

The build runs in an emptied environment with `GOFLAGS` empty, `GOENV=off` (settings made
with `go env -w` don't apply), `GOWORK=off`, `GOTOOLCHAIN=local` and `GOPROXY=off`, with a
new, empty build cache that is removed afterwards (never the one under your home
directory), and checks `go env` before it starts, so nothing but the checked-out tree goes
into the binaries. Every other tool it runs (`mktemp`, `rm`, `find`, `shasum`, `git`...)
comes from `/usr/bin:/bin:/usr/sbin:/sbin`, never from your `$PATH`, whose first directories
(`~/.local/bin`, Homebrew's) a process running as you can write: a planted `mktemp` could
hand the build a cache filled in advance. `scripts/publish.sh` also runs `releasetool` that
way, refuses a `go.work` and uncommitted changes to `go.mod` or `go.sum`, and uses the same
system directories for its own tools; only the AWS CLI, `ykman` and `subspace` are looked up
on your `$PATH`, once, and called by the path found.

macOS's `/bin/sh` is bash, which turns exported shell functions in its environment
(`BASH_FUNC_name%%`) into functions that run in place of a tool or builtin of that name,
whatever `$PATH` says. `scripts/release.sh` therefore starts itself again through
`/usr/bin/env -i` before running anything a function could stand in for, and refuses an
environment set up to look like that emptied one; `scripts/publish.sh`, which needs your AWS
settings, refuses exported functions outright. Run both as `scripts/...` from a shell you
trust (not through `bash`): no script can defend against a caller that sets the variables a
shell acts on before its first line, such as bash's `SHELLOPTS` and `PS4`.

The Go toolchain is never the first `go` on `$PATH`: it is `/usr/local/go/bin/go` (where the
go.dev installer puts it), or the `GOROOT/bin/go` named in `SUBSPACE_RELEASE_GO`, and the
build refuses it unless every file of it and every directory above it belongs to root and
nobody else may write there (a sticky directory such as `/tmp` may be writable by everyone,
but must still belong to root). Homebrew's Go belongs to your own account, so a process running
as you could change it; install the go.dev package for releases. To build with a toolchain
of your own anyway, say so: `SUBSPACE_RELEASE_GO=$(go env GOROOT)/bin/go
SUBSPACE_RELEASE_GO_OWNER=self scripts/release.sh ...` (it warns). Rebuilding on a second
machine and comparing the hashes still covers a toolchain that was changed before it got
there.

## 1. Stack

`deploy/aws/hyperspace.yaml` creates the instance (t4g, AL2023 arm64, IMDSv2, encrypted EBS,
only 443/80 public, termination protection), an EC2 Instance Connect Endpoint (no public SSH),
the backup bucket, the KEK secret (generated as 64 hex characters), the MFA-gated operator and
restore roles, the two release signing keys with the MFA-gated release role that alone may use
them, a CloudTrail trail, EventBridge alerts to email with a dead-letter queue behind them, a
daily "alerts alive" message, and two alarms (an alert that couldn't be delivered; surplus CPU
credits being charged).

Allocate the Elastic IP first, outside the stack, so the address and its DNS record survive
stack rebuilds, and point `CONTROL_HOST` at it now:

```sh
aws ec2 allocate-address --domain vpc --tag-specifications 'ResourceType=elastic-ip,Tags=[{Key=Name,Value=hyperspace}]'
```

Validate before deploying (needs `cfn-lint`, and `cfn-guard` for the security rules).
`ImageId` is an image id, not the "latest" alias: look the current one up once and pass it.
Create the stack as `OperatorPrincipalArn` itself, from a fresh MFA sign-in: with
`HardenedInstance=true` the root volume's key lets only that identity launch or start the
instance (anyone else's launch fails with a KMS error).

```sh
cfn-lint deploy/aws/hyperspace.yaml
ami=$(aws ssm get-parameter --region REGION --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 \
  --query Parameter.Value --output text)
aws cloudformation create-stack --stack-name hyperspace --region REGION \
  --template-body file://deploy/aws/hyperspace.yaml --capabilities CAPABILITY_IAM \
  --parameters ParameterKey=VpcId,ParameterValue=vpc-... ParameterKey=SubnetId,ParameterValue=subnet-... \
               ParameterKey=ImageId,ParameterValue="$ami" ParameterKey=HardenedInstance,ParameterValue=true \
               ParameterKey=OperatorPrincipalArn,ParameterValue=arn:aws:iam::ACCOUNT:user/you \
               ParameterKey=AlertEmail,ParameterValue=you@example.com \
               ParameterKey=EipAllocationId,ParameterValue=eipalloc-...
aws cloudformation describe-stacks --stack-name hyperspace --query 'Stacks[0].Outputs'
```

`HardenedInstance=true` builds the coordinator with its root volume encrypted under a key of
the stack's own (`VolumeKey`, which only `OperatorPrincipalArn` may use, and only through
EC2), kept when the instance is terminated, and with the Systems Manager agent masked before
it first starts. It is set when an instance is built and never changed on a running stack
(that would replace the coordinator; section 6).

Then:

- **Confirm the alert subscription from the command line, not with the link in the
  confirmation email.** A subscription confirmed by the link can be removed by anyone who
  ever sees one alert: every email ends in an unsubscribe link that needs no sign-in, a mail
  scanner that follows links is enough, and SNS keeps no record of it. Alerts don't arrive
  until the subscription is confirmed. The token is the `Token=` value in the email's link:

  ```sh
  aws sns confirm-subscription --region REGION --topic-arn <AlertTopicArn output> \
    --token <Token from the link> --authenticate-on-unsubscribe true
  aws sns get-subscription-attributes --region REGION --subscription-arn <the ARN it printed> \
    --query Attributes.ConfirmationWasAuthenticated          # "true": confirmed by a signed call
  ```

  The unsubscribe link in the next alert must then refuse to work without a sign-in; try it
  once. A subscription that was already confirmed with the link has to be made again: update
  the stack with `AlertEmail` empty (the subscription goes), then with the address again (a
  new confirmation email), and confirm that one as above. Alerts go nowhere in between unless
  there is a second subscription.
- Add a second subscription (another address, or SMS), confirmed the same way, so that
  removing one is still reported to the other.
- A message "hyperspace alerts alive" arrives every day at 00:00 UTC through the same rules,
  topic and subscription as the alerts. Nothing else tells you that an email subscription
  was removed with the link, so treat a day without it as an alert: check
  `aws sns list-subscriptions-by-topic --topic-arn <AlertTopicArn>` first.
- **Attach the `OperatorIamGuardArn`, `OperatorInstanceGuardArn` and
  `OperatorDiskCopyGuardArn` outputs to `OperatorPrincipalArn`** (your everyday identity),
  from a session whose MFA sign-in is less than `AccessMfaMaxAge` (an hour) old (the console
  or CloudShell, freshly signed in with your security key):

  ```sh
  aws iam attach-user-policy --user-name you --policy-arn <OperatorIamGuardArn output>        # or attach-role-policy
  aws iam attach-user-policy --user-name you --policy-arn <OperatorInstanceGuardArn output>
  aws iam attach-user-policy --user-name you --policy-arn <OperatorDiskCopyGuardArn output>
  ```

  The release, operator and restore roles accept that identity with *any* MFA, and IAM can't
  name a device in a condition. Without the guard, a stolen everyday session (an `aws login`
  cache, access keys) can add an MFA device of its own to your user without MFA and then
  assume all three roles. The roles also refuse an MFA sign-in older than `AccessMfaMaxAge`,
  so a stolen MFA session from this morning must not be able to make itself a fresh one
  either. `OperatorIamGuard` refuses the following to every session of that identity that
  has no MFA, **or whose MFA sign-in is older than `AccessMfaMaxAge`**:

  - MFA-device changes; IAM user, role, group, policy, trust-policy, access-key, login-profile
    and instance-profile changes, the guard's own detachment included;
  - a shell on any instance: `ec2-instance-connect:*`, `ssm:SendCommand`, `ssm:StartSession`;
  - switching the alerts off before going around them: disabling, deleting or changing any
    EventBridge rule or its targets; unsubscribing, changing a subscription's or topic's
    attributes or permissions (`AddPermission`, `RemovePermission`: the topic policy is
    what lets EventBridge and the alarms publish), deleting a topic or giving it a data
    protection policy; stopping, deleting or changing a trail or its event selectors (all in
    every region, so the `us-east-1` stack's rules and topic too);
  - the key policy and grants of the two release keys, the KEK secret's resource policy, and
    the policy, versioning, lifecycle and replication of the backup and trail buckets.

  and `OperatorInstanceGuard`, to the same sessions, every other way onto an instance or its
  disk (in every region, on every instance and volume: a disk copy has no name in advance,
  and the relay and gate hosts are root on mesh nodes too):

  - copying or moving a disk: snapshots (`CreateSnapshot[s]`, `CopySnapshot`, sharing one),
    images (creating, copying, sharing, exporting), instance exports, `CreateVolume`, volume
    clones (`CopyVolumes`, which can also re-encrypt the copy under another key),
    `AttachVolume`, `DetachVolume`, `DeleteVolume`, root-volume replacement, and the EBS
    direct APIs (`ebs:*`);
  - taking a copy out of the account: creating or changing a Resource Access Manager share
    (a volume shared that way can be cloned by the other account), and creating a KMS key
    (`kms:CreateKey`: its policy could let another account use it);
  - changing what an instance boots with: user data and other attributes (termination
    protection included), metadata options, the instance profile, `StopInstances`,
    `StartInstances`, the serial console;
  - moving an Elastic IP (`AssociateAddress`, `DisassociateAddress`): whoever holds the
    coordinator's address can get a public certificate for `control_host`;
  - running a command through Systems Manager without `SendCommand`: associations,
    automations, change requests, maintenance windows and their tasks, service settings
    (Default Host Management), resuming a session;
  - `iam:PassRole` (a role handed to CloudFormation, EC2 or Lambda acts with its own rights);
  - the KEK secret by its name in any region: reading it, changing or deleting it, its
    resource policy, and replicating it or promoting a replica (the KEK's own policy also
    refuses replication to everyone);
  - the alarms (names `<stack>-Alert...`) and dead-letter queues of both alert stacks:
    changing, disabling, deleting or setting the state of the alarms, and the queues'
    policies, attributes, purges and deletion;
  - the policy, disabling and deletion of the root volume key (`HardenedInstance=true`).

  and `OperatorDiskCopyGuard` (a policy of its own only because a managed policy holds at
  most 6144 characters), to the same sessions, the ways a copy of the disk could come into
  being, or back, without any of the calls above, and be booted:

  - registering an image (`RegisterImage`, from a snapshot), restoring an image from S3
    (`CreateRestoreImageTask`), and restoring a snapshot, image or volume from the Recycle
    Bin (`ec2:Restore*FromRecycleBin`);
  - creating or changing what makes copies by itself: Recycle Bin rules, Data Lifecycle
    Manager policies (`dlm:Create`/`UpdateLifecyclePolicy`: an existing policy aimed at the
    coordinator's volume by a tag would snapshot it), AWS Backup plans and selections, and
    starting a backup, copy or restore job;
  - launching an instance from an image or snapshot this account owns (`RunInstances` on
    `image/*` and `snapshot/*` with `ec2:Owner` the account id, as the image or as a block
    device). Images of other owners stay open, so a rebuild from the stock Amazon Linux image
    is unchanged; a launch from an image of your own needs a fresh MFA sign-in, CloudFormation's
    included.

  Everything else (reading, `scripts/publish.sh`, uploads, assuming the roles with a code) is
  unchanged. The operator, restore and release roles are separate principals: the guards are
  not attached to them, and assuming one with a fresh code stays the break-glass path.

  So from then on stack updates, `scripts/release-mfa.sh`, Systems Manager or Instance
  Connect from your own identity, stopping, starting or snapshotting any instance, purging a
  dead-letter queue, and anything else above need a session whose MFA sign-in is less than
  an hour old: sign in to the console again (a tab open since the morning is too old) and use
  CloudShell from there, or `aws sts get-session-token --serial-number ... --token-code ...`
  with access keys. The age keeps counting while CloudFormation works: a stack operation
  started from a fresh sign-in makes its calls with that session to the end, so one that
  runs longer than `AccessMfaMaxAge` has its guarded calls refused partway. Start each
  stack operation right after signing in. A session without MFA (an `aws login` cache that
  carries none) is refused all of it. If the identity reaches these through a CloudFormation service role,
  can assume another role of the account that has no MFA condition, or is an administrator
  in some other account path, an SCP is the only complete answer. Snapshots and images of
  the coordinator made before the guard was attached are copies of its disk too: delete
  them (`aws ec2 describe-snapshots --owner-ids self`, `describe-images --owners self`).
  First check that nothing in the account makes or keeps such copies by itself (a Recycle
  Bin rule would keep what you delete); in every region you use, each of these should be
  empty, or hold only what you set up on purpose and know doesn't reach the coordinator's
  volume:

  ```sh
  aws dlm get-lifecycle-policies --region REGION                              # Data Lifecycle Manager
  aws backup list-backup-plans --region REGION                                # AWS Backup
  aws rbin list-rules --resource-type EBS_SNAPSHOT --region REGION            # Recycle Bin
  aws rbin list-rules --resource-type EC2_IMAGE --region REGION
  aws rbin list-rules --resource-type EBS_VOLUME --region REGION
  aws ec2 list-snapshots-in-recycle-bin --region REGION                       # already in the bin
  aws ec2 list-images-in-recycle-bin --region REGION
  aws ec2 list-volumes-in-recycle-bin --region REGION
  ```

  Deleting such a policy, plan or rule isn't refused by the guards; creating or changing
  one, or restoring from the bin, is. What is already in the Recycle Bin can't be deleted
  early: it stays until its rule's retention period ends, restorable only from a fresh
  sign-in.
- IAM events only reach EventBridge in `us-east-1`, so the stack's `AlertIamChange` rule
  never fires elsewhere. Deploy `deploy/aws/iam-alerts.yaml` there (it needs the stack's
  multi-region trail, which logs global service events), and confirm its subscription as
  above. It mails every IAM change, MFA-device enrolment and removal first among them, any
  change to its own rules (`AlertRuleTamper`) or topic and subscriptions (`AlertTopicTamper`),
  and an alert it couldn't deliver (`AlertUndelivered`, from its own dead-letter queue). It
  also sends its own "hyperspace IAM alerts alive" message every day at 00:00 UTC: EventBridge
  rules only see their own region, so the main stack's tamper rules and daily message can't
  vouch for this one. Treat a day without either daily message as an alert.

  ```sh
  cfn-lint deploy/aws/iam-alerts.yaml
  aws cloudformation create-stack --stack-name hyperspace-iam-alerts --region us-east-1 \
    --template-body file://deploy/aws/iam-alerts.yaml \
    --parameters ParameterKey=AlertEmail,ParameterValue=you@example.com
  ```

  Test it with a change that is refused: `aws iam create-virtual-mfa-device
  --virtual-mfa-device-name alert-test --outfile /dev/null --bootstrap-method QRCodePNG` from a
  session without MFA (the guard refuses it; the refusal is mailed). Until this stack is up
  nothing reports a new MFA device or a change to the release, operator, restore or instance
  role.

  Then test the guard and this stack's own rules from a session **without MFA, or whose MFA
  sign-in is more than `AccessMfaMaxAge` old** (CloudShell in a console tab signed in over
  an hour ago). Each is refused by the guard and must still send an email:

  ```sh
  aws iam create-virtual-mfa-device --virtual-mfa-device-name alert-test --outfile /dev/null \
    --bootstrap-method QRCodePNG                          # refused; AlertMfaDevice (us-east-1)
  aws events list-rules --region us-east-1 --name-prefix hyperspace-iam-alerts-AlertAlive \
    --query 'Rules[].Name' --output text
  aws events remove-targets --region us-east-1 --rule <that name> --ids no-such-target
                                                          # refused; AlertRuleTamper (us-east-1)
  aws sns set-topic-attributes --region us-east-1 --topic-arn <us-east-1 AlertTopicArn output> \
    --attribute-name DisplayName --attribute-value "hyperspace IAM alerts"
                                                          # refused; AlertTopicTamper (us-east-1)
  aws sns remove-permission --region us-east-1 --topic-arn <us-east-1 AlertTopicArn output> \
    --label no-such-label                                 # refused; AlertTopicTamper (us-east-1)
  aws sqs send-message --region us-east-1 --queue-url <us-east-1 AlertDeadLettersUrl output> \
    --message-body test                                   # AlertUndelivered (us-east-1), within 15 minutes
  aws sqs purge-queue --region us-east-1 --queue-url <us-east-1 AlertDeadLettersUrl output>
                                                          # refused; AlertPathTamper (us-east-1)
  aws ec2 create-snapshot --volume-id vol-00000000000000000   # refused (OperatorInstanceGuard)
  aws ec2 copy-volumes --source-volume-id vol-00000000000000000
                                                          # refused; AlertInstanceTamper
  aws ram create-resource-share --name alert-test         # refused; AlertDiskShare (no resources, no principals)
  aws ec2 register-image --name alert-test --architecture arm64 --root-device-name /dev/xvda \
    --block-device-mappings 'DeviceName=/dev/xvda,Ebs={SnapshotId=snap-00000000000000000}'
                                                          # refused (OperatorDiskCopyGuard); AlertInstanceTamper
  aws dlm update-lifecycle-policy --policy-id policy-00000000000000000 --state DISABLED
                                                          # refused (OperatorDiskCopyGuard)
  aws ssm create-association --name AWS-RunShellScript \
    --targets Key=InstanceIds,Values=i-00000000000000000  # refused; AlertSsm
  aws secretsmanager replicate-secret-to-regions --secret-id KekSecret-alert-test \
    --add-replica-regions Region=us-west-2                # refused; AlertKekRead (no such secret: the
                                                          # KEK's name starts "KekSecret-" like this one)
  ```

  The `events`, `sns`, `ec2`, `ram`, `dlm` and `ssm` calls are harmless even if they go
  through (no such target, label, volume, snapshot, policy or instance; an empty share,
  deleted again with `aws ram delete-resource-share` from a fresh sign-in; the same name),
  but they must not: if one answers
  without an explicit deny, a guard isn't attached, or the session's MFA is fresher than you
  thought. The stale session is the test that matters: it is what a copy of an MFA session
  from earlier in the day can do. Purge the `us-east-1` queue afterwards from a fresh
  sign-in.
- Harden the account itself as spec §3d says: hardware-key MFA on the root user, no long-lived
  access keys. No other policy in the account may allow `ec2-instance-connect:*` or `ssm:*`
  on these hosts: the template can alert on such calls but can't forbid them (only an SCP can).
- Test the alerts once, and again after any change to a rule; a rule that never fires looks
  exactly like a quiet day. Each of these is refused or harmless and must still send an email
  within a few minutes:

  ```sh
  aws secretsmanager get-secret-value --secret-id <KEK secret name, not the ARN>   # AlertKekRead
  aws kms sign --key-id alias/subspace-release-ed25519 --message dGVzdA== \
    --message-type RAW --signing-algorithm ED25519_SHA_512                        # AlertReleaseSign
  aws ssm send-command --document-name AWS-RunShellScript --parameters commands=true \
    --instance-ids i-00000000000000000                                             # AlertSsm (no such instance)
  aws ec2 stop-instances --instance-ids i-00000000000000000                        # AlertInstanceTamper (no such instance)
  aws s3api put-object --bucket <BackupBucketName> --key backups/alert-test       # nothing (uploads don't alert)
  aws s3api copy-object --bucket <BackupBucketName> --key backups/alert-test-2 \
    --copy-source <BackupBucketName>/backups/alert-test                           # AlertBackupRead (refused: not the restore role)
  aws s3api delete-object --bucket <BackupBucketName> --key backups/alert-test    # AlertBackupDelete
  aws s3api list-object-versions --bucket <BackupBucketName> --prefix backups/alert-test
  aws s3api delete-object --bucket <BackupBucketName> --key backups/alert-test \
    --version-id <a VersionId from the list>                                       # AlertBackupDelete, and refused by the bucket policy
  ```

  This leaves the test object behind as an old version under a delete marker (and
  `alert-test-2` was never written). Removing a version is refused to everyone, which was
  the last test, so both stay until the lifecycle takes them: the old version after 90 days,
  the marker once it is a year old.

  The alarms are tested by setting their state by hand, which also proves that CloudWatch may
  publish to the topic, and the dead-letter queue by putting a message into it. Setting the
  state of an alert alarm and purging the queue need a fresh MFA sign-in once
  `OperatorInstanceGuard` is attached, and each is reported by `AlertPathTamper`:

  ```sh
  aws cloudwatch describe-alarms --query 'MetricAlarms[].AlarmName' --output text   # the stack's and the relay's
  aws cloudwatch set-alarm-state --alarm-name <name> --state-value ALARM --state-reason test   # the alarm's email; AlertPathTamper
  aws sqs send-message --queue-url <AlertDeadLettersUrl output> --message-body test   # AlertUndelivered, within 15 minutes
  aws sqs purge-queue --queue-url <AlertDeadLettersUrl output>                         # afterwards; AlertPathTamper
  ```

  If nothing arrives, look at the rule's `FailedInvocations` metric, the topic's policy and
  the dead-letter queue.

  One thing is not proven by any of this: that an alert whose text can't be built ends up in
  the dead-letter queue. The alert text inserts the caller's ARN as it is, and an IAM user's
  path may contain a double quote. To try it, create a throwaway IAM user with the path
  `/a"b/`, let it attempt the `get-secret-value` above, and expect either the usual email or
  the `AlertUndelivered` one a few minutes later; then delete the user. If neither arrives,
  look at the rule's `InvocationsFailedToBeSentToDlq` metric first: above zero, the queue's
  policy turned the event away (it lets in rules whose names start with the stack's name and
  `-Alert`). At zero, a broken text is simply dropped, and the rules need a second target
  without a rewritten text.

What the alerts cover: Instance Connect and the serial console; reads of and changes to the
KEK secret and its policy, and batch reads of secrets; backup reads, copies, queries and
deletes; policy, replication, versioning or lifecycle changes on the two buckets; release
signing and any change to the release keys, their policies, grants or aliases; grants on
and changes to the root volume key (`HardenedInstance=true`; every start of the coordinator
makes a grant); stops, starts, terminations, snapshots and their copies and sharing, images
and their copies, sharing and exports, volume creation, clones, attachment and detachment,
user-data, metadata-option, instance-profile and Elastic IP changes on any instance in the
region; Resource Access Manager shares and new KMS keys in the region (`AlertDiskShare`); Systems Manager
commands, sessions, automations, change requests, associations, maintenance-window tasks and
service-setting changes on any instance in the region; and changes to the trail, the alert
rules, the alert topic, the stack's alarms and its dead-letter queue (`AlertPathTamper`).
In `us-east-1`: every IAM change, and changes to that stack's rules, topic, alarm and
queue. One account admin can still switch all of it off; only an SCP or a separate logging
account prevents that (the guards make your own everyday identity need a fresh MFA sign-in
for it, nothing more). The EBS direct APIs (`ebs:*`) are data events, which the trail
doesn't log: they are refused to your identity by `OperatorInstanceGuard`, and a hardened
coordinator's volume key refuses them to everyone, but nothing reports them.

### Updating the stack later

Always go through a change set and read it before executing:

```sh
aws cloudformation create-change-set --stack-name hyperspace --region REGION \
  --change-set-name update-1 --template-body file://deploy/aws/hyperspace.yaml \
  --capabilities CAPABILITY_IAM \
  --parameters ParameterKey=VpcId,UsePreviousValue=true ParameterKey=SubnetId,UsePreviousValue=true \
               ParameterKey=InstanceType,UsePreviousValue=true ParameterKey=ImageId,UsePreviousValue=true \
               ParameterKey=HardenedInstance,UsePreviousValue=true \
               ParameterKey=OperatorPrincipalArn,UsePreviousValue=true \
               ParameterKey=AccessMfaMaxAge,UsePreviousValue=true ParameterKey=ReleaseMfaMaxAge,UsePreviousValue=true \
               ParameterKey=AlertEmail,UsePreviousValue=true ParameterKey=EipAllocationId,UsePreviousValue=true
aws cloudformation describe-change-set --stack-name hyperspace --region REGION --change-set-name update-1 \
  --query 'Changes[].ResourceChange.[Action,LogicalResourceId,Replacement]' --output table
# only when no line says Replacement True (or Remove) for something that must stay:
aws cloudformation execute-change-set --stack-name hyperspace --region REGION --change-set-name update-1
```

**Do not execute it if `Instance` shows `Replacement: True` (`Conditional` counts as
`True`), or if `LaunchTemplate` is in the list at all.** Never change `HardenedInstance` or
`ImageId` on a running stack: both rebuild the coordinator, and without
`HardenedInstance=true` its only disk goes with its old instance. `ImageId` used to name the
"latest Amazon Linux" parameter, which CloudFormation resolves again on every update, even
with `UsePreviousValue`: once a newer image was out, an unrelated update replaced the
coordinator. It is a plain image id now, so the template refuses that alias; a stack that
still holds it (or a parameter of your own such as `/hyperspace/ami`) needs the image id
passed once, in place of `UsePreviousValue`, by the first update to this version (below).
**Before the first update of any kind**, on the coordinator and on the relay instance:

1. Turn termination protection on by hand. The template sets it too, but the update that
   brings it can't protect from itself: if that update replaced the instance, the old one,
   which never got the attribute, would be deleted with its disk. (Each of these sends an
   `AlertInstanceTamper` email.)

   ```sh
   aws ec2 modify-instance-attribute --region REGION --instance-id i-... --disable-api-termination
   aws ec2 describe-instance-attribute --region REGION --instance-id i-... --attribute disableApiTermination
   ```

2. Pass the image the instance runs, by id. It changes nothing as long as the value is the
   image the instance already has:

   ```sh
   ami=$(aws ec2 describe-instances --region REGION --instance-ids i-... --query 'Reservations[0].Instances[0].ImageId' --output text)
   # then, in the change set: ParameterKey=ImageId,ParameterValue=$ami
   ```

   (The relay stack the same way, with the relay instance's id.) Later updates can use
   `UsePreviousValue` again. `HardenedInstance` is new: leave it out of the first update (it
   defaults to `false`, which is what a running stack was built with), and pass
   `UsePreviousValue=true` from then on.

3. Make the change set and check that `Instance` (or `RelayInstance`) is `Modify` with
   `Replacement: False`.

The same goes for `Remove` or `Replacement: True` on the KEK secret, a bucket or a release key.
Parameters added by a newer template (`AccessMfaMaxAge`) take their defaults when the command
doesn't name them, and so does a parameter the stack has but the command leaves out (hence
`UsePreviousValue=true` for each); drop `UsePreviousValue` for a parameter the stack doesn't
have yet, or the change set is refused. Once the guard is attached, run the whole update
from a session whose MFA sign-in is less than `AccessMfaMaxAge` old, and start right after
signing in: CloudFormation makes its calls as you, and a guarded call made after your MFA
has aged past the limit is refused. That fails the update and can leave the rollback stuck
too (`UPDATE_ROLLBACK_FAILED`: sign in again, then `aws cloudformation
continue-update-rollback`).

Termination protection doesn't stop CloudFormation from building a replacement: the new
instance is created and the Elastic IP moves to it, and only then does deleting the old one
fail. The old instance and its disk are still there, which is the point, but the mesh is down
until the address is moved back
(`aws ec2 associate-address --allocation-id eipalloc-... --instance-id <old instance>`). So
the rule above stands: read the change set. To replace or delete an instance on purpose, set
`DisableApiTermination` to `false` in an update of its own first.

What the first update to this version of the template does, all of it in place:

| Change | What it does to what is running |
|---|---|
| `DisableApiTermination` on `Instance` (and `RelayInstance`) | An instance attribute; no restart. |
| MFA age on the operator and restore roles (`AccessMfaMaxAge`, one hour) | New role sessions need an MFA sign-in no older than that; running sessions run out. |
| Alert rules: wider patterns, a dead-letter queue on every target | Each rule is updated; none is replaced. |
| New: `AlertBackupDelete`, `AlertAlive`, the queue, the two alarms | Created; nothing existing changes. |
| Topic policy: CloudWatch alarms may publish | A policy statement. |
| Bucket policy: only the restore role deletes backup versions | A policy statement. |
| Lifecycle: backups expire after 365 days, trail logs after 400, unfinished uploads after 7 | Objects already older than that start to expire within a day or two. **Copy anything older you still want first.** |

Expect these emails during the update, and nothing else: `AlertRuleTamper` once or twice
per alert rule (its pattern, its target), `AlertBucketChange` twice (the two lifecycles) and
once more (the bucket policy), `AlertTopicTamper` (the topic policy), `AlertInstanceTamper`
(the instance attribute, once per stack), and `AlertIamChange` for the two roles if that rule
is deployed in `us-east-1`. Then run the tests of section 1 again: every rule changed.

### The guard and the `us-east-1` stack (stale MFA, tamper rules)

This version widens `OperatorIamGuard` (stale MFA sessions are refused as well, and the
non-IAM actions listed in section 1) and adds the tamper rules, the daily message and an
alarm to `iam-alerts.yaml`. Neither takes effect until both stacks are updated, each through
a change set that you read first. Do both from one console sign-in with your security key,
in CloudShell, within the hour; sign in again if it runs out.

1. The `us-east-1` stack first, so that its new rules are there to report the second update:

   ```sh
   aws cloudformation create-change-set --stack-name hyperspace-iam-alerts --region us-east-1 \
     --change-set-name guard-1 --template-body file://deploy/aws/iam-alerts.yaml \
     --parameters ParameterKey=AlertEmail,UsePreviousValue=true
   aws cloudformation describe-change-set --stack-name hyperspace-iam-alerts --region us-east-1 \
     --change-set-name guard-1 --query 'Changes[].ResourceChange.[Action,LogicalResourceId,Replacement]' --output table
   aws cloudformation execute-change-set --stack-name hyperspace-iam-alerts --region us-east-1 --change-set-name guard-1
   ```

   Expect `Add` for `AlertRuleTamper`, `AlertTopicTamper`, `AlertAlive` and
   `AlertUndelivered`, and `Modify` without replacement for `AlertTopicPolicy` (CloudWatch
   alarms may publish) and `AlertDeadLettersPolicy` (refuses plain HTTP). Nothing else.
   **Do not execute it if `AlertTopic` or `AlertSubscription` shows `Replacement` or
   `Remove`.**

2. The hyperspace stack, as in "Updating the stack later" above (image id, termination
   protection, `Instance` not replaced). From the previous version of this template, expect
   one change: `OperatorIamGuard`, `Modify`, no replacement. It becomes a new version of the
   same policy, which stays attached; nothing needs attaching again.

Emails to expect, and nothing else: from the `us-east-1` stack, `AlertIamChange` for the
guard's new policy version (`CreatePolicyVersion`, and `DeletePolicyVersion` when
CloudFormation removes the old one), and possibly `AlertRuleTamper` or `AlertTopicTamper`
during the first update itself, depending on the order in which CloudFormation creates the
new rules and changes the topic policy. The main stack sends nothing (none of its rules
change, and it can't see `us-east-1`). The first "hyperspace IAM alerts alive" message
arrives at the next 00:00 UTC. Then run the guard and `us-east-1` tests in section 1.

The guard now also refuses Systems Manager and Instance Connect to your everyday identity
unless its MFA sign-in is fresh. If you reach the relay or other hosts with
`aws ssm send-command` or `start-session`, sign in again first.

Not tried against AWS: that the MFA age reaches the calls CloudFormation makes on your behalf
the way it reaches your own. If a change set fails with an explicit deny from
`OperatorIamGuard` although you signed in minutes ago, detach the guard from that same fresh
session (`aws iam detach-user-policy`, or `detach-role-policy`), run the update, and attach
it again at once; the guard then needs another form, so note it for the next review.

### The instance guard and the image id

This version adds `OperatorInstanceGuard` (section 1: disk copies and shares, new KMS keys,
boot changes, Elastic IP moves, the other Systems Manager doors, `PassRole`, copies of the
KEK, the alert alarms and queues) and `OperatorDiskCopyGuard` (image registration, launches
from the account's own images and snapshots, Recycle Bin and backup restores, new or changed
Recycle Bin rules, lifecycle policies and backup plans), `AlertPathTamper` in both alert
stacks and `AlertDiskShare` in this one, a `NoReplicas` statement in the KEK's resource policy,
`AddPermission`/`RemovePermission` on topics in `OperatorIamGuard`, a few more events in
`AlertKekRead` and `AlertInstanceTamper`, and makes `ImageId` an image id. Only you can apply
it, in this order, from one fresh console sign-in with your security key:

1. The `us-east-1` stack, as above. Expect one change: `Add` for `AlertPathTamper`.
2. The hyperspace stack, as in "Updating the stack later", with
   `ParameterKey=ImageId,ParameterValue=<the image id the coordinator runs>` and
   `HardenedInstance` left out. Check first that the image id the stack last resolved is the
   one the instance runs; if the two differ, stop (CloudFormation would see a new image):

   ```sh
   aws cloudformation describe-stacks --region REGION --stack-name hyperspace \
     --query "Stacks[0].Parameters[?ParameterKey=='ImageId'].[ParameterValue,ResolvedValue]" --output text
   aws ec2 describe-instances --region REGION --instance-ids i-... --query 'Reservations[0].Instances[0].ImageId' --output text
   ```

   Expect `Add` for `OperatorInstanceGuard`, `OperatorDiskCopyGuard`, `AlertPathTamper` and
   `AlertDiskShare`, and `Modify` without replacement for `OperatorIamGuard`,
   `KekSecretPolicy`, `AlertKekRead` and `AlertInstanceTamper`. Nothing else: **if `Instance` or `LaunchTemplate` is in the
   list at all, don't execute it**; delete the change set and use the fallback below.
   Emails to expect: `AlertRuleTamper` for the two changed rules and the two new ones,
   `AlertKekRead` for the resource policy, and in `us-east-1` `AlertIamChange` for the two new
   policies and the new version of the old one.
3. Attach `OperatorInstanceGuardArn` and `OperatorDiskCopyGuardArn` to your identity
   (section 1). Until then nothing of them applies.
4. The relay stack: nothing in it changes for a running relay, so a change set says it
   contains no changes; that is fine. Pass the relay's image id the next time it is updated.
5. Run the tests of section 1 again, the stale-session ones first.
6. Check that no lifecycle policy, backup plan or Recycle Bin rule makes or keeps copies of
   the coordinator's disk (the commands at the end of the guard item in section 1:
   `aws dlm get-lifecycle-policies`, `aws backup list-backup-plans`, `aws rbin list-rules`
   for each resource type, and what is already in the bin), in every region you use. Each
   should be empty; remove or narrow what isn't, from a fresh sign-in, before the next
   step (a Recycle Bin rule would keep what you delete). Then delete snapshots and images
   of the coordinator that are left from before (`aws ec2 describe-snapshots --owner-ids
   self`, `aws ec2 describe-images --owners self`): each is a copy of the disk with the KEK
   on it, readable by any principal of the account with EC2 rights.

From then on, stopping, starting, snapshotting or cloning a volume of an instance, changing
its attributes (termination protection included), moving an Elastic IP, sharing anything
through Resource Access Manager, creating a KMS key, purging a dead-letter queue, passing a
role, registering an image, launching from an image or snapshot of your own, restoring from
the Recycle Bin or a backup, or setting up a lifecycle policy, backup plan or Recycle Bin rule
needs a fresh MFA sign-in, like the rest. The root volume key and a volume that
outlives its instance come only with a rebuild (section 6).

**Fallback: the change set lists `Instance` or `LaunchTemplate`.** Not tried against AWS:
whether CloudFormation counts the change of `ImageId` from an SSM parameter to a plain id as
a change to `Instance` when the image is the same (it lists every resource that refers to a
parameter whose value changed). If it does, don't execute that change set, and leave the
running instance alone: the guard doesn't have to wait for the update.
`deploy/aws/instance-guard.yaml` is the same `OperatorInstanceGuard` and
`OperatorDiskCopyGuard` as a stack of its own (without the root volume key, which a stack in
this position doesn't have), and creates nothing else:

```sh
aws cloudformation describe-stacks --region REGION --stack-name hyperspace \
  --query "Stacks[0].[Outputs[?OutputKey=='KekSecretArn'].OutputValue | [0], Parameters[?ParameterKey=='AccessMfaMaxAge'].ParameterValue | [0]]" --output text
cfn-lint deploy/aws/instance-guard.yaml
aws cloudformation create-stack --stack-name hyperspace-instance-guard --region REGION \
  --template-body file://deploy/aws/instance-guard.yaml \
  --parameters ParameterKey=KekSecret,ParameterValue=<KekSecretArn> \
               ParameterKey=AccessMfaMaxAge,ParameterValue=<AccessMfaMaxAge, or leave out for 3600>
aws cloudformation describe-stacks --region REGION --stack-name hyperspace-instance-guard \
  --query 'Stacks[0].Outputs' --output text
```

Attach its `OperatorInstanceGuardArn` and `OperatorDiskCopyGuardArn` outputs to your
identity as in step 3, then do steps 4
to 6. The rest of this version (`AlertDiskShare`, `AlertPathTamper` in this region, the
`NoReplicas` statement, the topic permissions in `OperatorIamGuard`, the new events) waits
for an update of the hyperspace stack whose change set leaves `Instance` alone. There are
two ways to get one:

- If the stack's `ImageId` holds an SSM parameter of your own whose value doesn't change
  (such as `/hyperspace/ami`), make a local copy of the template whose `ImageId` keeps its
  old type, `AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>`, and update with
  `ImageId,UsePreviousValue=true`. Read its change set the same way. The public "latest"
  alias doesn't qualify: it moves.
- Otherwise, at the next rebuild (section 6), which replaces the instance on purpose: the
  image id changes there anyway.

Once the hyperspace stack has its own two guards, attach those first, then detach the
stand-alone ones and delete their stack, from the same fresh sign-in (CloudFormation can't
delete a policy that is still attached):

```sh
aws iam attach-user-policy --user-name you --policy-arn <hyperspace OperatorInstanceGuardArn>
aws iam attach-user-policy --user-name you --policy-arn <hyperspace OperatorDiskCopyGuardArn>
aws iam detach-user-policy --user-name you --policy-arn <hyperspace-instance-guard OperatorInstanceGuardArn>
aws iam detach-user-policy --user-name you --policy-arn <hyperspace-instance-guard OperatorDiskCopyGuardArn>
aws cloudformation delete-stack --region REGION --stack-name hyperspace-instance-guard
```

### The relay stack

`deploy/aws/relay.yaml` is the AWS relay (`docs/relay.md`). It is updated the same way,
through a change set, with the same rule for `RelayInstance` (its only new property,
`DisableApiTermination`, is set in place). Pass the relay's image id as `ImageId` and keep
`HardenedInstance` as it is, as for the coordinator. Give it the alert topic so that its alarms reach
you, after the hyperspace stack has been updated (the topic's policy there is what lets
CloudWatch alarms publish):

```sh
ParameterKey=AlarmTopicArn,ParameterValue=<AlertTopicArn output of the hyperspace stack>
```

Its alarms: CPU above 60% for 15 minutes; surplus CPU credits being charged; and more than
`EgressAlarmBytesPerHour` sent in an hour. The default, 2 GB, is twice the default daily cap
in one hour: the cap counts relayed packets only, and what the relay answers by itself is
billed all the same. Raise it together with `RELAY_DAILY_CAP`.

## 2. Install the coordinator

Assume the operator role (with MFA) and connect through the endpoint:

```sh
aws ec2-instance-connect ssh --instance-id i-... --connection-type eice --os-user ec2-user
```

Copy `dist/linux_arm64/hyperspace` over (e.g. `aws ec2-instance-connect send-ssh-public-key` +
`scp` through `aws ec2-instance-connect open-tunnel`), verify its SHA-256, then on the instance:

```sh
sudo ./hyperspace install                          # binary, hyperspace user, systemd unit, backup timer
```

### KEK (from Secrets Manager, before init)

The KEK was generated in Secrets Manager by the stack. As the **restore role** (MFA), on the
instance or piped through your session:

```sh
aws secretsmanager get-secret-value --secret-id <KekSecretArn> --query SecretString --output text \
  | sudo install -m 0400 -o hyperspace -g hyperspace /dev/stdin /etc/hyperspace/kek
```

(The instance role can't read the secret; that's deliberate.)

`/etc/hyperspace/.env` (root-owned; only root on this host changes it):

```sh
sudo tee /etc/hyperspace/.env >/dev/null <<'EOF'
HYPERSPACE_CLASSICAL_AUTH_SUNSET=2027-06-30
HYPERSPACE_KEK_FILE=/etc/hyperspace/kek
EOF
```

### Init and start

```sh
sudo hyperspace init -chown hyperspace -data /var/lib/hyperspace -env /etc/hyperspace/.env \
  -control-host CONTROL_HOST -mesh-cidr MESH_CIDR -admin ADMIN
sudo systemctl enable chrony-wait.service   # hyperspace starts once the clock is synchronized
sudo systemctl enable --now hyperspace hyperspace-backup.timer
sudo journalctl -u hyperspace -f        # watch ACME obtain the certificate for CONTROL_HOST
```

`init` prints a one-time registration link: open it, register your security key, then register
a **second** key (account page → Add another key).

Create tranches and let yourself enroll into them (host commands run through the server's
control socket, as root or the hyperspace user; with the server stopped, a command run as root
switches to the user that owns the store directory before it opens the store):

```sh
sudo hyperspace tranche add core  -level 0
sudo hyperspace tranche add cloud -level 1 -routable
sudo hyperspace tranche add edge  -level 2 -exposed -routable
sudo hyperspace user tranches ADMIN +core +cloud +edge
sudo hyperspace status
```

### Once every node runs v0.5.8 or later

Until then a pair of nodes with an older client in it is told what v0.5.7 told it: the node that
may only answer the other still learns its name, addresses and client version (spec §10,
"Reply-only peers"). The coordinator's log says so at each start. When `sudo hyperspace node list`
shows no client older than v0.5.8, add the flag that ends it and restart:

```sh
sudo systemctl edit hyperspace     # a drop-in:
#   [Service]
#   ExecStart=
#   ExecStart=/usr/local/bin/hyperspace serve -data /var/lib/hyperspace -env /etc/hyperspace/.env -withhold-from-old-clients
sudo systemctl restart hyperspace
```

Not before: a v0.5.7 node below another one can then be without a tunnel to it for minutes
after either restarts. The relays have switches of the same kind, `RELAY_REQUIRE_BIND_CHECK=true`
and `RELAY_REFUSE_ANY_RELAY_TICKETS=true`
(docs/relay.md).

### Backups to S3

```sh
sudo tee /etc/hyperspace/backup-upload >/dev/null <<'EOF'
#!/bin/sh
exec aws s3 cp "$1" "s3://<BackupBucketName>/backups/$(basename "$1")" --only-show-errors
EOF
sudo chmod 0755 /etc/hyperspace/backup-upload
sudo systemctl start hyperspace-backup.service && sudo journalctl -u hyperspace-backup -n 5
```

The bucket keeps a backup for a year (365 days as the current version, then 90 more as an
old one).

### Reaching the coordinator afterwards

Day to day the coordinator is reached over the mesh, not through AWS. In this deployment the
host is itself enrolled as a node (`coordinator`, alone in the tranche `control`, owned by a
service user), and the way in is

```sh
subspace ssh ec2-user@coordinator        # prints a link; approve the login with your security key
```

from a device whose owner the policy lets log in there, with `require_touch` on that rule: a
stolen AWS session opens no shell this way, and the coordinator records every certificate it
issues for such a login. One touch also covers your own further `subspace ssh` logins as the same user
from the same device for 10 minutes after the touch (spec §7); another local user of that device needs a touch of their own. This is a deliberate departure from spec §3d, which says the
coordinator is never a mesh node; the node hosts nothing else and nothing is routed to it.

Instance Connect with the operator role (as at the top of this section) is the break-glass
path, for when the mesh or the coordinator itself is what is broken. It needs an MFA sign-in
no older than `AccessMfaMaxAge` (an hour), and each use sends an `AlertInstanceConnect` email.

Systems Manager must not reach these hosts at all: a command sent through it runs as root
with no MFA. An instance built with `HardenedInstance=true` has it masked from the first
boot (section 6); on older ones it is stopped and masked by hand, on the coordinator, on the
gate host and on every relay instance:

```sh
sudo systemctl mask --now amazon-ssm-agent     # on each host, once
systemctl is-enabled amazon-ssm-agent          # "masked"
```

Check the region as well, now and after every rebuild. With Default Host Management
Configuration switched on, Systems Manager manages every instance in the region through a
role of the account's, whatever the instance's own role grants ("the instance role grants
nothing" is then no protection, and an instance whose agent isn't masked yet answers). A
setting nobody changed has `Status: Default`, which is off; anything else, reset it. Like
every change to it, that sends an `AlertSsm` email:

```sh
aws ssm get-service-setting --region REGION --setting-id /ssm/managed-instance/default-ec2-instance-management-role
aws ssm reset-service-setting --region REGION --setting-id /ssm/managed-instance/default-ec2-instance-management-role
```

`AlertSsm` reports every command, session, automation, association and maintenance-window
task in the region, whichever instance it names, so it also fires for routine use on hosts
that have nothing to do with the mesh.

## 3. Enroll nodes

On each node (as root), install and bring it up. The first `up` prints a URL and a code:
open it, sign in with your key, check the code, approve.

**Amazon Linux 2023 / Debian / Arch (kernel WireGuard):**

```sh
sudo install -m 0755 subspace /usr/local/bin/subspace && sudo subspace install
sudo subspace up --server https://CONTROL_HOST --tranche cloud
subspace status && subspace peers
```

**Linux without the wireguard module** (e.g. Rocky Linux 8 / RHEL 8 kernels): same commands;
the daemon falls back to the userspace datapath on `/dev/net/tun` automatically (`subspace
status` shows `datapath userspace`).

**macOS (Apple silicon):** the signed, notarized `.pkg` comes from the release pipeline
(spec §1a). Until then, run the unsigned binary as root:

```sh
sudo install -m 0755 subspace /usr/local/bin/subspace && sudo subspace install   # launchd daemon
subspace up --server https://CONTROL_HOST --tranche core                         # as an admin user
```

Then on any node:

```sh
sudo subspace trust install              # trust mesh service certificates system-wide
subspace doctor                          # firewall, DNS, Tailscale overlap, clock
```

SSH with certificates (no keys, no TOFU): by default every enrolled node runs a built-in sshd
on its mesh address, so nothing needs setting up on a target (`sudo subspace ssh setup-host`
is only for using the system sshd instead). Add `ssh_as` to the policy, e.g.

```sh
cat > policy.json <<'EOF'
{"rules":[
  {"from":"*","to":"self","ports":["*"]},
  {"from":"user:ADMIN","to":"self","ports":["tcp/22"],"ssh_as":["ec2-user"]}
]}
EOF
sudo hyperspace policy set policy.json
subspace ssh ec2-user@<node>
```

Certificates are bound to their target (`ec2-user@<node fqdn>`) and to the requesting node's
mesh address, and carry no agent, X11 or port forwarding unless the rule also has
`"ssh_forwarding": true`. They never carry the plain login (since v0.5.7; until then the
coordinator added it for targets that looked old). A host whose system sshd was set up by a
client older than v0.3.0 therefore refuses them until `sudo subspace ssh setup-host` is run
there again: it adds the `AuthorizedPrincipalsCommand` that enforces the binding.

## 4. Publishing a client release (spec §8)

```sh
git tag vX.Y.Z && git push origin vX.Y.Z      # the version names a commit
scripts/publish.sh vX.Y.Z      # build, show the hashes, sign with both release keys, verify, upload, publish
```

The script builds whatever is checked out. It warns loudly when that isn't the commit tagged
`vX.Y.Z` (or there is no such tag), because the version is all a node knows about what it
runs. Before anything is signed it prints the SHA-256 of every platform's binary, which is
what the signatures cover: read them.

Clients built in another repository from the interface contract join the same manifest, each
with the hash its own build reported; the file is added only if it has that hash:

```sh
EXTRA_BINARIES="windows-amd64=/path/to/subspace.exe@<sha256 in hex>" scripts/publish.sh vX.Y.Z
```

Signing is MFA-gated. The release keys' own policies let only the stack's release role sign
(an IAM policy can't widen that, and grants are refused), and the role can only be assumed by
`OperatorPrincipalArn` with an MFA sign-in no older than `ReleaseMfaMaxAge` (one hour by
default). An `aws login` or access-key session carries no MFA, so the script stops before
building and prints the ways to sign:

- **YubiKeys (the usual way).** Once, with every YubiKey you want to sign with at hand:
  `scripts/release-mfa.sh`. With the IAM guard attached (section 1), a session without MFA
  may not add an MFA device, so the first device is made in the console, where your
  security-key sign-in is the MFA: the script tells you what to click, reads the secret key
  the console shows from the terminal (not echoed), loads it into each YubiKey's OATH
  application with touch required, and prints two codes from a key for the console's
  activation fields. It then writes the CLI profile `subspace-release`. From then on a
  release is one command, `scripts/publish.sh vX.Y.Z`: after the hashes are shown the key
  blinks, and the touch is the go-ahead; its code goes to `sts assume-role` in a private
  temporary file, not on the command line. `scripts/release-mfa.sh --replace` sets up a new
  device for a new set of keys (the secret can't be loaded onto another key later): it signs
  in with a code from the current device where the AWS session allows that (long-term access
  keys), makes and activates the new device from the CLI, checks that the new device's code
  is accepted, and then deactivates and deletes the old device; with an `aws login` session
  it goes through the console as the first time, and waits until you have removed the old
  device there. `--keep-old` keeps it. `publish.sh` warns while your user has more than one
  MFA device.

  What this protects and what it doesn't: the secret is held in the script's memory and
  passed to `ykman` through a pipe, and never written to a file, but it passes through the
  console page and your clipboard if you copy it, and AWS keeps it too. A TOTP device is a
  shared secret, not a key bound to the YubiKey: a copy taken during setup makes codes
  without any YubiKey, so the secret is as safe as this machine and that browser at setup
  time. The touch requirement means a code comes only with a touch, but not that it is the
  code you meant: a process running as you can ask the key for a code while it blinks for
  `publish.sh` (the OATH password is remembered on this Mac), and your one touch answers
  whichever asked first. A TOTP code is also phishable where a passkey isn't.
- **Authenticator-app (TOTP) device.** Once: a CLI profile with `role_arn` = the
  `ReleaseRoleArn` output, `source_profile` = your usual profile and `mfa_serial` = the
  device's ARN. Then `RELEASE_PROFILE=<profile> scripts/publish.sh vX.Y.Z`; the AWS CLI asks
  for the code after the hashes are shown, so entering it is the go-ahead. The script itself
  never asks for, prints or stores a credential or a code.
- **Security key or passkey only.** These can't answer an MFA prompt from the CLI.
  `scripts/publish.sh vX.Y.Z --manifest-only` builds, shows the hashes and prints the console
  steps: sign in with the key, switch to the release role, run the two `aws kms sign`
  commands in CloudShell, download the two signature files. `scripts/publish.sh vX.Y.Z
  --signed` then verifies them against the compiled-in keys and uploads.

The release role can sign and nothing else, and every signature, and every refused attempt,
sends an `AlertReleaseSign` email.

The upload doesn't use AWS at all. It is one `subspace ssh ec2-user@coordinator` login from
the machine that publishes (see "Reaching the coordinator afterwards"): the script prints the
approval link, you touch your security key, and the release is unpacked on the coordinator
into a directory made for it, checked again by `hyperspace release publish`, and offered to
nodes. So publishing needs this machine's mesh connection and the coordinator to be up;
`--no-upload` stops after signing and leaves the release in `dist/release/vX.Y.Z` for later
(`--signed` uploads it). `HYPERSPACE_NODE` and `HYPERSPACE_SSH_USER` name another node or
login.

`--instance-connect` is the break-glass upload for when the mesh can't be used: it pushes a
throwaway SSH key with EC2 Instance Connect, as `OPERATOR_PROFILE` if that names a CLI
profile for the MFA-gated operator role, and with the current AWS session otherwise (which
is exactly the path a stolen session could use, so it says so, and sends an
`AlertInstanceConnect` email). The instance is the stack's `InstanceId` output, or
`HYPERSPACE_INSTANCE`; the script keeps no instance id of its own.

## 5. Disaster recovery drill (spec §3d)

1. Launch a fresh instance from the same stack (or replace the instance; termination
   protection has to be switched off first, see "Updating the stack later"). Build it with
   `HardenedInstance=true` (section 6) while you are at it: this is that rebuild. If the old
   coordinator was built that way, its root volume is still there, store and KEK included:
   attach it to the new instance as a second disk and copy `/etc/hyperspace` and
   `/var/lib/hyperspace` from it instead of steps 2 and 3, then delete it on purpose.
2. As the restore role: put the KEK in `/etc/hyperspace/kek` (as above) and fetch the latest
   backup: `aws s3 cp s3://<bucket>/backups/<latest>.ssbk .` The role wants an MFA sign-in
   no older than `AccessMfaMaxAge` (an hour): sign in again rather than reuse the morning's
   session. Backups older than a year are no longer in the bucket.
3. `sudo hyperspace install && sudo -u hyperspace hyperspace restore <latest>.ssbk -data /var/lib/hyperspace -env /etc/hyperspace/.env`
4. `sudo systemctl enable --now hyperspace`. The root CA, intermediates and coordinator identity
   are unchanged, so nodes reconnect without re-enrolling.
5. The new host is not the mesh node `coordinator` (that node's keys were on the old disk).
   Until it is enrolled again, the way in is Instance Connect with the operator role, and
   `scripts/publish.sh` needs `--instance-connect`.

## 6. At the next rebuild: `HardenedInstance=true`

**This needs a new instance.** CloudFormation can only apply it by replacing the coordinator
(or the relay), so a running stack keeps `HardenedInstance=false` and the launch template it
was built with. Set it the next time an instance is built anyway (a disaster recovery, a move
to another subnet, a new image), in the same update as the new `ImageId`. On the coordinator
it gives:

1. **The Systems Manager agent masked at first boot.** Amazon Linux 2023 starts the agent by
   itself, and with it anyone who may call `ssm:SendCommand` (or create an association) is
   root on the host. The user data is a cloud-config whose `bootcmd` masks it, instead of
   by hand after the install (section 2). `bootcmd` runs in cloud-init's network stage,
   which systemd orders before `sysinit.target` and `network-online.target`, and the agent
   is an ordinary service started after both, so it never gets to register (a user-data
   script would run in `cloud-final`, after the agent may already have registered and
   picked up an association that targets every instance). It runs again at every boot, so
   the agent stays masked. Not yet tried on an instance; check it after the rebuild:

   ```sh
   systemctl is-enabled amazon-ssm-agent                  # "masked"
   journalctl -b -u amazon-ssm-agent --no-pager | head    # no "Started" line, this boot or the first
   aws ssm describe-instance-information --region REGION \
     --filters Key=InstanceIds,Values=i-...               # empty: it never registered
   ```
 Check again that Default Host Management is off for the region
   (section 7, "Then: switch Systems Manager off"): it decides whether any other instance
   answers. The gate host has no template here: mask it there by hand.
2. **A root volume on a key of the stack's own.** `VolumeKey` may be used by
   `OperatorPrincipalArn` only, and only through EC2. A snapshot or image of the volume is
   then useless to every other principal of the account (with the AWS managed `aws/ebs` key,
   anyone with EC2 rights could open one), and the EBS direct APIs can't read it at all.
   Launching, starting and attaching need that identity, with a fresh MFA sign-in once
   `OperatorInstanceGuard` is attached: create or update the stack as that identity.
3. **A root volume that outlives its instance** (`DeleteOnTermination: false`). A
   coordinator that is terminated, on purpose or by a stack update, leaves its disk with the
   store and the KEK behind: attach it to the new instance as a second disk and copy them
   over (section 5), instead of restoring the last daily backup. A retained volume nobody
   uses any more holds the KEK and costs about $2 a month: delete it on purpose
   (`aws ec2 delete-volume`, fresh MFA) once the new coordinator runs.

The relay template's `HardenedInstance=true` masks its agent the same way (the relay holds
no data worth keeping: it enrolls again).

The steps, after reading section 5. Start each stack operation right after a fresh sign-in:
CloudFormation keeps using that session, whose MFA age goes on counting, so an operation
that runs longer than `AccessMfaMaxAge` (an hour) has the guarded calls refused partway
(moving the Elastic IP, a new KMS key, any other call of section 1), and its rollback can
get stuck as in "Updating the stack later".

```sh
ami=$(aws ssm get-parameter --region REGION --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 \
  --query Parameter.Value --output text)
# 1. an update of its own: DisableApiTermination false on Instance (or terminate the old
#    instance yourself after the new one runs; its disk stays if it was built hardened)
# 2. a change set with ParameterKey=ImageId,ParameterValue=$ami and
#    ParameterKey=HardenedInstance,ParameterValue=true: Instance and LaunchTemplate are
#    replaced, VolumeKey, VolumeKeyAlias and AlertVolumeKey are added; nothing else
# 3. install the new coordinator as in section 2 and restore as in section 5
```

Termination protection (`DisableApiTermination`) is in both templates and stays on the new
instances. Still not in the templates: a data volume of its own for `/var/lib/hyperspace`
(an `AWS::EC2::Volume` with `DeletionPolicy: Retain` and an attachment), which would let a
replaced instance take the store over without the root file system; the retained root
volume above covers the same loss.

## 7. Shell access to the coordinator

Two ways in, neither of them Systems Manager: the mesh for every day, and EC2 Instance
Connect from the AWS console for when the mesh or hyperspace itself is down. Try both before
switching SSM off.

### Every day: `subspace ssh` with a key touch

The coordinator host is itself a mesh node, in a tranche of its own:

- **`control`, level 1, exposed.** A node opens connections only to its own tranche or to a
  less trusted one (a higher level), so the tranche sits one level *below* `core`: core
  devices can open to it; cloud (the same level, another tranche), edge, outer and gate
  nodes can't. Exposed, because the host faces the internet: SSH into an exposed tranche
  always needs a key touch, and node keys last 90 days.
- **Owned by a service user**, not by an admin, so no `self` rule applies to it: nothing but
  the one rule below opens a port on it, and the host itself can open nothing in the mesh.

```sh
sudo hyperspace tranche add control -level 1 -exposed -desc "the coordinator host"
sudo hyperspace user tranches ADMIN +control          # to approve the enrollment
sudo hyperspace user add svc-control -ttl 1m >/dev/null   # its registration link is never used
sudo hyperspace user tranches svc-control +control    # or the transfer below is refused
```

Install the client on the coordinator host. It must not manage the host's DNS: on Amazon
Linux 2023 `/etc/resolv.conf` is a symlink into `/run/systemd/resolve`, which the client
would rewrite to put its stub first, and the coordinator needs its own resolver (ACME,
backups). The drop-in goes in **before the first start**:

```sh
sudo install -m 0755 subspace /usr/local/bin/subspace     # e.g. from /var/lib/hyperspace/releases/<version>/linux-arm64/
sudo mkdir -p /etc/systemd/system/subspace.service.d
sudo tee /etc/systemd/system/subspace.service.d/keep-resolver.conf >/dev/null <<'EOF'
[Service]
ReadWritePaths=
ReadWritePaths=/run /var/run
ReadOnlyPaths=/run/systemd/resolve
EOF
sudo subspace install
sudo subspace up --server https://CONTROL_HOST --tranche control --name coordinator \
     --fingerprint XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX   # from `subspace status` on an enrolled node
```

`hyperspace` is a reserved name; `coordinator` is not. Approve the code on the device page,
then hand the node to the service user and add the rule (keep the rules you have):

```sh
sudo hyperspace node transfer coordinator svc-control
sudo hyperspace policy show > policy.json
#   add: {"from":"user:ADMIN","to":"tranche:control","ports":["tcp/22"],"ssh_as":["ec2-user"],"require_touch":true}
sudo hyperspace policy set policy.json
sudo hyperspace policy test LAPTOP coordinator tcp/22       # ALLOW
sudo hyperspace policy test CLOUD-NODE coordinator tcp/22   # DENY (ceiling)
sudo hyperspace policy test coordinator CLOUD-NODE tcp/443  # DENY (owner-scope)
cat /etc/resolv.conf                                        # still the VPC resolver
```

On the host, `journalctl -u subspace` shows one `installing the DNS hook … read-only file
system` warning and `subspace doctor` reports mesh DNS as not installed: both expected. No
inbound UDP is opened in the security group; peers reach the host over a punched or relayed
path. The built-in sshd listens only on the mesh address.

Use it from any core device:

```sh
subspace ssh ec2-user@coordinator
```

It prints an approval link; open it on any device and touch your security key. The
certificate lasts five minutes, is good only for this host and only from the device that
asked, and the coordinator's SSH log records which key approved it. From a server (cloud,
edge) there is no direct way by design: jump through a core device (`ssh -J`), or add a
pinhole for the time it is needed (`hyperspace pinhole add SERVER coordinator tcp/22
-reason … -expires 1d`).

This path needs hyperspace to be running: it issues the certificate.

### Break-glass: EC2 Instance Connect from the AWS console

For when hyperspace or the mesh is down. Nothing is installed on the host for it and no key
is kept anywhere: the stack already provides the Instance Connect Endpoint (§1), the system
sshd accepts only keys Instance Connect pushes for 60 seconds, and port 22 is open only to
the endpoint.

1. Sign in to the AWS console with your security key, and switch to the stack's operator
   role (`OperatorRoleArn` in the stack outputs; it can only be assumed with MFA, which the
   key sign-in is).
2. EC2 → Instances → the coordinator → **Connect** → **EC2 Instance Connect** → *Connect
   using EC2 Instance Connect Endpoint*, pick the stack's endpoint, user name `ec2-user`.
3. The browser opens a shell. `AlertInstanceConnect` emails for the pushed key and for the
   tunnel.

The same from a terminal with an MFA session of that role (this is what §2 uses):
`aws ec2-instance-connect ssh --instance-id i-… --connection-type eice --os-user ec2-user`.
The last resort after that is the EC2 serial console, which the same alert reports.

### Then: switch Systems Manager off

Once both logins have worked, on the coordinator and on the gate host:

```sh
sudo systemctl disable --now amazon-ssm-agent && sudo systemctl mask amazon-ssm-agent
```

Masked, so nothing (a package update, a dependency) starts it again; `systemctl unmask`
from a shell on the host brings it back. Check from outside: `aws ssm send-command` to the
instance stays undelivered, and after a few minutes `aws ssm describe-instance-information`
shows it as `ConnectionLost`.

The hosts answer SSM at all because the region has Default Host Management Configuration on,
which covers every instance in it. Turning that off (Systems Manager → Fleet Manager →
Account management) also cuts the instances you still manage that way, so here the agent is
stopped per host instead. An instance that is replaced comes back with the agent running:
stop and mask it again as part of the reinstall (§5). Keep the `AlertSsm` rule: from now on
it only fires if someone switches SSM back on and uses it.

## What to watch during the first live test

- `subspace peers` on each node: `SEEN` and `PQ PSK` should be seconds to minutes ago, and
  `PATH` says how the peer is reached.
- A node behind NAT (the Mac) reaches public nodes directly (`direct`). Two nodes both behind
  NAT punch a hole to each other (`punched`) or, where that fails, go through a relay
  (`relay:<name>`); see `docs/relay.md`.
- `sudo hyperspace node list` shows last-seen times. `hyperspace audit` shows every change.
- The alert email should arrive for each Instance Connect session, KEK read and release
  signature (see the test commands in §1), and "hyperspace alerts alive" once a day.
