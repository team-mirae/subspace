# The old AWS stack: release signing keys, guards and alerts

**New networks deploy with [`deploy-next.md`](deploy-next.md)** (`scripts/deploy-next.sh`,
`deploy/next/`): the master, relays and midway each on a host of their own, from your
terminal through CloudFormation, S3 and Systems Manager. This document used to be the runbook
for the old system (the `hyperspace` coordinator, `deploy/aws/relay.yaml`,
`deploy/aws/midway.yaml`). What is left of it is the reference for the one old stack that
stays, `deploy/aws/hyperspace.yaml`, for the reasons below. Day-to-day upkeep:
[`operations.md`](operations.md); prices: [`cost-aws.md`](cost-aws.md).

Placeholders: `REGION`, `ACCOUNT`, `BUCKET`, `i-...`, `eipalloc-...`, `vpc-...`,
`subnet-...`.

## What still applies

| Template | Status |
|---|---|
| `deploy/aws/hyperspace.yaml` (stack `hyperspace`) | **Kept.** It holds the two release signing keys in KMS (Ed25519 and ML-DSA-65) and the MFA-gated release role that alone may sign with them (`scripts/publish.sh`, `scripts/release-mfa.sh`); the CloudTrail trail and its bucket; the EventBridge alerts, their topic and dead-letter queue; the MFA-gated operator and restore roles; the three guard policies for your own identity; the old backup bucket and the old KEK secret. Its coordinator instance is no longer used (section 2). |
| `deploy/aws/iam-alerts.yaml` (`us-east-1`) | In use: alerts for every IAM change, MFA devices first. Kept where deployed for this stack (section 1); a network without this stack gets it from `deploy-next.sh alerts` ([`deploy-next.md`](deploy-next.md#alerts)). |
| `deploy/aws/instance-guard.yaml` | Only for a `hyperspace` stack that couldn't take its own instance guards (section 1, "The instance guard and the image id"). |
| `deploy/aws/relay.yaml`, `deploy/aws/midway.yaml` | **Retired.** The relay and midway are hosts from `deploy/next/host.yaml` now. Don't create stacks from these. |

| Section | Status |
|---|---|
| 0. Building a release | Applies (`scripts/release.sh`, `scripts/publish.sh`). |
| 1. The stack: guards, alerts, updates | Applies, to the kept stack. |
| 2. The old coordinator | Retired: the master is installed by `deploy-next.sh install-master`. |
| 3. Enrolling nodes | Retired: [`deploy-next.md`](deploy-next.md), "Devices". |
| 4. Publishing a client release | Applies; the upload step has changed (read it before publishing). |
| 5. The old backups and KEK | Only to read the old coordinator's backups. |
| 6. `HardenedInstance=true` | Retired with the coordinator instance. |
| 7. Shell access | Retired: the new hosts are reached through Systems Manager (`deploy-next.sh sh`, `run`). |

## The old stack and `deploy-next.sh`

Both live in the same account and usually the same region, so the old stack's guards and
alerts reach what `deploy-next.sh` does:

- **The guards** (section 1), once attached to your identity, refuse to a session without MFA,
  or whose MFA sign-in is older than `AccessMfaMaxAge` (an hour), most of what
  `deploy-next.sh` does: `host` creates an IAM role and instance profile (`iam:CreateRole`,
  `iam:AddRoleToInstanceProfile`), passes the role to EC2 (`iam:PassRole`), and creates and
  attaches the data volume (`ec2:CreateVolume`, `ec2:AttachVolume`); `takeover` moves an
  Elastic IP (`ec2:AssociateAddress`); `install-*`, `*-approved`, `run` and `sh` are
  `ssm:SendCommand` and `ssm:StartSession`. An `aws login` session carries no MFA. With the
  guards attached, run `deploy-next.sh` from a session with a fresh MFA sign-in (for example
  `aws sts get-session-token --serial-number ... --token-code ...` with access keys), and
  start each step right after it (`link` is a session too). `check`, `build`, `base`, `push`
  and `status` aren't affected; `base` is, once the stack is given the new bucket and KEK
  (next point) and `base` changes their policies.
- **The new KEK and bucket.** The guards and alerts name this stack's own secret and bucket.
  The new ones carry their own read rule ([`deploy-next.md`](deploy-next.md#who-reads-the-kek-and-the-backups));
  to have the guard and the alerts cover them as well, give this stack their names (section
  1, "The new master's KEK and bucket").
- **The alerts**: `AlertSsm` mails every Systems Manager command and session in the region,
  so each `deploy-next.sh` step that runs on a host sends one or more (`install-relay` and
  `install-midway` poll the host and send several). `AlertInstanceTamper` mails each volume
  created or attached, each Elastic IP moved and each instance stopped or started in the
  region: expect it from `host` and `takeover`.
- **The Elastic IP of the old coordinator.** Where the new system took over an old network,
  `EIP_MASTER` is that address, and `takeover master` moved it to the master. The `hyperspace`
  stack still has an association of it with its own instance: read every change set of the
  stack before executing it (section 1, "Updating the stack later"). The same goes for an old
  relay or gate stack and its address.
- **The Systems Manager agent.** Older versions of this document had it masked on the old
  coordinator, relay and gate hosts. The hosts from `deploy/next/host.yaml` are reached only
  through Systems Manager (no port 22): don't mask it there.

## 0. Building a release

On the dev Mac:

```sh
scripts/test.sh full               # local tests (Docker)
scripts/release.sh vX.Y.Z          # dist/<os>_<arch>/{subspace,master,relay,midway} (macOS: subspace only), SHA256SUMS
```

`scripts/publish.sh` runs `scripts/release.sh` itself, and so does `deploy-next.sh build`
(into `dist/next/<version>`, without signing: the hosts check what they install against
hashes sent with the install command, [`deploy-next.md`](deploy-next.md#first-deployment)).

The build runs in an emptied environment with `GOFLAGS` empty, `GOENV=off` (settings made
with `go env -w` don't apply), `GOWORK=off`, `GOTOOLCHAIN=local` and `GOPROXY=off`, with a
new, empty build cache that is removed afterwards (never the one under your home
directory), and checks `go env` before it starts, so nothing but the checked-out tree goes
into the binaries. Every other tool it runs (`mktemp`, `rm`, `find`, `shasum`, `git`...)
comes from `/usr/bin:/bin:/usr/sbin:/sbin`, never from your `$PATH`, whose first directories
(`~/.local/bin`, Homebrew's) a process running as you can write: a planted `mktemp` could
hand the build a cache filled in advance. `scripts/publish.sh` also runs `releasetool` that
way, refuses a `go.work` and uncommitted changes to `go.mod` or `go.sum`, and uses the same
system directories for its own tools; only the AWS CLI, `ykman`, `subspace` and `docker` are
looked up on your `$PATH`, once, and called by the path found. `scripts/release-docker.sh`,
`scripts/deploy-next.sh` and `scripts/release-mfa.sh` do the same.

macOS's `/bin/sh` is bash, which turns exported shell functions in its environment
(`BASH_FUNC_name%%`) into functions that run in place of a tool or builtin of that name,
whatever `$PATH` says. `scripts/release.sh` therefore starts itself again through
`/usr/bin/env -i` before running anything a function could stand in for, and refuses an
environment set up to look like that emptied one; `scripts/publish.sh`, which needs your AWS
settings, refuses exported functions outright, and so do `release-docker.sh`,
`deploy-next.sh` and `release-mfa.sh`. Run them all as `scripts/...` from a shell you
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

### The same build in a container

`scripts/release-docker.sh` runs the same `scripts/release.sh`, unchanged, in a container:
for a machine that has Docker but not that Go, and as the second build to compare a release
with. It needs Docker 25 or later and git.

```sh
scripts/release-docker.sh vX.Y.Z                                     # HEAD, into dist/docker/vX.Y.Z; prints SHA256SUMS
scripts/release-docker.sh -r vX.Y.Z -c dist/next/vX.Y.Z/SHA256SUMS   # the tag, compared with what deploy-next.sh built
scripts/release-docker.sh -r COMMIT -o dist/docker/again vX.Y.Z      # another commit, another directory
scripts/release-docker.sh --compare A/SHA256SUMS B/SHA256SUMS        # two lists, nothing built
scripts/release-docker.sh --image                                    # only the image
```

- **The image** (`deploy/build/Dockerfile`) is busybox and the Go toolchain from go.dev at
  `/usr/local/go`, root's, and nothing else: no package is installed. The base image is
  named by its digest and the Go archive (linux/amd64 or linux/arm64, whichever the Docker
  host is) by the SHA-256 go.dev publishes, so Docker Hub and go.dev can only hand over the
  bytes the Dockerfile names. It is built on first use, without Docker's build cache;
  that is the only step that uses the network.
- **It is run by its id**, the hash of what it holds, never by its name. The name
  (`subspace-build:<hash of the Dockerfile>`) is there for people to read: a compose file of
  another project, a `docker load` or a container with the Docker socket can put any image
  under it. The id is the one Docker gave when the script built the image, kept in this
  repository's git directory (`subspace-build-image`, one line per Dockerfile). Without that
  line, or once the image is gone (`docker rmi`, a prune, the name moved by something else),
  the script builds the image again: about 10 seconds plus the download of the Go archive.
  An image under the name that it did not build is mentioned and left alone. Each clone of
  the repository has its own record (worktrees share one).
- **Its Go version follows the `go` line of `go.mod`.** When that line is raised, change the
  version in both URLs of the Dockerfile and both checksums (`https://go.dev/dl/?mode=json`
  lists them); `scripts/test.sh quick` fails while the image's Go is older than `go.mod`'s,
  or when the base or an archive is no longer pinned. To rebuild an old release with the Go
  its manifest names, use the Dockerfile of that time.
- **What is built is a commit**, HEAD or the one `-r` names. git copies it into an empty
  repository first, which computes the hash of every object it takes, and `git archive`
  exports it from there: attributes, filters and replacement refs in this repository's
  `.git`, which change what `git archive` writes while `HEAD` and `git status` stay the
  same, have no part in it. It goes to the container as a stream: uncommitted and
  untracked files are not in it
  (the script says so when there are any), and neither the Go on the machine nor its
  settings and caches can reach it. No directory is mounted; the container has no network
  (`--network none`), no capabilities, and the build is not root in it. The `release.sh`
  that runs is that commit's own, with all its checks: the toolchain is root's, the cache
  is new, and two builds must give the same bytes.
- **It is built a second time on the machine itself**, when that has a Go toolchain
  `scripts/release.sh` accepts (root's, at `/usr/local/go` or `SUBSPACE_RELEASE_GO`) of the
  image's version: the same export, in a temporary directory. When the two builds differ in
  any file, both lists are shown and nothing is written. So with the go.dev package
  installed, neither the image and Docker nor that toolchain is believed on its own word.
  `SUBSPACE_RELEASE_CROSSCHECK=require` refuses to go on without this second build, `no`
  leaves it out, and `auto` says when it could not be made and why. `require` is the default
  of `scripts/publish.sh`, `auto` that of the others: publishing a release needs a toolchain
  of the image's Go version on this machine, or `SUBSPACE_RELEASE_CROSSCHECK=auto`, which signs
  on the word of the image and of the Docker that ran it. A commit
  whose `scripts/release.sh` is not this checkout's is not built again: another commit's
  script runs in the container only.
- **The result** comes back as a stream, is checked file by file against its `SHA256SUMS`,
  and only then goes to the output directory: `dist/docker/<version>`, or the directory
  under `dist` that `-o` names. The script removes nothing but its own temporary directory.
  An output directory that is already there is refused; remove it yourself, or name another.
- **Comparing** (`-c FILE` after a build, or `--compare A B`): every file listed in the
  first list must be in the second with the same hash, or the lines that differ are shown
  and the exit status is 1. Names are compared without a leading `./` and with
  `<os>-<arch>/` read as `<os>_<arch>/`, so a list from `deploy-next.sh build` compares
  with one from `release.sh`; files only the second list has (the install scripts) are
  named and are not a difference.

**`scripts/publish.sh` and `deploy-next.sh build` build in the image** unless
`SUBSPACE_RELEASE_BUILD=native` is set, which builds on the machine itself, as above
(`deploy-next.sh check` and `publish.sh` then check that toolchain instead of the image).

- `publish.sh` also runs `releasetool` there (`scripts/release-docker.sh --releasetool`),
  so the manifest that gets signed is written and checked by a tool built from the commit
  with the image's toolchain, and its `go` field names that toolchain. The release
  directory goes in and out as a stream; only the file a command writes comes back
  (`manifest.json`, or the client that `add` copies). No Go is needed on the machine.
- `publish.sh` does not take that manifest on trust either. With the system's own tools it
  writes the manifest it expects, from the version, the commit, and the hash and size each
  file of the release directory has here, and compares the whole text; it also compares the
  time in it, which is the sequence nodes go by, with this machine's clock (Docker's
  virtual machine has a clock of its own; when that is off, restart Docker). Anything else
  is refused before a key is asked for. The text that passed is what goes to the release
  keys, so a file changed between the hashes on the screen and your touch isn't signed.
- The commit is read once, when `publish.sh` or `deploy-next.sh build` starts, and every
  step is told it: what is built, what `releasetool` is built from, what the manifest names,
  and the install scripts the hosts run. It has to be a commit of the public history
  ([section 4](#4-publishing-a-client-release-spec-8)).
- `publish.sh` works with the system's own tools, so it looks `docker` up once on your
  `$PATH` and runs that one. Without the second build above, the Docker client and daemon
  are as much a part of what is built as the toolchain is: the image's contents are pinned
  by hash, the Docker that runs it is whatever is installed. The native build depends on a
  root-owned Go instead.
- A build in the image goes into a directory of its own (`dist/next/<version>`,
  `dist/release/<version>`): nothing else under `dist` is emptied for it, as the native
  build does.
- What is on disk and not committed is not in an image build: `ALLOW_DIRTY=1` needs
  `SUBSPACE_RELEASE_BUILD=native`.

The same commit and the same Go version give the same nine binaries either way (for
v0.5.18: the image on linux/arm64 and linux/amd64, and the go.dev package on macOS). The
second build above checks this on one machine at every build; between two machines, compare
their lists with `scripts/release-docker.sh -c`. A difference means one of the environments
is not what it seems.

## 1. The stack

`deploy/aws/hyperspace.yaml` creates the coordinator instance (t4g, AL2023 arm64, IMDSv2,
encrypted EBS, only 443/80 public, termination protection) and an EC2 Instance Connect
Endpoint for it, the backup bucket, the KEK secret (generated as 64 hex characters), the
MFA-gated operator and restore roles, the two release signing keys with the MFA-gated release
role that alone may use them, a CloudTrail trail, EventBridge alerts to email with a
dead-letter queue behind them, a daily "alerts alive" message, and two alarms (an alert that
couldn't be delivered; surplus CPU credits being charged). The instance, its launch template,
security groups and endpoint, and the Elastic IP association are the old system's and serve
nothing now; the rest is what this document is about.

**Creating it today.** Only a network that publishes client releases signed with keys of its
own needs a stack of its own (the public halves are compiled into `subspace`:
`core/release/keys.go`). The template has no switch to leave the instance out, and
`EipAllocationId` is required and gets associated with that instance: allocate an address for
it that is none of `deploy-next.env`'s, and stop the instance once the stack is up (it costs
money and does nothing; [`cost-aws.md`](cost-aws.md)). Validate first (needs `cfn-lint`, and
`cfn-guard` for the security rules). `ImageId` is an image id, not the "latest" alias. Create
the stack as `OperatorPrincipalArn` itself, from a fresh MFA sign-in:

```sh
cfn-lint deploy/aws/hyperspace.yaml
ami=$(aws ssm get-parameter --region REGION --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 \
  --query Parameter.Value --output text)
aws cloudformation create-stack --stack-name hyperspace --region REGION \
  --template-body file://deploy/aws/hyperspace.yaml --capabilities CAPABILITY_IAM \
  --parameters ParameterKey=VpcId,ParameterValue=vpc-... ParameterKey=SubnetId,ParameterValue=subnet-... \
               ParameterKey=ImageId,ParameterValue="$ami" \
               ParameterKey=OperatorPrincipalArn,ParameterValue=arn:aws:iam::ACCOUNT:user/you \
               ParameterKey=AlertEmail,ParameterValue=you@example.com \
               ParameterKey=EipAllocationId,ParameterValue=eipalloc-...
aws cloudformation describe-stacks --stack-name hyperspace --query 'Stacks[0].Outputs'
```

The scripts and this document call the stack `hyperspace`. The region is fixed near the top of
`scripts/publish.sh` and `scripts/release-mfa.sh` (`region=`): the stack goes in that region,
or change both.

`HardenedInstance` only concerns the coordinator instance (section 6): leave it as the stack
has it. Changing it on a running stack replaces the instance.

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
  and the relay and midway hosts are root on mesh nodes too):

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
    master's address can get a public certificate for `control_host`;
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

  So from then on stack updates, `scripts/release-mfa.sh`, most of `scripts/deploy-next.sh`
  (see "The old stack and `deploy-next.sh`" above), Systems Manager or Instance Connect from
  your own identity, stopping, starting or snapshotting any instance, purging a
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
  also sends its own "subspace IAM alerts alive" message every day at 00:00 UTC: EventBridge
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
    --attribute-name DisplayName --attribute-value "subspace IAM alerts"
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
  aws cloudwatch describe-alarms --alarm-name-prefix hyperspace- --query 'MetricAlarms[].AlarmName' --output text
                                          # this stack's two; never a host stack's StatusAlarm, whose action recovers its instance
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
queue. The rules that watch every instance in the region (`AlertInstanceTamper`, `AlertSsm`,
`AlertDiskShare`) now report the hosts `deploy-next.sh` builds and what it does to them. The
rules that name a resource name this stack's: its KEK secret, its two buckets, the release
keys. The base stack's bucket and KEK (`deploy/next/base.yaml`, which treats the account as
trusted) are not watched by any of them. One account admin can still switch all of it off;
only an SCP or a separate logging account prevents that (the guards make your own everyday identity need a fresh MFA sign-in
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
`True`), or if `LaunchTemplate` or `PublicAddress` is in the list at all.** The coordinator's
disk no longer matters, but its Elastic IP does: where the new system took over this network,
it is the address `deploy-next.sh takeover master` gave the master (`EIP_MASTER`), and the
stack still holds an association of it with its own instance. A new instance gets the
address back, and the control host is down until it is moved to the master again
(`scripts/deploy-next.sh takeover master`). Never change
`HardenedInstance` or `ImageId` on a running stack: both rebuild the coordinator. If the old
instance has been terminated, the stack doesn't know: a change set that touches `Instance`
builds a new one or fails. `ImageId` used to name the "latest Amazon Linux" parameter, which CloudFormation resolves again on every update, even
with `UsePreviousValue`: once a newer image was out, an unrelated update replaced the
coordinator. It is a plain image id now, so the template refuses that alias; a stack that
still holds it (or a parameter of your own such as `/hyperspace/ami`) needs the image id
passed once, in place of `UsePreviousValue`, by the first update to this version (below).
**Before the first update of any kind**, on the coordinator instance:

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

   Later updates can use
   `UsePreviousValue` again. `HardenedInstance` is new: leave it out of the first update (it
   defaults to `false`, which is what a running stack was built with), and pass
   `UsePreviousValue=true` from then on.

3. Make the change set and check that `Instance` is `Modify` with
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
fail. So the rule above stands: read the change set. The instance that is no longer used can
be stopped (a fresh MFA sign-in with the guards attached; `AlertInstanceTamper` reports it).

Don't delete the stack while releases are signed with its keys: the keys, the buckets, the KEK
secret and the address association are kept (`DeletionPolicy: Retain`), but the key aliases
`scripts/publish.sh` signs through and the release role go, and the key policies let only that
role sign. An account administrator could still give the keys a new policy (the key
policies leave `kms:Put*` to the account).
Deleting it also fails while the guards are still attached to your identity.

What the first update to this version of the template does, all of it in place:

| Change | What it does to what is running |
|---|---|
| `DisableApiTermination` on `Instance` | An instance attribute; no restart. |
| MFA age on the operator and restore roles (`AccessMfaMaxAge`, one hour) | New role sessions need an MFA sign-in no older than that; running sessions run out. |
| Alert rules: wider patterns, a dead-letter queue on every target | Each rule is updated; none is replaced. |
| New: `AlertBackupDelete`, `AlertAlive`, the queue, the two alarms | Created; nothing existing changes. |
| Topic policy: CloudWatch alarms may publish | A policy statement. |
| Bucket policy: only the restore role deletes backup versions | A policy statement. |
| Lifecycle: backups expire after 365 days, trail logs after 400, unfinished uploads after 7 | Objects already older than that start to expire within a day or two. **Copy anything older you still want first.** |

Expect these emails during the update, and nothing else: `AlertRuleTamper` once or twice
per alert rule (its pattern, its target), `AlertBucketChange` twice (the two lifecycles) and
once more (the bucket policy), `AlertTopicTamper` (the topic policy), `AlertInstanceTamper`
(the instance attribute), and `AlertIamChange` for the two roles if that rule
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
change, and it can't see `us-east-1`). The first "subspace IAM alerts alive" message
arrives at the next 00:00 UTC. Then run the guard and `us-east-1` tests in section 1.

The guard now also refuses Systems Manager and Instance Connect to your everyday identity
unless its MFA sign-in is fresh. `scripts/deploy-next.sh` reaches every host through
`aws ssm send-command` and `start-session`: sign in again first.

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
4. Run the tests of section 1 again, the stale-session ones first.
5. Check that no lifecycle policy, backup plan or Recycle Bin rule makes or keeps copies of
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
and 5. The rest of this version (`AlertDiskShare`, `AlertPathTamper` in this region, the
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

### The new master's KEK and bucket

The base stack of `deploy-next.sh` has its own bucket and KEK secret, each with a resource
policy that lets only the master's instance role and a session with MFA read
([`deploy-next.md`](deploy-next.md#who-reads-the-kek-and-the-backups)). That policy works
without this stack. Three parameters of this stack add the guard and the alerts on top;
left empty, nothing changes:

| Parameter | Value | Effect |
|---|---|---|
| `NextKekArn` | the base stack's `KekArn` output | `AlertKekRead` reports reads and changes of that secret too; the guard refuses a new or removed resource policy on it without a fresh MFA sign-in |
| `NextKekNamePrefix` | the secret's name up to the hyphen before its random part (`Kek-`, unless the base template was changed) | the alert also matches a call that named the secret by name |
| `NextBucketName` | the base stack's `BucketName` output | the trail records reads and deletions under `backups/`; `AlertBackupRead`, `AlertBackupDelete` and `AlertBucketChange` report them; the guard refuses changes to the bucket's policy, versioning, lifecycle and replication without a fresh MFA sign-in |

```sh
aws cloudformation describe-stacks --stack-name subspace-base --region REGION \
  --query 'Stacks[0].Outputs[].[OutputKey,OutputValue]' --output text
```

Then a change set as in "Updating the stack later", with the three added
(`ParameterKey=NextKekArn,ParameterValue=arn:...` and so on) and every other parameter at
`UsePreviousValue=true`. It should list `OperatorIamGuard`, `Trail`, `AlertKekRead`,
`AlertBackupRead`, `AlertBackupDelete` and `AlertBucketChange` as `Modify`, nothing replaced.
Afterwards read one backup from a session with MFA
(`aws s3 cp s3://BUCKET/backups/<name> - | head -c 16 >/dev/null`) and expect one
`AlertBackupRead` mail; the daily upload from the master sends none (uploads aren't reads),
but a restore on the master host does.

With these set, `deploy-next.sh base` needs a fresh MFA sign-in whenever it changes the
bucket's or the secret's policy.

### The release keys' own rule (`ReleaseKeyChangesNeedMfa`)

The two release keys are retained when this stack is deleted; the guard and the alerts are
not. `ReleaseKeyChangesNeedMfa=true` writes the rule into the key policies, so it stays with
the keys: a new key policy, disabling and scheduled deletion are refused to every session
without MFA, whatever its IAM policy. Signing is unchanged (the release role, as before).

A role session never carries MFA, so afterwards those three calls work only from a user or
root session signed in with MFA, and a stack update that changes a key policy must be made
from one. Check first that yours passes, on a throwaway key (not yet tried against an
account; `ACCOUNT` is the account id):

```sh
id=$(aws kms create-key --region REGION --description mfa-check --query KeyMetadata.KeyId --output text --policy '{"Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::ACCOUNT:root"},"Action":"kms:*","Resource":"*"},
  {"Effect":"Deny","Principal":{"AWS":"*"},"Action":"kms:DisableKey","Resource":"*","Condition":{"BoolIfExists":{"aws:MultiFactorAuthPresent":"false"}}}]}')
aws kms disable-key --region REGION --key-id "$id"          # succeeds: your session passes
aws kms schedule-key-deletion --region REGION --key-id "$id" --pending-window-in-days 7
```

If `disable-key` is refused, leave the parameter at `false`: turned on, nobody you can sign
in as could change the key policies again. Turn it on with a change set
(`ParameterKey=ReleaseKeyChangesNeedMfa,ParameterValue=true`); it should list only
`ReleaseKeyEd25519` and `ReleaseKeyMLDSA`, as `Modify`.

### The relay and midway stacks (retired)

`deploy/aws/relay.yaml` and `deploy/aws/midway.yaml` built the old AWS relay and gate. The new
system's relay and midway hosts come from `deploy/next/host.yaml` ([`relay.md`](relay.md),
[`deploy-next.md`](deploy-next.md)). An old stack of either kind that still exists serves
nothing, but like this one it still holds an association of its Elastic IP, which `takeover`
has since given to a new host: don't update it (a new instance would take the address back).
Deleting it keeps the association (`DeletionPolicy: Retain`), so the address stays where it
is; its instance has termination protection, which has to be turned off first, from a fresh
MFA sign-in.

## 2. The old coordinator (retired)

The `hyperspace` binary, its install, KEK file, `.env`, `init`, tranches, backups, and its
enrollment as the mesh node `coordinator` are gone with the old system. A new network's master
is installed by `scripts/deploy-next.sh install-master` (`deploy/next/install-master.sh`): its
KEK is a secret of the base stack (`deploy/next/base.yaml`), which the master's instance role
reads, and its backups go to the base stack's bucket under `backups/`.

The stack's instance, its Instance Connect Endpoint and the operator role's Instance Connect
permission (which names that instance) remain until the stack is changed; stop the instance
(section 1, "Updating the stack later"). If the instance was built with
`HardenedInstance=true`, its root volume outlives it and holds the old KEK: delete it on
purpose once nothing needs it (`aws ec2 delete-volume`, fresh MFA).

## 3. Enrolling nodes (retired)

See [`deploy-next.md`](deploy-next.md), "Devices", and [`operations.md`](operations.md). A
device from the old network enrolls again: it gets fresh keys, and its old state file is
discarded.

## 4. Publishing a client release (spec §8)

```sh
git tag -s vX.Y.Z && git push origin vX.Y.Z   # on main: the version names a commit everybody can read
scripts/publish.sh vX.Y.Z      # build, show the hashes, sign with both release keys, verify, upload, publish
```

The script builds the commit that is checked out, and only one of the public history: the
version is all a node knows about what it runs. `scripts/release-commit.sh` refuses, before
anything is built, a commit that is not on `origin/main`, and a version whose tag is missing,
not signed, another commit's, or not on `origin`. `deploy-next.sh build` asks the same script:
always about the commit, and about the tag when `VERSION` is a release (`vX.Y.Z`).

- It fetches `main` first. Without a network it says so and goes by what this clone fetched
  last: `main` only grows, so a commit that was on it still is, and a newer one is refused
  until `origin` answers. Whether the tag was pushed is then not checked.
- That the tag carries a signature is always checked. Whose it is, git can tell only from a
  list of the keys you take; without one the script says that nobody checked it. To have it
  checked, once:

  ```sh
  echo "you@example.com $(cat ~/.ssh/YOUR_SIGNING_KEY.pub)" >> ~/.ssh/allowed_signers
  git config gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
  ```

- `SUBSPACE_RELEASE_ANY_COMMIT=1` goes on all the same, for a build of your own or a fix that
  has to be on the nodes before it is public. Nobody else can then tell what is running, or
  that it passed the pull request's check.

Before anything is signed it prints the SHA-256 of every platform's binary, which is
what the signatures cover: read them.

What the scripts take from the `hyperspace` stack: the key aliases `alias/subspace-release-ed25519`
and `alias/subspace-release-mldsa65` (`aws kms sign`, in the region fixed at the top of the
script), and the `ReleaseRoleArn` output, looked up in the stack named by `RELEASE_STACK`.
`RELEASE_STACK` names this stack and defaults to `hyperspace`: set it (or `RELEASE_ROLE_ARN`
to the output's value) if yours has another name, for `scripts/release-mfa.sh`, and for
`scripts/publish.sh` unless it signs through the YubiKey profile, which names the role itself.
`--no-upload` stops after verifying and leaves the release in `dist/release/vX.Y.Z`.
Without the role, `publish.sh` says "has no ReleaseRoleArn output; signing with the current
credentials", and the key policies refuse that signature.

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
  release is `scripts/publish.sh vX.Y.Z --no-upload` and the upload below: after the hashes
  are shown the key blinks, and the touch is the go-ahead; its code goes to `sts assume-role` in a private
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
  device's ARN. Then `RELEASE_PROFILE=<profile> scripts/publish.sh vX.Y.Z --no-upload`; the AWS CLI asks
  for the code after the hashes are shown, so entering it is the go-ahead. The script itself
  never asks for, prints or stores a credential or a code.
- **Security key or passkey only.** These can't answer an MFA prompt from the CLI.
  `scripts/publish.sh vX.Y.Z --manifest-only` builds, shows the
  hashes and prints the console steps: sign in with the key, switch to the release role, run
  the two `aws kms sign` commands in CloudShell, download the two signature files.
  `scripts/publish.sh vX.Y.Z --signed` then verifies them against the compiled-in keys and
  tries the upload, which fails for a master built by `deploy-next.sh` (below); the verified
  release is in `dist/release/vX.Y.Z`. `scripts/release.sh --releasetool verify
  dist/release/vX.Y.Z` verifies it without the upload.

The release role can sign and nothing else, and every signature, and every refused attempt,
sends an `AlertReleaseSign` email.

### The upload

After signing, `publish.sh` asks nothing more. With the current AWS session it:

1. puts the release archive at `artifacts/releases/vX.Y.Z.tgz` in the base stack's bucket
   (`BASE_STACK`, default `subspace-base`), which the master's instance role may read;
2. has Systems Manager run one command on the master host (`MASTER_STACK`'s `InstanceId`
   output, default stack `subspace-master`). The host fetches the archive, checks it against
   the SHA-256 written into the command, unpacks it as the `master` user under
   `/var/lib/master/incoming` (which that user makes and removes itself, not root) and runs `master release publish`, which checks both
   signatures and every hash again before nodes are offered the release;
3. prints `master release list`.

If the command fails, the signed release is still in `dist/release/vX.Y.Z`, and
`scripts/publish.sh vX.Y.Z --signed` uploads it again without signing again.

`--mesh` (one `subspace ssh MASTER_SSH_USER@MASTER_NODE` login) and `--instance-connect` are
the upload paths of the earlier deployment, whose master host was a mesh node with an
Instance Connect Endpoint. A master built by `deploy-next.sh` is neither: don't use them
for a new network.

A release signed in the console (`--manifest-only`) goes the same way once verified.

## 5. The old backups and KEK

The stack's backup bucket holds the old coordinator's backups, encrypted under the old KEK
(the stack's KEK secret), for a year after each was written. They restore only into the old
`hyperspace` coordinator: the new network shares nothing with them. Reading either needs the
restore role (`RestoreRoleArn`; an MFA sign-in no older than `AccessMfaMaxAge`), and each read
sends `AlertKekRead` or `AlertBackupRead`. The new master's backups and KEK are in the base
stack, under their own read rule ([`deploy-next.md`](deploy-next.md#who-reads-the-kek-and-the-backups),
[`operations.md`](operations.md)).

## 6. At the next rebuild: `HardenedInstance=true` (retired)

`HardenedInstance=true` rebuilt the coordinator with its root volume on a KMS key of the
stack's own (usable only by `OperatorPrincipalArn`, through EC2), kept when the instance is
terminated, and with the Systems Manager agent masked at first boot. With the coordinator
instance out of use there is nothing to rebuild: leave the parameter as the stack has it,
since changing it replaces the instance (and moves the master's Elastic IP; section 1). A
stack built with it keeps its `VolumeKey` ($1 a month) and the `AlertVolumeKey` rule.

## 7. Shell access (retired)

The old coordinator was reached with `subspace ssh` (as the mesh node `coordinator`) and, as
break-glass, EC2 Instance Connect through the stack's endpoint as the operator role; Systems
Manager was masked. The hosts `deploy-next.sh` builds have no port 22 and are reached only
through Systems Manager, with the AWS session you run the script with:

```sh
scripts/deploy-next.sh sh master             # a shell (SSM session)
scripts/deploy-next.sh run master 'master status'
```

With the guards attached, each needs a fresh MFA sign-in, and each sends an `AlertSsm` email
(above, "The old stack and `deploy-next.sh`").
