# Deploying hyperspace on AWS (and enrolling the first nodes)

This runbook takes a fresh AWS account to a working mesh: the coordinator on a dedicated
Graviton instance (spec §3d), then nodes on Amazon Linux 2023, another Linux host, and a Mac.

Placeholders: `CONTROL_HOST` (e.g. `hyperspace.teammirae.dev`), `MESH_CIDR` (must not overlap
`100.64.0.0/10` or your LANs, e.g. `10.96.0.0/12`), `ADMIN` (your username), `REGION`.

## 0. Build

On the dev Mac:

```sh
scripts/release.sh v0.1.0          # dist/linux_arm64/hyperspace, dist/*/subspace, SHA256SUMS
scripts/test.sh all                # local tests (Docker, mini-companion, public)
```

## 1. Stack

`deploy/aws/hyperspace.yaml` creates the instance (t4g, AL2023 arm64, IMDSv2, encrypted EBS,
only 443/80 public), an EC2 Instance Connect Endpoint (no public SSH), the backup bucket, the
KEK secret (generated as 64 hex characters), the MFA-gated operator and restore roles, the two
release signing keys with the MFA-gated release role that alone may use them, a CloudTrail
trail and EventBridge alerts to email.

Allocate the Elastic IP first, outside the stack, so the address and its DNS record survive
stack rebuilds, and point `CONTROL_HOST` at it now:

```sh
aws ec2 allocate-address --domain vpc --tag-specifications 'ResourceType=elastic-ip,Tags=[{Key=Name,Value=hyperspace}]'
```

Validate before deploying (needs `cfn-lint`, and `cfn-guard` for the security rules):

```sh
cfn-lint deploy/aws/hyperspace.yaml
aws cloudformation create-stack --stack-name hyperspace --region REGION \
  --template-body file://deploy/aws/hyperspace.yaml --capabilities CAPABILITY_IAM \
  --parameters ParameterKey=VpcId,ParameterValue=vpc-... ParameterKey=SubnetId,ParameterValue=subnet-... \
               ParameterKey=OperatorPrincipalArn,ParameterValue=arn:aws:iam::ACCOUNT:user/you \
               ParameterKey=AlertEmail,ParameterValue=you@example.com \
               ParameterKey=EipAllocationId,ParameterValue=eipalloc-...
aws cloudformation describe-stacks --stack-name hyperspace --query 'Stacks[0].Outputs'
```

Then:

- Confirm the SNS subscription email (alerts don't arrive until you do). Add a second
  subscription (another address, or SMS) so that removing one is still reported to the other.
- IAM events only reach EventBridge in `us-east-1`; if the stack is elsewhere, deploy the
  `AlertIamChange` rule there too. Until then nothing reports a change to the release,
  operator, restore or instance role.
- Harden the account itself as spec §3d says: hardware-key MFA on the root user, no long-lived
  access keys.
- Test the alerts once; a rule that never fires looks exactly like a quiet day. Both of these
  are refused by policy and must still send an email within a few minutes:

  ```sh
  aws secretsmanager get-secret-value --secret-id <KEK secret name, not the ARN>   # AlertKekRead
  aws kms sign --key-id alias/subspace-release-ed25519 --message dGVzdA== \
    --message-type RAW --signing-algorithm ED25519_SHA_512                        # AlertReleaseSign
  ```

  If nothing arrives, look at the rule's `FailedInvocations` metric and the topic's policy.

What the alerts cover: Instance Connect and the serial console; reads of and changes to the
KEK secret and its policy; backup reads; policy, replication or versioning changes on the two
buckets; release signing and any change to the release keys, their policies, grants or
aliases; snapshots, images, volume detaches, user-data, metadata-option, instance-profile and
Elastic IP changes on any instance in the region; Systems Manager commands and sessions on
the coordinator; and changes to the trail, the alert rules or the alert topic. One account
admin can still switch all of it off; only an SCP or a separate logging account prevents that.

### Updating the stack later

Always go through a change set and read it before executing:

```sh
aws cloudformation create-change-set --stack-name hyperspace --region REGION \
  --change-set-name update-1 --template-body file://deploy/aws/hyperspace.yaml \
  --capabilities CAPABILITY_IAM \
  --parameters ParameterKey=VpcId,UsePreviousValue=true ParameterKey=SubnetId,UsePreviousValue=true \
               ParameterKey=InstanceType,UsePreviousValue=true ParameterKey=ImageId,UsePreviousValue=true \
               ParameterKey=OperatorPrincipalArn,UsePreviousValue=true \
               ParameterKey=AlertEmail,UsePreviousValue=true ParameterKey=EipAllocationId,UsePreviousValue=true
aws cloudformation describe-change-set --stack-name hyperspace --region REGION --change-set-name update-1 \
  --query 'Changes[].ResourceChange.[Action,LogicalResourceId,Replacement]' --output table
aws cloudformation execute-change-set --stack-name hyperspace --region REGION --change-set-name update-1
```

**Do not execute it if `Instance` shows `Replacement: True`.** `ImageId` names the "latest
Amazon Linux" parameter, and CloudFormation resolves it again on every update, even with
`UsePreviousValue`: once a newer image is out, an unrelated update replaces the coordinator
and deletes its disk. To keep the running instance, pin its image in a parameter of your own
and pass that name instead:

```sh
ami=$(aws ec2 describe-instances --instance-ids i-... --query 'Reservations[0].Instances[0].ImageId' --output text)
aws ssm put-parameter --name /hyperspace/ami --type String --data-type aws:ec2:image --value "$ami"
# then: ParameterKey=ImageId,ParameterValue=/hyperspace/ami
```

The same goes for `Remove` or `Replacement: True` on the KEK secret, a bucket or a release key.
An update that touches the alert rules emails `AlertRuleTamper` once per rule; that is expected.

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
sudo systemctl enable --now hyperspace hyperspace-backup.timer
sudo journalctl -u hyperspace -f        # watch ACME obtain the certificate for CONTROL_HOST
```

`init` prints a one-time registration link: open it, register your security key, then register
a **second** key (account page → Add another key).

Create tranches and let yourself enroll into them (host commands run through the server's
control socket, as root or the hyperspace user):

```sh
sudo hyperspace tranche add core  -level 0
sudo hyperspace tranche add cloud -level 1 -routable
sudo hyperspace tranche add edge  -level 2 -exposed -routable
sudo hyperspace user tranches ADMIN +core +cloud +edge
sudo hyperspace status
```

### Backups to S3

```sh
sudo tee /etc/hyperspace/backup-upload >/dev/null <<'EOF'
#!/bin/sh
exec aws s3 cp "$1" "s3://<BackupBucketName>/backups/$(basename "$1")" --only-show-errors
EOF
sudo chmod 0755 /etc/hyperspace/backup-upload
sudo systemctl start hyperspace-backup.service && sudo journalctl -u hyperspace-backup -n 5
```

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

SSH with certificates (no keys, no TOFU): on each target, `sudo subspace ssh setup-host`; add
`ssh_as` to the policy, e.g.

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
`"ssh_forwarding": true`. After updating clients to v0.3.0 or later, re-run
`sudo subspace ssh setup-host` on hosts that use the system sshd: it adds the
`AuthorizedPrincipalsCommand` that enforces the binding. Until then the coordinator keeps
adding the plain login to their certificates.

## 4. Publishing a client release (spec §8)

```sh
scripts/publish.sh vX.Y.Z      # build, sign with both release keys, verify, upload, publish
```

Signing is MFA-gated. The release keys' own policies let only the stack's release role sign
(an IAM policy can't widen that, and grants are refused), and the role can only be assumed by
`OperatorPrincipalArn` with an MFA sign-in no older than `ReleaseMfaMaxAge` (one hour by
default). An `aws login` or access-key session carries no MFA, so the script stops before
building and prints these two ways:

- **Authenticator-app (TOTP) device.** Once: a CLI profile with `role_arn` = the
  `ReleaseRoleArn` output, `source_profile` = your usual profile and `mfa_serial` = the
  device's ARN. Then `RELEASE_PROFILE=<profile> scripts/publish.sh vX.Y.Z`; the AWS CLI asks
  for the code. The script itself never asks for, prints or stores a credential or a code.
- **Security key or passkey only.** These can't answer an MFA prompt from the CLI.
  `scripts/publish.sh vX.Y.Z --manifest-only` builds and prints the console steps: sign in
  with the key, switch to the release role, run the two `aws kms sign` commands in CloudShell,
  download the two signature files. `scripts/publish.sh vX.Y.Z --signed` then verifies them
  against the compiled-in keys and uploads.

The release role can sign and nothing else; uploading uses your own session (Instance
Connect). Every signature, and every refused attempt, sends an `AlertReleaseSign` email.

## 5. Disaster recovery drill (spec §3d)

1. Launch a fresh instance from the same stack (or replace the instance).
2. As the restore role: put the KEK in `/etc/hyperspace/kek` (as above) and fetch the latest
   backup: `aws s3 cp s3://<bucket>/backups/<latest>.ssbk .`
3. `sudo hyperspace install && sudo -u hyperspace hyperspace restore <latest>.ssbk -data /var/lib/hyperspace -env /etc/hyperspace/.env`
4. `sudo systemctl enable --now hyperspace`. The root CA, intermediates and coordinator identity
   are unchanged, so nodes reconnect without re-enrolling.

## 6. Shell access to the coordinator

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

- `subspace peers` on each node: `HANDSHAKE` and `PQ PSK` should be seconds to minutes ago.
- A node behind NAT (the Mac) reaches public nodes directly. Two nodes both behind NAT
  can't reach each other yet: NAT hole punching and the relay fallback (spec §8) are not
  implemented.
- `sudo hyperspace node list` shows last-seen times. `hyperspace audit` shows every change.
- The alert email should arrive for each Instance Connect session, KEK read and release
  signature (see the two test commands in §1).
