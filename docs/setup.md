# Setting up a new subspace network

A step-by-step guide from nothing to a working mesh: a coordinator on AWS, at least one relay,
and the first nodes. It is the overview; [`deploy-aws.md`](deploy-aws.md) is the detailed runbook
it points into for the security-sensitive steps (alert confirmation, IAM guard, stack updates,
releases). Keeping the mesh running afterwards is in [`operations.md`](operations.md); what it
costs is in [`cost-aws.md`](cost-aws.md).

Time: about half a day for the first network, most of it waiting for DNS, CloudFormation and
email confirmations.

## What you are building

| Piece | Binary | Where | Required |
|---|---|---|---|
| Coordinator (control server, PKI, sign-in page) | `hyperspace` | one dedicated AWS Graviton instance (`deploy/aws/hyperspace.yaml`) | yes |
| Relay (fallback path for nodes that can't reach each other directly) | `relay` | its own small instance (`deploy/aws/relay.yaml`) or any Linux host with a public IP (`deploy/relay-container/`) | strongly recommended: without one, two nodes both behind symmetric NAT can't talk |
| Nodes | `subspace` | every laptop, server and container in the mesh | at least two |
| Inbound gate (publish mesh services to the internet) | `zeropoint` | a dedicated Linux host in the `gate` tranche | optional, later |

## Step 0. Decide the deployment variables

These are fixed at `hyperspace init` and **cannot be changed later** (only `relay_domain` can,
spec §0). Write them down first.

| Variable | Example | Rule |
|---|---|---|
| `CONTROL_HOST` | `hyperspace.example.com` | Public DNS name of the sign-in page and API. Also the WebAuthn RP ID: changing it later invalidates every registered security key. |
| `MESH_DOMAIN` | `subspace.example.com` | Internal DNS suffix (`<node>.<tranche>.<MESH_DOMAIN>`). Use a name you own; it is never published. |
| `GATE_DOMAIN` | `zeropoint.example.com` | Public zone for zeropoint routes. Set it even if you don't run a gate yet. Best a registrable domain of its own (e.g. `example.net` with `CONTROL_HOST` under `example.com`), not one shared with `CONTROL_HOST`'s: routes share cookies with every name in that domain (spec §3e). |
| `MESH_CIDR` | `10.96.0.0/12` | IPv4 space for mesh addresses. Must not overlap `100.64.0.0/10` (Tailscale/CGNAT), any LAN or VPC any node sits in. |
| `RELAY_DOMAIN` | `relay.example.com` | Public names of relays (`<name>.<RELAY_DOMAIN>`). Must not overlap the three above. |
| `ADMIN` | `alice` | Username of the first admin. |
| `REGION` | `ap-northeast-2` | AWS region of the coordinator. Pick the one closest to most nodes; see [`cost-aws.md`](cost-aws.md). |

The defaults of `hyperspace init` are the team-mirae names (`*.teammirae.dev`); a new network
must pass all three domain flags.

Also plan your **tranches** (trust zones, spec §3c) now. The common layout:

| Tranche | Level | Flags | For |
|---|---|---|---|
| `core` | 0 | | your own laptops and desktops |
| `cloud` | 1 | `-routable` | servers you control |
| `edge` | 2 | `-exposed -routable` | internet-facing servers, containers |
| `control` | 1 | `-exposed` | the coordinator host itself (step 6) |
| `gate` | 3 | `-gate` | zeropoint hosts (optional) |
| `relay` | — | built in | created by `init`; relays only |

Lower level = more trusted. Connections flow downhill only: a node may open connections to
its own tranche or to higher levels, never to a more trusted one.

## Step 1. Prerequisites

- **AWS account** dedicated to the coordinator (or at least one where nothing else may call
  `ec2-instance-connect:*` or `ssm:*` on its hosts). Root user with hardware-key MFA, no
  long-lived access keys (spec §3d).
- **An IAM identity** for yourself (`OperatorPrincipalArn`) that can sign in to the console with
  a security key (that sign-in is the MFA the operator, restore and release roles require).
- **Two FIDO2 security keys** (or one key plus a passkey) per admin. Two is the minimum.
- **A DNS zone** where you can create A records for `CONTROL_HOST` and the relays, and later a
  wildcard for `GATE_DOMAIN`.
- **A build machine**: Go (the version in `go.mod`; for releases the go.dev package in
  `/usr/local/go`, since `scripts/release.sh` refuses a toolchain your own account can change,
  see [`deploy-aws.md` §0](deploy-aws.md#0-build)), Docker for `scripts/test.sh full`, the AWS
  CLI v2, and optionally `cfn-lint` and `cfn-guard`.
- **An email address** for alerts, ideally two.

### If this is not the team-mirae network: your own release keys

Nodes only install client updates signed by the two release keys compiled into
`core/release/keys.go`. A new AWS stack creates new KMS release keys, so a separate network
needs its own build:

1. Deploy the stack (step 2) first; it creates `alias/subspace-release-ed25519` and
   `alias/subspace-release-mldsa65`.
2. `aws kms get-public-key --key-id alias/subspace-release-ed25519 --query PublicKey --output text`
   (and the same for `mldsa65`); put both base64 values into `productionKeys` in
   `core/release/keys.go`.
3. In `scripts/publish.sh`, set `region` and the default of `HYPERSPACE_STACK` (or export
   it each time). The coordinator's instance id is read from the stack's `InstanceId`
   output (or `HYPERSPACE_INSTANCE`), never kept in the script.
4. Build every binary from that tree (step 2 onward uses it).

Without this, the mesh works but `subspace update` refuses every release, and nodes have to be
upgraded by hand.

## Step 2. Build and test

```sh
./scripts/check.sh                 # stdlib-only, layering, SPDX, gofmt
scripts/test.sh full               # unit, race, fuzz, kernel WireGuard in Docker, browser e2e
scripts/release.sh vX.Y.Z          # dist/linux_{amd64,arm64}/{hyperspace,relay,zeropoint}, dist/*/subspace, SHA256SUMS
```

Keep `dist/SHA256SUMS`: you check every binary against it after copying it to a host.

## Step 3. AWS: the coordinator stack

Details and the reasons behind each item: [`deploy-aws.md` §1](deploy-aws.md#1-stack).

1. **Allocate the Elastic IP** outside the stack, so the address survives rebuilds:
   ```sh
   aws ec2 allocate-address --region REGION --domain vpc \
     --tag-specifications 'ResourceType=elastic-ip,Tags=[{Key=Name,Value=hyperspace}]'
   ```
2. **Point DNS**: an A record `CONTROL_HOST` → that address. Do it now; ACME needs it at first start.
3. **Pick a VPC and a public subnet** (the default VPC is fine).
4. **Create the stack**:
   ```sh
   cfn-lint deploy/aws/hyperspace.yaml
   ami=$(aws ssm get-parameter --region REGION --query Parameter.Value --output text \
     --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64)
   aws cloudformation create-stack --stack-name hyperspace --region REGION \
     --template-body file://deploy/aws/hyperspace.yaml --capabilities CAPABILITY_IAM \
     --parameters ParameterKey=VpcId,ParameterValue=vpc-... ParameterKey=SubnetId,ParameterValue=subnet-... \
                  ParameterKey=ImageId,ParameterValue="$ami" ParameterKey=HardenedInstance,ParameterValue=true \
                  ParameterKey=OperatorPrincipalArn,ParameterValue=arn:aws:iam::ACCOUNT:user/you \
                  ParameterKey=AlertEmail,ParameterValue=you@example.com \
                  ParameterKey=EipAllocationId,ParameterValue=eipalloc-...
   aws cloudformation wait stack-create-complete --stack-name hyperspace --region REGION
   aws cloudformation describe-stacks --stack-name hyperspace --region REGION --query 'Stacks[0].Outputs'
   ```
   Save the outputs: `InstanceId`, `AlertTopicArn`, `BackupBucketName`, `KekSecretArn`,
   `OperatorRoleArn`, `RestoreRoleArn`, `ReleaseRoleArn`, `OperatorIamGuardArn`,
   `OperatorInstanceGuardArn`, `OperatorDiskCopyGuardArn`. Run it as `OperatorPrincipalArn`,
   freshly signed in: only that identity may use the root volume's key
   (`HardenedInstance=true`).
5. **Confirm the alert subscription from the CLI**, with `--authenticate-on-unsubscribe true`,
   not by clicking the link in the email ([why](deploy-aws.md#1-stack)). Add a second
   subscription the same way.
6. **Attach the three guards** (`OperatorIamGuardArn`, `OperatorInstanceGuardArn`,
   `OperatorDiskCopyGuardArn`) to your identity, from a session whose MFA sign-in is less
   than an hour old (`AccessMfaMaxAge`).
7. **Deploy the IAM alert stack in `us-east-1`** (`deploy/aws/iam-alerts.yaml`) and confirm its
   subscription the same way. IAM events only reach EventBridge there. It sends its own daily
   "IAM alerts alive" message.
8. **Pass the instance's image id and keep termination protection on** in every later stack update
   ([deploy-aws.md, "Updating the stack later"](deploy-aws.md#updating-the-stack-later)).
9. **Test the alerts** with the harmless commands listed in deploy-aws.md §1. Each must produce
   an email within minutes. A rule that never fires looks exactly like a quiet day.
10. **Check Systems Manager is off** for the region
    (`aws ssm get-service-setting --setting-id /ssm/managed-instance/default-ec2-instance-management-role`
    shows `Status: Default`).

## Step 4. Install and initialise the coordinator

Details: [`deploy-aws.md` §2](deploy-aws.md#2-install-the-coordinator).

1. Connect with EC2 Instance Connect as the **operator role** (console, signed in with your key):
   EC2 → the instance → Connect → EC2 Instance Connect → via the stack's endpoint, user `ec2-user`.
2. Copy `dist/linux_arm64/hyperspace` over, check `sha256sum` against `SHA256SUMS`, then:
   ```sh
   sudo ./hyperspace install                     # binary, hyperspace user, systemd units, backup timer
   sudo systemctl mask --now amazon-ssm-agent    # no root-without-MFA path through SSM (already masked when hardened)
   ```
3. **Put the KEK in place** as the restore role (the instance role can't read it, on purpose):
   ```sh
   aws secretsmanager get-secret-value --secret-id <KekSecretArn> --query SecretString --output text \
     | sudo install -m 0400 -o hyperspace -g hyperspace /dev/stdin /etc/hyperspace/kek
   ```
4. **Host environment**:
   ```sh
   sudo tee /etc/hyperspace/.env >/dev/null <<'EOF'
   HYPERSPACE_CLASSICAL_AUTH_SUNSET=2027-06-30
   HYPERSPACE_KEK_FILE=/etc/hyperspace/kek
   EOF
   ```
5. **Init** with your variables from step 0:
   ```sh
   sudo hyperspace init -chown hyperspace -data /var/lib/hyperspace -env /etc/hyperspace/.env \
     -control-host CONTROL_HOST -mesh-domain MESH_DOMAIN -gate-domain GATE_DOMAIN \
     -mesh-cidr MESH_CIDR -admin ADMIN
   sudo hyperspace config set relay_domain RELAY_DOMAIN
   ```
   It prints a **one-time registration link** (valid 24 h; `-link-ttl` changes that). Treat it
   like a password: whoever opens it first owns the admin account.
6. **Start**:
   ```sh
   sudo systemctl enable chrony-wait.service
   sudo systemctl enable --now hyperspace hyperspace-backup.timer
   sudo journalctl -u hyperspace -f              # wait for the ACME certificate for CONTROL_HOST
   curl -sf https://CONTROL_HOST/healthz         # from outside: 200 over verified TLS
   ```
7. **Register your keys**: open the link, register a security key, then on the account page
   **Add another key**. Two keys before you go on.
8. **Backups to S3**:
   ```sh
   sudo tee /etc/hyperspace/backup-upload >/dev/null <<'EOF'
   #!/bin/sh
   exec aws s3 cp "$1" "s3://<BackupBucketName>/backups/$(basename "$1")" --only-show-errors
   EOF
   sudo chmod 0755 /etc/hyperspace/backup-upload
   sudo systemctl start hyperspace-backup.service && sudo journalctl -u hyperspace-backup -n 5
   ```
9. **Tranches and your access** (from step 0):
   ```sh
   sudo hyperspace tranche add core    -level 0
   sudo hyperspace tranche add cloud   -level 1 -routable
   sudo hyperspace tranche add edge    -level 2 -exposed -routable
   sudo hyperspace tranche add control -level 1 -exposed -desc "the coordinator host"
   sudo hyperspace user tranches ADMIN +core +cloud +edge +control
   sudo hyperspace tranche list && sudo hyperspace status
   ```
10. **A first policy** (rules are by name; `self` = the requester's own nodes):
    ```sh
    cat > policy.json <<'EOF'
    {"rules":[
      {"from":"*","to":"self","ports":["*"]},
      {"from":"user:ADMIN","to":"self","ports":["tcp/22"],"ssh_as":["ec2-user"]}
    ]}
    EOF
    sudo hyperspace policy set policy.json
    ```

## Step 5. Relay

Nodes behind NAT reach each other directly most of the time; the relay is the fallback.
Details: [`relay.md`](relay.md).

**On AWS** (`deploy/aws/relay.yaml`):

1. Allocate a second Elastic IP and point `aws.RELAY_DOMAIN` at it.
2. Create the stack:
   ```sh
   aws cloudformation create-stack --stack-name relay-aws --region REGION \
     --template-body file://deploy/aws/relay.yaml --capabilities CAPABILITY_IAM \
     --parameters ParameterKey=VpcId,ParameterValue=vpc-... ParameterKey=SubnetId,ParameterValue=subnet-... \
                  ParameterKey=ImageId,ParameterValue="$ami" ParameterKey=HardenedInstance,ParameterValue=true \
                  ParameterKey=EipAllocationId,ParameterValue=eipalloc-... \
                  ParameterKey=EndpointSecurityGroupId,ParameterValue=sg-...   `# the coordinator stack's EndpointSecurityGroup` \
                  ParameterKey=AlarmTopicArn,ParameterValue=<AlertTopicArn>
   ```
3. Connect through the same Instance Connect Endpoint, copy `dist/linux_arm64/relay`, check its hash, then:
   ```sh
   sudo systemctl mask --now amazon-ssm-agent                  # already masked when hardened
   sudo ./relay install                                        # binary, systemd unit, /etc/relay/relay.env (user relay comes from the stack's user data)
   sudo -u relay relay enroll --server https://CONTROL_HOST --name aws --state /var/lib/relay
   ```
   Approve the printed code on the device page with your key (check the fingerprint matches).
4. On the coordinator, give it endpoints and a priority (lower is preferred), then start it:
   ```sh
   sudo hyperspace relay set aws --priority 0 --endpoint udp:aws.RELAY_DOMAIN:41900 --endpoint tls:aws.RELAY_DOMAIN:443
   sudo hyperspace relay enable aws
   ```
   ```sh
   sudo systemctl enable --now relay && relay status --state /var/lib/relay   # on the relay
   ```
5. Set the daily egress cap in `/etc/relay/relay.env` (`RELAY_DAILY_CAP`, default `1GB`), then `systemctl restart relay`. It is
   the main lever on cost ([`cost-aws.md`](cost-aws.md)).

**Anywhere else with a public IP** (a second relay on another provider is good redundancy):
see the header of `deploy/relay-container/Dockerfile` — build (with `--build-arg RELAY_UID=`, a
uid no account on the host has), `enroll`, then run with
`--network host`, and register it with `hyperspace relay set <name> --priority 10 ...`.

## Step 6. Enroll nodes

On each machine, as root. The first `up` prints a URL, a code and the coordinator
fingerprint: open the URL, sign in with your key, check the code and the fingerprint match,
approve.

**Linux** (kernel WireGuard where available, userspace fallback otherwise):
```sh
sudo install -m 0755 subspace /usr/local/bin/subspace && sudo subspace install
sudo subspace up --server https://CONTROL_HOST --tranche cloud --name web1
```

**macOS** (Apple silicon):
```sh
sudo install -m 0755 subspace /usr/local/bin/subspace && sudo subspace install   # launchd
subspace up --server https://CONTROL_HOST --tranche core --name laptop                # as an admin user
```

**Container**: `deploy/node-container/Dockerfile`; only the container's network namespace changes.

**After the first node**, pin the coordinator on every further enrollment: take the
fingerprint from `subspace status` on an enrolled node and add
`--fingerprint XXXX-XXXX-...` to `subspace up`.

Then on every node:
```sh
sudo subspace trust install      # trust mesh service certificates system-wide
subspace doctor                  # firewall, DNS, Tailscale overlap, clock, NAT, relays
subspace status && subspace peers
```

## Step 7. The coordinator as a mesh node (everyday shell access)

So that day-to-day admin happens with `subspace ssh` and a key touch instead of AWS sessions.
Full steps (including the DNS drop-in that must go in before the first start):
[`deploy-aws.md` "Shell access to the coordinator"](deploy-aws.md#7-shell-access-to-the-coordinator).
In short: service user `svc-control`, enroll the host as `coordinator` into `control`, transfer
it to `svc-control`, add a `require_touch` SSH rule for `ADMIN`, test with
`hyperspace policy test`, then `subspace ssh ec2-user@coordinator` from a core device.

## Step 8. Verify

Run through these before calling the network live:

- [ ] `subspace peers` on each node: every expected peer listed, `SEEN` and `PQ PSK` recent.
- [ ] Downhill traffic works (core → cloud → edge); uphill is refused (edge → core) and
      `hyperspace policy test` agrees.
- [ ] A node behind NAT shows `direct` or `punched`; with direct paths blocked it shows `relay:aws`.
- [ ] `ping <node>.<tranche>.MESH_DOMAIN` resolves only names the node may see.
- [ ] `subspace ssh ec2-user@<node>` works with no host-key prompt.
- [ ] `sudo hyperspace node quarantine <node>` cuts it off within seconds; `node release` restores it.
- [ ] An alert email for an Instance Connect session; "hyperspace alerts alive" the next morning (00:00 UTC).
- [ ] A backup object in the bucket from today.
- [ ] Publish a first client release ([`deploy-aws.md` §4](deploy-aws.md#4-publishing-a-client-release-spec-8))
      and see `subspace update --check` on a node find it.
- [ ] Do a disaster-recovery drill once (see [`operations.md`](operations.md#disaster-recovery)),
      ideally before you depend on the mesh.

## Step 9 (optional). zeropoint gate

To publish a mesh service on `https://<route>.GATE_DOMAIN`:

1. A dedicated Linux host with a public IP that runs nothing else (never the coordinator).
2. `sudo hyperspace tranche add gate -level 3 -gate`, a service user owning the gate node
   (e.g. `svc-gate`), and a wildcard DNS record `*.GATE_DOMAIN` → the host.
3. Enroll the host's `subspace` daemon into `gate`, transfer the node to the service user.
4. Run `zeropoint serve` as an unprivileged user in the `zeropoint` group (it reads routes
   from the daemon's gate socket and obtains one ACME certificate per route through
   TLS-ALPN-01 on :443; `--tls-cert/--tls-key` for a static wildcard instead).
5. Add routes on the coordinator, e.g.
   `sudo hyperspace route add calendar -to web1:8080 -access user -users alice -paths /` and
   check with `zeropoint routes`.

Routes may only target `routable` tranches, expire at their review date (≤ 180 days), and are
renewed with `hyperspace route renew`. Spec §3e has the full model.
