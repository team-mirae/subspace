# Deploying subspace on AWS

The master, a relay and midway each run on their own AWS instance (Amazon Linux 2023 arm64,
`t4g.small`). Everything runs from your own terminal: `scripts/deploy-next.sh` drives
CloudFormation, S3 and SSM. There are no console steps, no CloudShell and no SSH (no host
opens port 22). Each host's public address is an Elastic IP allocated outside every stack;
the instance comes up on a temporary address, and `takeover` moves the Elastic IP to it when
it is ready.

## What gets built

- **Base stack** (`deploy/next/base.yaml`, once): a versioned, private S3 bucket for build
  artifacts (`artifacts/<version>/`) and master backups (`backups/`, kept a year), and the
  master's KEK in Secrets Manager. Both survive deleting the stack, and both carry their own
  rule for who reads them ([below](#who-reads-the-kek-and-the-backups)).
- **One host stack per role** (`deploy/next/host.yaml`): the instance (IMDSv2 only), a
  security group (TCP 443; TCP 80 for ACME on the master and midway; UDP 41900 on the relay),
  an instance role (SSM, read `artifacts/`; the master also reads and writes `backups/` and
  reads the KEK), an encrypted 8 GiB data volume mounted at `/var/lib/<role>` and kept when
  the stack goes, and an alarm that recovers the instance when its system check fails. No
  role may read Parameter Store, and the `master`, `relay` and `midway` services can't
  reach the instance metadata service, so they can't use the role at all. Nor can any other
  user of the host but root: the install scripts load an nftables table (`imds_guard`,
  `/etc/imds-guard.nft`, loaded at boot by `imds-guard.service`) that refuses the service's
  addresses to every user id but root's, and on the master host the `master` user's, as
  which the backup unit uploads. What runs as root (the SSM agent and the commands it runs,
  the install scripts) uses the role as before. To check: `scripts/deploy-next.sh run ROLE
  'nft list table inet imds_guard; runuser -u nobody -- curl -sS -m 2 http://169.254.169.254/ || echo refused'`.

No stack references an Elastic IP: creating, updating or deleting one can't release or move
an address. Only `takeover` moves one, with `associate-address`; nothing here releases one.

## What you need

- An AWS session (`aws login`) with rights to CloudFormation, EC2, S3, SSM, Secrets
  Manager, IAM roles and CloudWatch alarms in the region; the Session Manager plugin for
  `sh`.
- Three Elastic IPs, allocated once (`aws ec2 allocate-address --domain vpc`), and DNS:

  | Name | Points at |
  |---|---|
  | `CONTROL_HOST` | `EIP_MASTER` |
  | `RELAY_NAME.RELAY_DOMAIN` | `EIP_RELAY` |
  | `GATE_DOMAIN` and `*.GATE_DOMAIN` | `EIP_MIDWAY` |

- `local/deploy-next.env`, copied from `deploy/next/deploy-next.env.example` and filled in
  (or another file named by `DEPLOY_ENV`). Never commit it. Required: `REGION`, `VPC_ID`,
  `SUBNET_ID`, `IMAGE_ID` (a fixed AL2023 arm64 image id, never the "latest" alias),
  `CONTROL_HOST`, `MESH_DOMAIN`, `GATE_DOMAIN`, `MESH_CIDR`, `ADMIN` (the first
  superadmin's username), `RELAY_DOMAIN`, `RELAY_NAME`, `EIP_MASTER`, `EIP_RELAY`;
  `EIP_MIDWAY` for `takeover midway`. Optional, with their defaults: `RELAY_CAP` (`10GB` a
  day), `MIDWAY_NAME` (`midway-1`; a deployment whose gate node is called `midway`, a name
  no new node can take, sets `MIDWAY_NAME=midway`), `MIDWAY_OWNER` (`svc-midway`), `BASE_STACK`,
  `MASTER_STACK`, `RELAY_STACK`, `MIDWAY_STACK` (`subspace-base`, `-master`, `-relay`,
  `-midway`), `VERSION` (`git describe --tags --always --dirty`). For the hardware-key rule
  ([below](#hardware-keys)): `ATTESTATION_ROOTS`, `ALLOWED_AAGUIDS`, `HARDWARE_KEYS`
  (`enforce`).
- Docker 25 or later (the build runs in an image pinned by hash, `deploy/build/Dockerfile`) and Python 3 on this machine. With `SUBSPACE_RELEASE_BUILD=native` instead of Docker: Go 1.27.5 or later (the `go` line of `go.mod`; the release build refuses an older toolchain).

## First deployment

Each step can be run again; a step that is already done changes nothing.

```sh
scripts/deploy-next.sh check                 # settings, session, tools, the master and relay addresses
scripts/deploy-next.sh build                 # the release build into dist/next/<version>: linux arm64/amd64, macOS arm64 client
scripts/deploy-next.sh base                  # bucket + master KEK
scripts/deploy-next.sh host master           # instance + data volume; waits for SSM
scripts/deploy-next.sh host relay
scripts/deploy-next.sh host midway
scripts/deploy-next.sh push                  # dist/next/<version> to the bucket
scripts/deploy-next.sh install-master --new-network   # only this once: makes the network on the empty host
```

`build` is `scripts/release.sh` run in the build image by `scripts/release-docker.sh` (see
[deploy-aws.md](deploy-aws.md#0-building-a-release); `SUBSPACE_RELEASE_BUILD=native` runs it
on this machine, where `scripts/release.sh --check-env` says what is missing) and refuses a
tree with uncommitted changes (`ALLOW_DIRTY=1` builds one, natively only). The install
scripts and `midway.service` come from the commit the binaries are built from. What a
host runs is decided here, not in the bucket: each install command carries the hash of its
install script and of `SHA256SUMS`, both taken from `dist/next/<version>` on this machine,
and the host checks the script before running it and every binary against that list. So
`build` and the install steps run on the same machine and the same `VERSION`; a file changed
in the bucket afterwards is refused, not run.

On a host whose store is empty, `install-master --new-network` initializes a new network (`master init`
with the settings above, the KEK from Secrets Manager, daily encrypted backups to the
bucket), creates the tranches below, gives the superadmin `core`, `cloud` and `edge`, starts
the master and sets `relay_domain`. The new network enforces hardware keys for superadmins
and admins: set `ATTESTATION_ROOTS` and `ALLOWED_AAGUIDS` first ([Hardware keys](#hardware-keys)).

| Tranche | Level | Flags | For |
|---|---|---|---|
| `core` | 0 | | your own laptops |
| `cloud` | 1 | routable | servers |
| `edge` | 2 | exposed, routable | servers that face the internet |
| `gate` | 3 | gate | midway |

The master can't get its public certificate until its name points at it, so it now takes
the control host's address:

```sh
scripts/deploy-next.sh takeover master       # moves EIP_MASTER to the new instance
scripts/deploy-next.sh run master 'journalctl -u master -n 20'   # watch ACME get the certificate
scripts/deploy-next.sh link                  # the superadmin's registration link, in this terminal only
```

Open the registration link `install-master` printed and register your hardware key, then a
second one (account page). When the browser asks whether the site may see the key's make and
model, allow it: that is the attestation the master checks. The link lasts 24 hours; a new
one: `scripts/deploy-next.sh link`.

Then the relay (it enrolls with the master, so after the takeover above):

```sh
scripts/deploy-next.sh install-relay         # prints an approval code
#   approve it on https://CONTROL_HOST/device with your key
scripts/deploy-next.sh relay-approved        # starts the relay; registers it on the master
scripts/deploy-next.sh takeover relay
```

`relay-approved` registers the relay with priority 0 and the endpoints
`udp:RELAY_NAME.RELAY_DOMAIN:41900` and `tls:RELAY_NAME.RELAY_DOMAIN:443`, and enables it.

Then midway, whose `subspace` node enrolls into the `gate` tranche and is then handed to a
service account that never signs in:

```sh
scripts/deploy-next.sh install-midway        # prints an approval code
#   approve it on https://CONTROL_HOST/device with your key
scripts/deploy-next.sh midway-approved       # hands the node to MIDWAY_OWNER, starts midway
scripts/deploy-next.sh takeover midway
```

`install-midway` first lets you (`ADMIN`) enroll into `gate`, and creates `MIDWAY_OWNER`
(role `service`, allowed into `gate`) if it doesn't exist. On the host it installs `subspace`
and `midway` and starts enrolling node `MIDWAY_NAME`, with the coordinator fingerprint the
master host gives (`master fingerprint`), as `install-relay` does for the relay. `midway-approved` runs
`master node transfer MIDWAY_NAME MIDWAY_OWNER`, starts `midway serve` and shows
`midway routes`. Midway gets a certificate for each route once the names point at it.

## Hardware keys

Superadmins and admins sign in only with security keys whose vendor vouches for them, of a
model you approved, that can't be synced; users may use any key
([operations](operations.md#hardware-keys) has the rule in full). Which vendors and models
is your choice, and nothing ships with the repository. Three settings in
`local/deploy-next.env`:

| Setting | Value | Becomes |
|---|---|---|
| `ATTESTATION_ROOTS` | path of a PEM file on this machine: the attestation root certificate of each vendor you accept | `/etc/master/attestation-roots.pem` on the master host |
| `ALLOWED_AAGUIDS` | the models you accept, as UUIDs, comma-separated, no spaces | `/etc/master/allowed-aaguids` |
| `HARDWARE_KEYS` | `enforce` (default) or `warn` | `master init -hardware-keys`, on a new network only |

```sh
ATTESTATION_ROOTS=local/attestation-roots.pem
ALLOWED_AAGUIDS=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx,xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
HARDWARE_KEYS=enforce
```

`install-master` uploads the roots file next to the release (`artifacts/<version>/`), and
the host installs both files (owner `root`, group `master`, mode 0640) on every run, new
network or upgrade, before the master starts. With either of the first two unset it leaves
that file on the host alone and says so; `master install` has put one there with comments
only, and until both hold something no key counts as a hardware key. To change them later,
edit the settings and run `install-master` again (it restarts the master).

`scripts/deploy-next.sh run master 'master status'` shows where the rule stands:

```
hardware keys for superadmins and admins: enforced (attestation roots: yes, approved models: 2)
```

`HARDWARE_KEYS=warn` starts a new network without the rule: any key signs in any role, and
the master says "NOT ENFORCED" at every start and in `master status`. Turn it on later with
`master config set hardware_keys enforce`.

**An existing network** keeps its setting through `install-master`; `HARDWARE_KEYS` is not
read. One from before the setting is recorded as `warn` at the first start of the new
version, so nobody is locked out by the upgrade, and the master says "NOT ENFORCED" until
you follow [operations](operations.md#hardware-keys), "Turning it on for a running network":
set the two settings, `install-master`, have every superadmin and admin add their hardware
keys again, then `master config set hardware_keys enforce`.

## Devices

On each device, with `subspace` from `dist/next/<version>/<os>-<arch>/`:

```sh
sudo ./subspace install                      # installs the binary and the service
sudo subspace up --server https://CONTROL_HOST --tranche core
```

Approve the code on the device page. A state file from an earlier network (before `keyx`) is
discarded automatically: the device gets fresh keys and enrolls again.

Your own laptops go in `core` (level 0): from there, as a superadmin, `subspace ssh
<login>@<node>` reaches every node without a touch. Servers go in `cloud` or `edge`.

## Routes

A route publishes a port on a node at `https://<label>.GATE_DOMAIN`:

```sh
scripts/deploy-next.sh run master 'master route add app -to web1:8080 -access user -users alice -paths /'
scripts/deploy-next.sh run master 'master route list'
scripts/deploy-next.sh run midway 'midway routes'
```

The target must be in a routable tranche (`cloud` or `edge` here), and a route can't target
port 22. Access is `public` (no user list), `user` or `mesh` (both need `-users` or
`-groups`). Every route has a review date, at most 180 days out (`master route renew`).
`master help` lists the other rules (`-methods`, `-rate`, `-body-limit`, ...). Midway picks
up a new route with its next poll of the master and gets its certificate.

## Exit nodes

Any Linux node can be an exit for chosen users, the midway host included:

```sh
scripts/deploy-next.sh run master 'master node exit midway alice,bob'   # off: master node exit midway off
```

Those users' nodes then turn it on and off themselves:

```sh
subspace exit midway                         # internet traffic through midway
subspace exit off                            # directly again
subspace exit                                # show
```

The exit forwards IPv4 to public addresses only; IPv6 internet traffic is dropped while an
exit is on. Both ends need the userspace datapath: macOS always uses it, Linux does behind
NAT (EC2 instances included), with `subspace daemon -userspace`, or once an exit is chosen.
While the chosen exit isn't available, internet traffic is held back and `subspace status`
says why; `subspace exit off` sends it out directly again, and `subspace exit --fallback midway`
chooses an exit that is left for the direct path whenever it is unavailable.

## Day to day

```sh
scripts/deploy-next.sh status                # stacks; the master and relay addresses
scripts/deploy-next.sh sh master             # a shell (SSM session)
scripts/deploy-next.sh run master 'master node list'
```

Upgrades: `build`, `push`, then `install-master`, `install-relay` and `install-midway`
again. Each keeps the previous binaries as `*.prev`, and the master takes a backup first.
`install-master` never changes whether hardware keys are enforced ([above](#hardware-keys)).
The components don't yet promise to work with an older version of each other
([plan](plan.md), phase 9), so upgrade all three in one go. Rebooting one instance needs
nothing from the others.

Backups: the master writes an encrypted snapshot daily and before each upgrade, and uploads
it to `s3://<bucket>/backups/`. The KEK is never in a backup; `master restore <file>` puts one
back into an empty store directory and needs the KEK.

`install-master` without `--new-network` only ever upgrades. It stops, changing nothing,
when `/var/lib/master` is not the mounted data volume or holds no store: a host that lost
its volume is restored ([operations.md](operations.md#disaster-recovery)), never given a new
network by an upgrade. With `--new-network` it stops if a store is already there.

Registration links: `install-master` prints none, and `run` refuses the commands that print
one (`user register-link`, `user reset-keys`, `recover`, `user add`), because Systems Manager
keeps a command's output for 30 days where anyone who may list commands can read it.
`scripts/deploy-next.sh link [USER]` prints one over a session instead (default `ADMIN`); for
the others, `scripts/deploy-next.sh sh master`. A new link ends the user's earlier unused
ones. If your account records Session Manager sessions (Session Manager preferences: an S3
bucket or a log group), the link is in that record too: guard it like the backups, or use the
link before anyone else could read it.

## Who reads the KEK and the backups

The KEK and a backup together are the whole network: the CA keys, offline. Both carry a
resource policy, which holds whatever identity asks and whatever that identity's own IAM
policy allows:

| | Read by | Refused |
|---|---|---|
| The KEK secret | the master's instance role; a session signed in with MFA | everything else, replicas for everyone |
| `backups/` in the bucket | the master's instance role; a session signed in with MFA | everything else; deleting an old version without MFA |
| `artifacts/` | every host's role (read only) | |

So an access key, a role assumed without MFA, or the relay's or midway's role can't read
either, however broad its IAM policy. Nor can an `aws login` session, which carries no MFA;
nothing `deploy-next.sh` does reads them from your machine. The master's role is named by the stack that makes it
(`MASTER_STACK`, a parameter of the base stack): rename the master stack and you run `base`
again first. The restore in [operations.md](operations.md#disaster-recovery) runs on the
master host as that role and is unaffected.

Two optional settings:

- `KEK_READER_ROLE_ARN`: one more role that may read both, for an operator who works through
  a role whose session does not carry the MFA sign-in of the session that assumed it.
- `KEK_CHANGES_NEED_MFA=true`: the secret also refuses a new value, a new or removed policy
  and deletion to a session without MFA. Stack updates made from such a session are refused
  too, and the policy can then only be taken off by a session with MFA, so turn it on only
  after checking that yours passes. Make a throwaway secret with the same `Deny` statement
  on `secretsmanager:GetSecretValue` and read it:

  ```sh
  aws secretsmanager create-secret --name mfa-check --secret-string x --region REGION
  aws secretsmanager put-resource-policy --secret-id mfa-check --region REGION --resource-policy \
    '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"secretsmanager:GetSecretValue","Resource":"*","Condition":{"BoolIfExists":{"aws:MultiFactorAuthPresent":"false"}}}]}'
  aws secretsmanager get-secret-value --secret-id mfa-check --region REGION --query SecretString   # "x": your session passes
  aws secretsmanager delete-secret --secret-id mfa-check --force-delete-without-recovery --region REGION
  ```

Without it, the policy on the secret can still be replaced by whoever IAM allows to. If you
keep the operator guard and the alerts of the earlier stack
([deploy-aws.md](deploy-aws.md)), give that stack the new names (its `NextKekArn`,
`NextKekNamePrefix` and `NextBucketName` parameters): the guard then refuses those changes
without a fresh MFA sign-in and the alerts report reads of the KEK and of the backups.

## Moving an address

`takeover ROLE` moves that role's Elastic IP to the role's current instance, with
`associate-address --allow-reassociation`: whatever held the address loses it in the same
call. Run it once per role on the first deployment, and again whenever a role gets a new
instance (that starts on a temporary address). An instance that loses its address keeps
running without it.

## Moving the gate domain

Routes are published at `<route>.GATE_DOMAIN`. To move them to another domain, point
`NEWDOMAIN` and `*.NEWDOMAIN` at midway's address first, then:

```sh
scripts/deploy-next.sh run master 'master config set gate_domain NEWDOMAIN && systemctl restart master'
```

Midway picks up the new names with its next route poll and gets a certificate for each.
Browser sessions on user routes start again; the old names stop being served. Set
`GATE_DOMAIN` in `local/deploy-next.env` to match: only a new network's `master init` reads
it, but the settings then say what runs.

## Not done yet

- Relay tickets and midway sign-in assertions still use Ed25519.
- Client releases for `subspace update` are still signed with the KMS keys of the earlier
  AWS stack (`deploy/aws/`), not on the master. `scripts/publish.sh vX.Y.Z` signs, hands the
  release to the master host here through the bucket and Systems Manager, and offers it
  ([deploy-aws.md](deploy-aws.md#the-upload)).
- `check` and `status` don't show `EIP_MIDWAY`.
- The security cycle script. See the [plan](plan.md).
