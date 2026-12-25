# Setting up a new subspace network

A step-by-step guide from nothing to a working mesh: a master on AWS, at least one relay, and
the first nodes. It is the overview: it says what to decide and in which order.
[`deploy-next.md`](deploy-next.md) is the runbook with the exact `scripts/deploy-next.sh`
commands it points into. Keeping the mesh running afterwards is in
[`operations.md`](operations.md); what it costs is in [`cost-aws.md`](cost-aws.md).

Time: a few hours for the first network, most of it waiting for DNS, CloudFormation and ACME.

## What you are building

| Piece | Binary | Where | Required |
|---|---|---|---|
| Master (control server, PKI, sign-in page, policy) | `master` | one host; on AWS its own instance (`deploy/next/host.yaml`, `Role=master`) | yes |
| Relay (fallback path for nodes that can't reach each other directly) | `relay` | its own instance (`Role=relay`), or any Linux host with a public IP (`deploy/relay-container/`) | strongly recommended: without one, two nodes both behind symmetric NAT can't talk |
| Nodes | `subspace` | every laptop, server and container in the mesh | at least two |
| Inbound gate (publish mesh services to the internet) | `midway` | its own instance (`Role=midway`), a node in the `gate` tranche | optional, later |

The master is not a mesh node. You reach its host with an SSM session from your own terminal
(`scripts/deploy-next.sh sh master`), not over the mesh.

Everything is managed with host commands on the master (`master user add`, `master node list`,
...). The web page at `https://CONTROL_HOST` is for signing in, registering keys and approving
devices and SSH logins.

## Roles

Every account has exactly one role. The first account, created by `master init`, is a
superadmin.

| Role | Signs in | What it changes |
|---|---|---|
| `superadmin` | yes | everything an admin can; from its own level-0 devices, `subspace ssh` to any node as any login, with no touch and no policy grant |
| `admin` | yes | what a user can, and approve relay enrollments |
| `user` | yes | enrolls and approves its own devices; uses the mesh as policy allows |
| `service` | never | owns servers, containers and gate nodes; a person enrolls the node, then `master node transfer` gives it to the service account |

A user's role is set by `master user add -role`; there is no command yet that changes it.

**Superadmins and admins sign in with hardware keys only**: FIDO2 security keys whose vendor
vouches for them (attestation), of a model you approved, that can't be backed up or synced.
Users may use any key, passkeys included. A new network enforces this from the start
(`hardware_keys = enforce`), so the master has to be told which vendors and models you accept
before the first superadmin registers: see [Hardware keys](#hardware-keys) below.

## Step 0. Decide the deployment variables

These are fixed at `master init` and **cannot be changed later**, except `relay_domain` and
`gate_domain` (`master config set`). Write them down first.

| Variable | Example | Rule |
|---|---|---|
| `CONTROL_HOST` | `master.example.com` | Public DNS name of the sign-in page and API. Also the WebAuthn RP ID (`-rp-id` to use a parent domain instead): changing it later invalidates every registered security key. |
| `MESH_DOMAIN` | `subspace.example.com` | Internal DNS suffix (`<node>.<tranche>.<MESH_DOMAIN>`). Use a name you own; it is never published. |
| `GATE_DOMAIN` | `midway.example.net` | Public zone for midway routes (`<route>.<GATE_DOMAIN>`). Set it even if you don't run a gate yet. Best a registrable domain of its own, not one shared with `CONTROL_HOST`: routes share cookies with every name in that domain. Can be moved later ([operations](operations.md#routes-midway)). |
| `MESH_CIDR` | `10.96.0.0/12` | One private IPv4 prefix (and optionally one IPv6 ULA prefix, comma-separated). Must not overlap `100.64.0.0/10` (Tailscale/CGNAT), nor any LAN or VPC a node sits in. |
| `RELAY_DOMAIN` | `relay.example.com` | Public names of relays (`<name>.<RELAY_DOMAIN>`). Must not overlap `MESH_DOMAIN` or `GATE_DOMAIN`, nor contain `CONTROL_HOST`. |
| `ADMIN` | `alice` | Username of the first superadmin. |
| `REGION` | `us-west-2` | AWS region of the hosts. Pick the one closest to most nodes; see [`cost-aws.md`](cost-aws.md). |

`master init` refuses combinations that break these rules. The names have no defaults: `init`
needs all of them. `scripts/deploy-next.sh` passes them from its settings file.

**Tranches** (trust zones) are created right after `init`. `deploy-next.sh install-master`
creates this layout:

| Tranche | Level | Flags | For |
|---|---|---|---|
| `core` | 0 | | your own laptops and desktops |
| `cloud` | 1 | `-routable` | servers you control |
| `edge` | 2 | `-exposed -routable` | internet-facing servers, containers |
| `gate` | 3 | `-gate` | midway hosts |
| `relay` | — | built in | created by `init`; relays only |

Lower level = more trusted. Connections flow downhill only: a node may open connections to
its own tranche or to higher levels, never to a more trusted one. Keys in `-exposed` tranches
live 90 days instead of 180, and SSH there needs a touch by default. Only `-routable`
tranches (not level 0) can be route targets.

## Step 1. Prerequisites

- **An AWS account** and a session in it from your terminal (`aws login`) with rights to
  CloudFormation, EC2, S3, SSM, Secrets Manager and IAM roles in `REGION`. Everything runs
  from your terminal; there are no console steps.
- **Elastic IPs**, allocated outside every stack: one for the master, one per relay on AWS, one
  for midway. No stack references them and nothing in the scripts releases them.
- **A DNS zone** where you can create A records: `CONTROL_HOST` → the master's address,
  `<RELAY_NAME>.<RELAY_DOMAIN>` → the relay's, and later `*.<GATE_DOMAIN>` → midway's.
- **Two FIDO2 security keys** per superadmin and admin, of a model whose vendor publishes an
  attestation root certificate and the model's AAGUID (see [Hardware keys](#hardware-keys)).
  Users need two keys as well; theirs may be passkeys. Two is the minimum.
- **The attestation root certificates** of those vendors in one PEM file, and **the AAGUIDs**
  of the models you accept. They are the vendors' to publish and yours to choose: nothing
  ships with the repository. Put the file's path and the list in the settings file
  (`ATTESTATION_ROOTS`, `ALLOWED_AAGUIDS`).
- **A build machine** with Go (the version in `go.mod`) and Python 3; Docker for
  `scripts/test.sh full`.
- **The settings file**: copy `deploy/next/deploy-next.env.example` to
  `local/deploy-next.env` (gitignored) and fill in the variables from step 0, the VPC, subnet,
  a fixed Amazon Linux 2023 arm64 image id and the Elastic IP allocation ids.

### Hardware keys

The master counts a key as a hardware key when three things hold at registration: its
attestation chains to a certificate in your roots file, its model (AAGUID, as its attestation
certificate names it) is on your list, and it is not backup-eligible. Prepare both before step 4:

```
local/attestation-roots.pem          # PEM; one block per vendor root
-----BEGIN CERTIFICATE-----
(the vendor's FIDO attestation root, from the vendor's site or the FIDO Metadata Service)
-----END CERTIFICATE-----
```

```sh
# local/deploy-next.env
ATTESTATION_ROOTS=local/attestation-roots.pem
ALLOWED_AAGUIDS=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx,xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
HARDWARE_KEYS=enforce
```

Check each root's fingerprint against the vendor's own publication
(`openssl x509 -in root.pem -noout -fingerprint -sha256`), and take each AAGUID from the
vendor's model list: the two files decide what can sign in a superadmin.

`install-master` copies them to `/etc/master/attestation-roots.pem` and
`/etc/master/allowed-aaguids` on the master host, the two files `master.service` gives the
server. Without AWS, `master install` creates both empty and you fill them in
([Without AWS](#without-aws)).

If you have no such keys yet and want the network up anyway, set `HARDWARE_KEYS=warn` (or
`master init -hardware-keys warn`): every key then signs in every role, the master says so at
error level at every start and in `master status`, and you turn the rule on later
([operations](operations.md#hardware-keys)). That is a decision to run without the rule, not
a default.

### Client releases and release keys

`subspace update` installs only releases signed by the two release keys compiled into
`core/release/keys.go`. They are AWS KMS keys made by the old coordinator stack
(`deploy/aws/hyperspace.yaml`), and `scripts/publish.sh` signs with them and hands the
release to the new master ([`deploy-aws.md`](deploy-aws.md#the-upload)). The new stacks
don't create release keys.

A separate network needs its own release keys in `core/release/keys.go` and its own build;
without them the mesh works, but `subspace update` refuses every release.

## Step 2. Build and test

```sh
./scripts/check.sh                   # stdlib-only, layering, SPDX, gofmt
scripts/test.sh full                 # unit, race, fuzz, kernel WireGuard and OpenSSH in Docker, mesh and NAT/relay end to end, browser e2e
scripts/deploy-next.sh check         # settings, AWS session, the Elastic IPs
scripts/deploy-next.sh build         # dist/next/<version>/: linux-arm64, linux-amd64, darwin-arm64 (client only), SHA256SUMS
```

The version is `git describe` (set `VERSION` to override); `build` is `scripts/release.sh`,
run in the build image, and wants the tree committed and the commit on `origin/main`
([`deploy-next.md`](deploy-next.md#first-deployment)). Each install step sends the host the hash of its install script
and of `SHA256SUMS` from this build, and the host checks the script and every binary against
them before using either, so build and install from the same machine.

## Step 3. AWS: the base stack and the hosts

Details: [`deploy-next.md`](deploy-next.md#first-deployment).

```sh
scripts/deploy-next.sh base          # once: the bucket (artifacts, backups) and the master's KEK in Secrets Manager
scripts/deploy-next.sh host master   # an instance with its own data volume at /var/lib/master; waits for SSM
scripts/deploy-next.sh host relay
scripts/deploy-next.sh alerts        # a mail when somebody reads or changes the KEK, the backups or what guards them
scripts/deploy-next.sh push          # the build to s3://BUCKET/artifacts/<version>/
```

`host master` also names the master's role in the base stack, and with
`KEK_CHANGES_NEED_MFA=true` (as in the example file) later updates of that stack need a session
with MFA ([`deploy-next.md`](deploy-next.md#changes-need-mfa)). `alerts` is optional: confirm
the two subscriptions it makes, or nothing arrives ([`deploy-next.md`](deploy-next.md#alerts)).

Each host is one `t4g.small` instance with an encrypted data volume that outlives it
(`DeletionPolicy: Retain`), SSM for shells (no port 22), and an alarm that recovers the
instance when its system check fails. Each step can be run again; one that is done changes
nothing.

## Step 4. The master

```sh
scripts/deploy-next.sh install-master --new-network
scripts/deploy-next.sh link          # after the takeover below: ADMIN's registration link, in this terminal only
```

On a host with an empty store this installs the binary (`master install`: the `master`
service user, `master.service`, a daily backup timer), puts the KEK from Secrets Manager into
`/etc/master/kek`, writes `/etc/master/.env` and the backup upload hook, runs `master init`
with your variables (and `-hardware-keys` from `HARDWARE_KEYS`), installs your attestation
roots and model list, creates the tranches above, lets `ADMIN` enroll into `core`, `cloud` and
`edge`, and starts the server. It also sets `relay_domain`. It prints a **one-time
registration link** for `ADMIN` (valid 24 h) only when you ask, with `deploy-next.sh link`:
a command's output is kept by Systems Manager for 30 days, a session's is not. Treat the link
like a password: whoever opens it first owns the superadmin account.

Then give the master its address, so ACME can get the certificate for `CONTROL_HOST`:

```sh
scripts/deploy-next.sh takeover master
scripts/deploy-next.sh run master 'journalctl -u master -n 20'   # wait for the certificate
curl -sf https://CONTROL_HOST/healthz                             # 200 over verified TLS
```

Check that the rule is on and the server can recognise your keys:

```sh
scripts/deploy-next.sh run master 'master status'
#   hardware keys for superadmins and admins: enforced (attestation roots: yes, approved models: 2)
```

"NO KEY CAN REGISTER AS A HARDWARE KEY" there means the roots file or the model list is
empty: the registration link then answers "this server has no approved models yet". Fix the
settings and run `install-master` again.

**Register your keys**: open the link, register a hardware key, then on the account page
**Add another key**. Two keys before you go on. The browser asks to share the key's make and
model with the site: allow it, or the key registers as nothing the master can vouch for and is
refused. A new link if the first one expired:
`scripts/deploy-next.sh link`.

**A first policy.** `init` installs one rule: every user's nodes may reach each other on all
ports (`{"from":"*","to":"self","ports":["*"]}`). Rules are by name; `self` is the requester's
own nodes. Extend it as you need, for example SSH for a user:

```json
{"rules":[
  {"from":"*","to":"self","ports":["*"]},
  {"from":"user:bob","to":"tranche:cloud","ports":["tcp/22"],"ssh_as":["ec2-user"]}
]}
```

`master policy set FILE` takes the file's content; over `deploy-next.sh run` the file has to
be on the master host. Check a change with `master policy test <from-node> <to-node> tcp/22`.
Superadmins need no SSH rule (see [Roles](#roles)).

### Without AWS

Any Linux host with a public IP, ports 443 and 80 open and `CONTROL_HOST` pointing at it:

```sh
sudo ./master install                            # binary, master user, units, backup timer
sudo install -m 0640 -o root -g master attestation-roots.pem /etc/master/attestation-roots.pem
sudoedit /etc/master/allowed-aaguids             # one AAGUID per line
sudo master init -chown master -data /var/lib/master -env /etc/master/.env \
  -control-host CONTROL_HOST -mesh-domain MESH_DOMAIN -gate-domain GATE_DOMAIN \
  -mesh-cidr MESH_CIDR -admin ADMIN              # -hardware-keys enforce is the default
sudo master config set relay_domain RELAY_DOMAIN
sudo master tranche add core -level 0            # and the others from step 0
sudo master user tranches ADMIN +core +cloud +edge
sudo systemctl enable --now master master-backup.timer
```

`init` creates the KEK at `/etc/master/kek` if there is none and tells you to escrow it: the
backups are useless without it. The backup timer runs `/etc/master/backup-upload <file>` after
each backup if that file exists and is executable; write one that copies the file off the host.
`MASTER_KEK_FILE` and `MASTER_CLASSICAL_AUTH_SUNSET` are the only variables `.env` takes.
`master install` creates `/etc/master/attestation-roots.pem` and `/etc/master/allowed-aaguids`
(comments only) unless they exist, and `master.service` passes both to the server; restart
`master` after changing either.
The server refuses to start on a KEK that isn't mode 0400 and owned by the `master` user, or a
`.env` that others can write.

## Step 5. Relay

Nodes behind NAT reach each other directly most of the time; the relay is the fallback.
Details: [`relay.md`](relay.md). The relay enrolls with the master, so this comes after the
master's takeover.

```sh
scripts/deploy-next.sh install-relay     # installs relay, sets RELAY_DAILY_CAP, starts enrolling; prints a code
#   approve the code on https://CONTROL_HOST/device with your key (an admin or superadmin)
scripts/deploy-next.sh relay-approved    # starts the relay; master relay set ... --priority 0, relay enable
scripts/deploy-next.sh takeover relay
```

`relay-approved` registers the endpoints `udp:<RELAY_NAME>.<RELAY_DOMAIN>:41900` and
`tls:<RELAY_NAME>.<RELAY_DOMAIN>:443`. The daily egress cap (`RELAY_CAP` in the settings, in
`/etc/relay/relay.env` on the host) is the main lever on cost ([`cost-aws.md`](cost-aws.md)).

**Anywhere else with a public IP** (a second relay on another provider is good redundancy):
see the header of `deploy/relay-container/Dockerfile`: build (with `--build-arg RELAY_UID=`, a
uid no account on the host has), `enroll`, run with `--network host`, then on the master
`master relay set <name> --priority 10 --endpoint udp:<name>.RELAY_DOMAIN:41900 --endpoint
tls:<name>.RELAY_DOMAIN:<port>` and `master relay enable <name>`. Lower priority is preferred.

## Step 6. Enroll nodes

On each machine, with the `subspace` binary for its platform from
`dist/next/<version>/<os>-<arch>/`. The first `up` prints a URL, a code and the master's
fingerprint: open the URL, sign in with your key, check the code and the fingerprint match,
approve.

**Linux** (kernel WireGuard with a public address; the userspace datapath behind NAT):
```sh
sudo ./subspace install                                       # copies itself to /usr/local/bin, systemd unit
sudo subspace up --server https://CONTROL_HOST --tranche cloud --name web1
```

**macOS** (Apple silicon):
```sh
sudo ./subspace install                                       # launchd daemon
sudo subspace up --server https://CONTROL_HOST --tranche core --name laptop
```

**Container**: `deploy/node-container/Dockerfile`; only the container's network namespace
changes.

A device that ran a client of the old network discards its old state and enrolls afresh (stop
the old client first with `sudo subspace down`).

**After the first node**, pin the master on every further enrollment: take the fingerprint
from `subspace status` on an enrolled node and add `--fingerprint XXXX-XXXX-...` to
`subspace up`.

Then on every node:
```sh
sudo subspace trust install      # trust mesh service certificates system-wide
subspace doctor                  # platform, datapath, DNS, firewalls, clock
subspace status && subspace peers
```

A person may only enroll into tranches listed for them (`master user tranches <user>
+cloud`). Servers that no person should own: enroll them yourself, then hand them to a
service account:

```sh
master user add svc-web -role service            # never signs in
master user tranches svc-web +cloud
master node transfer web1 svc-web
```

## Step 7. Verify

Run through these before calling the network live:

- [ ] `subspace peers` on each node: every expected peer listed, `SEEN` and `PQ PSK` recent.
- [ ] Downhill traffic works (core → cloud → edge); uphill is refused (edge → core) and
      `master policy test` agrees.
- [ ] A node behind NAT shows `direct` or `punched`; with direct paths blocked it shows `relay:<name>`.
- [ ] `ping <node>.<tranche>.MESH_DOMAIN` resolves only names the node may see.
- [ ] `subspace ssh ec2-user@<node>` from your core laptop works with no host-key prompt and,
      as a superadmin, no touch.
- [ ] `master node quarantine <node>` cuts it off within seconds; `master node release` restores it.
- [ ] `master status` shows no `UNHEALTHY` line; `master-backup.service` has put a backup in
      `s3://BUCKET/backups/` (or start it once: `systemctl start master-backup.service`).
- [ ] Do a restore drill once ([`operations.md`](operations.md#disaster-recovery)), ideally
      before you depend on the mesh.

## Step 8 (optional). midway gate

To publish a mesh service on `https://<route>.GATE_DOMAIN`. midway runs on its own host next
to a `subspace` daemon enrolled in the `gate` tranche, reads routes from the daemon's gate
socket, and gets one ACME certificate per route (TLS-ALPN-01 on :443; `-tls-cert`/`-tls-key`
for a static wildcard instead).

```sh
scripts/deploy-next.sh host midway
scripts/deploy-next.sh push              # if the build changed
scripts/deploy-next.sh install-midway    # ADMIN may enroll into gate; svc-midway (MIDWAY_OWNER) exists; prints a code
#   approve the code on https://CONTROL_HOST/device
scripts/deploy-next.sh midway-approved   # the gate node goes to svc-midway; midway starts
scripts/deploy-next.sh takeover midway   # point *.GATE_DOMAIN at this address
```

Then add routes on the master, e.g.

```sh
master route add calendar -to web1:8080 -access user -users alice -paths /
master route list
```

and check with `midway routes` on the gate host. Access is `public` (no user list) or `user`
(signed in at the master, and one of `-users`/`-groups`). The master also accepts `mesh`, but
midway doesn't serve it yet: it answers 403. Routes may only target `routable` tranches,
never port 22, and stop at their review date (180 days unless `-review` says less); renew them
with `master route renew`.

## Step 9 (optional). Exit nodes

A Linux node can carry other users' internet traffic (IPv4; IPv6 is dropped). On the master:

```sh
master node exit web1 alice,bob          # web1 forwards and NATs for alice's and bob's nodes
```

On one of their nodes: `subspace exit web1` (and `subspace exit off`). The exit node needs the
userspace datapath: macOS always has it, a Linux node behind NAT too; otherwise run its daemon
with `-userspace`. A Linux node that chooses an exit switches to the userspace datapath the next
time its daemon starts (a daemon running on the kernel datapath refuses the choice and says so).

Each client may have 4096 connections open through the exit and open 100 more a second (after a
burst of 4096). A household or a small office behind one client doesn't reach that; a scan or a
peer-to-peer swarm does. On an exit host with a gigabyte of memory or less the kernel tracks fewer
connections, and the numbers are lower: with `nf_conntrack_max` at 4096, 1024 open and 8 a second.
For more than one or two busy clients there, raise it
(`sysctl net.netfilter.nf_conntrack_max=65536`, about 20 MB of memory when full).

The exit host's kernel does the address translation for all its clients, so keep it current. It
needs the fix for CVE-2026-63913, without which others can end a client's connections: Linux
5.10.259, 5.15.210, 6.1.176, 6.6.143, 6.12.93, 6.18.35, 7.0.12, or 7.1 and later. A distribution
may bring the fix to an older version number: the CVE is in its kernel package's changelog then.

While the chosen exit is unavailable the node's internet traffic is held back, not sent out
directly, and names are looked up only by resolvers reached through the exit; `subspace status`
says so and why, and `subspace exit off` ends it. `subspace exit --fallback web1` chooses the
other behaviour (out directly while web1 is unavailable). On Linux the hold outlives the daemon,
so that a restart sends nothing out directly: after `systemctl stop subspace` there is no internet
for up to 60 seconds, unless you run `subspace exit off` or `subspace down` first. Service accounts' nodes, gate and
relay nodes, and nodes with `master node restrict` can't use an exit.
