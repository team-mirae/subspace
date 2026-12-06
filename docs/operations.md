# Operating a subspace network

How to keep a running mesh healthy: routine checks, everyday admin tasks, upgrades, key and
certificate lifecycles, recovery, and troubleshooting. Setup is in [`setup.md`](setup.md); the
AWS details behind several steps are in [`deploy-aws.md`](deploy-aws.md).

Host commands (`sudo hyperspace ...`) run on the coordinator. Reach it with
`subspace ssh ec2-user@coordinator` (a key touch) from a core device; EC2 Instance Connect with
the operator role is the break-glass path when the mesh or the coordinator is down.

## Routine checklist

### Daily (a minute, mostly passive)

- [ ] The **"hyperspace alerts alive"** email arrived (00:00 UTC). A missing one is itself an
      alert: check `aws sns list-subscriptions-by-topic --topic-arn <AlertTopicArn>` first.
- [ ] Every other alert email has an explanation (your own Instance Connect session, a release
      you signed, a stack update). An unexplained `AlertKekRead`, `AlertBackupRead`,
      `AlertReleaseSign`, `AlertInstanceConnect`, `AlertSsm`, `AlertInstanceTamper`,
      `AlertDiskShare`, `AlertPathTamper`, `AlertVolumeKey` or `AlertIamChange` is an incident:
      see [Incident response](#incident-response).

### Weekly

- [ ] `sudo hyperspace status` — store, CA, listeners, sunset countdown, warnings. `audit journal
      rotating fast` means audit history less than 30 days old was deleted to stay within the
      journal's 1 GiB: look at `hyperspace audit` for what is committing so much, and copy the
      `journal.*` files out of `/var/lib/hyperspace` if you need what is left.
- [ ] `sudo hyperspace node list` — last-seen times, client versions, NAT types. Investigate nodes
      silent for days; delete the ones that are gone (`node delete`).
- [ ] `sudo hyperspace relay list` — every relay synced recently, usage against its daily cap.
- [ ] `sudo hyperspace audit -n 50` — every change since last week is yours or expected.
- [ ] `sudo hyperspace route list` (if you run a gate) — routes nearing their review date.
- [ ] A backup from today in `s3://<BackupBucketName>/backups/`
      (`sudo journalctl -u hyperspace-backup -n 5` on the coordinator).

### Monthly

- [ ] AWS bill matches [`cost-aws.md`](cost-aws.md); relay egress and surplus CPU credits are the
      usual surprises.
- [ ] `sudo hyperspace pinhole list` — revoke pinholes nobody needs any more.
- [ ] `sudo hyperspace user list` — suspend users who left (`user suspend`); each still has two keys.
- [ ] `sudo hyperspace ca status` — intermediates rotate automatically; nothing overdue.
- [ ] Security updates on the coordinator and relay hosts:
      `sudo dnf upgrade --security -y && sudo needs-restarting -r || sudo systemctl reboot`
      (one host at a time; the mesh keeps working while the coordinator reboots, nodes keep
      their maps until their lease runs out).
- [ ] `systemctl is-enabled amazon-ssm-agent` is still `masked` on every AWS host.
- [ ] The three guards (`OperatorIamGuard`, `OperatorInstanceGuard`, `OperatorDiskCopyGuard`)
      are still attached to your everyday identity (`aws iam list-attached-user-policies
      --user-name you`), and no snapshot or image of the coordinator exists that you didn't
      make on purpose (`aws ec2 describe-snapshots --owner-ids self`, `aws ec2 describe-images
      --owners self`). No lifecycle policy, backup plan or Recycle Bin rule has appeared that
      could copy or keep its disk (`aws dlm get-lifecycle-policies`, `aws backup
      list-backup-plans`, `aws rbin list-rules --resource-type EBS_SNAPSHOT`, and `EC2_IMAGE`,
      `EBS_VOLUME`).

### Quarterly

- [ ] **Disaster-recovery drill** ([below](#disaster-recovery)) — restore the latest backup on a
      throwaway instance and see a node connect to it. An untested backup is not a backup.
- [ ] Re-run the alert tests in [`deploy-aws.md` §1](deploy-aws.md#1-stack) (each rule must still
      email).
- [ ] Review the policy (`sudo hyperspace policy show`) and the tranche membership of every user
      (`user list`).
- [ ] Check the classical-auth sunset readiness (`hyperspace status` shows the countdown; see
      [Sign-in keys and the 2027-06-30 sunset](#sign-in-keys-and-the-2027-06-30-sunset)).

## Everyday tasks

### People

```sh
sudo hyperspace user add bob -display "Bob Kim"          # prints a registration link (1 h; -ttl to change)
sudo hyperspace user tranches bob +core +cloud           # which tranches bob may enroll devices into
sudo hyperspace user register-link bob                   # new link, e.g. to add a key
sudo hyperspace user suspend bob                         # immediate: their nodes leave every peer's map, certs denylisted, no SSH certs
sudo hyperspace user resume bob
sudo hyperspace recover ADMIN                            # break-glass: new key link for an admin who lost both keys
```

Every person should register two keys. `recover` is audited and should be rare.

Adding a key on the account page takes two touches: one of the keys the person already has
approves, then the new key registers. Removing a key and approving a device each take a touch
made for that one act.

To accept only hardware keys of known models, start the coordinator with
`-attestation-roots /etc/hyperspace/attestation-roots.pem` (the vendors' FIDO attestation root
certificates, PEM) and optionally `-allowed-aaguids <uuid>,<uuid>` (in a `systemctl edit
hyperspace` drop-in). Only keys registered after that are checked; the keys people have keep
working. Synced passkeys (phones, password managers) give no trusted attestation and are refused
from then on.

### Devices

```sh
sudo hyperspace node list
sudo hyperspace node rename old-name new-name
sudo hyperspace node transfer <node> <user>              # change the owner (e.g. to a service user)
sudo hyperspace node demote <node> <tranche>             # toward less trusted, immediate
sudo hyperspace node quarantine <node>                   # cut off now; keeps the record for forensics
sudo hyperspace node release <node>
sudo hyperspace node disable|enable <node>
sudo hyperspace node delete <node>                       # gone for good; its keys are revoked at relays too
sudo hyperspace node reauthorize <node> -days 30         # extend key lifetime (at most the tranche's)
sudo hyperspace node restrict <node> tranche:edge,user:bob   # narrow what it may open; no targets: show
```

Moving a node to a **more** trusted tranche is not a command: delete it and enroll it again,
so the move is approved with a key.

On the device itself: `subspace down` / `subspace up` (stay enrolled), `sudo subspace logout`
(leave and discard keys), `sudo subspace uninstall`.

### Access

```sh
sudo hyperspace policy show > policy.json
$EDITOR policy.json
sudo hyperspace policy test <from> <to> tcp/443          # before and after
sudo hyperspace policy set policy.json
sudo hyperspace pinhole add web1 db1 tcp/5432 -reason "migration" -expires 1d   # one exception, time-boxed
sudo hyperspace pinhole revoke <id-prefix>
```

Prefer pinholes with `-expires` over widening the policy for temporary needs.

### DNS

```sh
sudo hyperspace dns set grafana web1 -comment "dashboards"     # grafana.MESH_DOMAIN → web1
sudo hyperspace dns preview <node>                             # what a node actually sees
sudo hyperspace dns upstream set 1.1.1.1,9.9.9.9               # resolvers every node uses first
```

### Relays

```sh
sudo hyperspace relay list
sudo hyperspace relay set aws --priority 0 --serves all
sudo hyperspace relay disable <name>                     # drains it: nodes move to the next relay
sudo hyperspace relay rotate-ticket-key                  # yearly, or --overlap 0 if the key may be exposed
```

On a relay host: `relay status --state /var/lib/relay`; cap and other settings in
`/etc/relay/relay.env`, then `systemctl restart relay`.

### Routes (zeropoint)

```sh
sudo hyperspace route list
sudo hyperspace route renew <label>                      # a fresh 180-day decision; do it before the date
sudo hyperspace route disable|enable|delete <label>
```

A route that reaches its review date stops (fail closed). The coordinator warns 30, 7 and 1
days ahead.

## Upgrades

Read the release notes and the "rollout cautions" for the version first; some versions have a
required order (coordinator before relays before nodes, or the reverse).

### Clients (nodes)

1. Publish: `scripts/publish.sh vX.Y.Z` ([`deploy-aws.md` §4](deploy-aws.md#4-publishing-a-client-release-spec-8)).
   It builds, shows the hashes, signs with both KMS release keys (MFA), and uploads over the mesh.
2. `sudo hyperspace release list` shows the release offered to nodes.
3. Nodes: `sudo subspace update` (or `--check` first). Do a canary node, then the rest.
4. There is no rollback through the update channel: `hyperspace release offer` an older
   version stops further nodes from taking the new one, but nodes never install a lower
   version. Downgrade an affected node by hand (install the old binary, `systemctl restart subspace`).
5. From the round-8 release, macOS nodes shield the mesh address with a pf anchor
   (`com.apple/000.subspace`; `sudo pfctl -a com.apple/000.subspace -s rules` shows it), so a
   Mac with IP forwarding on (Internet Sharing, a VM's shared network, Docker) keeps its
   built-in sshd. If the anchor can't be installed there (pf unusable, an `/etc/pf.conf` that
   no longer evaluates `anchor "com.apple/*"`, or one with `set skip` on an interface other
   than `lo0`) the managed sshd is stopped, as on Linux nodes
   without their guard: `subspace status` shows `not started: ...`. Fix pf, turn forwarding
   off, or accept it with `sudo subspace ssh server unguarded` (round-8 CLI and daemon only;
   v0.5.13 has no `unguarded`). On a Mac you reach only over mesh SSH, check `subspace status`
   there after updating a canary Mac first.
6. The round-8 release also changes the Linux systemd unit (an `ExecStopPost` that removes
   what a killed daemon left: the kernel interface, its nftables table, the DNS settings;
   and `RestartPreventExitStatus=3`, the status of a daemon that found another one answering
   on its socket and did not start).
   `subspace update` refreshes the unit and restarts the service instead of re-executing the
   daemon in place: one restart, as for any unit change. A node downgraded by hand keeps the
   new unit; its `ExecStopPost` then names a command the older binary doesn't know, which is
   harmless (it is allowed to fail) but leaves cleanup to the lease again.

### Coordinator

There is no automatic update for `hyperspace`, and no binary rollback (the store may be
migrated on start). So:

1. Take a backup first: `sudo systemctl start hyperspace-backup.service`, and check it reached S3.
2. Copy the new `dist/linux_arm64/hyperspace` to the host, check its SHA-256.
3. ```sh
   sudo ./hyperspace install        # replaces /usr/local/bin/hyperspace and the units; drop-ins stay
   sudo systemctl restart hyperspace
   sudo journalctl -u hyperspace -n 50 && sudo hyperspace status
   ```
4. Watch `node list` for nodes reconnecting over the next minutes.

### Relays

Same as the coordinator: copy `dist/linux_<arch>/relay`, check the hash, `sudo ./relay install`,
`sudo systemctl restart relay`, `relay status`. Relays restart in seconds; nodes fall back to
another relay or a direct path meanwhile. For the container, rebuild the image (with the same
`--build-arg RELAY_UID=`: it has no default) and recreate the container with the same state
volume. An image built before `RELAY_UID` was required ran as uid 990; to move to another
uid, give the state volume to it first (the `chown` in the Dockerfile header).

### Compatibility switches

Some hardening only turns on once every node is new enough. `hyperspace status` names the nodes
that still report a client older than v0.5.8 (clients built from an older interface contract
count too); with the coordinator stopped it can't tell whether the flag is on (it is a flag
of `hyperspace serve`) and says so. When it shows none:

- coordinator: add `-withhold-from-old-clients` to `ExecStart` in a `systemctl edit hyperspace`
  drop-in ([`deploy-aws.md`](deploy-aws.md#once-every-node-runs-v058-or-later));
- relays: `RELAY_REQUIRE_BIND_CHECK=true` and `RELAY_REFUSE_ANY_RELAY_TICKETS=true` in
  `/etc/relay/relay.env`.

### AWS stacks

Always through a change set, and never execute one that shows `Replacement: True` (or
`Conditional`) for `Instance`, `RelayInstance`, the KEK secret, a bucket or a release key, or
that changes `LaunchTemplate` at all. `ImageId` is the image id the instance runs, and
`HardenedInstance` keeps its value (`UsePreviousValue`); changing either rebuilds the
instance. Run the update as your own identity, freshly signed in with MFA: the guards refuse
most of what an update does to a session older than an hour, and the age keeps counting
while CloudFormation works, so start right after signing in (an operation that runs past the
hour has its guarded calls refused partway). Procedure:
[`deploy-aws.md` "Updating the stack later"](deploy-aws.md#updating-the-stack-later); the
first update to the version with `OperatorInstanceGuard` has its own steps, which only you
can apply ("The instance guard and the image id": the `us-east-1` stack first, then the
hyperspace stack, then attach the two new guards; if that change set lists the instance,
they come from `deploy/aws/instance-guard.yaml` instead, as described there).

## Keys and certificates: what expires

| What | Lifetime | Renewal |
|---|---|---|
| `CONTROL_HOST` TLS certificate (Let's Encrypt) | 90 days | automatic (ACME TLS-ALPN-01 on :443). Keep :443 reachable from the internet. |
| zeropoint route certificates | 90 days | automatic while the route exists |
| Tranche intermediates | per tranche | automatic (`hyperspace ca status`; `ca rotate` forces what is due) |
| Node certificates / keys | per tranche (90 days in exposed tranches) | automatic renewal while the node is online; a node offline past its key lifetime has to be re-authorized (`node reauthorize`) or re-enrolled |
| Mesh service certificates (`subspace cert issue`) | short-lived | re-issue on the node |
| SSH certificates | 5 minutes | issued per login |
| SSH user and host CAs (per tranche) | no expiry | not rotatable yet, and hosts get no `RevokedKeys` list: user certificates live 5 minutes, so a leaked one is spent by the time a list would reach the hosts. If a tranche's SSH CA key is exposed (the KEK and the store together), the remedy today is a new tranche and re-enrolling its nodes. Rotation with an overlap window needs the daemon to trust two CAs at once and is a client change, planned for a later release. |
| Relay ticket key | no expiry | rotate yearly, or at once if exposed (`relay rotate-ticket-key`) |
| PQ PSK | 120 s | automatic |
| Release signing keys (KMS) | no expiry | replacing one means shipping a client that trusts the new key first (`core/release/keys.go`) |
| KEK | no expiry | not rotatable in place; protect the Secrets Manager secret |
| Admin security keys | — | see below |

### Sign-in keys and the 2027-06-30 sunset

`HYPERSPACE_CLASSICAL_AUTH_SUNSET` in `/etc/hyperspace/.env` is the date after which classical
(non-PQ) hardware-key credentials stop working (spec §3b). Before it every user needs a PQ
credential registered. The review checkpoint is 2027-03-31: if PQ authenticators aren't
available by then, decide deliberately whether to move the date; don't let it pass by accident.

## Backups

- `hyperspace-backup.timer` makes a KEK-sealed snapshot daily, keeps 30 locally and uploads each
  to S3 via `/etc/hyperspace/backup-upload`.
- S3 keeps a backup a year (365 days current + 90 as an old version). Only the restore role may
  read or delete them; each read alerts.
- The KEK is not in the backup. It lives in `/etc/hyperspace/kek` and in Secrets Manager. Losing
  both means the backups are useless.
- Ad hoc: `sudo hyperspace backup -dir /var/lib/hyperspace/backups`.

## Disaster recovery

When the coordinator instance or its disk is lost (or as the quarterly drill on a throwaway
instance). Full steps: [`deploy-aws.md` §5](deploy-aws.md#5-disaster-recovery-drill-spec-3d).

1. A fresh instance from the stack (termination protection off first if you replace it in
   place), built with `HardenedInstance=true`. If the lost instance was built that way, its
   root volume outlived it: copy `/etc/hyperspace` and `/var/lib/hyperspace` from it instead
   of steps 2 and 3, then delete it on purpose.
2. As the restore role (fresh MFA sign-in): KEK into `/etc/hyperspace/kek`, latest
   `.ssbk` from the bucket.
3. `sudo hyperspace install && sudo -u hyperspace hyperspace restore <latest>.ssbk -data /var/lib/hyperspace -env /etc/hyperspace/.env`
4. `sudo systemctl enable --now hyperspace`. The root CA and coordinator identity are unchanged,
   so nodes reconnect without re-enrolling. Mask the SSM agent again.
5. Re-enroll the host as the `coordinator` node (its node keys were on the old disk); until then
   use Instance Connect, and `scripts/publish.sh --instance-connect`.

Anything changed after the last backup (new nodes, policy edits) is lost and has to be redone.

## Incident response

| Event | Do at once |
|---|---|
| A device is lost or stolen | `node quarantine <node>`, then `node delete` once you are sure. If it held a security key, have the owner remove that key on the account page (or `user suspend` until they do). |
| A user leaves | `user suspend`; transfer or delete their nodes. |
| A node may be compromised | `node quarantine`; look at `audit -user <owner>` and the node's peers; re-enroll from a clean install. Its tranche bounds what it could reach. |
| A relay host may be compromised | `relay disable <name>`, `relay rotate-ticket-key --overlap 0`, rebuild the host, enroll a new relay. Relays only ever see ciphertext. |
| Unexpected `AlertKekRead` / `AlertBackupRead` | Treat the KEK and backups as exposed: find the caller in CloudTrail, revoke its credentials, rotate everything the account can rotate. A KEK exposure plus a backup copy exposes the CA keys: plan a new mesh root. |
| Unexpected `AlertReleaseSign` | Someone signed with your release keys. Do not offer any release you didn't build; investigate the release role's sessions; consider replacing the keys. |
| Unexpected `AlertInstanceConnect` / `AlertSsm` | Someone reached or tried to reach a host. Check CloudTrail, revoke the session's credentials, check the host. |
| Unexpected `AlertInstanceTamper` (snapshot, image, volume or clone, image registration, Recycle Bin restore, user data, stop/start, Elastic IP) or `AlertVolumeKey` | Someone copied or tried to copy a disk, or to change what a host boots with. Find the caller in CloudTrail and revoke its credentials; delete any snapshot, image or volume it made or restored, and terminate any instance launched from it (`aws ec2 describe-instances --filters Name=image-id,Values=ami-...`); on a non-hardened coordinator a disk copy is a KEK and CA-key exposure (as for `AlertKekRead`). An Elastic IP moved away from the coordinator: move it back (`aws ec2 associate-address`) and treat certificates for `control_host` issued meanwhile as someone else's. |
| Unexpected `AlertDiskShare` (a Resource Access Manager share, a new KMS key) | Someone may be taking a disk copy out of the account. Revoke the caller's credentials; delete the share (`aws ram delete-resource-share`) and check what it held and with whom (`aws ram list-resources`, `list-principals`); look for a volume clone or snapshot made shortly before (`AlertInstanceTamper`), and disable a key you didn't make. A copy that the other account already cloned is out of reach: treat it as the KEK and CA keys exposed. |
| Unexpected `AlertPathTamper` or `AlertTopicTamper` | Someone is cutting the alert path itself: check the topic policy, subscriptions, alarms and dead-letter queue, put them back (a stack update does), and treat everything since as unreported: read CloudTrail directly. |
| An admin lost both keys | Another admin: `user register-link`; if none, `hyperspace recover <admin>` on the host. |

## Troubleshooting

| Symptom | Look at |
|---|---|
| Node can't enroll | Clock (`subspace doctor`), `https://CONTROL_HOST/healthz` from the node, the user's tranche list (`user tranches`), the fingerprint matches. A 503 "too many enrollment requests" with no load of your own: a crowd of requests from the node's provider (see `docs/spec.md`, enrollment); start again and approve within two minutes. |
| `connection pool full` in the log, and nodes slow to come back after a restart | The pending pool is held. Nodes whose addresses were saved in `node-addrs.json` take the reserved slots: per owner one address for each node, up to 32 (half the reserve, a sixteenth of `-max-anon-conns`). An owner with more nodes has the rest wait their turn: put a large fleet under more than one owner, or raise `-max-anon-conns` (2048 keeps 64 per owner) in a `systemctl edit hyperspace` drop-in. |
| Peer missing from `subspace peers` | `hyperspace policy test A B tcp/PORT` (tranche ceiling or policy), quarantine, `node restrict`. Peers are only shown when policy allows traffic one way or the other. |
| `PATH none` between two nodes | Both behind symmetric NAT and no relay reachable: `subspace doctor` (relays, registration, cap), `relay list` (cap exhausted?), the relay's UDP/TCP ports open. |
| Slow path through a relay | `subspace ping <node>` shows the path; check `doctor` for NAT type. A firewall that blocks UDP outbound forces relay TLS. |
| Mesh names don't resolve | `subspace doctor` DNS section; on macOS `/etc/resolver/MESH_DOMAIN`; on Linux `resolvectl status`. On the coordinator host DNS is intentionally not managed. |
| Linux node unreachable over the mesh after its daemon stopped | Expected: the unit's `ExecStopPost` removes the kernel interface and its table as soon as the daemon stops (`journalctl -u subspace` shows `removed what the daemon left`); without it (a daemon run outside systemd) the table passes nothing once its 10-minute lease runs out without the daemon renewing it. Mesh addresses on the host hit unreachable routes instead of the default route. `systemctl status subspace` (a unit that gave up restarting), then start it; reach the host another way meanwhile. |
| `subspace.service` failed with `status=3` / daemon says `another subspace daemon ... answers` | A daemon already answers on `/var/run/subspace.sock` (one run by hand, or a second service). The new one refuses to start so as not to take over the socket and fight for the interface. Stop the other one (`subspace status` shows its version), then `systemctl start subspace`. |
| Mesh-range addresses unreachable on a host after its daemon stopped or `subspace` was removed | The unreachable routes beneath the mesh ranges stay until `subspace down` (with the daemon running), `subspace uninstall` or a reboot. Uninstall removes only those beneath the ranges of the network map the node kept (none after a logout, which removes them itself). A host where the service was removed by hand, or by an uninstall before round 8, or whose state was deleted first: `ip route show type unreachable`, then `ip route del unreachable RANGE metric 2147483647`. |
| `subspace ssh` refused | `ssh_as` in a rule for that user, target tranche (`exposed` needs a touch), the target's built-in sshd (`subspace ssh server status`; `not started: the mesh address is reachable from other interfaces` means the guard is missing: on Linux the nftables table, on macOS the pf anchor while forwarding is on; the daemon log says why: see Upgrades). |
| `subspace install` refuses the binary path | `/usr/local/bin` (or the binary) is writable by a non-root user, e.g. Homebrew's on an Intel Mac. Make it root's, or `sudo subspace install --accept-writable-bin-dir` knowing that its owner can become root. |
| Coordinator won't start | `journalctl -u hyperspace`: KEK file mode/owner (0400 hyperspace), `.env` (root-owned), clock (`chrony-wait`), port 443 free. |
| Certificate for `CONTROL_HOST` not renewing | :443 reachable from the internet, DNS still points at the EIP, `journalctl -u hyperspace | grep -i acme`. |
| Surplus CPU credits alarm | The t4g ran above baseline for long; look for abuse in `relay status` or move to `t4g.medium`. |
| Relay egress alarm | `relay status` per owner; lower `RELAY_DAILY_CAP` or `RELAY_NODE_SHARE`, or add a relay elsewhere. |
