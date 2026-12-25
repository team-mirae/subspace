# Operating a subspace network

How to keep a running mesh healthy: routine checks, everyday admin tasks, upgrades, key and
certificate lifecycles, recovery, and troubleshooting. Setup is in [`setup.md`](setup.md); the
AWS commands behind several steps are in [`deploy-next.md`](deploy-next.md).

Host commands (`master ...`) run as root on the master host. The master is not a mesh node:
reach its host from your terminal with `scripts/deploy-next.sh sh master` (an SSM session), or
run one command with `scripts/deploy-next.sh run master 'master node list'`. A host command
goes to the running server through its control socket, or opens the store itself when no
server runs. `master help` lists them all.

Anyone who controls the AWS account controls the network: the instances' shells (SSM), the KEK
in Secrets Manager and the backups in the bucket. Guard the account accordingly. The KEK and
the backups are read only by the master's instance role or a session signed in with MFA
([deploy-next.md](deploy-next.md#who-reads-the-kek-and-the-backups)); a shell on the master
is still everything.

## Routine checklist

### Weekly

- [ ] `master status`: store health (`UNHEALTHY` lines), CA, sunset countdown, the
      hardware-key rule ("NOT ENFORCED" is a decision to revisit, see
      [Hardware keys](#hardware-keys)), routes near their review date, nodes whose keys
      expire soon. `audit journal rotating fast` means audit
      history less than 30 days old was deleted to stay within the journal's size cap: look at
      `master audit` for what is committing so much, and copy the `journal.*` files out of
      `/var/lib/master` if you need what is left. `audit journal damaged` means the last
      backup had to leave out audit rows that can't be read any more: look at the disk and at
      who was on the host; what is left of the file it names is on the host and in the backups.
      `audit journal incomplete` means that at the last start rows were gone from the
      journal's end. A crash doesn't do that: look at the same two things.
- [ ] `master node list`: last-seen times, client versions, NAT types. Investigate nodes
      silent for days; delete the ones that are gone (`node delete`).
- [ ] `master relay list`: every relay synced recently, usage against its daily cap.
- [ ] `master audit -n 50`: every change since last week is yours or expected.
- [ ] `master route list` (if you run a gate): routes nearing their review date.
- [ ] On AWS, with the alerts on ([deploy-next.md](deploy-next.md#alerts)): both daily "alive"
      mails arrived, and `scripts/deploy-next.sh status` says who gets the alerts.
- [ ] A backup from today: `aws s3 ls s3://BUCKET/backups/`, or
      `journalctl -u master-backup -n 5` on the master.

### Monthly

- [ ] AWS bill matches [`cost-aws.md`](cost-aws.md); relay egress is the usual surprise.
- [ ] `master pinhole list`: revoke pinholes nobody needs any more.
- [ ] `master user list`: suspend people who left (`user suspend`); each person has two keys,
      each superadmin and admin two hardware keys.
- [ ] `master ca status`: intermediates rotate automatically; nothing overdue.
- [ ] Operating-system updates on each host, one at a time ([Host operating system](#host-operating-system)).
      Any one instance can reboot on its own: nodes keep their last map while the master is
      away, and move to another path while a relay is.

### Quarterly

- [ ] **Restore drill** ([below](#disaster-recovery)): restore the latest backup on a
      throwaway host and check it opens. An untested backup is not a backup.
- [ ] Review the policy (`master policy show`) and every user's role and tranches
      (`user list`).
- [ ] Check the classical-auth sunset readiness (`master status` shows the countdown; see
      [Sign-in keys and the sunset](#sign-in-keys-and-the-sunset)).

## Everyday tasks

### People

```sh
master user add bob -display "Bob Kim"            # role user; prints a registration link (1 h; -ttl to change)
master user add carol -role admin                  # superadmin | admin | user | service
master user add svc-ci -role service               # never signs in; owns nodes others enroll
master user tranches bob +core +cloud              # which tranches bob may enroll devices into
master user register-link bob                      # a new link, e.g. to add a key
master user reset-keys bob                         # remove every key, end sessions and links, new link
master user suspend bob                            # immediate: their nodes leave every peer's map, no SSH certificates
master user resume bob
master recover ADMIN                               # break-glass: a new key link for an admin
```

Every person should register two keys. `recover` and `reset-keys` are audited and should be
rare. A role is set when the account is added; no command changes it yet. A link for a
superadmin or admin registers a hardware key only, once the rule is enforced
([Hardware keys](#hardware-keys)); the command says so with the link.

Adding a key on the account page (`https://CONTROL_HOST/home`) takes two touches: one of the
keys the person already has approves, then the new key registers. Removing a key and approving
a device each take a touch made for that one act.

Other master flags go in a systemd drop-in. `deploy-next.sh install-master` rewrites
`/etc/systemd/system/master.service.d/next.conf` on every run, so put yours in a drop-in that
sorts after it (e.g. `zz-local.conf`) with an empty `ExecStart=` and the full command line
(keep `-attestation-roots` and `-allowed-aaguids-file` in it), then
`systemctl daemon-reload && systemctl restart master`.

### Hardware keys

Superadmins and admins register and sign in with **hardware keys** only; users with any key.
A key is a hardware key if, when it registered, all three held:

- its attestation chained to a certificate in `/etc/master/attestation-roots.pem`;
- its model (AAGUID) was listed in `/etc/master/allowed-aaguids`, and the key's attestation
  certificate named that same model (a vendor's root also signs for models you did not list,
  and without the name in the certificate the model is only what the key says);
- it was not backup-eligible (a synced passkey is, whatever it says about its model).

What the key is, is decided once, at registration, and kept with it. The rule is applied to
the account's role as it is now: at registration, at sign-in, for a session, and for the touch
that approves a device, a key change or an SSH login.

**The two files** are yours to fill in; the repository ships no certificate and no model.
`master install` creates both with comments only, and `master.service` (and deploy-next's
drop-in) start the server with `-attestation-roots /etc/master/attestation-roots.pem
-allowed-aaguids-file /etc/master/allowed-aaguids`. Owner `root`, group `master`, mode 0640.

```
# /etc/master/attestation-roots.pem: one block per vendor root; other lines are ignored
-----BEGIN CERTIFICATE-----
(the vendor's FIDO attestation root certificate)
-----END CERTIFICATE-----
```

```
# /etc/master/allowed-aaguids: one model per line
xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx   # Example Key 5 NFC
xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx   # Example Key 5C
```

Take each root from the vendor's own site (or the FIDO Metadata Service) and check its
fingerprint; take each AAGUID from the vendor's model list. With `deploy-next.sh`, set
`ATTESTATION_ROOTS` (a local PEM file) and `ALLOWED_AAGUIDS` (comma-separated) in
`local/deploy-next.env` and run `install-master`: it rewrites both files from the settings on
every run, after checking them (a list it can't read stops the run before anything is
replaced). Otherwise edit them on the host. Either way `systemctl restart master` reads them
again, and the server does not start on a file it can't read, so after editing by hand check
first:

```sh
master key-policy -attestation-roots /etc/master/attestation-roots.pem -allowed-aaguids-file /etc/master/allowed-aaguids
#   attestation roots: 1, approved models: 2
```

Both must hold something: with no root or no model, no key is a hardware key.

**The switch** is the network's `hardware_keys` setting (`master config show`):

| `hardware_keys` | Superadmins and admins | The master says |
|---|---|---|
| `enforce` | hardware keys only; another key neither registers nor signs in, and a session made with one is over | at start and in `master status`: who has no hardware key, and if the server has no roots or models |
| `warn` | any key | at error level at every start, and in `master status`: "NOT ENFORCED", and who would be refused |

```sh
master status                                      # where the rule stands, who would be / is refused
master user list                                   # KEYS column: "2 (pq 0, hardware 1)"
master config set hardware_keys enforce            # from this moment; no restart
master config set hardware_keys warn               # off again
```

A new network starts with `enforce` (`master init -hardware-keys warn` to start without). A
network that existed before this setting keeps the rule as it was when it is upgraded, which
for every installation made by `master install` or `deploy-next.sh` means `warn`: nothing
is refused until you turn it on, and the server logs "the hardware-key rule is NOT ENFORCED"
at error level at every start until you do.

**Turning it on for a running network.** While `hardware_keys` is `warn`:

1. Fill in the two files (above) and restart the master. `master status` then shows
   `attestation roots: yes, approved models: N`.
2. Every superadmin and admin signs in and adds their hardware keys on the account page
   (`https://CONTROL_HOST/home`; the page tells them while they have none), two each. That
   includes security keys they registered before: those registered when the master checked
   nothing and are on file as no hardware key, so each is **added again** (the browser asks
   to share its make and model: allow it) and its old entry, the one with the earlier
   "Added" date, removed.
3. `master status` lists who "would be refused once enforced". When the list is empty, or
   holds only people you mean to leave outside for now:
4. `master config set hardware_keys enforce`. It names the accounts it refuses from now on.
   If no superadmin has a hardware key although one can sign in today, it refuses without
   `-force`, so that nobody locks every superadmin out by accident.

Someone left outside gets back in from the host: `master recover NAME` prints a registration
link (for an admin or superadmin), and the link registers a hardware key. `master user
reset-keys NAME` does the same after removing all their keys. To back out,
`master config set hardware_keys warn` lets the other keys sign in again.

**Changing the list.** Removing a model from `allowed-aaguids` stops new registrations of it;
keys of that model already registered stay hardware keys. To retire them, remove them
(`master user reset-keys NAME`, or the owner on the account page).

**Making someone an admin.** There is no command that changes a role yet. When one does, a
user whose keys are all passkeys can't sign in as an admin until they register a hardware
key; `master status` names them.

### Devices

```sh
master node list
master node rename old-name new-name
master node transfer <node> <user>                 # change the owner (e.g. to a service account)
master node demote <node> <tranche> [-force]       # toward less trusted, immediate; -force: also if the
                                                   # node then answers for a dns record's short name
master node quarantine <node>                      # cut off now; keeps the record for forensics
master node release <node>
master node disable|enable <node>
master node delete <node>                          # gone for good; its keys are revoked at relays too
                                                   # its mesh address is given to no other node for 24 hours
master node reauthorize <node> -days 30            # extend key lifetime (at most the tranche's)
master node restrict <node> tranche:edge,user:bob  # narrow what it may open; no targets: show
master node exit <node> alice,bob                  # an exit node for alice's and bob's nodes; off to stop
```

Moving a node to a **more** trusted tranche is not a command: delete it and enroll it again,
so the move is approved with a key.

Owners rename their own nodes without an admin: `sudo subspace rename <new-name>` on the node,
or the Rename button on the account page (a key touch). Relay and midway hosts are renamed
with `master node rename` only. Each node can be renamed twice at once by its owner, then
once a day, and all nodes of one owner together 120 times at once, then once every 2 hours. A
rename revokes the node's certificates, so it is also refused while the node's services could not
get theirs again ([what expires](#keys-and-certificates-what-expires)). `master node rename` has
no such limits.
The account page takes 20 names from one user, then one more every 5 minutes.

On the device itself: `subspace down` / `subspace up` (stay enrolled), `sudo subspace logout`
(discard keys and leave; the master still lists the node until `master node delete`), `sudo subspace uninstall`, `subspace exit [--fallback] NODE|off` (internet traffic
through an exit node, see [`setup.md`](setup.md#step-9-optional-exit-nodes)).

### Access

```sh
master policy show > policy.json
$EDITOR policy.json
master policy test <from-node> <to-node> tcp/443   # before and after
master policy set policy.json
master pinhole add web1 db1 tcp/5432 -reason "migration" -expires 1d   # one exception, time-boxed
master pinhole revoke <id-prefix>
```

A rule for `node:NAME` stays with its node when the node is renamed; `master policy show` prints
the name it has now, and what it prints can be set again. If another node has taken the old name
since, `master policy set` with the old file is refused and says which node is which: write the
name the node you mean has now. If every name in the file is of now (it came from
`master policy show` after the renames, and you changed a rule), add `-moved`.

Prefer pinholes with `-expires` over widening the policy for temporary needs. SSH is
`tcp/22` with `ssh_as` (the logins) and optionally `require_touch`; in `-exposed` tranches a
touch is required anyway. A superadmin's own level-0 devices reach every node's SSH without a
rule and without a touch.

### How many peers a node has

A node's peers are the nodes it may open connections to and those that may open them to it
(`subspace peers`). A node is meant for up to about a hundred. A key-exchange message from an
address none of them is known at, as after one moved to another network, is compared with every
peer, and one budget for that serves the whole node ([`spec.md`](spec.md), sealed frames): the
more peers, the fewer such messages a second. In a larger mesh, use tranches and rules that name
what a node needs, rather than let all nodes reach all others.

### DNS

```sh
master dns set grafana web1 -comment "dashboards"  # grafana.MESH_DOMAIN → web1
master dns list
master dns preview <node>                          # what a node actually sees
master dns upstream set 1.1.1.1,9.9.9.9            # resolvers every node uses first
```

A record's short name belongs to it: no node can newly take the name `grafana` while
`grafana.MESH_DOMAIN` exists, unless the record points at that node alone. A node that had the
name first keeps it, and answers for the short name on the nodes that reach it. `master dns set`
and `master status` say so (`node ... answers for this record's short name`): rename the node, or
use the record's full name.

### Relays

```sh
master relay list
master relay show <name>
master relay set <name> --priority 0 --serves all --endpoint udp:<name>.RELAY_DOMAIN:41900 --endpoint tls:<name>.RELAY_DOMAIN:443
master relay disable <name>                        # drains it: nodes move to the next relay
master relay rotate-ticket-key                     # yearly, or --overlap 0 if the key may be exposed
```

On a relay host: `relay status --state /var/lib/relay`; the cap and other settings are in
`/etc/relay/relay.env`, then `systemctl restart relay`.

### Routes (midway)

```sh
master route list
master route edit <label> -paths /,/api -rate 20/s # change only the rules given
master route renew <label>                         # a fresh 180-day decision; do it before the date
master route disable|enable|delete <label>
```

A route that reaches its review date stops (fail closed); `master status` lists the ones due
soon. On the gate host, `midway routes` shows the table midway got and which routes it won't
serve.

`-compress` has midway gzip a public route's text and JSON, which costs less to send
([`cost-aws.md`](cost-aws.md)). Set it only where everyone gets the same bytes. midway doesn't
know an application's own sign-in: a page that holds a visitor's secret (a CSRF token, a key) next
to text from the request gives the secret away through the length of its compressed answers.

To move every route to another domain: point `NEWDOMAIN` and `*.NEWDOMAIN` at midway first,
then `master config set gate_domain NEWDOMAIN` and `systemctl restart master`
([`deploy-next.md`](deploy-next.md#moving-the-gate-domain)). midway gets certificates for the
new names with its next route fetch; browser sessions on user routes start again.

## Upgrades

### master, relay, midway

```sh
scripts/deploy-next.sh build                       # the release build of a commit on origin/main
scripts/deploy-next.sh push
scripts/deploy-next.sh install-master              # takes a backup first; keeps /usr/local/bin/master.prev
scripts/deploy-next.sh install-relay               # keeps relay.prev
scripts/deploy-next.sh install-midway              # keeps subspace.prev and midway.prev
```

The components don't yet promise to work with an older version of each other, so upgrade
all three in one go. Nodes keep working while the master restarts, and move to another relay
or a direct path while a relay does. Check `master status` and `master node list` afterwards.

**The first upgrade to a version with the `hardware_keys` setting** changes nobody's sign-in.
`master install` adds `/etc/master/attestation-roots.pem` and `/etc/master/allowed-aaguids`
(comments only; files you made are kept) and the unit starts the server with them. The
first start records `hardware_keys` as the rule stood: `warn`, unless the server already ran
with `-attestation-roots` (which used to switch the rule on) and enforcing locks out no
superadmin who signs in today (then `enforce`, as before). From then on the server logs "the hardware-key rule is NOT ENFORCED" at error level
at every start, with the names it would refuse, until you turn it on:
[Hardware keys](#hardware-keys), "Turning it on for a running network". Two things do change
with the upgrade where the server had `-attestation-roots` before: ordinary users can
register keys without attestation again (they register as passkeys), and `-allowed-aaguids`
no longer refuses other models at registration; it says which models count as hardware keys.
On a host upgraded by replacing the binary alone, run `master install` as well, or add the
two flags to your unit.

Going back from that upgrade to the older binary works (it opens the store), with four
things to know. The older binary does not start under the new unit: it has no
`-allowed-aaguids-file` flag, and it refuses an `-attestation-roots` file without a
certificate. Take both flags out of `ExecStart` first (on a `deploy-next.sh` host that line
is in `/etc/systemd/system/master.service.d/next.conf`), then `systemctl daemon-reload` and
restart. The older version does not have the rule, so nothing is enforced while it
runs. It also does not know the two things the new version records, and drops them from any
row it writes again: a key's kind from each key that signs in, and `hardware_keys` when a
deployment setting is changed (`master config set`). So after going forward again, check
`master status` before anything else: a key that lost its kind counts as a passkey until
its owner registers it again, and a store that lost `hardware_keys` gets it recorded afresh,
which comes out as `enforce` when the server has attestation roots and at least one
superadmin still has a hardware key on file. If that is not what you want yet, `master
config set hardware_keys warn`.

Going back means putting the `.prev` binary in place and restarting. (Running an install step
again with the version that is installed leaves `.prev` as it is.) For the master that is
only safe if the new version did not change the store's format; otherwise restore the backup
taken before the upgrade with the old binary ([below](#disaster-recovery)).

### Host operating system

Amazon Linux 2023 holds `dnf` to the release its image was built from: on a host that is
some months old, `dnf upgrade` and `dnf upgrade --security` find less and less, and then
nothing, while fixes keep coming out in later releases. The updates have to be asked for by
release:

```sh
# what the host runs, and how much a newer release would change
scripts/deploy-next.sh run ROLE 'cat /etc/amazon-linux-release; dnf -q --releasever=latest check-update | grep -c .'
# move it to the newest release; reboot if the kernel or a library in use changed
scripts/deploy-next.sh run ROLE 'dnf upgrade --releasever=latest -y && { command -v needs-restarting >/dev/null || dnf install -y dnf-utils; } && { needs-restarting -r || systemctl reboot; }'
```

- One host at a time: relay, then midway, then master. After each, `scripts/deploy-next.sh
  status` and a look at `subspace status` on a node, before the next.
- `needs-restarting -r` exits non-zero when a reboot is needed; it comes with `dnf-utils`,
  which the command installs where it is missing (without it, `cmd || reboot` would reboot the
  host every time).
- A command that ends in a reboot may be reported as failed or timed out by Systems Manager:
  the host went away under it. Check with `status` once it is back.
- When a host is rebuilt, give it a current image: `IMAGE_ID` in the deployment's settings is
  an image id, and stays what it was until you change it.

### Nodes

Until client releases are published to the new master
([`setup.md`](setup.md#client-releases-and-release-keys)), upgrade a node by hand with the
binary from `dist/next/<version>/<os>-<arch>/`:

```sh
sudo ./subspace install          # replaces /usr/local/bin/subspace and the service, restarts it
```

Once releases are offered (`master release list`), `sudo subspace update` (or `--check` first)
installs the offered one. Do a canary node, then the rest. Nodes never install a lower
version: `master release offer <older>` only stops further nodes from taking the new one; an
affected node is downgraded by hand.

A node that runs one of the three releases before the new one downloads only what changed, and
`subspace update` says how much that was. The master makes these deltas in the first seconds
after a release is published (`release delta made` in its log, once for each earlier release
and platform); a node that updates before that, or runs another build, gets the whole file.

### Compatibility switches

A new network has no clients older than v0.5.8, so `install-master` starts the master with
`-withhold-from-old-clients`; set the same on a master installed another way. `master status`
names nodes that still report an older client.

A relay needs no setting for this: `RELAY_REQUIRE_BIND_CHECK` and
`RELAY_REFUSE_ANY_RELAY_TICKETS` are on unless set to `false`, however the relay was installed
(`install-relay`, `relay install`, the container). Relays built before this default changed
had them off unless set. When updating such a relay, first check that `master status` names no
node older than v0.5.8: after the update such a node can no longer register at the relay, and
one that doesn't confirm its UDP address is served over TLS only. If one is left, update it
first, or start the relay with the setting at `false` (it logs a warning while it is) and
remove that later. The line `relay serving` in the relay's log shows both values.

`-node-api-mesh-only` on `master serve` refuses node and relay API requests that don't use the
mesh TLS name; it is off by default.

### AWS stacks

`scripts/deploy-next.sh host ROLE` applies `deploy/next/host.yaml` again; `base` applies
`deploy/next/base.yaml`. The base stack names the master's instance role, the one role that
reads the KEK and the backups: when `host master` makes a new one (the stack was deleted or
renamed), it updates the base stack too, and `install-master` and a restore can read the KEK
only after that. With `KEK_CHANGES_NEED_MFA=true` an update of the base stack needs a session
with MFA ([deploy-next.md](deploy-next.md#changes-need-mfa)). Keep `IMAGE_ID` fixed in the settings: a new image id replaces the
instance. A replaced instance keeps the data volume (`/var/lib/ROLE`) but not its root volume,
and loses its Elastic IP. Run `install-ROLE` and `takeover ROLE` again afterwards. On the
midway host the `subspace` node state is on the root volume: delete the old gate node
(`master node delete`) before `install-midway` enrolls it again. A node enrolled now can't be
called `midway` (the name is reserved; one that has it keeps it): give the new one another
`MIDWAY_NAME`, and for 24 hours after the old node's deletion one that isn't its old name if
the new node has another owner.

## Keys and certificates: what expires

| What | Lifetime | Renewal |
|---|---|---|
| `CONTROL_HOST` TLS certificate (Let's Encrypt) | 90 days | automatic (ACME TLS-ALPN-01 on :443, HTTP-01 on :80). Keep both reachable from the internet. |
| The master's mesh TLS certificate (`master.<MESH_DOMAIN>`) | 30 days | automatic |
| midway route certificates | 90 days | automatic while the route exists |
| Tranche intermediates | 90 days | automatic, 30 days ahead (`master ca status`; `ca rotate` forces what is due) |
| Node certificates | 7 days | automatic while the node is online |
| Node keys | 180 days (90 in exposed tranches) | a node past its key lifetime is out of the mesh until `node reauthorize` or a new enrollment; `master status` warns ahead |
| Mesh service certificates (`subspace cert issue`) | 7 days | re-issue on the node: at most 64 valid ones a node; at most 256 unexpired certificates on record for a node and 2048 for all nodes of one owner, the revoked ones counted |
| SSH user certificates | 5 minutes | issued per login |
| SSH host certificates | 30 days | automatic |
| SSH user and host CAs (per tranche) | no expiry | not rotatable yet; if one is exposed, the remedy is a new tranche and re-enrolling its nodes |
| Relay ticket key | no expiry | rotate yearly, or at once if exposed (`relay rotate-ticket-key`) |
| PQ PSK between two nodes (`core/keyx`) | 30 s | automatic; a key not refreshed for 150 s is no longer used |
| Release signing keys | no expiry | replacing one means shipping a client that trusts the new key first (`core/release/keys.go`) |
| KEK | no expiry | not rotatable in place; it is in Secrets Manager (base stack) and `/etc/master/kek` |

### Who may get a certificate for your names (CAA)

Sign-in, enrollment and the routes rest on the public web PKI: whoever gets a certificate
for `CONTROL_HOST` or a route from any public CA can stand in its place for a browser. CAA
records in the public DNS (RFC 8659, RFC 8657) have the CAs refuse everybody but your own
ACME account, and every way of proving control of a name but the one you use:

```
CONTROL_HOST. CAA 0 issue "letsencrypt.org; validationmethods=tls-alpn-01,http-01; accounturi=ACCOUNT_OF_MASTER"
GATE_DOMAIN.  CAA 0 issue "letsencrypt.org; validationmethods=tls-alpn-01; accounturi=ACCOUNT_OF_MIDWAY"
```

- Each host logs its account when it asks for a certificate:
  `journalctl -u master | grep 'acme: account'` (`-u midway` on the gate). The record of the
  gate domain holds for every route below it that has none of its own.
- The account is a key in `acme/acme-account.key` on the host's data volume, and in no backup
  of the master. A host with a new volume has another account: change the record when it logs
  the new one, or it gets no certificate and the names run out with the old one.
- Look now and then at what the certificate transparency logs list for the names; a CA that
  doesn't heed CAA shows there.

### Sign-in keys and the sunset

`MASTER_CLASSICAL_AUTH_SUNSET` in `/etc/master/.env` is the last day classical (non-PQ)
security-key credentials work; without it the master uses 2027-06-30 and logs a warning.
Before then every user needs a PQ credential registered. `master status` counts the users
without one and flags admins who would be locked out. If PQ authenticators aren't available
in time, decide deliberately whether to move the date (edit `.env`, restart; the change is
audited); don't let it pass by accident.

## Backups

- `master-backup.timer` makes a KEK-sealed snapshot daily into `/var/lib/master/backups`
  (named `master-<time>-seq<N>.ssbk`), keeps the newest 30, and runs
  `/etc/master/backup-upload` with each. On AWS that uploads to `s3://BUCKET/backups/`.
- The bucket keeps backups 365 days (old versions 30). It is versioned and private.
- The KEK is never in a backup. It lives in `/etc/master/kek` and in Secrets Manager. Losing
  both makes the backups useless.
- Ad hoc: `master backup` (or `systemctl start master-backup.service`, which also uploads).
- A backup file has its name only when it is whole and on the disk. `master backup` refuses when
  less than twice the backup's size is free where it writes: the store commits to the same disk,
  and after a commit that finds it full the master takes no change until it is restarted.

## Disaster recovery

**The instance is lost but its data volume isn't.** The volume outlives the instance and the
stack. A new instance from the same stack gets it back ([AWS stacks](#aws-stacks)); then
`install-master` and `takeover master`.

**The store is lost.** Restore the latest backup onto a host with an empty store.
`install-master` refuses that host until the store is back (only `install-master
--new-network` makes a new network; don't use it here). On the new host
(`scripts/deploy-next.sh sh master`, as root), with `BUCKET`, `VERSION` and the KEK secret
from the base stack's outputs:

```sh
cd /root
aws s3 cp s3://BUCKET/artifacts/VERSION/linux-arm64/master . && sha256sum master   # compare with dist/next/VERSION/SHA256SUMS on your machine
chmod 0755 master && ./master install
aws secretsmanager get-secret-value --secret-id KEK_ARN --query SecretString --output text \
  | install -m 0400 -o master -g master /dev/stdin /etc/master/kek
printf 'MASTER_KEK_FILE=/etc/master/kek\n' > /etc/master/.env && chmod 0640 /etc/master/.env && chgrp master /etc/master/.env
aws s3 ls s3://BUCKET/backups/ | tail -3
aws s3 cp s3://BUCKET/backups/master-...ssbk /tmp/restore.ssbk && chown master /tmp/restore.ssbk
rmdir /var/lib/master/lost+found 2>/dev/null
sudo -u master master restore /tmp/restore.ssbk -data /var/lib/master -env /etc/master/.env
```

Then from your terminal `scripts/deploy-next.sh install-master` (it finds the store and only
upgrades: units, upload hook, flags, start, daily backup) and `takeover master`. The root CA and
the master's identity are unchanged, so nodes reconnect without re-enrolling; one that renewed its
certificate after the backup is let back in on first contact for 7 days. Anything changed
after the backup is lost and has to be redone: enrollments (soon: the name of a node that is
gone is free for anybody's node), policy and routes, and also what took access away (nodes
deleted, disabled, quarantined, demoted, restricted or transferred, users suspended or taken
out of a tranche, keys removed, pinholes revoked, routes and relays disabled, a relay ticket
key rotated). Sessions and registration links are ended by the restore: users sign in again,
and one who was still to register needs a new link. A restore that was cut short leaves no
store that opens: empty the directory (it has a `.restore` in it, which `ls` doesn't show)
and run it again.
`restore -newer-than <name of the newest backup you know of>` refuses an older file, and warns
about a later one with a lower `seq<N>`. Of the last backups take the one with the highest `N`:
one that is later and has a lower `N` was made by a copy of the store that still runs, and
brings back what the live master has removed since (or the network was restored from an older
backup in between, and counts from there).
`install-master` also puts the attestation roots and the model list back from your settings
(they are host files, not in the backup). `hardware_keys` is in the backup; one taken before
the setting existed is treated as on an upgrade, and never enforced into a lockout:
check `master status` and turn the rule on again if it reads "NOT ENFORCED".

For the quarterly drill, do the same on a throwaway host (another stack name) as far as the
restore, then look at `master status` there: it opens the store. Stop at that, without
`install-master` and `takeover`: `install-master` starts the server and the daily backup, and
the copy's backups would land beside the live master's. Delete the stack and the data volume it
leaves behind afterwards (the host had the KEK and with it every CA key), and run
`scripts/deploy-next.sh base`, so that the base stack names the live master's role again.

**The store refuses to open** (`store: corrupt data: the newest commits are damaged or
missing`; `master serve` exits and the unit keeps restarting). The last record of the log or
the journal is there in full and fails its checksum, or the journal holds commits the log has
lost. A crash does not leave that (a crash leaves a short record, which is dropped at the
next start without a word from you, and a power cut can damage the end of the journal, which
is then written again from the log); the disk, or someone with access to `/var/lib/master`,
changed data that was already written. Nothing has been changed by the refusal. Look at the
disk and at who was on the host first. Then either restore the newest backup as above (you
lose what was committed after it), or keep the store and give up only the commits it can't
read:

```
systemctl stop master
master repair                          # says what a start would find; changes nothing more
master repair -accept-lost-commits     # discards them and records it in the audit log
systemctl start master
```

`master audit` then shows a `store.accept-loss` row by you, and, when the journal still had
them, the rows of the lost commits just before it: their changes are not in the store, so
redo the ones that still apply.

`store: corrupt data: journal: damaged at byte N` is damage further back in the audit
journal, in rows that nothing else holds; `master repair` does not take it. After the same
look, restore a backup, or move `/var/lib/master/journal` out of the directory: the store
opens without it and lacks nothing but the audit and SSH rows in that file (`master status`
names the commits until the next start).

## Incident response

| Event | Do at once |
|---|---|
| A device is lost or stolen | `node quarantine <node>`, then `node delete` once you are sure. If it held a security key, have the owner remove that key on the account page, or `user reset-keys` (or `user suspend` until they do). |
| A user leaves | `user suspend`; transfer or delete their nodes. |
| A node may be compromised | `node quarantine`; look at `audit -user <owner>` and the node's peers; re-enroll from a clean install. Its tranche bounds what it could reach. |
| An exit node may be compromised | `node exit <node> off` and quarantine it. It saw its clients' internet traffic as it left the mesh. |
| A relay host may be compromised | `relay disable <name>`, `relay rotate-ticket-key --overlap 0`, rebuild the host, enroll a new relay. Relays only ever see ciphertext. |
| A midway host may be compromised | `route disable` its routes (or quarantine the gate node), rebuild the host. It saw the plaintext of the routes it served. |
| The master host may be compromised | Stop the instance (don't terminate it), then follow [The master host is compromised](#the-master-host-is-compromised). Everything the host held is exposed, and the way back is a new network. |
| Your AWS credentials may be exposed | Revoke them. A session with MFA could read the KEK and the backups and open shells on every host: treat the CA keys as exposed and plan a new network. Credentials without MFA (an access key, an `aws login` session) are refused the KEK and the backups by their own policies, but not a shell unless the operator guard is attached ([deploy-next.md](deploy-next.md#the-operator-guard)): check CloudTrail for Systems Manager commands and sessions, and for changes to the bucket's or the secret's policy, before deciding. If the release keys are in that account, look also for signatures with them and for changes to their policies and to the release role: who can do that can sign a client release. |
| Someone lost both keys | On the master host: `user reset-keys <name>` (removes the lost keys too) or `recover <name>` (admins and superadmins only; just a new link), and send the link safely. |
| No superadmin can sign in (the hardware-key rule was enforced before any had a hardware key) | On the master host: `recover <name>` and register a hardware key through the link; or `config set hardware_keys warn`, which lets their other keys sign in again at once. |

### The master host is compromised

Someone with a root shell on the master host controls the mesh while they have it
([spec §3d](spec.md)): they can sign maps, issue node and SSH certificates, add accounts and
change policy and routes. Work from this list rather than from what seems right at the time.

1. **Contain.** Stop the instance from the AWS console or CLI; don't terminate it, and don't
   log in to it to look around first. Snapshot its root and data volumes for examination
   later. Nodes run on with the map they hold until its lease ends, then fail closed: the
   mesh goes quiet, which is what you want here.
2. **Assume exposed:** every key in the store and the KEK that wraps them (the root and
   intermediate CAs, the SSH CAs, the key that signs maps, the relay ticket key, route and
   gate keys), every account's sessions, and whatever the instance role reads (the KEK
   secret, the backups). **Not exposed:** the release keys (they are in KMS behind the
   release role, never on the host), people's security keys, and traffic recorded before the
   break-in ([spec §2](spec.md)).
3. **Find out how far it went.**
   - CloudTrail: Systems Manager sessions and commands on the host, reads of the KEK secret,
     reads of the backups (recorded only by a trail with the bucket's data events, as
     `deploy-next.sh alerts` makes one), changes to the stacks, the bucket policy or the
     roles. This is also how to tell a host break-in from exposed AWS credentials (the row above).
   - The audit log, read from a snapshot on another machine, not on the host: it shows
     what was done through the master's own commands, and nothing done around them.
   - On nodes: `subspace status`. A node remembers the keys each peer first had and leaves
     out a peer whose keys changed (`LEFT OUT (keys changed)`); that line on any node means
     maps were signed with other keys for known peers. The master's own log has it as `a node
     reports peers whose keys are not the ones it first saw`, once an hour for each node. No
     such line doesn't clear the host: a node that was new to its peers is taken on first
     sight.
   - Hosts that take mesh SSH logins (`subspace ssh`): their login records, for sessions
     nobody remembers. The SSH CA could sign for any login it allows.
4. **Rebuild as a new network.** There is no way to replace the root CA in place, and a
   backup restores the same exposed keys, so nothing from the old store comes along:
   - new stacks and a new host from a current image, with a new KEK secret
     ([setup.md](setup.md), `install-master --new-network`);
   - every person registers their keys again; every node runs `subspace logout` (which also
     forgets the peer keys and the exit node it had pinned) and `subspace up` with the new
     coordinator's fingerprint, read to them over another channel;
   - relays and the gate are rebuilt and enrolled again: they trusted the old coordinator.
5. **Before the old stacks are deleted:** keep the volume snapshots and the CloudTrail
   records for as long as the examination may take, and delete the old KEK secret and the
   old backups only after that.
6. **Releases** need nothing: the master offers them but can't sign one, and a node refuses
   a manifest older than one it was offered before. Publish the current release to the new
   master as usual.

## Troubleshooting

| Symptom | Look at |
|---|---|
| Node can't enroll | Clock (`subspace doctor`), `https://CONTROL_HOST/healthz` from the node, the user's tranche list (`user tranches`), the fingerprint matches. A 503 "too many enrollment requests" with no load of your own: a crowd of requests from the node's provider (see `docs/spec.md`, enrollment); start again and approve within two minutes. |
| "this node's clock is wrong by the master's" in a node's log | Turn on time synchronization there (`timedatectl set-ntp true` on Linux). Its connections to other nodes go by the master's clock meanwhile; SSH, TLS and kernel WireGuard's handshakes go by its own. |
| "the master's clock moved by more than two minutes" in the nodes' logs | The clock of the master host (`chronyc tracking`). The nodes keep the time they had for ten minutes, then go by the master's. With "within ten, in shorter steps" they went along at once: something keeps setting that clock (two time services on one host, say). |
| `tickets are older than ones already registered` from the relays, after the master's clock was ahead and has been set right | Restart the relays (`systemctl restart relay` on each). A relay refuses tickets dated before the newest it has had from the same node, and those from the wrong time stand in the way for up to a day. |
| A relay or gate enrollment can't be approved | Relays need an admin or superadmin to approve. A gate node needs an approver who may enroll into `gate` (`user tranches`). |
| `connection pool full` in the master's log, and nodes slow to come back after a restart | Nodes whose addresses were saved in `node-addrs.json` take the reserved slots: per owner one address for each node, up to 32 (half the reserve, a sixteenth of `-max-anon-conns`). An owner with more nodes has the rest wait their turn: put a large fleet under more than one owner, or raise `-max-anon-conns` (2048 keeps 64 per owner) in a drop-in ([People](#people) says how). |
| The master's pages answer 431 in one browser | The cookies it sends are over 16 KiB, or more than some 200: other sites under the same domain set them for all of it. Clear them there; the master's own is under 100 bytes. |
| `master.service` ended with `oom-kill` (`systemctl status master`) | It used more than its `MemoryMax`, three quarters of the host's memory. The Go runtime works to stay under three quarters of that (`soft_mb` in the start-up log), so the host is too small for the mesh, or something is wrong: look at the log before it. |
| Peer missing from `subspace peers` | `master policy test A B tcp/PORT` (tranche ceiling or policy), quarantine, `node restrict`. Peers are only shown when policy allows traffic one way or the other. |
| `PATH none` between two nodes | Both behind symmetric NAT and no relay reachable: `subspace doctor`, `master relay list` (cap exhausted?), the relay's UDP/TCP ports open. |
| Through a Linux relay or a Linux node on the userspace path, small packets pass and large transfers stall, whatever the peer | Rule out the batched UDP I/O (`docs/spec.md`, transport): set `SUBSPACE_UDP_BATCH=false`, for the relay in `/etc/relay/relay.env`, for the daemon as an `Environment=` line in a drop-in (`systemctl edit subspace`), and restart it. If that helps, the host's network driver mishandles `UDP_SEGMENT` or `UDP_GRO`; it stays off until the line goes. |
| Slow path through a relay | `subspace ping <node>` shows the path; check `doctor` for NAT type. A firewall that blocks UDP outbound forces relay TLS. A Linux node with a public address uses kernel WireGuard, which can't hole-punch: once relayed it stays relayed (`-userspace` on its daemon to change that). |
| Exit node chosen but not in use | `subspace status` says why: the node's datapath isn't the userspace one, the map has no such exit for this node (`master node exit <node>` lists whose nodes it serves), or routing failed. Internet traffic is held back meanwhile (BLOCKED in the status line) unless the exit was chosen with `--fallback`; `subspace exit off` sends it out directly. |
| `subspace status` on an exit node warns that its kernel can't limit a client's connections | The kernel lacks `nft_connlimit` or `nft_limit` (a minimal or old kernel; on some distributions they are in an extra modules package). Until it has them one client can fill `nf_conntrack_max` and stop the other clients' connections and the host's own. Restart the daemon after installing them. |
| Names outside the mesh don't resolve while an exit is in use | The stub asks only resolvers reached through the exit, and the node has none: its own are on the local network and `master dns upstreams` is off. Set upstreams on the master, or give the node a resolver outside its local network. |
| A service name under a node (`svc.node.tranche.mesh`) is NXDOMAIN on Linux nodes | The node is named like a top-level domain (`web`, `app`, `dev`, `aws`, `io`, ...). Such names don't resolve where the system has the mesh's search domains (see `spec.md`, mesh naming): rename the node (`master node rename`), or use the node's own name. New nodes can't take such a name; this one was named before that. |
| Mesh names don't resolve | `subspace doctor` DNS section; on macOS `/etc/resolver/MESH_DOMAIN`; on Linux `resolvectl status`. |
| Linux node unreachable over the mesh after its daemon stopped | Expected: the unit's `ExecStopPost` removes the kernel interface and its nftables table as soon as the daemon stops (`journalctl -u subspace` shows `removed what the daemon left`). `systemctl status subspace` (a unit that gave up restarting), then start it; reach the host another way meanwhile. |
| No internet for a minute after `systemctl stop subspace` on a Linux node that uses an exit | Expected: what holds the node to its exit stays for up to 60 seconds, so that a restart sends nothing out directly. `subspace exit off` or `subspace down` before the stop avoids it; after it, `nft delete table inet subspace_out` ends it. |
| `subspace.service` failed with `status=3` / daemon says `another subspace daemon ... answers` | A daemon already answers on `/var/run/subspace.sock` (one run by hand, or a second service). Stop the other one (`subspace status` shows its version), then `systemctl start subspace`. |
| Mesh-range addresses unreachable on a host after its daemon stopped or `subspace` was removed | The unreachable routes beneath the mesh ranges stay until `subspace down` (with the daemon running), `subspace uninstall` or a reboot. Where the service was removed by hand or its state deleted first: `ip route show type unreachable`, then `ip route del unreachable RANGE metric 2147483647`. |
| `subspace ssh` refused | `ssh_as` in a rule for that user, the target tranche (`exposed` needs a touch), the target's built-in sshd (`subspace ssh server status`; `not started: the mesh address is reachable from other interfaces` means the guard is missing: on Linux the nftables table, on macOS the pf anchor while IP forwarding is on; the daemon log says why). A superadmin's no-touch login works only from a device in a level-0, non-exposed tranche. |
| `subspace install` refuses the binary path | `/usr/local/bin` (or the binary) is writable by a non-root user, e.g. Homebrew's on an Intel Mac. Make it root's, or `sudo subspace install --accept-writable-bin-dir` knowing that its owner can become root. |
| master won't start | `journalctl -u master`: KEK file mode and owner (0400, `master`), `.env` (owned by root or `master`, not writable by others), clock (`chrony-wait`), ports 443 and 80 free; a file named by `-attestation-roots` or `-allowed-aaguids-file` that is missing, holds a broken certificate or a line that is not an AAGUID. |
| `master status` says `STORE BROKEN`, `/healthz` answers 503, every change is refused | A write to the store failed, most often on a full disk (`df /var/lib/master`). Until a restart nothing can be granted, revoked or renewed. Make room first, then `systemctl restart master`: the store may have a record to write before it opens, and without room for it the master doesn't start. |
| A superadmin or admin is told "this account signs in with hardware security keys of an approved model only" | The rule is enforced and the key is not on file as a hardware key: a passkey, a model not in `allowed-aaguids`, or a key registered before the roots were in place (it has to be added again). `master status` names who has none; `master recover NAME` gives a link. |
| A registration link answers "this server has no approved models yet" | `master status` shows `attestation roots: no` or `approved models: 0`: fill in `/etc/master/attestation-roots.pem` and `/etc/master/allowed-aaguids` and restart ([Hardware keys](#hardware-keys)). |
| A hardware key of an approved model registers as a passkey (refused for a superadmin) | The browser was not allowed to share the key's make and model (no attestation was sent), the vendor's root for that model is not in the roots file, or the AAGUID in the list is not the one the key reports. |
| Certificate for `CONTROL_HOST` not renewing | :443 and :80 reachable from the internet, DNS still points at the master's Elastic IP, `journalctl -u master | grep -i acme`. |
| `over the memory limit: closed connections` in midway's log | midway held more than its bound (`limit_mb`) and closed connections, those that held the most first. With `client jailed` lines around it: someone is flooding the gate, and it is holding. With none, and again and again: the routes carry more than the host has room for; give it more memory, or raise `-max-memory` in a drop-in if the host has some to spare (the default of `-max-conns` goes up with it, to 4096 at most). |
| Requests to a route get 431, or their HTTP/2 connection closes | Their headers are over 64 KiB, cookies mostly: every route's are sent to every route that shares the domain they were set for. Clear them in the browser, or raise `-max-header-bytes`. |
| A route answers 502, and midway's log says `server response headers exceeded 65536 bytes` | Its upstream put more than 64 KiB into the headers of an answer. `-max-header-bytes` raises that too. |
| `subspace cert issue` says `... unexpired certificates on record` (HTTP 429), and the master logs `service certificates refused` | The node, or its owner's nodes together, are at the bound on certificates that have not expired, revoked ones included. Certificates in use stay good. Issue each about once a week, not daily, and rename nodes with many services rarely; the message says when the first one expires. Something on the node that asks again and again shows in `master audit` as `node.service-cert`. |
| `larger than this relay reads` in a relay's log, `near the size a relay reads` in the master's | A relay reads at most 4 MiB of configuration. Over that it stays on the one it has and hears of no revoked certificate, denylisted key or new ticket key. Nearly all of it is the list of revoked certificates (the master's line has their number), which gets shorter as they expire, within 7 days. |
| Relay over its cap | Its log warns at 80% of the day's cap, and at 80% of the share that one owner's nodes may use. `/etc/relay/relay.env`: raise `RELAY_DAILY_CAP` (and `RELAY_CAP` in the deployment's settings, or the next deployment sets it back), which raises the most that a month can cost; or change `RELAY_NODE_SHARE`, which doesn't: `100%` where all nodes are one owner's. Or add a relay elsewhere. |
