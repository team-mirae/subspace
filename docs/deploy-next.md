# Deploying the new system (prototype)

The new system (`master`, `relay`, the `keyx` exchange, the four roles) runs on new AWS
instances that take over the existing Elastic IPs when they are ready. Everything runs
from your own terminal: `scripts/deploy-next.sh` drives CloudFormation, S3 and SSM. There
are no console steps, no CloudShell and no SSH. It is not compatible with the old network:
every device enrolls again, and everyone registers their key again.

## What you need

- An AWS session (`aws login`) with rights to CloudFormation, EC2, S3, SSM, Secrets
  Manager and IAM roles in the region.
- `local/deploy-next.env`, copied from `deploy/next/deploy-next.env.example` and filled
  in. It names the Elastic IPs to take over; they stay allocated whatever happens (no stack
  references them, nothing here releases them).
- Go 1.27 and Python 3 on this machine.

## Order

Each step can be run again; a step that is already done changes nothing.

```sh
scripts/deploy-next.sh check                 # settings, session, the two addresses
scripts/deploy-next.sh build                 # dist/next/<version>: linux arm64/amd64, macOS client
scripts/deploy-next.sh base                  # bucket (artifacts, backups) + master KEK; once
scripts/deploy-next.sh host master           # new instance + data volume; waits for SSM
scripts/deploy-next.sh host relay
scripts/deploy-next.sh push                  # binaries to the bucket
scripts/deploy-next.sh install-master        # new network: prints the superadmin's registration link
```

The master can't get its public certificate until its name points at it, so it now takes
over the control host's address:

```sh
scripts/deploy-next.sh takeover master       # the old coordinator loses the address from here on
scripts/deploy-next.sh run master 'journalctl -u master -n 20'   # watch ACME get the certificate
```

Open the registration link `install-master` printed and register your hardware key, then a
second one (account page). The link lasts 24 hours; a new one:
`scripts/deploy-next.sh run master 'master user register-link ADMIN'`.

Then the relay (it enrolls with the master, so after the takeover above):

```sh
scripts/deploy-next.sh install-relay         # prints an approval code
#   approve it on https://CONTROL_HOST/device with your key
scripts/deploy-next.sh relay-approved        # starts the relay, registers it on the master
scripts/deploy-next.sh takeover relay
```

## Devices

On each device, with the new `subspace` from `dist/next/<version>/<os>-<arch>/`:

```sh
sudo subspace down                           # the old client, if one runs
sudo ./subspace install                      # replaces the binary and the service
sudo subspace up --server https://CONTROL_HOST --tranche core
```

A state file from the old network is discarded automatically: the device gets fresh keys
and enrolls again. Approve the code on the device page.

Your own laptops go in `core` (level 0): from there, as a superadmin, `subspace ssh
<login>@<node>` reaches every node without a touch. Servers go in `cloud` or `edge`.

## Day to day

```sh
scripts/deploy-next.sh status
scripts/deploy-next.sh sh master             # a shell (SSM session)
scripts/deploy-next.sh run master 'master node list'
```

Upgrades: `build`, `push`, then `install-master` / `install-relay` again: each keeps the
previous binary as `*.prev`, and the master takes a backup first. Rebooting one instance
(`run master reboot`) needs nothing from the others.

## Moving the gate domain

Routes are published at `<route>.GATE_DOMAIN`. To move them to another domain, point
`NEWDOMAIN` and `*.NEWDOMAIN` at midway's address first, then:

```sh
scripts/deploy-next.sh run master 'master config set gate_domain NEWDOMAIN && systemctl restart master'
```

Midway picks up the new names with its next route poll and gets a certificate for each.
Browser sessions on user routes start again; the old names stop being served.

## Rolling back to the old system

The old instances keep running without their addresses. To go back, move each address back:

```sh
aws ec2 associate-address --allocation-id <EIP_MASTER> --instance-id <old coordinator> --allow-reassociation
aws ec2 associate-address --allocation-id <EIP_RELAY> --instance-id <old relay> --allow-reassociation
```

Devices re-enrolled into the new network need the old client and its state back.

## Not in the prototype yet

Relay tickets and gate sign-in assertions still use Ed25519; release signing still goes
through `scripts/publish.sh` and the KMS keys; the security cycle script is next. See the plan.
