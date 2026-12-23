<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/logo-on-dark.svg">
    <img src="brand/logo.svg" alt="subspace" width="360">
  </picture>
</p>

<p align="center">
  <b>A mesh VPN you run yourself, with post-quantum key exchange and hardware-key sign-in.</b><br>
  <a href="https://subspace.tokyo">Website</a> ·
  <a href="#get-started">Get started</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#security">Security</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="https://github.com/team-mirae/subspace-compatible">Protocol specification</a>
</p>

subspace connects your laptops, servers and containers in one private network over WireGuard. You
run every part of it on your own hosts; there is no hosted service. It is written from specifications in
Go, with the standard library and nothing else.

> [!WARNING]
> subspace is young and has had no independent security audit. It implements WireGuard's protocol
> and its own post-quantum key exchange itself. Read [`SECURITY.md`](SECURITY.md) before you rely
> on it.

## What it does

- **Direct, encrypted connections.** Nodes talk WireGuard to each other, through NATs where they
  can. Where they can't, a relay of yours passes on packets it can't read.
- **Post-quantum by default.** Each pair of nodes agrees on a new WireGuard preshared key every 30
  seconds, with P-521 and ML-KEM-1024 together. Without a fresh key the pair stops talking; it never
  goes on without one.
- **Trust zones instead of separate networks.** Every node belongs to a person and sits in one
  *tranche*. Connections stay in a tranche or go to a less trusted one, never to a more trusted one,
  and policy narrows that further.
- **Sign-in with security keys.** No passwords. Admins need hardware keys of models you approve;
  everyone else can use passkeys.
- **SSH by identity.** `subspace ssh web1` logs in with a certificate that lasts five minutes. No keys to
  copy, no host keys to accept.
- **Names and certificates.** Mesh DNS that shows a node only the names it may reach, and an
  internal CA for HTTPS between your services.
- **A public entrance.** Publish a mesh service at `https://<name>.<your domain>`, open to all or
  behind sign-in.
- **Exit nodes.** Send a device's internet traffic out through a node you choose.

## How it works

```mermaid
flowchart LR
  admin([Browser]) -- "sign in, approve devices" --> master
  subgraph mesh [Your mesh]
    laptop["laptop<br><i>subspace</i>"] <== "WireGuard" ==> server["server<br><i>subspace</i>"]
    midway["<i>midway</i><br>public entrance"] == "over the mesh" ==> server
  end
  master["<i>master</i><br>control plane"] -. "signed network maps" .-> mesh
  laptop <-. "only if there is no direct path" .-> relay["<i>relay</i>"] <-.-> server
  visitor([Internet]) -- HTTPS --> midway
```

| Binary | Runs on | What it does |
|---|---|---|
| [`subspace`](client/) | every device and server | The node: tunnel, key exchange, packet filter, DNS, SSH, and the command line |
| [`master`](master/) | one host per network | The control plane: accounts, sign-in, tranches, policy, certificates, network maps. No mesh traffic passes through it |
| [`relay`](relay/) | a host with a public address | Passes on encrypted packets between nodes with no direct path |
| [`midway`](midway/) | a host with a public address, optional | Takes public HTTPS requests and forwards them to mesh services, through a `subspace` node beside it |

A device joins with a short code that its owner approves in the browser. The master then signs a
map of the nodes it may reach, and the node checks each map against the key it pinned when it
joined. Nodes also remember each other's keys, so a master can't quietly swap them.

**Platforms.** Nodes run on macOS (Apple silicon) and on Linux (amd64 and arm64: Arch, Debian and Amazon
Linux 2023). The other three run on Linux.

## Get started

**See it run.** With Docker, this builds a master and several nodes, enrolls them, tests the
traffic between them and removes everything again:

```sh
test/mesh/run.sh
```

**Build it.** With the Go version in [`go.mod`](go.mod):

```sh
CGO_ENABLED=0 go build -o bin/ ./client/cmd/subspace ./master/cmd/master ./relay/cmd/relay ./midway/cmd/midway
```

**Set up your own network.** [`docs/setup.md`](docs/setup.md) goes through it step by step, on AWS
with the scripts here or on [any Linux host](docs/setup.md#without-aws). You need a domain, a host with a
public address and two security keys. On AWS, master, relay and midway on hosts of their own cost about
[$52–68 a month](docs/cost-aws.md) in most regions, and a master alone about a third of that.

**Add a device**, once the master runs:

```sh
sudo ./subspace install                                             # the binary and its service
sudo subspace up --server https://CONTROL_HOST --tranche core       # shows the code to approve
```

```console
$ subspace status
● mini.core.mesh.example  10.96.0.5

  tranche  core · owner alice
  tunnel   up · userspace on utun0 · port 41820
  public   203.0.113.64 · seen by coordinator, relay aws
  map      v42 · lease until 21:00 (3h left)
  cert     until 2026-11-27 (3d left)
  keys     until 2027-05-19 (176d left)
  peers    2 of 4 live
  ssh      /usr/sbin/sshd · port 41822 · host cert until 2026-12-20 (26d left)
```

> [!NOTE]
> `subspace update` installs only releases signed with the keys in `core/release/keys.go`, and those
> are this project's. To update your own network that way, build with
> [release keys of your own](docs/setup.md#client-releases-and-release-keys).

## Security

| For | subspace uses |
|---|---|
| Traffic | WireGuard, with a preshared key from the exchange below |
| Key exchange between nodes | P-521 ECDH and ML-KEM-1024, both needed to break it |
| Network maps | ECDSA P-521 and ML-DSA-87 signatures, both required |
| Client releases | Ed25519 and ML-DSA-65 signatures, both required; builds are reproducible |
| Sign-in | WebAuthn, with attested hardware keys for admins |

- **The master is trusted.** Whoever controls its host controls the mesh. They still can't read
  traffic recorded earlier or sign a client release; whoever controls the cloud account the
  release keys are in can sign one.
- **Not everything is post-quantum yet.** Certificates, relay tickets, midway's sign-in and most
  security keys are still classical.
- **It fails closed.** A node that can't renew its map drops its peers within 24 hours. A
  quarantined one is cut off within seconds.

The trust model is in [`docs/spec.md`](docs/spec.md#3d-master-hosting-and-trust-model). Report
vulnerabilities privately, as [`SECURITY.md`](SECURITY.md) says.

## Status

subspace runs its authors' own network. What is built and what comes next is in
[`docs/plan.md`](docs/plan.md). Not there yet: clients for Windows, iOS and Android, a second
master for failover, and IPv6 inside the mesh. Releases up to v0.5.14 are an earlier design and don't work
with today's.

## Documentation

| Read | For |
|---|---|
| [`docs/setup.md`](docs/setup.md) | Setting up a network, start to finish |
| [`docs/deploy-next.md`](docs/deploy-next.md) | The AWS runbook behind it |
| [`docs/operations.md`](docs/operations.md) | Running it: users, policy, routes, upgrades, recovery, troubleshooting |
| [`docs/spec.md`](docs/spec.md) | How everything works, and why |
| [`docs/relay.md`](docs/relay.md) | NAT traversal and the relay protocol |
| [`docs/deploy-aws.md`](docs/deploy-aws.md), [`docs/cost-aws.md`](docs/cost-aws.md) | AWS details, and what it costs |
| [subspace-compatible](https://github.com/team-mirae/subspace-compatible) | The exact wire formats and APIs of each release, with test vectors |

## Working on the code

| Path | What is there |
|---|---|
| [`core/`](core/) | What every binary shares: cryptography (`crypto/`), WireGuard, the key exchange (`keyx`), wire formats, policy |
| [`client/`](client/), [`master/`](master/), [`relay/`](relay/), [`midway/`](midway/) | One directory per binary. They import `core/` and never each other |
| [`deploy/`](deploy/), [`scripts/`](scripts/) | AWS templates and container images; build, test, release and deployment scripts |
| [`test/`](test/) | End-to-end tests in Docker |
| [`brand/`](brand/) | The logo and Sub, the mascot |

```sh
scripts/test.sh quick    # repository rules, vet, unit tests, interop with wireguard-go
scripts/test.sh full     # adds race and fuzz tests, kernel WireGuard and OpenSSH, end-to-end tests (Docker)
```

[`CONTRIBUTING.md`](CONTRIBUTING.md) has the rules for a change.

## License

<img src="brand/sub-tile.svg" alt="Sub, the subspace mascot" width="96" align="right">

The code and documentation are under the [BSD 2-Clause license](LICENSE), copyright © 2026 Mirae
Research. Some test vectors come from others under their own terms; the README beside them says
which.

The subspace name, the logo and Sub are not under that license. All rights in them are reserved:
[`TRADEMARKS.md`](TRADEMARKS.md) says what you may do with them.

WireGuard is a registered trademark of Jason A. Donenfeld. subspace is not affiliated with or
endorsed by the WireGuard project.
