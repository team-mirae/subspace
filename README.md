# subspace

A clean-room mesh VPN: WireGuard with a post-quantum preshared key from a node-to-node key
exchange, a built-in internal PKI, a user directory where every node has an owner, trust
tranches instead of separate tailnets, hardware-key sign-in, identity-based SSH, a built-in
inbound gate for publishing mesh services, and exit nodes.

> **Before you rely on it:** subspace is young, has had no independent security audit, and
> implements WireGuard's protocol and its own post-quantum key exchange itself.
> [`SECURITY.md`](SECURITY.md) says what that means and how to report a problem.

Clients run on macOS (Apple silicon) and Linux (amd64, arm64); the server side runs on Linux.
You run the whole network yourself: there is no hosted service. The wire formats and APIs are
specified, release by release, in
[subspace-compatible](https://github.com/team-mirae/subspace-compatible).

| Binary | Path | Role |
|---|---|---|
| `subspace` | `client/cmd/subspace` | Node daemon and CLI on every device and server |
| `master` | `master/cmd/master` | Control plane: user directory and sign-in, roles, tranches, policy, CAs, network maps, routes, releases |
| `relay` | `relay/cmd/relay` | Forwards encrypted packets between nodes that can't reach each other directly |
| `midway` | `midway/cmd/midway` | Inbound gate: public HTTPS routes into the mesh, next to a `subspace` node in the gate tranche |

## How it fits together

- **master** runs on one host per network. People sign in on its web page with WebAuthn
  (passkeys or hardware keys); devices enroll with a short code that the owner approves on
  `https://CONTROL_HOST/device`. Host commands (`master user ...`, `master node ...`,
  `master route ...`, `master help` for the list) run on the master host. Every user has
  one of four roles: **superadmin** (manages admins and network settings), **admin** (runs
  the network), both signing in only with attested hardware keys of models the operator
  approves, **user** (enrolls and uses their own devices, with any key) and **service** (a
  service account: owns servers, never signs in). A superadmin's own devices in a level-0
  tranche reach any node with `subspace ssh` and no key touch.
- **Nodes** talk to each other directly over WireGuard. The WireGuard preshared key comes
  from `core/keyx`, an exchange between each pair of nodes that rotates every 30 seconds.
  The master signs network maps with its suite key; nodes check them against the key they
  pinned at enrollment.
- **Crypto suite** `sx1` (`core/crypto/suite`, the only package that names a public-key
  algorithm in new code): P-521 ECDH + ML-KEM-1024 for key exchange, ECDSA P-521 + ML-DSA-87
  for signatures (both halves required), SLH-DSA-SHAKE-256s added for root signatures,
  ChaCha20-Poly1305, HKDF-SHA-512. Values carry their suite id, so a later suite can be added
  next to it.
- **relay** forwards ciphertext for nodes behind NATs that hole punching can't cross
  ([`docs/relay.md`](docs/relay.md)).
- **midway** publishes routes at `https://<label>.GATE_DOMAIN` (`master route add`), gets
  their certificates by ACME and forwards to the target node over the mesh. Access is
  `public`, `user` or `mesh`. The gate domain is set at `master init` and can be moved later
  (`master config set gate_domain`).
- **Exit nodes**: `master node exit NODE USERS` makes a Linux node an exit for those users'
  nodes; a user turns it on with `subspace exit NODE`. Both ends need the userspace datapath
  (macOS always uses it, and Linux does behind NAT).

## Status

The redesign (`master`, `keyx`, suite `sx1`, the four roles, `midway`, exit nodes) is the
current system, deployed on AWS with [`scripts/deploy-next.sh`](docs/deploy-next.md). It
keeps no compatibility with the earlier design (coordinator `hyperspace`, gate `zeropoint`,
releases up to v0.5.14): every device enrolls again. Done and still to do:
[`docs/plan.md`](docs/plan.md).

## Where to start

- Deploying a network on AWS: [`docs/deploy-next.md`](docs/deploy-next.md).
- Reading the code: `core/crypto/suite` and `core/keyx` (the cryptography), `master/coord`
  (enrollment, network maps, routes, exits), `master/identity` (who may do what),
  `client/daemon` (the node), `midway/gate` (the gate).
- Running a test network locally: `test/mesh/run.sh` (a master and nodes in Docker).
- Running your own network's client updates: `subspace update` takes only releases signed with
  the keys in `core/release/keys.go`, which are this project's. A network of your own needs its
  own keys there and its own build
  ([`docs/setup.md`](docs/setup.md#client-releases-and-release-keys)).

## Layout

| Path | What |
|---|---|
| `core/` | Shared by every binary: `crypto/` (suite, SLH-DSA, ChaCha20-Poly1305, BLAKE2s), `wireguard`, `keyx`, `api` (wire formats), `model`, `policy`, `relayproto`, `release`, `sshcert`, `webauthn`, `acme`, `ratelimit`, `dns`, `validate`. `core/xref` is a separate module with interop and differential tests against other implementations. |
| `master/` | `store` (embedded store: an append-only log plus snapshots), `db` (schema), `auth` (sign-in), `ca`, `coord`, `identity`, `hostctl` (host commands), `web` (sign-in pages; browser e2e in `web/e2e`) |
| `client/` | `daemon`, `datapath` (kernel WireGuard or userspace), `wgdev`, `pq` (runs `keyx` with each peer), `filter`, `relaynet`, `meshdns`, `sshd`, `control`, `state` |
| `relay/` | `engine`, `coordclient`, `state` |
| `midway/` | `gate` |
| `deploy/next/` | Current AWS deployment: CloudFormation (`base.yaml`, `host.yaml`), host install scripts, settings example |
| `deploy/aws/` | CloudFormation from the earlier design; `scripts/publish.sh` still uses its release-signing keys |
| `deploy/node-container/`, `deploy/relay-container/`, `deploy/midway.service` | A node or relay in a container; a systemd unit for midway outside `deploy/next` |
| `scripts/` | `check.sh` (repository rules), `test.sh`, `deploy-next.sh`, `release.sh`, `publish.sh` |
| `test/` | `mesh` and `nat` (Docker end-to-end), `relay` |

## Documentation

| Document | For |
|---|---|
| [`docs/deploy-next.md`](docs/deploy-next.md) | Deploying on AWS with `scripts/deploy-next.sh`: hosts, enrollment, devices, routes, exit nodes, upgrades |
| [`docs/plan.md`](docs/plan.md) | What is built and what is next; the original build plan as history |
| [`docs/spec.md`](docs/spec.md) | Design specification |
| [`docs/relay.md`](docs/relay.md) | NAT traversal and relay protocol |
| [`docs/setup.md`](docs/setup.md) | Setting up a new network, step by step |
| [`docs/operations.md`](docs/operations.md) | Maintaining a network: checks, admin tasks, upgrades, recovery, troubleshooting |
| [`docs/deploy-aws.md`](docs/deploy-aws.md) | AWS details: stacks, alerts, release keys, DR |
| [`docs/cost-aws.md`](docs/cost-aws.md) | Monthly AWS cost by region |

## Rules

- Go standard library only: `go.mod` has no `require` lines, no `golang.org/x/*`, no cgo (`CGO_ENABLED=0`).
- `core/` is shared; `client/`, `master/`, `relay/` and `midway/` import only `core/`, never each other.
- `master/` and `midway/` reach public-key algorithms only through `core/crypto/suite` (a few
  `master` packages carried over from the earlier coordinator are still being moved).
- Every `.go` file starts with `// SPDX-License-Identifier: BSD-2-Clause`.

`./scripts/check.sh` enforces these.

## Tests

Tests run locally (GitHub Actions is manual-only for now):

```sh
scripts/test.sh quick    # policy, vet, unit tests, wireguard-go interop
scripts/test.sh full     # + race, fuzzing, kernel WireGuard and OpenSSH interop, mesh and
                         #   NAT/relay end to end (Docker), browser e2e
scripts/test.sh remote   # cross-compiled tests on an arm64 Linux host ($COMPANION, with
                         #   native kernel WireGuard) and an x86_64 one ($PUBLIC)
scripts/test.sh all      # full + remote
```

`scripts/test.sh quick` before every commit.

## Build

```sh
./scripts/check.sh
go test ./...
CGO_ENABLED=0 go build -o bin/ ./client/cmd/subspace ./master/cmd/master ./relay/cmd/relay ./midway/cmd/midway
scripts/deploy-next.sh build   # the release build for the AWS hosts, in dist/next/<version>
scripts/release.sh vX.Y.Z      # reproducible release builds for every platform into dist/
```

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Report security problems privately, as
[`SECURITY.md`](SECURITY.md) says.

## License

BSD 2-Clause. See [`LICENSE`](LICENSE). Some test vectors come from others under their own terms;
the README beside them says which.

WireGuard is a registered trademark of Jason A. Donenfeld. subspace is not affiliated with or
endorsed by the WireGuard project.
