# subspace

A clean-room mesh VPN: WireGuard with a post-quantum PSK layer, a built-in internal PKI, a user directory where every node has an owner, trust tranches instead of separate tailnets, hardware-key sign-in, identity-based SSH, and a built-in inbound gate for publishing mesh services.

| Binary | Path | Role |
|---|---|---|
| `subspace` | `client/cmd/subspace` | Client daemon + CLI on every node |
| `hyperspace` | `server/cmd/hyperspace` | Coordinator CLI + control server |
| `zeropoint` | `zeropoint/cmd/zeropoint` | Inbound gate for published routes |
| `relay` | `relay/cmd/relay` | Fallback relay for nodes that can't reach each other directly |

Status: v0.5.12, running in production. Implemented: crypto and WireGuard engine (kernel and
userspace), PQ PSK, store and PKI, hardware-key sign-in, tranches and policy, NAT traversal and
relays, mesh DNS, `subspace ssh`, signed self-update, and the zeropoint gate. Open: PQ
hardware-key credentials before the 2027-06-30 classical-auth sunset (spec §3b, milestone 13).

## Documentation

| Document | For |
|---|---|
| [`docs/setup.md`](docs/setup.md) | Setting up a new network, step by step |
| [`docs/operations.md`](docs/operations.md) | Maintaining one: checklists, admin tasks, upgrades, recovery, troubleshooting |
| [`docs/cost-aws.md`](docs/cost-aws.md) | Monthly AWS cost by region (Seoul, Tokyo, Singapore, …) |
| [`docs/deploy-aws.md`](docs/deploy-aws.md) | Detailed AWS runbook: stack, alerts, IAM guard, releases, DR |
| [`docs/relay.md`](docs/relay.md) | NAT traversal and relay protocol |
| [`docs/spec.md`](docs/spec.md) | Design specification |
| [`docs/plan.md`](docs/plan.md) | Original build plan |

## Rules

- Go standard library only: `go.mod` has no `require` lines, no `golang.org/x/*`, no cgo (`CGO_ENABLED=0`).
- `core/` is shared; `client/`, `server/` and `zeropoint/` import only `core/`, never each other.
- Every `.go` file starts with `// SPDX-License-Identifier: BSD-2-Clause`.

`./scripts/check.sh` enforces all three.

## Tests

Tests run locally (GitHub Actions is manual-only for now):

```sh
scripts/test.sh quick    # policy, vet, unit tests, wireguard-go interop        (~30s)
scripts/test.sh full     # + race, fuzzing, kernel WireGuard (Docker), browser e2e  (~90s)
scripts/test.sh remote   # cross-compiled tests on mini-companion (AL2023 arm64,
                         #   incl. native kernel WireGuard) and public (Rocky x86_64)
scripts/test.sh all      # full + remote
```

## Build

```sh
./scripts/check.sh
go test ./...
CGO_ENABLED=0 go build -o bin/ ./client/cmd/subspace ./server/cmd/hyperspace ./zeropoint/cmd/zeropoint ./relay/cmd/relay
scripts/release.sh vX.Y.Z    # reproducible release builds for every platform into dist/
```

## License

BSD 2-Clause. See [`LICENSE`](LICENSE).
