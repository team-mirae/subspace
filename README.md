# subspace

A clean-room mesh VPN: WireGuard with a post-quantum PSK layer, a built-in internal PKI, a user directory where every node has an owner, trust tranches instead of separate tailnets, hardware-key sign-in, identity-based SSH, and a built-in inbound gate for publishing mesh services.

| Binary | Path | Role |
|---|---|---|
| `subspace` | `client/cmd/subspace` | Client daemon + CLI on every node |
| `hyperspace` | `server/cmd/hyperspace` | Coordinator CLI + control server |
| `zeropoint` | `zeropoint/cmd/zeropoint` | Inbound gate for published routes |

Status: milestones 0-3 done (crypto, WireGuard engine, store and data model, hardware-key sign-in).

- Spec: [`docs/spec.md`](docs/spec.md)
- Plan: [`docs/plan.md`](docs/plan.md)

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
CGO_ENABLED=0 go build -o bin/ ./client/cmd/subspace ./server/cmd/hyperspace ./zeropoint/cmd/zeropoint
```

## License

BSD 2-Clause. See [`LICENSE`](LICENSE).
