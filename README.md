# subspace

A clean-room mesh VPN: WireGuard with a post-quantum PSK layer, a built-in internal PKI, a user directory where every node has an owner, trust tranches instead of separate tailnets, hardware-key sign-in, identity-based SSH, and a built-in inbound gate for publishing mesh services.

| Binary | Path | Role |
|---|---|---|
| `subspace` | `client/cmd/subspace` | Client daemon + CLI on every node |
| `hyperspace` | `server/cmd/hyperspace` | Coordinator CLI + control server |
| `zeropoint` | `zeropoint/cmd/zeropoint` | Inbound gate for published routes |

Status: milestone 0 (scaffold). Nothing works yet.

- Spec: [`docs/spec.md`](docs/spec.md)
- Plan: [`docs/plan.md`](docs/plan.md)

## Rules

- Go standard library only: `go.mod` has no `require` lines, no `golang.org/x/*`, no cgo (`CGO_ENABLED=0`).
- `core/` is shared; `client/`, `server/` and `zeropoint/` import only `core/`, never each other.
- Every `.go` file starts with `// SPDX-License-Identifier: BSD-2-Clause`.

`./scripts/check.sh` enforces all three; CI runs it on every push.

## Build

```sh
./scripts/check.sh
go test ./...
CGO_ENABLED=0 go build -o bin/ ./client/cmd/subspace ./server/cmd/hyperspace ./zeropoint/cmd/zeropoint
```

## License

BSD 2-Clause. See [`LICENSE`](LICENSE).
