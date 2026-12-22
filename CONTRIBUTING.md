# Contributing

For anything larger than a small fix, open an issue first and say what you want to change.
Security problems go through [`SECURITY.md`](SECURITY.md), not issues.

## Rules for a change

- Go standard library only: `go.mod` has no `require` lines, and nothing needs cgo.
- `core/` is shared. `client/`, `master/`, `relay/` and `midway/` import only `core/`, never each
  other.
- Every `.go` file starts with `// SPDX-License-Identifier: BSD-2-Clause`.
- **Clean room.** The code is written from specifications (RFCs, FIPS, the WireGuard paper), not
  from other implementations. Don't send code copied or translated from another project, whatever
  its license. `core/xref` may import other implementations to test against, and only it.
- A fix comes with a test that fails without it.
- A change of behaviour changes the document that describes it, in the same commit:
  [`docs/spec.md`](docs/spec.md), [`docs/relay.md`](docs/relay.md) or
  [`docs/operations.md`](docs/operations.md).
- Use example names and documentation address ranges (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, `2001:db8::/32`), never those of a real network.

## Before you send it

```sh
scripts/test.sh quick   # rules, vet, unit tests, interop with wireguard-go
scripts/test.sh full    # for changes to the client, the gate or the deployment (needs Docker)
```

`scripts/check.sh` alone checks the rules above that a script can check. On a pull request, GitHub runs
two parts of the unit tests: the contract (`test/contract`) and authentication.

Contributions are taken under the repository's license, BSD 2-Clause. The logo and the mascot are not under
it ([`TRADEMARKS.md`](TRADEMARKS.md)): don't change them in a pull request.
