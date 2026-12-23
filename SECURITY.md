# Security policy

## Reporting a vulnerability

Please report it privately, not in a public issue or pull request: on this repository's page on
GitHub, open **Security**, then **Report a vulnerability**. Say which binary and version it is
about (`subspace version`, `master version`, ...), what an attacker needs to have, what they get,
and how to reproduce it if you can.

A problem in the interface contract
([subspace-compatible](https://github.com/team-mirae/subspace-compatible)) that affects security
belongs here too.

## Supported versions

Fixes go into `main` and the next release. Only the latest release is supported. Releases up to
v0.5.14 are an earlier design with its own protocol and get no fixes.

## What to know before you rely on it

- **No independent audit.** The code has been through repeated internal security reviews, and
  nobody outside the project has audited it.
- **Its own implementations.** WireGuard's protocol, ChaCha20-Poly1305, BLAKE2s, SLH-DSA and the
  post-quantum key exchange (`core/keyx`) are written here. They are tested against published
  vectors and, where there is one, against another implementation (`core/xref`). ECDH, ECDSA,
  Ed25519, ML-KEM and ML-DSA are the Go standard library's.
- **The master is trusted.** Whoever has root on the master's host, or controls the cloud account
  it runs in, controls the mesh: they can issue certificates, change the policy and add nodes.
  What they can't do is in [`docs/spec.md`](docs/spec.md) §3d, "What the trust model means".
- **Client releases are signed with keys in a cloud account.** Root on the master's host can't sign
  one: the release keys are not there. Whoever controls the AWS account that holds the two keys
  can, and in the reference setup that is the master's own account. A signed release runs as
  root on every node that installs it (`subspace update`).
- **Not everything is post-quantum.** Key exchange and network maps are hybrid. The X.509 and SSH
  certificate authorities, relay tickets, midway's sign-in assertions and most security keys are
  still classical ([`docs/plan.md`](docs/plan.md)).
