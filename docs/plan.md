# subspace — build plan

Companion to [`spec.md`](spec.md). Milestone numbers refer to spec §9.

## Working method

- **One milestone = one PR**, each with an exit test that runs, not just compiles.
- **Self-written crypto/protocol code is checked against real implementations** in a CI-only nested module (`core/xref/`, own `go.mod`): official test vectors, differential fuzzing, and live WireGuard interop (our Noise_IKpsk2 must handshake with kernel WireGuard and `wireguard-go` in both directions).
- **Linux is tested in Docker on the dev Mac**: privileged containers get kernel WireGuard, nftables and conntrack from the Docker VM kernel. One image per day-1 distro (Debian, Amazon Linux 2023, Arch amd64 under emulation) and a compose topology of 3–4 nodes across tranches. The §1a acceptance checks become an automated suite against it.
- **macOS is tested natively**: throwaway `utun`, daemon in a test tranche against the Docker nodes.
- **CI (GitHub Actions)**: `scripts/check.sh` (zero deps, layering, SPDX, gofmt), vet, race tests, builds for `linux/amd64`, `linux/arm64`, `darwin/arm64`; crypto vector and fuzz jobs added in milestone 1.

## Phases

| Phase | Milestones | Exit test | Needs from the owner |
|---|---|---|---|
| A. Foundations | 0, 1, 2 | Repo + CI green; ChaCha20-Poly1305 / BLAKE2s pass vectors + fuzz; Noise_IKpsk2 handshakes with kernel WG in Docker; store survives crash-replay tests | — |
| B. Control plane | 3, 4 | Real security-key sign-in on a local `hyperspace`; device-code enrollment of a Docker node into a tranche; mTLS; intermediate rotation under a faked clock | Security keys; later the §3d AWS setup and DNS for `hyperspace.teammirae.dev` |
| C. Datapath | 5, 6, 7 | Mac ↔ Debian ↔ AL2023 ↔ Arch traffic with the PQ PSK rotating every 120 s; tranche ceiling and pinholes hold; identical policy vectors pass on nftables and the userspace filter | A laptop for sleep/wake and Wi-Fi switch tests |
| D. Usable mesh | 8, 9, 10 | NAT traversal + relay; visibility-filtered mesh DNS; `trust install`; `subspace ssh` with no TOFU; signed, notarized `.pkg` | Apple Developer ID certs and a `notarytool` profile on the owner's Mac |
| **Deployment day 1** | | All 10 §1a checks on 4 platforms, alongside Tailscale | Choice of first real nodes |
| E. zeropoint | 11 | `public` → `user` → `mesh` routes; magic-gate import | Dedicated gate host, wildcard DNS |
| F. Hardening / PQ keys | 12, 13 | DR drill restores the same root; PQ hardware-key credentials | PQ authenticators, if they exist |

Critical path: A → C. B runs in parallel with C once the store and API types exist. AWS (§3d) is set up late in B so testing costs nothing.

## Open decisions

1. `mesh_cidr` (spec §0, TBD). Proposal: `10.96.0.0/12`, provided it avoids all LANs and VPCs in use.
2. PQ handshake transport (spec §2). Proposal: out-of-band on the same UDP port with its own message type. Needed before milestone 6.
3. `mesh` access-mode assertion source (spec §3e). Decide before milestone 11.

## Risks

- **2027-06-30 classical-auth sunset**: depends on PQ FIDO2 authenticators and browser support existing in time. Keep the 2027-03-31 review checkpoint.
- **Self-written crypto** is the largest audit surface. Plan an external review of `core/` (Noise, WireGuard transport, PQ PSK, WebAuthn parsing) before day 1.
- **Go userspace WireGuard on macOS** will be the slowest datapath. Benchmark in phase C before building on it.
- **Scope**: milestones 0–10 are substantial; expect phase C to take as long as A and B combined.
