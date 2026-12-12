# subspace — plan

Two plans in one file. The first part is current: the redesign (`master`, `relay`, `midway`,
suite `sx1`), what of it is built, and what comes next. The second part is the original build
plan for the earlier design (coordinator `hyperspace`, releases v0.1 to v0.5.14), kept as
history.

## The redesign

A new design, not an upgrade: no wire, store or client compatibility with the earlier
network. It was built by evolving the existing code in place (`server/` became `master/`,
`zeropoint` became `midway`), and replaced the earlier network on new AWS instances
([`deploy-next.md`](deploy-next.md)).

Fixed rules:

- Every procedure (setup, updates, stack changes, host shells, recovery) runs from the
  operator's own terminal: the `aws` CLI, SSM sessions, `subspace`, `master`. No cloud
  console steps, no CloudShell.
- A superadmin's `subspace ssh` from their own device (a level-0 tranche) reaches any node as
  any login without a key touch. Servers they own don't get this.
- Elastic IPs are allocated outside every stack and never released; only
  `scripts/deploy-next.sh takeover` moves one, with `associate-address`.
- Any one instance (master, relay, midway) can be rebooted or updated on its own, with nothing
  prepared elsewhere (the goal of phase 9 below).

### Phases

| Phase | Scope | State |
|---|---|---|
| 0. Skeleton | layout, `scripts/check.sh` rules (layering; `master` and `midway` reach public-key crypto only through the suite) | done |
| 1. Crypto module | `core/crypto/suite` with `sx1`: P-521 + ML-KEM-1024, ECDSA P-521 + ML-DSA-87, SLH-DSA-SHAKE-256s for root signatures (`core/crypto/slhdsa`, NIST ACVP vectors), ChaCha20-Poly1305, HKDF-SHA-512; values tagged with their suite id | `sx1` done. Not yet: a second suite and the accepted/active migration between suites |
| 2. master core | store, WebAuthn, the four roles (superadmin, admin, user, service), approvals bound to one change, audit | done, carried over from the earlier coordinator (`master/identity` holds the role rules). The X.509 CAs are still ECDSA P-256, SSH CAs OpenSSH format |
| 3. Nodes | enrollment, control channel, policy, WireGuard with the PSK from `core/keyx` (rotates every 30 s), suite-signed network maps, mesh DNS | done; `test/mesh/run.sh` is the acceptance test. Owners rename their own nodes (`subspace rename`, or the account page with a key touch); admins any node |
| 4. relay | relays carried over (device-code enrollment, tickets, daily cap) | running. A relayed peer is asked through the relay to probe this node (punch calls, v0.5.16: `test/nat/run.sh` step 11), so a node behind its host's NAT leaves the relay. Not yet: tickets on the suite (still Ed25519), `relay up` with single-use tokens, opaque per-session ids, one relay for several networks |
| 5. Releases | `master release publish` / `offer` verify a signed release and offer it to nodes | carried over: releases are still signed by `scripts/publish.sh` with the KMS keys of the earlier AWS stack. Not yet: signing on the master after a superadmin's touch, `relay update` / `midway update` |
| 6. midway | inbound routes (`public`, `user`, `mesh`), exit nodes | routes done (the gate renamed from zeropoint; the gate domain can move after init). Exit nodes done as a node feature: `master node exit NODE USERS`, `subspace exit NODE`, any Linux node on the userspace datapath. Not yet: sign-in assertions on the suite (still Ed25519), TLS passthrough routes, exit fallback between several exits |
| 7. SSH and service accounts | SSH CAs, `subspace ssh`, superadmin SSH without a touch, service accounts | done, except single-use enrollment tokens: an admin enrolls a service account's node and hands it over with `master node transfer` (as `deploy-next.sh` does for midway) |
| 8. Recovery | encrypted backups (daily and before every upgrade, to S3), `master restore` | backups and restore carried over. Not yet: the 2-of-3 recovery kit wrapped to superadmins' keys |
| 9. Rolling restarts | version skew (N/N-1), relay drain, two warm relays per node, a midway pair, `subspace-host update` | not started |
| 10. Security cycle | `scripts/security-cycle.sh`: audit, fix, test, independent review, merge, release by a `release-bot` service account, staged rollout | not started (`master/identity` already has the `release-bot` capability: publish only) |

### Next

1. Relay tickets and midway sign-in assertions on the suite.
2. Release signing on the master, gated by a superadmin's touch bound to the manifest hash,
   so publishing no longer depends on the earlier AWS stack.
3. Phase 9: version skew between components, relay drain, two relays per node, so each host
   can restart alone.
4. Single-use tokens for service accounts and relays.
5. The security cycle script.
6. PQ hardware-key credentials before the classical-auth sunset (spec §3b, 2027-06-30;
   review checkpoint 2027-03-31). This depends on authenticators and browsers.

### Open decisions (defaults in bold)

1. One midway, **accepting a short gap for public routes during a restart**, or two.
2. Exit fallback when no exit is left: **fail-closed** or fail-open, per group. Today it is
   each node's own choice: `subspace exit NODE` holds its traffic back while the exit is
   unavailable, `subspace exit --fallback NODE` sends it out directly, and `subspace status`
   says which and why.
3. Release key on the master: **encrypted under the KEK, used only after a superadmin
   touch**, or held in a cloud KMS.
4. Release approvals: **one superadmin**, or two.
5. Relay: **one process serves many networks**, or one per network.
6. Clients in scope: **macOS, Linux**; Windows, Android, iOS later.

## History: the original build plan

> Historical. This is the plan the earlier design (`hyperspace`, `zeropoint`) was built to,
> from v0.1 to v0.5.14. By then everything in it was built except milestone 13 (PQ
> hardware-key credentials), which is carried into the redesign above. Milestone numbers
> refer to spec §9 as it was then.

### Working method

- **One milestone = one PR**, each with an exit test that runs, not just compiles.
- **Self-written crypto/protocol code is checked against real implementations** in a CI-only nested module (`core/xref/`, own `go.mod`): official test vectors, differential fuzzing, and live WireGuard interop (our Noise_IKpsk2 must handshake with kernel WireGuard and `wireguard-go` in both directions).
- **Linux is tested in Docker on the dev Mac**: privileged containers get kernel WireGuard, nftables and conntrack from the Docker VM kernel. One image per day-1 distro (Debian, Amazon Linux 2023, Arch amd64 under emulation) and a compose topology of 3–4 nodes across tranches. The §1a acceptance checks become an automated suite against it.
- **macOS is tested natively**: throwaway `utun`, daemon in a test tranche against the Docker nodes.
- **CI (GitHub Actions)**: `scripts/check.sh` (zero deps, layering, SPDX, gofmt), vet, race tests, builds for `linux/amd64`, `linux/arm64`, `darwin/arm64`; crypto vector and fuzz jobs added in milestone 1.

### Phases

| Phase | Milestones | Exit test | Needs from the owner |
|---|---|---|---|
| A. Foundations | 0, 1, 2 | Repo + CI green; ChaCha20-Poly1305 / BLAKE2s pass vectors + fuzz; Noise_IKpsk2 handshakes with kernel WG in Docker; store survives crash-replay tests | — |
| B. Control plane | 3, 4 | Real security-key sign-in on a local `hyperspace`; device-code enrollment of a Docker node into a tranche; mTLS; intermediate rotation under a faked clock | Security keys; later the §3d AWS setup and DNS for the control host |
| C. Datapath | 5, 6, 7 | Mac ↔ Debian ↔ AL2023 ↔ Arch traffic with the PQ PSK rotating every 120 s; tranche ceiling and pinholes hold; identical policy vectors pass on nftables and the userspace filter | A laptop for sleep/wake and Wi-Fi switch tests |
| D. Usable mesh | 8, 9, 10 | NAT traversal + relay; visibility-filtered mesh DNS; `trust install`; `subspace ssh` with no TOFU; signed, notarized `.pkg` | Apple Developer ID certs and a `notarytool` profile on the owner's Mac |
| **Deployment day 1** | | All 10 §1a checks on 4 platforms, alongside Tailscale | Choice of first real nodes |
| E. Gate | 11 | `public` → `user` → `mesh` routes; magic-gate import | Dedicated gate host, wildcard DNS |
| F. Hardening / PQ keys | 12, 13 | DR drill restores the same root; PQ hardware-key credentials | PQ authenticators, if they exist |

Critical path: A → C. B runs in parallel with C once the store and API types exist. AWS (§3d) is set up late in B so testing costs nothing.

### Decisions taken then

1. `mesh_cidr`: proposed `10.96.0.0/12`, provided it avoids all LANs and VPCs in use (now a
   required `master init` flag).
2. PQ handshake transport: out-of-band on the same UDP port with its own message type.
3. `mesh` access-mode assertion source (spec §3e), decided before milestone 11.

### Risks named then

- **2027-06-30 classical-auth sunset**: depends on PQ FIDO2 authenticators and browser support existing in time. Keep the 2027-03-31 review checkpoint.
- **Self-written crypto** is the largest audit surface. Plan an external review of `core/` (Noise, WireGuard transport, PQ PSK, WebAuthn parsing) before day 1.
- **Go userspace WireGuard on macOS** will be the slowest datapath. Benchmark in phase C before building on it.
- **Scope**: milestones 0–10 are substantial; expect phase C to take as long as A and B combined.
