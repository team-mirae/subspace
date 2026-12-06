# subspace

A clean-room mesh VPN with a post-quantum layer on top of WireGuard, built-in internal PKI, a user directory where every node belongs to a user, **trust tranches that replace separate tailnets**, sign-in with hardware security keys, SSH that relies on identity, and **a built-in inbound gate for publishing mesh services to the internet**.

| Component | Binary | Role |
|---|---|---|
| Client daemon + CLI | `subspace` | Runs on every node: tunnel, PQ key rotation, policy enforcement, cert renewal, `subspace ssh` |
| Coordinator CLI + control server | `hyperspace` | Control plane: user directory + hardware-key sign-in, tranches, node registry, policy, routes, internal CAs, key distribution |
| Inbound gate | `zeropoint` | Public entry point at `zeropoint.teammirae.dev`: TLS, per-route rules, access checks, proxying to mesh services over the mesh (§3e) |

**Root of trust:** the AWS account that hosts the coordinator, with access to it gated by EC2 Instance Connect (§3d). Whoever controls that account controls the mesh.

**Day-1 client platforms (§1a):** macOS on Apple silicon, Arch Linux (amd64), Amazon Linux 2023 and Debian. macOS is a deployment-day-1 requirement, not a later port.

---

## 0. Deployment variables

Nothing below is hard-coded. Each value is set in `hyperspace.conf` (or by a flag), written into the store at `hyperspace init`, and handed to clients during enrollment.

| Variable | Flag | Current value | Notes |
|---|---|---|---|
| `control_host` | `--control-host` | `hyperspace.teammirae.dev` | Public hostname of the control server: sign-in page, enrollment, node API. Needs a publicly trusted cert. Must sit **outside** `mesh_domain` and `gate_domain`. |
| `webauthn_rp_id` | `--rp-id` | `hyperspace.teammirae.dev` *(= `control_host`)* | WebAuthn relying-party ID. **Kept as its own variable on purpose**: see "Changing these later". |
| `mesh_domain` | `--mesh-domain` | `subspace.teammirae.dev` → names are `*.<tranche>.subspace.teammirae.dev` | Internal DNS suffix. Each tranche gets its own sub-zone (§3c). |
| `mesh_cidr` | `--mesh-cidr` | *(TBD, e.g. `10.96.0.0/12` plus a ULA /48)* | Addresses handed out to nodes, split into one block per tranche (§3c). **Must not overlap `100.64.0.0/10`** (see below). |
| `gate_domain` | `--gate-domain` | `zeropoint.teammirae.dev` → routes are `<route>.zeropoint.teammirae.dev` | Public zone for routes published through zeropoint (§3e). Publicly trusted certs. Must sit **outside** `mesh_domain` and must not contain `control_host`. |

**Why `mesh_cidr` stays out of `100.64.0.0/10`:** both current tailnets (mtc-hs and the magic-gate gateway Headscale) live in that range, and every node will run Tailscale and subspace side by side during migration (§8). Tailscale on Linux drops packets from `100.64.0.0/10` that arrive on any interface other than `tailscale0`, and it routes the range itself on macOS. A subspace address inside that range would be silently dropped or misrouted on every dual-stack node. `hyperspace init` refuses a `mesh_cidr` that overlaps `100.64.0.0/10`. The block chosen from `10.0.0.0/8` must also avoid the LANs the nodes actually sit on; `subspace up` warns if a local interface overlaps the node's tranche block.

### Host environment (`.env` on the coordinator host)

| Variable | Default | Notes |
|---|---|---|
| `HYPERSPACE_CLASSICAL_AUTH_SUNSET` | `2027-06-30` | **Last UTC day** on which classical (ECDSA / Ed25519) hardware-key sign-in is accepted. Format `YYYY-MM-DD`. See §3b. |
| `HYPERSPACE_KEK_FILE` | `/etc/hyperspace/kek` | Path to the key-encryption key for all CA private keys at rest, including the root (§3d). The file must be mode `0400`, owned by the service user. |

- **Why `.env` rather than the store:** these are host-level security settings. Keeping them in a host file means only someone with root on the coordinator, i.e. someone with AWS Instance Connect access, can change them. A signed-in admin can't change them through `hyperspace config set`.
- `.env` is parsed by our own small parser: `KEY=VALUE` lines, `#` comments, no shell expansion. It is read at startup and on `SIGHUP`.

### Namespace layout
```
teammirae.dev
├── hyperspace.teammirae.dev               public DNS, publicly trusted cert (ACME / operator)
│                                          → control server, sign-in page, WebAuthn RP ID
├── zeropoint.teammirae.dev                public DNS, publicly trusted certs (ACME TLS-ALPN-01)
│   └── <route>.zeropoint.teammirae.dev    ← one name per published route (§3e); wildcard A/AAAA → zeropoint
└── subspace.teammirae.dev                 mesh-only zone, internal CAs only, no public records
    ├── core.subspace.teammirae.dev        ← one sub-zone per tranche (§3c)
    │   ├── <node>.core.subspace.teammirae.dev
    │   └── <service>.<node>.core.subspace.teammirae.dev
    ├── cloud.subspace.teammirae.dev
    ├── edge.subspace.teammirae.dev
    └── gate.subspace.teammirae.dev        ← zeropoint hosts' mesh names
```
- No internal intermediate's permitted subtree contains `hyperspace.teammirae.dev` or `zeropoint.teammirae.dev`. So even a misbehaving internal intermediate cannot impersonate the sign-in page or a published route. This is enforced by `NameConstraints`, not by a policy rule.
- `hyperspace init` and `hyperspace config set` refuse any configuration where `control_host` or `webauthn_rp_id` falls inside `mesh_domain` or `gate_domain`, or where `gate_domain` overlaps `mesh_domain`. There is no override flag.
- The apexes `subspace.teammirae.dev` and `<tranche>.subspace.teammirae.dev` have no records (public or mesh) and are never issued certificates.

### Mesh naming
- Node: `<node>.<tranche>.subspace.teammirae.dev`
- Service: `<service>.<node>.<tranche>.subspace.teammirae.dev` (e.g. `grafana.companion.cloud.subspace.teammirae.dev`)
- Short names still work: the resolver adds every tranche the node can see as a search domain, so `ssh companion` resolves as long as names are unique mesh-wide. Uniqueness is enforced at enrollment. The map lists the search domains in the order to try them: the node's own tranche first, then the other tranches by level (0 first) and name, and the mesh domain last. The client also puts its own tranche first (v0.5.11), so older coordinators that sort alphabetically get the same first entry.
- Service names resolve only under a name of a node's shape (`<node>.<tranche>.<mesh>`) whose first label is not a tranche name: a node called `core` in tranche `edge` does not answer for `nas.core`, which the search domain `edge.<mesh>` turns into `nas.core.edge.<mesh>` (v0.5.11).
- The stub never answers a mesh name whose first label is `wpad` or `isatap` (web proxy and ISATAP auto-discovery, which systems look up under every search domain), nor a service name under one: NXDOMAIN (v0.5.11).
- Reserved labels that can't be used as node, tranche or route names: `www`, `api`, `relay`, `_acme-challenge`, `_zp`, and anything else the coordinator needs.
- A new node name (enrollment or rename) also can't be a tranche's name, nor one of the names resolvers and browsers look up on their own or that hosts files give the machine: `wpad`, `isatap`, `autodiscover`, `autoconfig`, `local`, `localdomain`, `localhost`, `broadcasthost` and the `ip6-*` names. A new tranche can't take a node's name. Nodes that already hold such a name keep it.
- **Split-horizon DNS:**
  - On a mesh node, the `subspace` resolver answers `*.subspace.teammirae.dev` itself, and **only for nodes that node is allowed to reach** (§3c). Nodes in a low-trust tranche can't even look up the names of nodes in a higher one.
  - Public DNS for `teammirae.dev` publishes **no** records under `subspace.teammirae.dev`.
- **Operator-defined records** (`hyperspace dns list|get|set|add|remove|comment|delete|preview`, v0.5.0): extra A/AAAA names under the mesh domain, stored in the `dnsrecord` table with an optional comment on why they exist and who set them (every change is also in the audit log). A record points at nodes (the answer follows the node's mesh address; a node can't be deleted while a record points at it) and/or addresses outside `mesh_cidr`. It can be limited to tranches. The split-horizon rule still holds: a node gets a record only if it may see the zone it sits under and reach the node it is under, and node targets it may not reach are left out of its answer. Names of nodes, tranche zones, the mesh apex and `hyperspace.<mesh>` can't be taken. Records right under the mesh domain make it a search domain, so short names work. Existing clients serve them (they arrive as ordinary map records).
- **Overrides of outside names** (same commands, v0.5.1): a record's name may also be any name outside the mesh domain. `hyperspace dns set` takes a single label, or a name ending in a tranche name (`nas`, `nas.core`), as relative to the mesh domain; anything else, and any name with a trailing dot, as given. An override answers for its name **and every name under it**, on every node that receives it, before any resolver is asked; types it has no address for (AAAA on an IPv4-only override, HTTPS, MX…) get an empty answer, so nothing falls through. `0.0.0.0` and `::` are allowed as targets, so `hyperspace dns set ad.daum.net 0.0.0.0,::` blocks a domain mesh-wide. Overrides sit under no tranche zone or node, so only `-tranches` limits who gets them, and they never make the mesh domain a search domain. Refused: a name that contains the mesh domain, or that is or contains `control_host`, `webauthn_rp_id`, `gate_domain` or `relay_domain` (the mesh needs those to work). Clients answer overrides only for queries that reach their stub: on desktop that is all of the system's DNS while `dns upstream` is on; on Android, all apps' DNS unless the phone's Private DNS is set to a specific provider. Clients before v0.5.1 ignore overrides.
- **Network-wide fallback resolvers** (`hyperspace dns upstream [set <ip[:port]>,… | default | off]`, v0.5.0): by default Google (8.8.8.8, 8.8.4.4), then Cloudflare (1.1.1.1, 1.0.0.1). With a list set, v0.5.0 clients route **all** of the system's DNS through their stub (macOS: the network services' DNS servers, saved and restored; systemd-resolved: routing domain `~.`; otherwise the managed `resolv.conf`), which answers mesh names itself and sends everything else to the fallbacks in order, then to the system's own resolvers (the ISP's, from DHCP). The system's own resolvers also get names that can only be local (single labels, `.local`, `.lan`, `.home.arpa`, `.internal`, private reverse zones), names the fallbacks answer NXDOMAIN for (LAN and company-internal names), and everything for 30 s after all fallbacks were unreachable (captive portals). The stub answers over UDP and TCP. `off` restores the earlier behavior (only the mesh domain goes to the stub). A daemon that crashed while it held the system's DNS has it restored by the next daemon process before anything else.
- **Failing closed keeps mesh traffic and names inside (v0.5.7, finding #28).** The map carries the mesh's address ranges (`mesh_ranges`, the deployment's `mesh_cidr`); the node routes them to the mesh interface for as long as the tunnel is up, and routes to peers are never removed before `subspace down`. When the map lease runs out, the node is quarantined or the coordinator rejects it, the node drops its peers, inbound rules and names but keeps its address, those routes and the mesh domain in the stub: traffic to a mesh address is dropped in the tunnel and mesh names answer NXDOMAIN, instead of both falling through to the default route and the system's resolvers. The same applies from the start of the daemon, from the cached map. The coordinator sends a node its map again when the lease it holds is half over, even if nothing changed; a version that changes nothing in a node's map is otherwise not sent to it.

### Changing these later
- **Changing `control_host`:** the server's network endpoint can move cheaply, because clients pin the coordinator's identity key, not its hostname. **However**, WebAuthn requires the origin to be the RP ID or a subdomain of it, so moving the sign-in page to a new name also means an RP ID migration (below). Treat `hyperspace.teammirae.dev` as long-lived.
- **Changing `webauthn_rp_id` is expensive:** every registered hardware-key credential is cryptographically bound to the RP ID. Changing it invalidates all of them, so every user has to re-register their keys.
  - Choice: RP ID = `hyperspace.teammirae.dev` (the control host itself, i.e. the narrowest scope).
  - An alternative is RP ID = `teammirae.dev`, which would let the control host move between subdomains without re-registration. The cost is that *any* site on `*.teammirae.dev`, including every zeropoint route, could ask for assertions against these credentials, so a compromise of any other teammirae.dev service becomes a phishing surface. Rejected.
  - If we ever need to rename, run a dual-RP window: `hyperspace` accepts credentials for both the old and new RP ID, users register a key under the new ID at their next sign-in, and the old ID is dropped after a deadline.
- **Changing `mesh_domain`** means new intermediates for every tranche, reissuing every service cert, and renaming every node. It's doable but disruptive, so settle it before rollout.
- **Changing `gate_domain`** means new public certs and new public URLs for every route. Cheap for the system, but every external caller (e.g. MCP connectors) has to be repointed.

---

## 0a. Repository

- **GitHub:** `team-mirae/subspace`. **Private** for now; making it public is a separate, later decision.
- **License:** BSD 2-Clause (`LICENSE`, SPDX `BSD-2-Clause`). Every source file starts with `// SPDX-License-Identifier: BSD-2-Clause`.
- **One Go module at the repo root:** `module github.com/team-mirae/subspace`, a single `go.mod` with zero `require` lines (§1). One module rather than one per folder, because separate modules sharing code would need `require` / `replace` lines between them.

### Layout
```
./core        shared logic imported by every binary; no main packages
./client      subspace   — client daemon + CLI       (entry point: client/cmd/subspace)
./server      hyperspace — coordinator CLI + server  (entry point: server/cmd/hyperspace)
./zeropoint   zeropoint  — inbound gate              (entry point: zeropoint/cmd/zeropoint)
./docs        this spec, threat model, ops runbooks
./README.md
./LICENSE     BSD 2-Clause
```

| Folder | Holds |
|---|---|
| `core/` | Self-written crypto primitives (ChaCha20-Poly1305, BLAKE2s), the Noise_IKpsk2 handshake and WireGuard transport (userspace path), and the PQ PSK exchange (§2); control-plane API types and wire formats; OpenSSH certificate serialization; **policy evaluation** (tranche ceiling / pinhole / route → owner scope → node restriction), so `hyperspace policy test` and the node-side filter run the same code; name, label and CIDR validation (§0 reserved labels, domain checks, the `100.64.0.0/10` rule); the `.env` parser; DNS wire format; the **ACME client** (used by both `hyperspace` and `zeropoint`); signed-assertion format and verification (§3e access modes) |
| `client/` | Per-OS code behind build tags (§1a): kernel WireGuard over netlink and a TUN fallback (Linux), utun (macOS); userspace conntrack + packet filter; nftables install (Linux); DNS hooks; trust-store install; launchd / systemd install; daemon ↔ CLI Unix socket; cert renewal; `subspace ssh` wrapper; local presence-assertion endpoint (§3e `mesh` access) |
| `server/` | Embedded store, WebAuthn relying party + sign-in page, CAs behind the `signer` interface, enrollment, policy and route distribution, `user`-access assertion issuer (§3e), audit log, backup / restore / recover |
| `zeropoint/` | Public TLS listener, route table, per-route rules (paths, methods, body limit, rate, jail, geo, anonymizers), access-mode sessions, header hygiene, reverse proxy to mesh targets |
| `docs/` | The spec (this note moves to `docs/spec.md` when the repo is created), threat model, runbooks for AWS setup (§3d), zeropoint host setup (§3e), the macOS release / signing process (§1a) and the disaster-recovery drill |

- **Dependency direction:** `client → core`, `server → core` and `zeropoint → core` only. `core` imports none of them, and `client`, `server` and `zeropoint` never import each other. A CI check over `go list -deps` enforces this, not convention.
- **zeropoint doesn't embed the datapath.** It runs next to a normal `subspace` daemon on its host and reaches mesh targets through ordinary sockets over the mesh interface. That keeps it out of `client/` and keeps the layering rule above intact.
- **CI-only reference implementations** (§1 fuzzing) need imports the root module may not have. They go in a nested module with its own `go.mod` (proposed: `core/xref/`), which Go automatically excludes from the root module, so the shipped binaries stay dependency-free.
- **No secrets in the repo:** the release signing key, the Apple Developer ID certificate and its private key, notarization credentials, AWS role ARNs and any deploy config stay out of git.

---

## 1. Language: Go

**Choice: Go.** The deciding constraint is "no dependencies other than OS hooks."

- **Go's standard library already has most of what we need:** `crypto/tls` (TLS 1.3, hybrid `X25519MLKEM768` by default since 1.24), `crypto/x509` (CA and leaf issuance), `crypto/mlkem` (ML-KEM-768/1024), `crypto/ecdh` (X25519), `crypto/ecdsa` + `crypto/ed25519` (hardware key signatures), `crypto/hkdf`, `crypto/sha3`, `encoding/json`, `net/http`, `net/http/httputil` (zeropoint's reverse proxy), `net/netip`, and raw `syscall` access for netlink, TUN and utun.
- **Zero-dependency Rust means writing everything ourselves.** `std` has no crypto, no TLS, no X.509 and no async runtime, so it would mean hand-rolling TLS 1.3, ASN.1/X.509 and ML-KEM. That is a much larger audit surface for a clean-room project.
- **Go's costs are acceptable here:** GC pauses on the datapath, plus a userspace WireGuard that is slower than Rust's. Both are mitigated by using kernel WireGuard wherever the OS provides it.
- **Builds are always `CGO_ENABLED=0`.** Every binary is static, so there are no glibc or shared-library version issues across distros, and macOS needs no Xcode toolchain to build (only to sign, §1a).

**Gaps we still implement ourselves (small, spec-driven, test-vector verified):**
- ChaCha20-Poly1305 (RFC 8439). Go has it internally, but it is not exported from stdlib.
- BLAKE2s (RFC 7693) for the WireGuard Noise construction.
- The Noise_IKpsk2 handshake and WireGuard transport, used for the userspace path (macOS always; Linux when kernel WireGuard is unavailable).
- OpenSSH certificate wire format (`ssh-ed25519-cert-v01@openssh.com`), which is serialization only.
- The embedded datastore (§3). There's no SQLite because it would need cgo or a third-party module.
- The userspace packet filter (§4), **including connection tracking** (needed for one-way flows between tranches, §3c).
- nftables netlink messages (Linux), so there's no dependency on the `nft` binary, which Amazon Linux 2023 doesn't install by default.
- WebAuthn relying-party verification (§3a): a minimal CBOR decoder, COSE key parsing, and authenticator-data parsing. The signatures themselves are checked with stdlib.
- An ACME client (§3a, §3e), which is JSON + JWS over `net/http`, with HTTP-01 and TLS-ALPN-01. It sends requests only to the directory URL's origin (scheme, host and port): a URL the server hands out (directory entries, `Location`, order and authorization URLs, redirects) anywhere else is refused before any request is made (round 8).
- A DNS stub resolver for the mesh zone (§8), handling wire-format parsing for A/AAAA plus forwarding.
- A `.env` parser (§0): about 50 lines.
- Loaders for zeropoint's geo / anonymizer CIDR data files (§3e), in a simple documented text format.

**OS tools we call rather than reimplement (the "OS hooks"):** `ssh` (§7); on Linux `resolvectl`, `update-ca-certificates` / `update-ca-trust` / `trust`; on macOS `/usr/bin/security`, `launchctl`, `scutil`. Each is invoked with a fixed argument list (no shell), and its absence is reported by `subspace doctor` (§5), not worked around. There is **no D-Bus client**: talking to systemd-resolved goes through `resolvectl`.

> Policy: no `golang.org/x/*`, no third-party modules. The root `go.mod` (§0a) has zero `require` lines. Each self-written primitive must pass the official test vectors and be fuzzed against a reference implementation in CI, which is the only place a reference implementation is allowed (nested CI-only module, §0a).
>
> The `hyperspace` binary does **not** call AWS APIs. AWS-side pieces (Instance Connect, KEK escrow in Secrets Manager, S3 backup upload) are handled by host tooling outside the binary (§3d), so the binary stays free of SigV4 and AWS SDKs. The same goes for zeropoint's geo / anonymizer data: fetching it is host tooling, parsing it is ours.

---

## 1a. Platforms

**Deployment day 1 = the first real rollout of the mesh** (milestone gate in §9). Every platform below must pass the day-1 acceptance checks before that date. macOS is not a later port.

### Day-1 client matrix (`subspace`)

| | macOS (Apple silicon) | Arch Linux | Amazon Linux 2023 | Debian 12 / 13 |
|---|---|---|---|---|
| Arch | `darwin/arm64` only (no Intel Macs) | `linux/amd64` | `linux/arm64` (Graviton) and `linux/amd64` | `linux/amd64` and `linux/arm64` |
| WireGuard | userspace on `utun` | kernel (netlink); TUN fallback | kernel (netlink); TUN fallback | kernel (netlink); TUN fallback |
| Packet filter | userspace conntrack in the WireGuard path | nftables + conntrack over netlink (userspace filter on TUN fallback) | same as Arch | same as Arch |
| Mesh DNS hook | `/etc/resolver/subspace.teammirae.dev` | `resolvectl` if systemd-resolved is active, otherwise our own managed block in `resolv.conf` (NetworkManager / resolvconf aware) | `resolvectl` (systemd-resolved is active by default) | same as Arch (resolved is usually off) |
| Trust install | `/usr/bin/security add-trusted-cert` into the System keychain | `trust anchor --store` (p11-kit) | copy to `/etc/pki/ca-trust/source/anchors/` + `update-ca-trust` | copy to `/usr/local/share/ca-certificates/` + `update-ca-certificates` |
| Service | launchd daemon (`/Library/LaunchDaemons/dev.teammirae.subspace.plist`) | systemd unit | systemd unit | systemd unit |
| SSH | system OpenSSH | system OpenSSH | system OpenSSH (9.9 verified) | system OpenSSH |
| Verified | — | — | 2026-11-17 on mini-companion (6.18 kernel, arm64): `wireguard`, `nf_tables`, `nf_conntrack` modules present; systemd-resolved active; `resolvectl`, `update-ca-trust`, OpenSSH 9.9 present; no `nft` binary; SELinux permissive | — |

- **Distro detection:** `subspace` picks the trust-store and DNS method from `/etc/os-release` (`ID` / `ID_LIKE`) plus what's actually present. Unknown distros fail with a clear message rather than guessing.
- **Linux TUN fallback:** when the `wireguard` module can't be loaded (containers, stripped kernels), the daemon runs the same userspace WireGuard and filter as macOS on `/dev/net/tun`. It's the macOS code with a different device, so it costs little, and `subspace status` shows which path is active.
- **Privileges:** the daemon runs as root (launchd / systemd); on Linux the unit drops to `CAP_NET_ADMIN` + `CAP_NET_RAW` once the interface and rules are set up. The CLI runs as the normal user and talks to the daemon over its Unix socket (group-restricted: `subspace` on Linux, `admin` on macOS). The daemon checks each caller's peer credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`): group members may run `status`, `peers`, `down`, `up` on an already-enrolled node (no flags), `trust` (reading the root), `ssh` and `update --check`; enrolling (`up` with any flag, or on an unenrolled node), `logout`, `cert issue`, `ssh server on|off`, `ssh setup-host`, `update`, `install` and `trust install` need root, because choosing the coordinator decides which user CA the managed sshd trusts. zeropoint fetches its routes over a second socket (`/var/run/subspace-gate.sock`, group `zeropoint` if it exists, else root only) that answers nothing else, so its user is not in the CLI group.
- **Firewall coexistence (Linux):** in nftables a drop in any table wins over an accept in ours, so an active ufw, firewalld or hand-written ruleset can silently block mesh traffic. subspace uses its own table and never edits others. `subspace doctor` detects other active rulesets and tells the user which port / interface to allow. Amazon Linux 2023 has no host firewall by default; Arch and Debian often do.
- **Tailscale coexistence:** supported during migration, provided `mesh_cidr` stays out of `100.64.0.0/10` (§0). `subspace doctor` warns if Tailscale is installed and the ranges or DNS hooks would collide (both claim `/etc/resolver` entries and resolved per-link domains, but for different domains).

### macOS specifics (day 1)
- **utun as root:** the launchd daemon opens a `utun` control socket directly. This needs root but no Network Extension entitlement, so the client ships as a plain signed binary, not an app bundle.
- **Sleep / wake and network changes:** the daemon watches route-socket (`PF_ROUTE`) events and rebinds its UDP socket, refreshes endpoints and re-runs the PQ exchange as needed. Wake-from-sleep must recover the tunnel without a restart; this is a day-1 acceptance check.
- **DNS:** the `/etc/resolver` file points the mesh domain at the daemon's stub on a loopback address. `scutil --dns` is used by `subspace doctor` to confirm macOS picked it up. These settings are files and preferences that would outlive a daemon that died, and macOS lets any user bind a port below 1024 on the wildcard address, so no port choice keeps others from answering where they point. The daemon therefore starts a DNS watchdog (`subspace dns-watchdog`, a process in a session of its own) that waits for the end of a pipe only the daemon holds; when the daemon ends in any way, the watchdog removes the resolver files, gives the network services their DNS servers back, flushes the resolver cache and exits. It holds a lock in the state directory, so a daemon that starts again sets up DNS only after the previous watchdog is done (round 8, #64).
- **Keychain:** `subspace trust install` adds the root to the System keychain via `/usr/bin/security`, which shows the standard macOS admin prompt. No cgo and no Security.framework bindings.
- **Minimum version:** current and previous major macOS releases. Older versions are not tested.

### macOS release signing (Apple Developer ID)
macOS binaries are signed with **the project owner's Apple Developer account** and notarized, so Gatekeeper accepts them on first launch without any user override.
- **Certificates:**
  - **Developer ID Application**: signs the `subspace` binary (Mach-O), with the hardened runtime (`codesign --options runtime --timestamp`). No entitlements are needed: utun-as-root and `/etc/resolver` don't require any, and Go needs no JIT exceptions.
  - **Developer ID Installer**: signs the `.pkg` that installs the binary and the launchd plist. A flat package can be notarized **and stapled**, which a bare Mach-O can't, so first install works offline.
- **Notarization:** `xcrun notarytool submit --wait` using a keychain profile (`notarytool store-credentials`, app-specific password or App Store Connect API key), then `xcrun stapler staple` on the `.pkg`.
- **Where signing happens:** on the owner's Mac (Apple M6), from a release script in the repo (`scripts/release-macos.sh`). The Developer ID private keys stay in that Mac's login keychain and are **never** exported to CI or any server. CI cross-compiles the unsigned `darwin/arm64` binary (no cgo, so Linux CI can build it) and checks it reproducibly; the owner's Mac rebuilds, compares the hash, then signs and notarizes.
- **Two independent signatures on every release:** the Apple signature (Gatekeeper / OS trust) and the project's own release key (verified by `subspace` self-update, §8). Self-update on macOS checks **both**, plus that the Developer ID Team ID matches the pinned one, so a stolen Apple cert alone can't push an update, and neither can a stolen release key alone.
  - **Not built yet (2026-12):** there is no Developer ID signing or notarization pipeline (`scripts/release-macos.sh` doesn't exist), so `darwin/arm64` releases are unsigned and macOS self-update checks the two release-key signatures only (§8, "As built"). Until the pipeline and the Team ID check exist, a party holding both release keys can push a macOS update on its own.
- **Team ID** is pinned in the client at build time (value recorded in the release runbook, not in this spec).
- **Linux packages** carry only the project release-key signature (detached signature + checksums). Distro packaging (AUR, `.deb`, `.rpm`) is after day 1.

### Server-side platforms
- `hyperspace`: Amazon Linux 2023 on Graviton (§3d). Nothing else is supported for the coordinator.
- `zeropoint`: Linux only (Amazon Linux 2023 or Debian), on a dedicated host (§3e).

### Day-1 acceptance checks (each platform)
1. Install from the signed artifact; macOS installs with no Gatekeeper override.
2. `subspace up` enrolls via device code and hardware key; node appears in the right tranche.
3. Tunnel up with PQ PSK rotating; traffic flows both ways to a peer on each of the other platforms.
4. Tranche ceiling holds: a lower-tranche peer can't open a connection to this node.
5. Mesh DNS resolves short names and FQDNs; other names resolve through the fallback resolvers, then the system's own (or only the system's own with `dns upstream off`).
6. `subspace trust install` makes `curl` / the system browser trust a mesh service cert.
7. `subspace ssh` to a peer with no TOFU prompt.
8. Survives reboot; macOS also survives sleep / wake and a Wi-Fi ↔ wired switch.
9. Runs alongside the existing Tailscale client without breaking either.
10. `subspace down` and uninstall leave no routes, DNS entries, nftables tables or keychain items behind. `logout` and `uninstall` also remove the trusted root (`trust install` records it beside the state, so it is found after the state is reset) and what `ssh setup-host` gave the system sshd: its drop-in, the tranche user CA file and the host certificate, then reload sshd.

---

## 2. Datapath: WireGuard + quantum-resistant traffic guard

**Base layer: standard WireGuard.**
- Linux: kernel WireGuard, configured over generic netlink (OS hook, no `wg` binary). Falls back to userspace WireGuard on `/dev/net/tun` when the kernel module is unavailable (§1a). **Behind NAT** (no public address on any interface) Linux nodes use the userspace datapath by default: kernel WireGuard owns its UDP port, so the daemon can't send or answer hole-punch probes from it, and a kernel node that falls back to a relay would stay relayed. `subspace daemon -kernel` keeps kernel WireGuard anyway (e.g. cloud hosts behind a 1:1 NAT that everyone reaches directly); `-userspace` forces userspace.
- macOS: userspace WireGuard on `utun` (via `PF_SYSTEM`/`SYSPROTO_CONTROL` sockets). **Day-1 platform** (§1a).
- Windows (later): Wintun is a dependency. Either defer Windows or use the OS's native support if it exists by then.

**PQ guard (Rosenpass-style PSK injection).** There is no master secret anywhere in this design.

WireGuard's `psk` slot is mixed into the Noise handshake. The overall result is hybrid: WireGuard's ephemeral X25519 gives classical security, and the PSK gives post-quantum security. Both would have to be broken to read traffic, so the PSK exchange itself can be pure ML-KEM.

**Keys per node**
- **Static ML-KEM-768 key pair**: used *only for authentication*. The private key never leaves the node, and the public key is published through `hyperspace`.
- **Ephemeral ML-KEM-768 key pair**: generated fresh for *every* exchange. Its private key is wiped as soon as the PSK is derived.

**Exchange (initiator I, responder R), run every rotation (v2, 2026-11):**
1. I → R (**Init2**): session id, `epk_I`, `ct_R = Encaps(spk_R)`, I's WireGuard key encrypted under a key from `ss_R`
2. R → I (**Resp2**): `ct_e = Encaps(epk_I)`, `ct_I = Encaps(spk_I)`, `confirm` (R proves it derived the key). R keeps the PSK **pending**; nothing changes yet.
3. I → R (**InitConf**): a MAC from the derived key (I proves it derived the key too). I resends it every second until acknowledged (up to 5 times).
4. R → I (**Ack**): R installs the PSK only on a valid InitConf, then acks; I installs on the Ack and starts a WireGuard handshake. Both: `psk = HKDF(ss_e ‖ ss_R ‖ ss_I ‖ transcript_hash)`; I wipes `esk_I`.

Key confirmation in both directions means a replayed or forged Init costs the responder some CPU but changes nothing (it never installs without InitConf), and a forged response can't cancel an exchange (pending state is kept until success or timeout). From v0.3.0 the Init is also **authenticated before any ML-KEM work**: it carries a timestamp and a MAC keyed from the X25519 static-static secret of the two WireGuard keys; the responder finds the sender by checking that MAC per peer (cheap), rejects stale or replayed timestamps, and only then decapsulates, so junk or replayed Inits cost nothing and can't use up a peer's rate limit. Until v0.5.7 an unauthenticated Init2 was still accepted from peers whose client predated v0.3.0; from v0.5.8 an Init2 without the MAC is never answered. Responders process at most one Init per peer per second, and 20 unauthenticated ones per second in total; fragment reassembly is capped per source address (oldest evicted) and checks each message type's fragment count. From v0.5.11 reassembly keeps two pools: sources a peer is known at (its map endpoints, where it last answered directly, relay addresses) share 256 messages, every other source 128, and a full pool evicts only its own oldest, so junk from many addresses can't push out a peer's half-built message. A Resp2 can't be checked without two ML-KEM decapsulations, and its session id travels in clear, so from v0.5.11 the initiator checks responses within a budget per peer: from the peer's known addresses 8, then 2 a second; from anywhere else 4, then 1 a second, which also count against a budget per source (4 a second) and one for all such sources (32 a second). A response beyond the budget is dropped unchecked; the pending exchange is kept as before. InitConf and Ack find their exchange through an index by session id. Answering Inits and checking responses runs on a worker, in a lane per peer served in turn (two waiting messages per peer at most), so one peer can't hold up the socket reader for the others. None of this changes the wire format. The v1 exchange (steps 1–2 only, R installing on Init) was **removed in v0.5.5**: a forged v1 Init made the responder install a PSK, which let anyone holding two public keys keep a pair of nodes disconnected. Clients older than v0.2.0 speak nothing else, so they get no PSK and no traffic until they are updated. A peer whose client version is unknown or not a release is treated as current (authenticated Init2).

- `ss_e` (ephemeral) gives **forward secrecy**: a later theft of a node's static ML-KEM key does not expose past PSKs.
- `ss_R` and `ss_I` (static) give **mutual authentication**: only the real holder of each static key can derive the PSK.
- The transcript hash binds both WireGuard public keys and both static ML-KEM public keys, which prevents mixing keys across sessions.
- **The traffic keys never pass through the coordinator.** Even someone who fully controls the coordinator (or the AWS account) cannot decrypt traffic recorded in the past. They can only insert themselves into new sessions from then on, by distributing forged public keys.

**Operation**
- Rotation is aligned to WireGuard's rekey (120 s). WireGuard has a single PSK slot, so there is no literal overlap window: a new PSK applies to the next handshake, and established sessions keep running on keys from the previous one until they rekey. The userspace datapath starts that handshake at once when the initiator installs; **the kernel datapath can't be told to rekey** over netlink, so there the new PSK takes effect at the next natural handshake (at most ~2 minutes while traffic flows). A changed static key fails closed immediately (random PSK) rather than waiting for expiry.
- **Retries back off (v0.5.7).** A peer that doesn't answer gets three attempts 5 s apart, then the wait doubles up to 5 minutes; an authenticated message from the peer, or new addresses for it in a map, starts over. Until v0.5.6 every node sent a 2.3 kB Init to up to four addresses of every offline peer every 5 s, forever, which was nearly all of an idle node's traffic. A rotation goes first only to the address the peer last answered from, and to every address if that gets no answer.
- **Fail-closed:** if the exchange fails, the tunnel keeps the last good PSK until it expires, then tears down. It never falls back to a zero PSK.
- **Zeroization caveat:** Go cannot guarantee that GC-managed memory gets wiped, and Go's `crypto/mlkem` and `cipher.AEAD` keep key material in unexported fields: "wiping" an ML-KEM private key or an old WireGuard session only drops the reference; the bytes are reclaimed by the GC, not overwritten. Mitigations are explicit overwrite of `[]byte` key material and core dumps disabled in the daemon. From v0.5.8 WireGuard session keys, the cipher state and the handshake's KDF state are overwritten on expiry, on peer removal and on close (finding #48). `mlock` on key buffers is **not** implemented, although earlier versions of this note promised it. Revisit if Go ships a supported secret-erasure API.

**What the trust chain still relies on**
- **The coordinator's signing key** vouches for each node's static public keys. This protects against impersonation, not decryption.
- That signature is Ed25519 (classical) for now. Breaking it later does **not** decrypt recorded traffic. It only enables a live man-in-the-middle, which needs a quantum computer that works in real time. Move to ML-DSA-65 when it's available, or self-implement it.

**Open questions**
- Should PQ handshake messages ride inside the existing tunnel (simpler) or go out-of-band over UDP (survives tunnel loss)? Leaning toward out-of-band on the same port, with its own message type.
- Rosenpass uses Classic McEliece for static keys (smaller ciphertexts, huge public keys). We use ML-KEM for both, because it's in stdlib, at the cost of slightly larger handshake messages. That's acceptable.

---

## 3. Users, ownership and access scope

**Rule: every node is owned by exactly one user and sits in exactly one tranche. A node can never reach more than its owner's access scope allows, and never more than its tranche allows (§3c).**

### Data model
```
user        id, username (unique, immutable), display_name,
            status(active|suspended), roles[admin|member], groups[],
            enroll_tranches[]          -- tranches this user may enroll nodes into
            created_at
credential  id, user_id (NOT NULL), rp_id, credential_id, cose_alg, pq (bool, derived from cose_alg),
            public_key (COSE), aaguid, sign_count, nickname, status(active|retired|removed),
            position (account-page order), created_at, last_used_at
            -- removed keys keep their row so audit records and node key records still resolve
            -- rp_id stored per credential so a dual-RP migration window is possible (§0)
            -- cose_alg stored per credential so PQ algorithms can be added without a schema change
session     id, user_id, credential_id, auth_class(classical|pq), issued_at, expires_at
group       id, name, members[]
tranche     id, name (DNS label), level (int; 0 = most trusted), exposed (bool), routable (bool),
            gate (bool), relay (bool), description, subnet (carved from mesh_cidr), intermediate_ca,
            ssh_host_ca, ssh_user_ca, created_at
            -- routable: whether zeropoint routes may target nodes in this tranche (§3e); never true at level 0
            -- relay: the one built-in relay tranche (docs/relay.md): no subnet, no SSH CAs
node        id, owner_user_id (NOT NULL), tranche_id (NOT NULL),
            name (DNS label, unique mesh-wide, not reserved), mesh_ip (inside tranche subnet; none for relays),
            os, arch, datapath(kernel|userspace), client_version,
            wg_pubkey, mlkem_static_pubkey, node_cert_serial,
            restrict_scope (optional, may only narrow),
            key_expires_at, last_seen, status(active|disabled|quarantined)
policy      rules: { from: user|group, to: user:<x>/nodes | group:<x>/nodes | node:<id> | tranche:<t>,
                     ports: [proto/port-range], ssh_as: [principals], require_touch: bool,
                     ssh_forwarding: bool }
pinhole     id, from: node|tranche, to: node, ports, reason, created_by, expires_at
            -- ad-hoc way to let a lower-trust tranche open a connection to a higher one (§3c)
route       id, host, gate (zeropoint node | gate tranche), target_node, target_port, upstream_scheme,
            access(public|user|mesh), allowed_users[], allowed_groups[],
            paths[], methods[], body_limit, rate, jail, geo, deny_anonymizers,
            review_at, created_by, status(active|disabled)
            -- a published service on zeropoint (§3e); also the only standing path out of the gate tranche
relay       node_id (a node in the relay tranche, owned by svc-relay), priority, endpoints[] (udp|tls host:port,
            host under relay_domain or an IP literal), serves[] (tranche ids; empty = all), status(active|disabled)
            -- docs/relay.md; relay usage reports are kept in relayusage (last report per relay)
audit       append-only journal (not in snapshots): who, credential_id, auth_class, action, target, before/after, ts
```

### Effective access
- **A connection from node A to node B is allowed only if every one of these holds:**
  1. **Tranche ceiling (§3c):** A's tranche is allowed to open connections to B's tranche, or a live pinhole or active route covers this exact A → B on this port.
  2. **Owner scope:** A's owner (or one of the owner's groups) has a policy rule granting B on this port. *(Routes are their own grant: a route from zeropoint to B counts as owner scope for that port, because creating it already required an admin step-up.)*
  3. **Node restriction:** A's `restrict_scope` doesn't exclude it.
- **The tranche ceiling always wins.** No user policy, group membership or admin role can override it; only an explicit pinhole or route can, and both are scoped to one destination node and port.
- **Servers are owned by a user too.** For shared infrastructure, create a service user (e.g. `svc-infra`) and give it a narrow scope, rather than having ownerless nodes. zeropoint hosts are owned by a service user too (e.g. `svc-gate`).

### Lifecycle
- **Suspend a user:** all of their nodes are removed from every peer's config immediately, their node and service certs are denylisted, and SSH cert issuance stops. Routes targeting their nodes stop serving (fail closed, 503).
- **Delete a user:** blocked while they own nodes. Their nodes must be transferred (`hyperspace node transfer`) or deleted first, which the foreign key enforces.
- **Policy and route changes** are pushed to clients and zeropoint in real time, with a version number. A client or zeropoint instance that misses an update fails closed once its lease expires.

### Storage (clean-room)
- Single-writer embedded store inside `hyperspace`:
  - an append-only log of checksummed JSON records, `fsync`ed on every commit
  - periodic snapshots, and the log is replayed on startup
- Foreign keys and uniqueness are enforced in the store layer, not by convention.
- The audit log and the SSH issuance log are **journal tables**: they are not kept in memory or in snapshots but appended to `journal` in the store directory, rotated at 16 MiB into `journal.NNNNNN`. The newest 16 rotated files are kept, and older ones too while their newest record is less than 30 days old, up to 64 rotated files (1 GiB). When that cap deletes a file less than 30 days old, the log warns and `hyperspace status` shows `audit journal rotating fast` until the next restart (round 8; before, retention was by size alone, so whoever could make many commits pushed out recent history). `hyperspace audit` reads them newest first. Older stores move their audit rows out of the snapshot on first open (`journal.000000`).
- A commit, snapshot or backup that would exceed the 256 MiB frame limit is refused before anything is written.
- Backup = encrypted snapshot + the newest 64 MiB of the journal (`hyperspace backup`). Archive older rotated `journal.*` files from the store directory if you need audit history beyond that.

---

## 3a. Control server sign-in: username + hardware key

**Decision (phase 1):** sign-in uses a username plus a FIDO2/WebAuthn hardware security key. Keys are classical (ECDSA P-256 / Ed25519) **until the sunset date** (§3b). There are **no passwords**: the username only says who you claim to be, and the key proves it.

### Where the sign-in happens
- `hyperspace serve` hosts a small web sign-in page at `https://hyperspace.teammirae.dev` (`{control_host}`; see §0). WebAuthn needs a browser origin the browser trusts, so `control_host` must have a **publicly trusted cert**. This sidesteps the problem of a new machine not yet trusting the internal root CA.
  - The public cert comes either from the operator (`--tls-cert/--tls-key`) or from the built-in ACME client.
  - The internal CAs (§6) are still used for everything inside the mesh.
  - The sign-in page is **never** published through zeropoint (§3e). It keeps its own instance and name.
- WebAuthn settings:
  - RP ID = `hyperspace.teammirae.dev` (`{webauthn_rp_id}`)
  - user verification **required** (key PIN or biometric)
  - resident/discoverable credentials preferred, so the username can be autofilled

### Flows
- **Bootstrap:** `hyperspace init` creates the first admin user and prints a one-time registration link (short TTL). The admin registers their key in the browser.
- **Adding users:** `hyperspace user add <username>` makes a one-time registration link. The user registers their key, and the account becomes active.
- **Enrolling a node:** `subspace up --tranche <t>` shows a short device code and a URL. The user signs in with their key in any browser, **types the code shown on the device** (the link never carries it, so a forwarded link can't get a stranger's request approved), checks the name, tranche and source address (a warning shows when the request came from another network than the browser), and approves with a key touch: an assertion over a challenge that commits to that request (its code and the device's identity key), good for that approval only; a session, however fresh, approves nothing (round 8; until then a session less than five minutes old did). `enroll/start` is rate limited per client address and network, as sign-in is (3 starts at once from a new IPv4 address or IPv6 /64, one more every 20 s up to 10; twice that per /56, four times per /48 or IPv4 /24). At most 10 requests wait per address, 40 per network, 160 per allocation (an IPv4 /16 or IPv6 /32; 6to4 and NAT64 addresses count as the IPv4 address they carry) and 1000 in all; at an address or network cap the oldest waiting request there makes room only once it is two minutes old, otherwise the new start gets 503 with `Retry-After`. At an allocation cap the oldest request of the network (then address) inside the allocation holding the most waiting requests makes room, at any age for a start whose own network there would hold fewer, and once it is two minutes old for one whose network would hold no more; otherwise 503 (round 8 follow-up: before, eight /24s inside one /16, each within its start rate, kept the /16's slots young and every other start from that /16 got 503). The bar is now about 160 networks inside the allocation, one request each and each kept young: then some other starts from that allocation get 503 until a request ages, and once past two minutes another's request can be pushed out by one of those networks taking its turn. Only starts from inside that allocation are affected, and approving within two minutes of the start, or starting again, gets past it. A tie-break by how often each network started requests lately does not help here, as it does for connections: a request is kept for minutes without the client doing anything, so the network that was pushed out is always the one that started longest ago. A start that makes room at its address or network cap is counted without the request it dropped (before, the allocation's check still counted it and could refuse the start). When the table is full, the oldest request of the allocation (then network, then address) holding the most waiting requests makes room, at any age, for a start whose own allocation (network, address) would hold fewer; failing that, the most-represented request past two minutes does (round 8: before, a flood from a few hundred networks, each under its caps, kept the table full of young requests and every other start got 503). A request being approved, or approved and not yet collected, is never dropped. One signed request is taken once: the same signature again (in either ASN.1 form) gets 409 for as long as the request is held, and a new signature with the same identity key replaces that key's waiting request. The ML-KEM key must parse as an ML-KEM-768 encapsulation key, and no other node may hold the device's WireGuard or ML-KEM key. Approving a code a second time (the answer to the first was lost) returns the same node. The node is enrolled **owned by that user, in that tranche**, but only if the tranche is in the user's `enroll_tranches`. `subspace` learns `control_host` from `--server` on first run, and the coordinator keeps it up to date after that.
- **Step-up for admin actions:** `hyperspace` commands that change users, tranches, pinholes, routes, policy, the CAs or ownership need a fresh key assertion (≤ 5 minutes old), even from an already signed-in admin session.
- **Managing keys:** on the account page a user can add a key, rename a key (nickname up to 64 characters, no control characters; empty clears it), reorder their keys, and remove a key. Adding and removing each need a touch of one of the user's keys bound to that act (the new key's registration ceremony, or the key being removed), as SSH and enrollment approvals do; until round 8 a session less than five minutes old was enough, so whoever held the cookie in that window could add a key of their own or remove the user's others. Adding a key is two touches: an existing key approves, then the new key registers. Removing the key the session signed in with ends that session. Removing marks the key `removed` for good: it can't sign in, sessions it signed in end, and it is labelled "(removed)" wherever it appears. The last key that can still sign in can't be removed.
- **Optional `require_touch` on SSH policy:** issuing an SSH cert for a sensitive target needs a live key touch, not just the node's identity.
- **Sign-in for zeropoint routes:** `user` and `mesh` routes (§3e) send the browser here, and the sign-in page returns a short-lived signed assertion to the route.

### Key policy
- **At least 2 registered keys per user** (primary + backup). The server warns until the second one is registered.
- **Optional AAGUID allowlist** (e.g. only specific authenticator models), with attestation verified against vendor roots using `crypto/x509`. Off by default: any key that verifies the user registers, synced passkeys and software authenticators included. `hyperspace serve -attestation-roots FILE` (a PEM file of the vendors' attestation root certificates) asks new keys for direct attestation and refuses any whose "packed" attestation does not chain to one of them; `-allowed-aaguids UUID,...` (only with `-attestation-roots`) further limits new keys to those models. Keys registered earlier keep working; only new registrations and added keys are checked, so turning it on can't lock anyone out of the keys they have (round 8).
- `sign_count` regression is treated as a possible cloned key: the credential is flagged and an admin is alerted. An assertion counts as a regression when its counter is not past the one stored when its challenge was issued. One that is past that but not past the counter stored since (the key signed it before another assertion that was recorded first, as with two tabs) is refused without flagging the key.
- **Recovery:** if a user loses all keys, an admin issues a new registration link. If the last admin loses all keys, open a shell on the coordinator via AWS Instance Connect and run `hyperspace recover` (§3d). The AWS account is the final authority.

---

## 3b. Classical authentication sunset

**Rule:** classical hardware-key authentication is accepted **through the end of `HYPERSPACE_CLASSICAL_AUTH_SUNSET` (UTC)**, and refused from the next UTC midnight onward.

- Default: `HYPERSPACE_CLASSICAL_AUTH_SUNSET=2027-06-30` → the last classical sign-in is accepted at `2027-06-30T23:59:59Z`, and the cutoff is **`2027-07-01T00:00:00Z`**.
- **Classical** = any credential whose `cose_alg` is not a PQ signature algorithm (today: ES256 / EdDSA).
- Comparison is done in UTC on the server clock. The coordinator host must run NTP, and `hyperspace serve` warns at startup if the clock looks unsynchronized.

### What the cutoff covers
At and after the cutoff, a classical credential cannot be used for anything that needs a user's key:

| Action | Effect after cutoff |
|---|---|
| Sign-in (web, `hyperspace login`) | refused |
| Registering a new credential | classical algorithms rejected; only PQ `cose_alg` accepted |
| Step-up for admin commands | refused |
| Device-code node enrollment (`subspace up`) | refused |
| `require_touch` SSH cert issuance | refused |
| Node key re-authorization (key expiry) | refused |
| Sign-in for `user` / `mesh` zeropoint routes (§3e) | refused |
| Existing sessions with `auth_class=classical` | `expires_at` is capped at the cutoff, so every classical session ends exactly at `2027-07-01T00:00:00Z`. This includes zeropoint route sessions. |

**Not affected:** already-enrolled nodes keep working. The datapath, PQ PSK rotation, node mTLS, cert renewal, non-touch SSH cert issuance and `public` zeropoint routes run on node identity or need no user at all, not on the user's hardware key.

### Validation and fail-safe
- **Variable missing:** the default `2027-06-30` applies, and startup logs this explicitly.
- **Malformed value** (anything not a valid `YYYY-MM-DD` calendar date): `hyperspace serve` **refuses to start**. It never falls back silently to "classical allowed".
- **Value changed between restarts:** an audit record is written (old → new, host user, timestamp). Moving the date *later* also logs a warning and posts a notice on the admin dashboard.
- **No "disable" value.** Postponing means writing a later date, which leaves a trace in the audit log.

### Countdown and readiness
- `hyperspace status` and the admin dashboard show:
  - days remaining until the cutoff
  - the number of users with no PQ credential (listed by username)
  - whether every admin has at least one PQ credential
- The sign-in page warns users who have no PQ credential at **90 / 30 / 7 / 1** days before the cutoff, and prompts them to register a PQ key once the server supports PQ keys.
- **Lockout guard:** from 30 days before the cutoff, `hyperspace serve` logs a critical warning daily if *any admin* lacks a PQ credential. At the cutoff that admin can no longer sign in, and only the console path below remains.

### Break-glass after the cutoff
- `hyperspace recover` through an AWS Instance Connect shell still works, because it relies on root on the host, not on a hardware key.
- After the cutoff, `recover` can only register a **PQ** credential for the admin.
- If no PQ authenticator is available at all, the only option is to edit `.env` to a later date and restart, which leaves a trace in the audit log (see above).

### ⚠️ Risk: PQ hardware keys may not exist in time
- The cutoff assumes FIDO2 authenticators with a PQ signature algorithm, plus WebAuthn/COSE support for it in browsers, are available and deployed before **2027-07-01**.
- If they aren't, every user loses sign-in at the cutoff, though the datapath and `public` routes keep running.
- **Review checkpoint (2027-03-31):** confirm PQ authenticator availability, browser support and our own PQ credential implementation. If the ecosystem isn't ready, decide deliberately whether to move the date or accept a sign-in freeze, rather than finding out on July 1.

### Rollout toward the sunset
1. **Now → PQ support ships:** classical only. The countdown is visible.
2. **PQ support ships:** PQ credentials are accepted alongside classical ones. Users are prompted to add a PQ key.
3. **All admins have a PQ key:** checked continuously, with critical alerts from 30 days before the cutoff.
4. **Sunset (end of `2027-06-30` UTC):** classical credentials are refused everywhere, as in the table above. Classical credential rows stay in the store for audit, with `status=retired`.

---

## 3c. Network tranches (trust zones)

**Purpose:** one coordinator, one mesh, but nodes are split into **tranches by how much we trust where they run** (the provider, its jurisdiction, how exposed the box is to the public internet). This replaces the current practice of running several separate tailnets. A compromise in a low-trust tranche must not give a path into a higher-trust one.

### Example tranches (the names and the number of tranches are configurable)

| Level | Tranche | Typical nodes | `exposed` | `routable` |
|---|---|---|---|---|
| 0 | `core` | personal Macs, home/on-prem machines, the coordinator's admin workstations | no | **never** |
| 1 | `cloud` | VPS on major providers with tight security groups (e.g. AWS) | no | yes |
| 2 | `edge` | public-facing servers, cheaper or less-trusted VPS providers, anything serving the internet directly | yes | yes |
| 3 | `gate` | zeropoint hosts only (§3e) | yes | no |

A lower `level` number means more trusted. `exposed` marks nodes that accept traffic from the public internet. It drives warnings and stricter defaults, such as `require_touch` for SSH into them. `routable` marks tranches whose nodes may be published through zeropoint.

### Flow rule: trust flows downhill
- **Same tranche:** allowed, subject to user policy (§3). Exception: nodes in `gate` don't talk to each other.
- **More-trusted → less-trusted** (e.g. `core` → `edge`): **may open** connections, subject to user policy. Replies come back over the same connection (stateful).
- **Less-trusted → more-trusted** (e.g. `edge` → `core`): **can never open** a connection, whatever the user policy says. There are two exceptions, both scoped to one destination node and port:
  - a **pinhole**, which is:
    - one source node or tranche → one destination node, on specific ports
    - given a written reason
    - **mandatory expiry** (max 90 days; renewal is a fresh step-up action)
    - e.g. `edge/*` → `cloud/metrics:9090/tcp` for pushing monitoring data
  - a **route** (§3e): zeropoint → one destination node, on one port, with a **mandatory review date** (max 180 days). Routes are the only standing path out of `gate`, and may only target `routable` tranches.
- Enforcement is on the **destination node** with connection tracking (nftables conntrack on Linux, our own conntrack in the userspace path). A compromised low-trust node can't spoof its way upward, because the higher-trust receiver drops anything that isn't a reply to a connection it opened itself, or a new connection covered by a pinhole or route.

### What isolation each tranche gets
- **Peer visibility:** a node only receives WireGuard config, ML-KEM public keys and DNS records for nodes it is allowed to reach. An `edge` node never learns that `core` nodes exist, their keys, or their addresses (beyond reply traffic). A zeropoint node only learns its route targets.
- **Separate address block:** each tranche has its own sub-range of `mesh_cidr` (e.g. `core` = `10.96.0.0/16`, `cloud` = `10.97.0.0/16`, `edge` = `10.98.0.0/16`, `gate` = `10.99.0.0/16`; never inside `100.64.0.0/10`, §0). A node's tranche is visible from its IP, and filter rules stay simple.
- **Separate certificate authorities:**
  - **one internal intermediate per tranche**, name-constrained to `<tranche>.subspace.teammirae.dev`. An `edge` service cert can never be valid for a `core` name, even if the coordinator has a mis-issuance bug.
  - **one SSH host CA and one SSH user CA per tranche.** Hosts in `core` trust only the `core` user CA (`TrustedUserCAKeys`). An SSH cert that leaks from an `edge` box, e.g. through agent forwarding on a compromised host, is useless against `core` or `cloud` hosts.
- **Relays:** mesh nodes never relay for each other. Relays are dedicated nodes in the built-in `relay` tranche (docs/relay.md), and a node only uses relays whose `serves` list is empty or contains its tranche. Relayed traffic is always WireGuard ciphertext, but `serves` also stops a relay from learning metadata about traffic it shouldn't see (who talks to whom, when and how much).
- **Default SSH posture:** for `exposed` tranches, `require_touch` defaults to on.

### Moving a node between tranches
- **Demotion (toward less trusted, e.g. `cloud` → `edge`):** immediate and admin-only. Peers and filters are recomputed, and the node gets new certs from the new tranche's CAs plus a new name. Demotion into `gate` is not allowed: zeropoint hosts are enrolled there fresh.
- **Promotion (toward more trusted, e.g. `edge` → `cloud`):** **not done in place.** The node must be **re-enrolled with fresh keys** (new WireGuard key, new static ML-KEM key, new certs), with an admin step-up. A box that lived in a lower-trust zone may be compromised, so none of its old key material is carried upward.
- **Quarantine:** `hyperspace node quarantine <node>` keeps the node in its tranche but cuts all of its flows except to the coordinator. Use it on suspected compromise, before demoting or deleting. Quarantining a zeropoint node stops every route it serves.

### What tranches do *not* give you (versus fully separate tailnets)
- **There is one coordinator and one AWS account above every tranche.** If either is compromised, every tranche is exposed. Separate tailnets on separate control planes isolate that layer too; tranches don't.
- Tranches protect tranches **from each other** (a compromised node or a leaked cert in `edge`), not from the control plane. Protecting the control plane is §3d's job.
- **Later option:** run one `hyperspace` per tranche, each in its own AWS account, and federate them, if control-plane isolation is required for a specific tranche.

---

## 3d. Coordinator hosting and trust model

**Decision:** `hyperspace` runs on a **plain, dedicated EC2 instance**, and **every CA key, including the root, lives on AWS**. The root of trust is **access to that AWS account**, gated by **EC2 Instance Connect**. There is no offline root and no hardware-key ceremony. No Nitro Enclaves, CloudHSM or KMS are used for signing.

### Rationale
- The control plane is already the single point of trust: whoever controls the coordinator already controls peer lists, policy, enrollment and every online intermediate. An offline root mainly helps you **recover after** a coordinator compromise without re-rooting, and that benefit is modest at this scale.
- **Recovery becomes cheap.** If the instance is lost, restore the backup + KEK onto a new instance and get the **same root**. Nodes keep their enrollment: one that renewed its certificate after the backup was taken is let back in by its next renewal, for 7 days after the restore (§10, node certificates).
- **No physical ceremony and no root-loss scenario.** As long as the AWS account and the backups exist, the root exists.
- Nitro Enclaves would require a non-burstable instance (≥ 2 vCPU Graviton; no `t4g`) plus vsock plumbing. CloudHSM costs about $1,152/month per HSM. Neither buys much against the realistic risks.

### What the trust model means
- **Anyone with Instance Connect (or equivalent) access to the coordinator instance controls the mesh.** They can issue certificates, add users, change policy and routes, and run `recover`.
- **What they still can't do:** decrypt traffic recorded before they got in. Traffic keys are negotiated node-to-node and never pass through the coordinator (§2). They can only insert themselves into new sessions from then on.
- **Protecting the AWS account is therefore protecting the mesh.** The hardening below is part of the design, not an optional extra.
- **Separate from release signing:** the coordinator never holds the release key or the Apple Developer ID keys (§1a). Compromising the coordinator does not let anyone push a client update.

### Key storage
- **Root CA:** generated on the instance at `hyperspace init`. It's long-lived (e.g. 10 years) and **encrypted at rest** with the KEK.
  - It is decrypted **only while signing** tranche intermediates and the coordinator's own mesh TLS certificate (§5), by the automatic rotation job and at startup, and is wiped from memory afterwards. It is never held in memory by the long-running server.
- **Tranche intermediates, SSH CAs, the coordinator identity key and the route-assertion signing key (§3e):** online, encrypted at rest with the same KEK, and decrypted at startup.
- **Intermediate lifetime:** 90 days, **rotated automatically** by the coordinator about 30 days before expiry. There's no manual step.
- **KEK:**
  - on the instance at `HYPERSPACE_KEK_FILE` (mode `0400`)
  - **escrowed in AWS Secrets Manager** for disaster recovery. That copy is written and read by host tooling (`aws` CLI at provisioning and restore), not by the `hyperspace` binary.
- **Backups:** `hyperspace backup` writes an encrypted snapshot locally, and a host timer uploads it to S3. **The KEK is never in the backup.** An attacker would need both S3 and Secrets Manager access.
- **One signing interface:** all signing goes through a single internal `signer` interface, so the keys can later move into an enclave or HSM without touching the rest of the code.

### AWS account hardening (required)
- **Account root user:** hardware-key MFA. Not used day-to-day.
- **Instance Connect:** only one dedicated IAM role may call `ec2-instance-connect:SendSSHPublicKey` on the coordinator instance, and that role requires MFA. If SSM Session Manager is used, `ssm:StartSession` gets the same restriction.
- **Secrets Manager:** the KEK secret can be read only by the provisioning/restore role, not by the instance role.
- **Instance role:** write-only to one S3 backup prefix, nothing else.
- **No long-lived IAM access keys** anywhere.
- **Guard on the operator's everyday identity (as built, round 7):** a deny-only managed policy. Any session of that identity without MFA, or whose MFA sign-in is older than `AccessMfaMaxAge` (the limit the roles apply), is refused MFA-device and IAM changes; shell access to any instance (EC2 Instance Connect, SSM `SendCommand`/`StartSession`); changes that would silence the alerts (EventBridge rules and targets, SNS subscriptions, topic attributes and data-protection policies, CloudTrail trails); and changes to the resource policies of the release keys, the KEK secret and the backup and trail buckets, and to those buckets' versioning, lifecycle and replication. The operator, restore and release roles are not subject to it; assuming them with a fresh code is the break-glass path. The `us-east-1` IAM alert stack reports changes to its own rules and topic and sends its own daily alive message, because EventBridge rules see only their own region. Topic permissions (`sns:AddPermission`/`RemovePermission`) are refused like the topic's other attributes (round 8).
- **Second guard on the same identity (round 8):** the same two conditions refuse every other way to root on an instance or to its disk, in every region and on every instance and volume: snapshots, images (creating, copying, sharing, exporting), exports, volume creation, clones, attachment and detachment, root-volume replacement and the EBS direct APIs; Resource Access Manager shares and new KMS keys, which together could take a clone out of the account (round 8, second pass); user data and other instance attributes, metadata options, instance-profile changes, stop and start, the serial console; Elastic IP moves; Systems Manager associations, automations, change requests, maintenance windows and service settings; `iam:PassRole`. Also any copy of the KEK secret by its name in any region (read, change, delete, resource policy, replication, promotion of a replica), the alarms and dead-letter queues of both alert stacks, and the root volume key's policy, disabling and deletion. The KEK's resource policy refuses `ReplicateSecretToRegions` to everyone.
- **Third guard, for copies that come back (round 8, third pass):** a policy of its own (`OperatorDiskCopyGuard`, because a managed policy holds at most 6144 characters) refuses the same sessions what would bring a copy of a disk into being or back without a copy call and boot it: `RegisterImage`, `CreateRestoreImageTask`, restores of snapshots, images and volumes from the Recycle Bin, Recycle Bin rules, Data Lifecycle Manager policies, AWS Backup plans, selections and backup, copy and restore jobs, and `RunInstances` with an image or snapshot whose `ec2:Owner` is the account (images of other owners, such as Amazon Linux, stay open). The setup docs check that the account has no lifecycle policy, backup plan or Recycle Bin rule; `AlertInstanceTamper` also reports `RegisterImage` and the Recycle Bin restores. A CloudFormation operation keeps the session it was started with, whose MFA age goes on counting: one that runs longer than `AccessMfaMaxAge` has its guarded calls refused partway.
- **Root volume (instances built with `HardenedInstance=true`, round 8):** encrypted under a customer-managed key that only the operator's identity may use, and only through EC2 (no other principal of the account can open a snapshot; the EBS direct APIs can't read it), kept when the instance is terminated, and with the Systems Manager agent masked at first boot, by a cloud-config `bootcmd` that runs before the agent can start (round 8, second pass: before, a user-data script in `cloud-final` masked it, possibly after it had registered). The image is a fixed id in the stack, never an alias resolved again on update.
- **S3 backups:** readable only by the same provisioning/restore role (a bucket-policy deny, like the KEK's), so an IAM policy alone is not enough to read one.
- **Release keys:** only a dedicated release role may sign, assumable only with recent MFA and with no way to reach the coordinator. The key policies deny `Sign` to everyone else and refuse grants.
- **CloudTrail alerts** (e.g. EventBridge → email/push) on:
  - `SendSSHPublicKey` / `StartSession` / `SendCommand` against the coordinator, and serial-console access
  - `GetSecretValue` on the KEK, and any change to the secret or its resource policy
  - `GetObject` on the backup prefix, and policy or replication changes on the backup and trail buckets
  - every release signature, and any change to the release keys, their policies, grants or aliases
  - copying or re-plumbing an instance: snapshots, images, exports, volume creation, attachment and detachment, stops and starts, user data, metadata options, instance profile, Elastic IP
  - switching the alerts off: the trail, the rules, the topic, the alarms and dead-letter queue that report undelivered alerts
  - grants on and changes to the root volume key
  - any IAM change
  - Rules for read-only calls (`GetSecretValue`, `Sign`) must be in the state that receives read-only management events, and each rule is tested once by triggering it; a rule that can't fire looks like a quiet day.
- **Instance:**
  - only TCP 443 open publicly (sign-in page + node API), and no public SSH port, since Instance Connect works through the EC2 Instance Connect Endpoint or the AWS console path
  - IMDSv2 required
  - EBS encryption on
  - core dumps disabled
- **The instance is dedicated:** a small Graviton instance (a `t4g` is fine) that never doubles as a mesh workload, an `edge`-class box or a zeropoint host, and is **not** enrolled as a mesh node.

### Disaster recovery
1. Launch a fresh instance from the same template.
2. The restore role pulls the KEK from Secrets Manager and the latest backup from S3.
3. Run `hyperspace restore <backup>`, then `hyperspace serve`.
4. The root, intermediates and coordinator identity are unchanged, so nodes and zeropoint reconnect without re-enrollment. A node whose certificate is newer than the backup presents a serial the restored store doesn't know; for 7 days after `hyperspace restore` its renewal is accepted and the newer certificate adopted (v0.5.8, finding #93). Until v0.5.7 such a node was refused for good.

### Revisit if
- the mesh grows beyond a small team, or tranches with genuinely hostile operators are added
- then consider: an offline root (e.g. derived 2-of-3 from FIDO2 `hmac-secret`), signing keys in a Nitro Enclave behind the `signer` interface, or per-tranche coordinators in separate AWS accounts.

---

## 3e. Inbound gate: `zeropoint`

**Purpose:** one dedicated, built-in way to publish a mesh service to the public internet. A service never opens its own public port, holds its own public cert or DNS API token, or runs its own gateway sidecar. It gets a **route** on zeropoint, and zeropoint reaches it over the mesh.

The model is the magic-gate setup behind `*.firewall.themrsung.com`: a public edge, gatekeeper rules, a firewall with per-host path allowlists, and a separate gateway tailnet with a sidecar and egress lock on each service. zeropoint keeps that shape but builds it into subspace, so there is **no second control plane, no per-service sidecars and no Docker hairpin**.

| magic-gate today | zeropoint |
|---|---|
| edge (Caddy) terminates TLS | zeropoint terminates TLS itself (stdlib `crypto/tls`, ACME TLS-ALPN-01) |
| gatekeeper: geo, VPN, rate and jail rules | per-route rules in zeropoint |
| fw: per-host path allowlist | per-route path and method allowlist, default deny |
| separate gateway tailnet (own Headscale; `tag:gate` → `tag:svc-*` ACL with tests) | the `gate` tranche plus routes on the one mesh (§3c) |
| per-service `gate-ts` + `gate-fwd` + egress lock | nothing on the service side: the destination node's filter admits only zeropoint, only on routed ports |
| routes in repo files plus host files; a server-only route was erased by a deploy (2026-10-31) | routes are records in the coordinator store: versioned, audited, pushed |
| `GK_EXEMPT` private ranges; the userland-proxy hairpin is a latent fail-open | no source-IP exemptions at all; the client IP comes from zeropoint's own TCP accept |
| tailnet-presence gate for dart / calendar (tailauthd + gatekeeper, separate design) | built in as the `mesh` access mode (below) |

### Naming
- `gate_domain` = `zeropoint.teammirae.dev` (§0). Routes are published at `<route>.zeropoint.teammirae.dev` (e.g. `calendar.zeropoint.teammirae.dev`).
- Public DNS: a wildcard `*.zeropoint.teammirae.dev` → zeropoint's public address(es). The apex `zeropoint.teammirae.dev` serves only a static landing / health response, never a route.
- Route labels follow the same rules as node labels (§0): DNS label, unique, not reserved.
- **Custom hostnames** (e.g. `calendar.sjun.me`) are a later option: a CNAME to the route name, with the cert issued for the custom name when the route is created.
- zeropoint **never fronts `hyperspace`**. The sign-in page stays on its own instance and name (§3a, §3d).

### Placement and trust
- zeropoint is its own binary (§0a `./zeropoint`). It runs on a **dedicated Linux host** (§1a) next to a `subspace` daemon enrolled in the **`gate` tranche**, which is the lowest-trust, `exposed` tranche and owned by a service user (e.g. `svc-gate`). It never runs on the coordinator instance, and its host runs no other workloads.
- It talks to the coordinator over mTLS with its host's node identity cert, to receive routes and check sessions. It holds **no CA key and no user credential**.
- It reaches route targets as an ordinary mesh peer, over WireGuard + the PQ PSK (§2). Traffic from the internet is decrypted only on the zeropoint host and is re-encrypted onto the mesh immediately.
- **Routes are the only way out of `gate`.** `gate` → anything is upward, so per §3c it can't open connections. A route is a standing, typed grant: one zeropoint node (or the whole `gate` tranche) → one target node, one port. The destination enforces it with conntrack, exactly like a pinhole.
- Routes may target only tranches marked `routable` (default `cloud` and `edge`). **`core` is never routable**, and there is no override.
- Routes carry a **review date** (max 180 days). Renewal is a step-up action. The coordinator warns 30 / 7 / 1 days ahead, and at the date the route stops (fail closed). It is never extended silently.
- **Blast radius of a compromised zeropoint:** the routed ports on the routed nodes, as an HTTP client, and nothing else. It can't see other peers (peer visibility, §3c), can't mint mesh certs, and its SSH certs come from the `gate` CA, which no other tranche trusts.

### Per-route rules
```
route  host                 <label>.zeropoint.teammirae.dev (or custom, later)
       target               <node>:<port>, upstream http | https
                            (https verifies the target's mesh service cert, §6)
       access               public | user | mesh, plus allowed users / groups for user and mesh
       paths[]              prefix allowlist; a route with no paths serves nothing
       methods[]            allowlist
       body_limit           per route
       rate                 per client IP and per route
       jail                 strike threshold and duration
       geo                  country allow or deny list
       deny_anonymizers     known VPN / hosting / Tor ranges
       review_at            mandatory, ≤ 180 days
```
- **Header hygiene:**
  - Strip client-sent `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, any `Zeropoint-*` header and any `__Host-zp_*` cookie before proxying.
  - Set `Forwarded` and `Zeropoint-Client-IP` from the accepted TCP connection.
  - Keep `Host` as the public route name, so apps that derive their origin from Host (like dart's CSRF check) keep working.
- **What upstream can trust:** a service may trust `Zeropoint-Client-IP` **only** when the connection's mesh source is a zeropoint node. The destination filter guarantees that nothing else in `gate` can reach it, so services check the mesh source address, not a header or a private-range rule.
- **Geo and anonymizer data** are CIDR list files parsed by our own code. Fetching them is host tooling (§1). Missing or stale data makes the rule **fail closed** for every route that uses it.
- Jail and rate state is local to each zeropoint instance. Multiple instances don't share it in v1.

### Access modes
- **`public`:** anyone, subject to the route's rules. For MCP and OAuth endpoints called by third parties such as claude.ai.
- **`user`:** the browser needs a zeropoint session for a user allowed on that route.
  1. No session on a top-level navigation → 302 to the sign-in page on `hyperspace.teammirae.dev` (hardware key, §3a; PQ only after the sunset, §3b). Non-navigation requests get 401. A navigation that another route's or another site's page started (`Sec-Fetch-Site: same-site` or `cross-site`) gets a page with a link instead, and no state cookie: the sign-in page posts without a click while the coordinator session lasts, so this keeps one route's page from opening a session on another route for its visitor (round 8). Browsers that don't send `Sec-Fetch-Site` are redirected as before.
  2. After sign-in, hyperspace returns an **auto-submitting form POST** (not a query string) to `https://<route>/_zp/callback`, carrying an assertion signed with the coordinator's route-assertion key: `aud` = route host, `sub`, `nonce`, `jti`, `exp` ≤ 60 s after `iat`. The form submits itself only when the browser comes from that route's own origin (its `Referer`: the gate's redirect and its link page send the route's origin with `Referrer-Policy: origin`) or from the coordinator's own pages (`Sec-Fetch-Site: same-origin` or `none`, or no `Sec-Fetch-Site` at all); a navigation from anywhere else, another route's page included, gets the same form with a button naming the route (round 8 follow-up: before, any page could have the coordinator sign its visitor in to a route while the coordinator session lasted). Gates before this release send no `Referer` from their link page, so a sign-in through it takes that one more click. So does a link from a route's page that sets `Referrer-Policy: no-referrer` (or `rel=noreferrer`), once the route's session has expired: the browser then sends no `Referer` even through the gate's redirect, and the coordinator can't tell it from another site's. That click is accepted: it costs only convenience, and auto-posting without a sign of where the navigation came from is what let any page sign its visitor in.
  3. zeropoint verifies it against the **pinned** key, checks `aud`, `nonce` / `state` from a pre-login cookie, and that `jti` is unused. It then sets `__Host-zp_session` (HMAC, `HttpOnly`, `Secure`, `SameSite=Lax`, TTL default 15 min) and redirects with 303 to the saved same-origin relative path only. The pre-login cookie holds the state with an HMAC binding it to that gate and route, and the callback POST must come from the coordinator's page (its `Origin`; see the zeropoint notes below).
- **`mesh`:** everything in `user`, plus the browser's own device must be a **live, active mesh node** owned by an allowed user. This replaces the dart / calendar tailnet-presence gate.
  - The assertion comes from the device's local `subspace` daemon (a loopback endpoint), signed with its node identity key and bound to `nonce` and `aud`.
  - zeropoint verifies the signature against the node's cert chain, then confirms **live** with the coordinator that the node is active and not quarantined, disabled or key-expired.
  - Off-mesh, quarantined, disabled or expired devices fail at the first step. Re-verification happens at every session renewal, so lost access takes effect within one TTL.
- **For every mode:** no IP allowlists anywhere, a persisted `jti` replay cache, same-origin relative redirects only, and refuse-all if the coordinator's pinned keys or the route config are missing or past their lease.

### Certificates
- Public certs for route names come from the shared ACME client (§0a) via **TLS-ALPN-01** on zeropoint's own 443, as mtc-hs does today, so **no DNS API token lives on the gate**.
- A cert is issued **when its route is created**, never on demand for arbitrary SNI. That stops issuance abuse and rate-limit exhaustion.
- Route names appear in Certificate Transparency logs. Don't publish a route under a name that should stay private. Mesh-internal names never pass through zeropoint.

### Host
- Public ports: 443/tcp (TLS and ACME TLS-ALPN-01) and 80/tcp (redirect to HTTPS only). Nothing else, and no public SSH: admin access is `subspace ssh` from a more-trusted tranche (§7).
- zeropoint runs as an unprivileged user with `CAP_NET_BIND_SERVICE` only, with core dumps disabled.
- **No Docker on the request path.** zeropoint binds the public ports itself, so there is no userland proxy or hairpin to fail open (lesson from 2026-10-31).

### Failure behaviour (fail closed)
- **Coordinator down:** zeropoint keeps serving `public` routes from cached config until the config lease expires, then refuses everything. `user` and `mesh` routes keep existing sessions until their TTL, but issue no new ones.
- **Target unreachable:** 502. No retry against other targets.
- **zeropoint down:** its routes are down. Running two instances behind DNS is a later option (§8).

### Open questions
- Raw TCP / UDP routes (non-HTTP, e.g. SMTP, game servers)? Leaning toward HTTP(S) only in v1.
- For `mesh` access: the local-daemon assertion above needs no extra service, but adds a loopback HTTP endpoint on every client. The alternative is a mesh-only issuer, as in the tailauthd plan. Decide before milestone 11.
- Migrating `*.firewall.themrsung.com` and the dart / calendar plan onto zeropoint, and retiring the gateway Headscale (§8).

---

## 4. Policy enforcement on the datapath

- WireGuard `AllowedIPs` only says which IPs a peer may claim. It has no idea about ports or connection direction.
- **Rules are enforced at the destination node.** The receiving `subspace` daemon drops packets that are outside policy, so a compromised source node can't bypass its own filter.
  - Linux (kernel WireGuard): nftables rules with conntrack on the subspace interface, set over netlink (OS hook), in subspace's own table.
  - macOS, and Linux on the TUN fallback: a stateful filter inside the userspace WireGuard path, before packets are written to utun / TUN. Same `core` policy code, same conntrack semantics.
- Evaluation order for a new connection: **tranche ceiling / pinhole / route → owner scope → node restriction**. A packet that isn't part of an established connection and fails any step is dropped.
- Peers outside a node's policy and tranche ceiling aren't configured as WireGuard peers at all, so they get no handshake and nothing to scan.
- Nodes that may only send replies to a peer (e.g. an `edge` node replying to `core`) do get that peer configured, but their filter allows only established return traffic toward it.
- A route target gets its zeropoint node(s) configured as peers, with new connections allowed **only** on the routed port.
- A cross-platform test suite runs the same policy vectors against both filter implementations (nftables and userspace), so macOS and Linux nodes enforce identical rules. On both, an ICMP error passes as related to a connection only if it comes from the connection's far end (a peer's mesh address) and is addressed to the node's own mesh address; the kernel rules check both with a set of the peers' addresses (round 8; before, they accepted any error conntrack related to a connection, so a peer could end the node's connections to other peers, or on its other interfaces, with errors of its own). On both, ICMP may start a connection only as an echo request (ICMPv6 type 128); other ICMP types arrive only as errors related to a connection. The nftables rule matches the ICMP type (`icmp type echo-request`), as the userspace filter does (round 7; before, the kernel rules admitted any ICMP type from an allowed source).

---

## 5. CLIs

### `hyperspace` (coordinator)
```
hyperspace init [--control-host H] [--rp-id R] [--mesh-domain D] [--mesh-cidr C] [--gate-domain G]
                                    # coordinator identity, root CA, tranche CAs, store, first admin + registration link
hyperspace serve                    # control server (public TLS on control_host; mTLS for nodes and zeropoint); reads .env
hyperspace status                   # incl. tranche summary, CA expiry, route review dates, classical-auth sunset countdown, PQ readiness
hyperspace config get|set <key> [<value>]         # rp_id changes trigger the dual-RP window; .env settings are NOT settable here
hyperspace login                    # admin session via hardware key (browser)
hyperspace user add|list|show|suspend|resume|delete
hyperspace user tranches <username> [+t|-t ...]   # which tranches a user may enroll into
hyperspace user list --no-pq        # users who will lose sign-in at the sunset
hyperspace user key list|revoke <username> [<credential>]
hyperspace user register-link <username>          # (re)issue a one-time key registration link
hyperspace group add|members
hyperspace tranche add <name> --level N [--exposed] [--routable] [--subnet CIDR]
hyperspace tranche list|show|edit|delete          # delete only when empty; --routable refused at level 0
hyperspace pinhole add <from> <to-node> <ports> --reason "..." --expires 30d
hyperspace pinhole list|revoke
hyperspace route add <label> --to <node>:<port> [--https] --access public|user|mesh
                     [--users u,..] [--groups g,..] --paths /p,.. [--methods ..] [--body-limit 1M]
                     [--rate ..] [--jail ..] [--geo allow:KR,..] [--deny-anonymizers] --review 180d
hyperspace route list|show|edit|disable|enable|renew|delete
hyperspace route test <label> <method> <path> [--from <ip>]   # shows which rule allowed/denied
hyperspace node list [--tranche t] [--os o]|show|rename|disable|delete|transfer <node> <user>
hyperspace node demote <node> <tranche>           # toward less trusted, immediate; never into gate
hyperspace node quarantine|release <node>
hyperspace policy edit|check|test <from> <to> <port>   # test shows which step allowed/denied
hyperspace ca status [--tranche t]
hyperspace ca rotate [--tranche t]  # force an early intermediate rotation (normally automatic)
hyperspace audit [--user ...] [--since ...]
hyperspace backup|restore
hyperspace recover                  # host shell only (via Instance Connect): break-glass admin re-registration
```
- Mutating commands require step-up (a fresh key touch). `recover`, `restore` and `init` run only on the host itself.
- `init` and `config set` reject any `control_host` or `rp_id` that falls inside `mesh_domain` or `gate_domain`, any `gate_domain` that overlaps `mesh_domain`, and any `mesh_cidr` that overlaps `100.64.0.0/10` (§0).
- `route add` refuses targets in non-`routable` tranches and routes with no paths.
- There is no `node promote`. Promotion = delete the node + `subspace up --tranche <higher>` with fresh keys (§3c).

### `subspace` (client daemon + CLI)
```
subspace install                    # (root) install the launchd daemon / systemd unit and the CLI socket group; the macOS .pkg runs this.
                                    #   Refuses when /usr/local/bin/subspace, or a directory on its path, can be changed by anyone
                                    #   but root (--accept-writable-bin-dir installs anyway)
subspace uninstall                  # (root) remove daemon, routes, DNS hook, nftables table, the trusted root and setup-host's sshd config
subspace up --tranche <t> [--server hyperspace.teammirae.dev]
                                    # device-code enrollment → sign in with your key → node owned by you, in tranche t
subspace down
subspace logout                      # (root) discard the node's identity; also removes the trusted root and setup-host's sshd config
subspace whoami                     # owner, roles, tranche, effective scope, node FQDN
subspace status                     # control_host, tranche, datapath (kernel|userspace), peers, PQ PSK age, policy version, cert expiry
subspace peers                      # grouped by tranche; one-way peers and zeropoint route peers marked
subspace doctor                     # platform checks: OS / distro, WireGuard path, OS tools present, DNS hook active,
                                    #   other firewalls, Tailscale overlap, clock skew (macOS signature + Team ID: planned, §1a)
subspace cert issue <name>          # → <name>.<node>.<tranche>.subspace.teammirae.dev, tranche CA
subspace trust install|uninstall    # root CA (covers every tranche intermediate); per-OS method in §1a. install records the
                                    #   root beside the state (trusted-root.pem), so uninstall still finds it after logout
subspace ssh [user@]node
subspace ssh server on|off|unguarded|status
                                    # (root to change) the built-in sshd; unguarded runs it even while the mesh address is
                                    #   not shielded from the machine's other networks (guard_error)
subspace daemon                     # foreground mode (launchd/systemd entrypoint)
```
- The daemon and CLI talk over a Unix socket. The CLI is a thin client and runs unprivileged for day-to-day commands; the ones that change trust need root (§1a privileges).
- Node ↔ coordinator traffic uses mTLS with the node identity cert. Hardware keys are only used for user actions, not for routine node traffic.
- Clients pin the coordinator's identity key, not its hostname, so a `control_host` change doesn't need re-enrollment.
- **Enrolled clients never trust the public web PKI for the coordinator.** The coordinator serves the node API on the same listener under two certificates, chosen by SNI: the public one for `control_host` (browsers, first contact) and one issued by the mesh root for `hyperspace.<mesh_domain>` (30 days, renewed automatically, key only in memory). Enrolled nodes and relays dial `control_host` but send the mesh name as SNI and verify only against the root pinned at enrollment, so everything the node API returns (SSH CAs, gate config, renewed and service certs, relay ticket key and denylist) is bound to the mesh root, and a publicly trusted certificate for `control_host` is not enough to impersonate the coordinator.
- **First contact** (`subspace up`, `relay enroll`) can only use the public PKI. Both print a coordinator fingerprint (SHA-256 over the mesh root and coordinator identity key, 128 bits) next to the code; the approval page shows the same value, and the client refuses to pin a root and key that don't match what it printed. A coordinator that sends no fingerprint is refused (v0.5.7, finding #29: leaving it out used to switch the check off). `subspace up --fingerprint F` and `relay enroll --fingerprint F` enroll only with the coordinator whose fingerprint is F, taken out of band (the approval page, or `subspace status` on an enrolled node).
- **An enrollment belongs to the keys it was requested with.** `subspace logout` makes new keys, so it also ends a request that is still waiting for approval; the next `subspace up` makes a new request with a new code. A node stores an enrollment only if the certificate is for its own identity key, and the coordinator checks at issuance that the certificate is for the key the request proved. (2026-11-26: a request approved after a logout left a node holding a certificate for its previous key; every call to the coordinator then failed with `tls: error decrypting message`, and the node record held the previous WireGuard and ML-KEM keys.)
- Clients from before this change send `control_host` as SNI, so the coordinator still answers the node API under the public name. Once every node and relay is updated, start `hyperspace serve` with `-node-api-mesh-only` to refuse node and relay API requests (everything except enrollment) that don't use the mesh name. It stays off by default (decided in round 8): a node or relay that still sends `control_host`, such as a client built from an older interface contract, would lose the coordinator altogether, and the flag protects only against a mis-issued public certificate, which such a client trusts anyway. It does not separate nodes from anonymous connections either: both still share the listener's connection pools (see "Listeners" below).
- The node reports `os`, `arch`, `datapath` and `client_version` to the coordinator at enrollment and on each check-in (§3 data model).

### `zeropoint` (inbound gate)
```
zeropoint serve                     # public listener; needs a local subspace daemon enrolled in the gate tranche
zeropoint status                    # routes served, cert expiry per route, config lease, coordinator reachability
zeropoint routes                    # cached route table and its version
zeropoint jail list|release <ip>    # local jail state
zeropoint data status               # age of geo / anonymizer data files
```
- zeropoint has no commands that change routes. Routes are created and changed only through `hyperspace route` with step-up, so the gate itself can't widen its own access.
- Enrollment is the normal `subspace up --tranche gate` on the host, by an admin, into a service user.

---

## 6. Internal HTTPS certificates (required)

- The **root CA lives on the coordinator instance**, encrypted at rest and used only to sign tranche intermediates (§3d). For every tranche, the coordinator holds an **intermediate** name-constrained to `<tranche>.subspace.teammirae.dev`, with a 90-day lifetime and automatic rotation.
- Every node gets:
  - a **node identity cert** for `<node>.<tranche>.subspace.teammirae.dev` (mTLS to the coordinator), issued by its tranche's intermediate. Its subject encodes the node ID, and extensions encode the owner's user ID and the tranche.
  - **service certs** on request: `subspace cert issue grafana`, giving `grafana.<node>.<tranche>.subspace.teammirae.dev`. A node can only get certs for its own names. zeropoint routes with `upstream https` verify these.
- Short lifetimes (≤ 7 days) with automatic renewal by the daemon. Revocation means letting the cert expire, plus a coordinator-pushed denylist.
- Name constraints keep each tranche's certs inside its own namespace: the `edge` intermediate can't mint a cert valid for any `core` or `cloud` name, or for `hyperspace.teammirae.dev` or `zeropoint.teammirae.dev`. IP name constraints too: the root permits IP SANs only inside `mesh_cidr` (roots created by `hyperspace init` from this version on; an existing root can't gain them without re-enrolling every node), and every intermediate excludes all IP addresses, so even an older root's mesh refuses IP certificates once its intermediates have rotated (90 days).
- These certs are **not** publicly trusted and never appear in Certificate Transparency logs, so mesh hostnames stay private. Public ACME is deliberately not used for mesh names.
- Root trust install is an explicit `subspace trust install` step, never silent. The method is per OS (§1a): System keychain via `/usr/bin/security` on macOS; p11-kit `trust` on Arch; `update-ca-trust` on Amazon Linux; `update-ca-certificates` on Debian. Apps with their own trust stores (Firefox, Node, Java) are listed by `subspace doctor` but not modified.
- Required means the control plane refuses plaintext HTTP, and `subspace` refuses coordinators with untrusted chains.
- The only publicly trusted certs are the one for `hyperspace.teammirae.dev` (§3a) and the per-route certs under `zeropoint.teammirae.dev` (§3e).

---

## 7. Safe SSH (`subspace ssh`)

Goal: no long-lived SSH keys, no TOFU prompts, every session tied to a user, their scope, the tranche boundary and policy.

- `subspace ssh user@node`:
  1. resolves `node` (short name or FQDN) to its mesh IP
  2. asks `hyperspace` for a **short-lived OpenSSH user certificate** (e.g. 5 minutes), **signed by the target's tranche user CA**. It is issued only if the tranche flow rule allows the calling node to open a connection to the target, and the policy grants the *calling node's owner* `ssh_as` that principal on the target. If the rule has `require_touch` (the default for `exposed` tranches, including `gate`), the user also confirms with their hardware key, which must be PQ after the sunset (§3b). A touch also covers the same login again (same calling node, target and principal) until 10 minutes after the touch, for the caller that asked for it only: the touched certificate comes with a random `window_token`, which the node's daemon keeps for the local user (by the socket peer's uid) who asked, never hands to any caller, and adds to that user's later requests for the same login. A request without the token (another local user, or a client before v0.5.11) needs its own touch. The window does not slide with use; it lives in the coordinator's memory only (a restart ends it) and ends early if the approving key is removed or flagged, its owner is no longer active, or the key is classical and the cutoff has passed. An approved request is checked the same way again when it is redeemed. Certificates issued in the window are recorded with `touch_window` and the requesting node as their actor. The cert's key ID records user, node, tranche, target and request ID, and for a touch login the approving credential (`cred=`), with `window=1` when a window covered it.
  3. runs the **system `ssh`** binary (OS hook) with an ephemeral key, `CertificateFile`, and the target tranche's pinned host CA (`@cert-authority *.<tranche>.subspace.teammirae.dev`) in a temp `known_hosts`. The target may be hostile, so agent, X11 and port forwarding, GSSAPI credential delegation, tunnel devices and connection sharing are turned off on the command line (`ForwardAgent=no`, `ForwardX11=no`, `ForwardX11Trusted=no`, `ClearAllForwardings=yes`, `GSSAPIDelegateCredentials=no`, `Tunnel=no`, `ControlPath=none`) whatever the user's `ssh_config` says, each unless the `subspace ssh` command line itself sets it (`-A`, `-X`, `-L`, `-o ForwardAgent=yes` and so on). Bundled short options are read as `getopt` reads them (`-vp 2222`).
- Target hosts trust **only their own tranche's** SSH user CA via `TrustedUserCAKeys`, and present **host certs** signed by their tranche's host CA, so there are no TOFU prompts. A cert for one tranche is useless in another.
- **Certificates are bound to one target and one source.** The principal for login `L` on node `N` is `L@<N's FQDN>`, and every subspace sshd (built-in, or the system sshd after `setup-host`) accepts only `<login>@<its own FQDN>` (`AuthorizedPrincipalsCommand /bin/echo %u@<fqdn>`, run as `nobody`; the FQDN comes with the host certificate). A cert for one host is refused by every other host in the tranche, so `require_touch` and per-node `ssh_as` grants can't be sidestepped through another host whose port is open. The `source-address` critical option holds the requesting node's mesh address(es). Extensions are `permit-pty` only; agent, X11 and port forwarding only where the matching rule sets `ssh_forwarding: true`, and never `permit-user-rc`.
  - **No plain-login certificates (v0.5.7):** until v0.5.6, certificates for a target that looked old (a client before v0.3.0, a version the coordinator hadn't heard since a restart, or a system sshd set up by an older `setup-host`) also carried the plain login, which every such host in the tranche accepted, and what a target looked like was its own report (finding #31). Certificates now carry `login@fqdn` only. A host whose system sshd was set up before v0.3.0 refuses them until `sudo subspace ssh setup-host` is re-run there; `setup-host` also sets `AuthorizedPrincipalsFile none` and checks with `sshd -T` that no other configuration file overrides it, and with `sshd -T -C` that no Match block does for a login as root, the sudo user or any login account in `/etc/passwd` (up to 128), from a peer's mesh address in each tranche; it names the accounts it could not check, and warns when `nsswitch.conf` takes accounts from other sources (sss, ldap and the like), whose users it cannot list; and the built-in sshd doesn't start without the node's name.
- sshd binds only to the subspace interface (optional enforcement via `subspace ssh harden`).
- **Built-in mesh sshd (default on):** the daemon runs its own OpenSSH `sshd` instance (the OS hook, not a reimplementation) on the mesh address, port 41822 or the next free one up to 41837, else port 822 (any local user can bind the high ports and so keep them from the managed sshd; only root can bind 822 on Linux), with its own config, Ed25519 host key, host certificate and tranche user CA under the state directory. The system sshd and `/etc/ssh` are never touched, so `subspace ssh` works on any enrolled node without `setup-host`. Certificate logins only (`AuthorizedKeysFile none`, no passwords). The host certificate renews itself; a cached one serves while the coordinator is unreachable. It stops on `subspace down`, on quarantine and with `subspace ssh server off`, and is not started (or is stopped) while the mesh address can be reached from the machine's other networks (`guard_error`: on Linux the datapath's nftables guard is missing, on macOS the pf guard is missing while IP forwarding is on), unless the node's root ran `subspace ssh server unguarded`; the daemon looks at the guard every 5 s (round 8, #62). Nodes report the port on sync; the coordinator opens it wherever policy grants tcp/22 and returns it with each SSH certificate. `setup-host` remains for using the system sshd instead.
- Audit: the coordinator logs every cert issuance (user, node, tranche, target, principal, TTL).
- Not in scope: reimplementing SSH transport. OpenSSH is the OS-provided hook, present on all day-1 platforms (§1a).
- The coordinator itself is reached via AWS Instance Connect, **not** via `subspace ssh` (§3d). zeropoint hosts **are** reached via `subspace ssh`, from a more-trusted tranche.

---

## 8. Candidate features (not in the original spec — decide)

**Likely required for a working mesh**
- **NAT traversal**: STUN-style endpoint discovery and UDP hole punching. Without it, nodes behind NAT can't connect directly. Day-1 requirement in practice, since Macs are usually behind NAT.
- **Relay fallback**: an encrypted relay (DERP-like) for when hole punching fails. It forwards WireGuard ciphertext only and can never decrypt it, and it is tranche-scoped (§3c).
- **Mesh DNS**: a resolver in the daemon that answers `*.subspace.teammirae.dev`, but only with names that node may reach, hooked into the OS per §1a (macOS `/etc/resolver`; `resolvectl` where systemd-resolved runs; a managed `resolv.conf` block otherwise). Everything else, including `hyperspace.teammirae.dev` and `*.zeropoint.teammirae.dev`, is forwarded to normal DNS unchanged. An answer that comes back naming a mesh name or an overridden name (the owner of any record in the answer, authority or additional section, or a CNAME or DNAME target), or that can't be parsed that far, is replaced by SERVFAIL (v0.5.11): mesh names come only from the map. Query names with a dot inside a label are dropped as malformed.
- **Behaviour when the coordinator is down**: the datapath and PQ rotation keep running on cached peer, policy and cert state. Only enrollment, sign-in, policy and route changes, new zeropoint sessions and SSH cert issuance stop.

**Recommended**
- **Node key expiry**: WireGuard and static ML-KEM keys expire (e.g. 180 days, shorter for `exposed` tranches) and must be re-authorized by the owner with a key touch. **As built (v0.5.8):** keys expire 90 days (exposed tranches) or 180 days after enrollment; `hyperspace node reauthorize <node> [-days N]` on the coordinator extends them, and `hyperspace status`, `node list` and `subspace status` warn at 30, 7 and 1 days. The owner-facing key-touch flow is not built.
- **Ephemeral nodes**: CI runners and containers that auto-delete when they go offline. They're owned by a service user, placed in a fixed tranche, and enrolled with a pre-authorized, short-lived, single-use enrollment key, because CI can't touch a hardware key. Containers will usually run the Linux TUN fallback (§1a).
- **Subnet routers / exit nodes**: advertised routes need admin approval and are scope-checked by owner. A routed subnet inherits the router's tranche.
- **Clock-skew handling**: 5-minute SSH certs, 60-second zeropoint assertions and short leases need a sane time source. Warn or refuse when skew exceeds a threshold. The coordinator's own clock also matters, because it decides the sunset cutoff, pinhole expiry, route review dates and CA rotation.
- **Signed releases and self-update**: binaries signed by the project release key and verified by `subspace` (and `zeropoint`) before updating, with reproducible builds. On macOS the update must also carry a valid Developer ID signature with the pinned Team ID (§1a).
  - **As built (2026-11):** the release key is two AWS KMS keys in the coordinator's stack, Ed25519 and ML-DSA-65; a release manifest (version, per-platform SHA-256 and size, and from v0.5.11 an expiry, 180 days after signing, and a sequence that grows with every manifest) carries both signatures and clients require both. A node remembers the highest sequence it was offered; `subspace update`, `update --check` and `doctor` warn when the offered manifest has expired (no newer release has been offered since: the coordinator may be withholding one) or is older than one offered before. Manifests without expiry and sequence are accepted with a warning until 2027-06-01 and refused after. Only the MFA-gated release role may sign: the key policies deny `Sign` to every other principal (the coordinator's instance role included) and refuse grants, so an IAM policy can't widen it, and every `Sign` alerts. `scripts/publish.sh` signs as that role and uploads with the operator's own session; `hyperspace release publish` re-verifies before offering a release, and serves files only to enrolled nodes. `sudo subspace update` verifies again, swaps the binary (keeping `.prev`), re-execs the daemon in place, waits for it to reconnect and rolls back otherwise; it never downgrades. **Deviation:** macOS updates are verified with the release key only until the Developer ID/notarization pipeline exists.
- **Metrics**: a Prometheus-format text endpoint, which is easy to emit with stdlib only. Include a `hyperspace_classical_auth_sunset_seconds_remaining` gauge, intermediate expiry per tranche, per-tranche counts of flows dropped at the tranche ceiling, node counts by OS and datapath, and per-route zeropoint counters (requests, denials by rule, jailed IPs, upstream errors, cert expiry).
- **Migration from current tailnets**: an import that reads the existing tailnets' device lists and proposes one tranche per tailnet, with nodes pre-assigned. Every node still re-enrolls with fresh keys, and runs Tailscale and subspace side by side until cut over (§1a).
- **Migration from magic-gate**: an import that reads magic-gate's route, path-allowlist and gatekeeper config (`*.firewall.themrsung.com`) and proposes equivalent zeropoint routes for review. Once cut over, the gateway Headscale and every per-service `gate-ts` / `gate-fwd` can be retired.
- **Distro packages**: AUR, `.deb` and `.rpm`, signed with the project release key. After day 1; day 1 ships a signed tarball plus `subspace install` on Linux.

**Later**
- Coordinator HA (leader + warm standby replaying the log)
- zeropoint HA: two or more instances behind DNS, with shared jail state
- Custom hostnames on routes (e.g. `calendar.sjun.me` CNAMEd to a route)
- Raw TCP / UDP routes on zeropoint
- Federation: one `hyperspace` per tranche in separate AWS accounts, for control-plane isolation (§3c)
- An offline root and/or enclave/HSM signing behind the existing `signer` interface, if the threat model changes (§3d)
- Intel Macs (`darwin/amd64`), only if one needs to join
- Compact relay header (planned; [relay.md](relay.md#planned-compact-datadeliver-header)): Data and Deliver frames on the relay's UDP hop name the peer by its 32-byte WireGuard key, so whoever sees that hop sees which keys talk through the relay. A capability-negotiated form would name the peer by a short index the relay assigns per session instead. It changes the frame format, so it waits for a release that ships the capability to relays and clients together; until then the full form stays.
- iOS and Android (NetworkExtension and VpnService are platform hooks)
- Windows

---

## 9. Rough milestones

From milestone 5 on, every client-side milestone is done **on macOS and Linux together**, with the §1a acceptance checks run on all four day-1 platforms. There is no separate "port to macOS" milestone.

0. Repo scaffold in private `team-mirae/subspace` per §0a: `core/ client/ server/ zeropoint/ docs/`, root `go.mod`, `LICENSE` (BSD 2-Clause), README, CI with the dependency-direction check and `linux/amd64`, `linux/arm64`, `darwin/arm64` builds; spec moved into `docs/`
1. Crypto primitives (ChaCha20-Poly1305, BLAKE2s) in `core/`, with test vectors and fuzzing; Noise_IKpsk2 + WireGuard transport against the WireGuard test vectors
2. Embedded store + config variables + `.env` loader (§0) + user/credential/session/group/**tranche**/node/pinhole/**route** model + audit log
3. WebAuthn relying party (CBOR/COSE, P-256 + Ed25519), sign-in page on `hyperspace.teammirae.dev`, bootstrap + registration links, **sunset enforcement and countdown from day one**
4. AWS setup per §3d (dedicated instance, Instance Connect role, KEK escrow, backups, CloudTrail alerts), then `hyperspace init/serve`: on-instance root + **per-tranche intermediates** (KEK-encrypted, auto-rotating), device-code enrollment into a tranche, owned by a user, mTLS
5. Datapath on both OS families: **macOS userspace WireGuard on utun** (incl. sleep / wake and network-change handling) and **Linux kernel WireGuard via netlink** with the TUN fallback; peer sync filtered by **tranche ceiling** + policy; `subspace install` / launchd / systemd
6. PQ PSK exchange (static + ephemeral ML-KEM) + rotation, on both datapaths
7. Destination-side **stateful** packet filtering: nftables conntrack (Linux kernel path) and userspace conntrack (macOS + TUN fallback), pinholes and route grants; shared policy test vectors across both
8. NAT traversal + tranche-scoped relay
9. Mesh DNS (visibility-filtered; `/etc/resolver`, `resolvectl`, managed `resolv.conf`), per-tranche service certs, `trust install` per §1a; `subspace doctor`
10. `subspace ssh` (per-tranche user/host CAs, owner-scoped policy, `require_touch`); macOS release pipeline (Developer ID Application + Installer, notarization, stapled `.pkg`, release-key signature, Team ID pin)

**→ Deployment day 1:** milestones 0–10 done, all §1a acceptance checks passing on macOS (Apple silicon), Arch (amd64), Amazon Linux 2023 and Debian; macOS installed from the notarized `.pkg`; Tailscale coexistence verified on at least one Mac and one Linux node.

11. **zeropoint** (§3e): `gate` tranche, dedicated host on `zeropoint.teammirae.dev`, ACME TLS-ALPN-01 per route, route push + leases, path/method/body/rate/jail rules, header hygiene; `public` access first, then `user`, then `mesh`; geo/anonymizer data; magic-gate route import
12. Key expiry, ephemeral nodes, subnet routes, quarantine, tailnet import, self-update (dual-signature on macOS), distro packages, disaster-recovery drill
13. PQ hardware-key credentials (must ship well before **2027-06-30**; review checkpoint **2027-03-31**)

---

## 10. v0.5.8: what the round-4 fixes changed

One release. Every wire change is optional and negotiated, so v0.5.7 nodes, relays and coordinators, and the sibling clients built from the same contract, keep working; where an older peer leaves a hole open, the item says so. Relay frames and limits are in `docs/relay.md`.

### Node certificates and re-admission (findings #93, #94, #49)
- A node's certificate authenticates every call if it is the current one, or the previous one until the new one is first used and one minute longer.
- `/node/renew` also takes: the current or previous certificate up to **30 days after it expired**; any other unexpired certificate issued to the node that is on record; a retired certificate (renamed, transferred or demoted nodes renew into their new identity); and, for **7 days after `hyperspace restore`**, a chain-valid certificate newer than the recorded one that names the node as the restored record does (adopted, logged, audited as `node.renew.adopt`). Deleted and inactive nodes do not renew.
- A renewal asked again with the same certificate returns the **same chain** for as long as that chain is the node's current certificate: a lost answer no longer locks a node out. A current certificate that is not due gets 429 as before.
- A certificate good for renewing only gets 409 on every other call; 401 means it will never be accepted. The TLS layer requests client certificates and lets one expired within 30 days through the handshake; every node endpoint verifies again.
- Every issued node certificate is on record until it expires. Demotion, transfer, rename and deletion revoke all of them; a rename revokes at once.
- The client treats 401 on sync as "retry later with the certificate on disk", not as the end of syncing.

### Network maps and sync (#36, #37, #104, #105, G2, G5)
- **Reply-only peers** (`may_open: false`) carry only node id, WireGuard key, ML-KEM key or its hash, and mesh addresses: no name, FQDN, tranche, endpoints, PQ port, SSH port or client version. The higher node's handshake teaches the endpoint; when both ends are behind NAT such a pair starts through a relay.
  - **Only between two nodes that send a session token (v0.5.8).** The node without the other's address can't start the key exchange after it starts over; the token is what has the other node start it (see "A restarted node is re-keyed by its peers" below). A v0.5.7 client neither sends a token nor acts on one. Worse, where it holds the lower WireGuard key it keeps an exchange of its own pending that it can send nowhere, and answers nobody else's while one is pending: such a pair had no tunnel for minutes after the node started. So when either node of a pair sends no token, the entry is what v0.5.7 sent (name, FQDN, tranche, endpoints, PQ port, SSH port, client version), still without ports to open and without DNS records.
  - **`hyperspace serve -withhold-from-old-clients`** trims the entry for every pair. Turn it on once every node runs v0.5.8 or later. Until then the trimming protects nothing from a node that poses as an old client by leaving its token out, so finding #37 is closed only with this flag set. With it set, a v0.5.7 node below another one can be without a tunnel to it for minutes after either restarts. The default stays off (round 8): clients built from interface contracts before v0.5.8 are still in use, and turning it on for them is the operator's call. `hyperspace status` lists the nodes whose last reported client is a release before v0.5.8 while the flag is off, and says when there are none left. Automatic switching was not adopted: the reported version is the node's own word, so a node could keep the coordinator in the old mode by claiming an old version.
- **Endpoint candidates**, in order: the node's own endpoints; its relay-seen mappings, only if its NAT is endpoint-independent and (IPv4) on the address the coordinator sees, (IPv6) in the /64 of that address or of an endpoint the node reports; that address with the WireGuard port; addresses peers confirm. An observation never adds an address the node did not report.
- **What a report may name (v0.5.11).** Endpoints, mappings and observations must be unicast with a port, without a zone, outside `mesh_cidr`, and not unspecified, loopback, link-local, multicast, in 0/8, 100.64/10, 192.0.0/24, 198.18/15, 240/4 (which holds 255.255.255.255), 100::/64, 2001:2::/48, or the relay paths `fd73:7562:7370::/48`; IPv4-mapped IPv6 addresses are taken as IPv4. Private addresses (10/8, 172.16/12, 192.168/16, the rest of fc00::/7) are kept: two peers on one LAN reach each other only there, and a peer elsewhere tries them and moves on. A PQ port must be the WireGuard port + 1 or a port from 1024 other than the WireGuard port, and an SSH port 22 or from 1024; others are taken as 0 (none).
- **Report churn (v0.5.11).** A new session token or client version reaches maps 5 times, then once per 5 minutes per node; past that the old values stay while the rest of the report goes through. All of one owner's nodes together make 100 map changes, then one per 2 s, on top of the per-node limit. Changes within 500 ms wake the waiting syncs once.
- **Capabilities.** A client lists what it understands in `SyncRequest.caps`; the coordinator names what it supports in the `Subspace-Sync-Caps` response header.
  - `kem-hash`: a peer's ML-KEM key that the node was sent in the map it holds comes as `mlkem_static_sha256`; the node uses its stored key if the hash matches and asks again with `need_kem` otherwise. Clients without the capability always get keys in full.
  - `report-hash`: an unchanged report may be replaced by its hash (`report_hash`); HTTP 428 asks for it in full.
- **Peer capabilities (v0.5.11).** Each peer entry may carry `caps`, the wire forms the node may use with that peer: `punch2` (send Punch2, and neither send nor answer the old Punch) and `pq-large-fragments` (the two-fragment PQ form). A client that reads `caps` chooses forms by them and not by `client_version`; without them it falls back to the version. With `-withhold-from-old-clients` every peer has both, whatever it reports, and so does every entry without a name (those are made only for pairs that both send session tokens). Otherwise they follow the peer's own report (a session token and a release from v0.5.8 on), so a peer that understates them gets the old forms with its own pairs only.
- `ssh_host_legacy` is accepted and ignored: the coordinator doesn't keep it, and certificates carry `<login>@<fqdn>` only.
- Node API answers carry no store or CA error text: a failure that isn't the caller's own reads "the coordinator could not complete this request" and the detail goes to the log.
- A commit to credentials, sessions, registration links, relay usage, the renewal record or the restore stamp wakes no map long-poll. Map builds are paced per node (one per 3 s, burst 30). The same map is resent once to a node that says it lacks it, then at most once a minute. For 5 s after a start, nodes that hold a map are not sent one.
- Maps carry `relay_tickets` per relay next to the legacy `tickets`, and each relay's `serves`, limited to the tranches the node sees (its own and its peers', as the map names them).

### PQ exchange (§2; #45, #47, #97, #98, #101, P1, P2)
- Reassembly holds 8 messages per IPv4 address, IPv6 /64 or relay address, and 256 in all. Finding an Init's sender by trial MAC has a budget: 4 a second per source, 32 in all.
- A message may come in two fragments of 1200 bytes or three of 1100; both are accepted. The larger form is sent only as the first Init of an exchange to a peer on v0.5.8 or later; a retry uses the old form, and a response uses the form its Init came in.
- A rotation's first Init goes only to the address the peer last answered from **directly**. Any other attempt goes to every address, with the relay as one of them and never the only one while the peer has others. (A v0.5.7 peer holding the lower key still sends its rotations through whichever path answered last.)
- Through a relay, per peer: responses 3, then one per 10 s; Acks the same; own Inits 4, then one per 10 s.
- A message through a relay counts as coming from the relay path of the peer it authenticates as only if the relay delivered it as that peer's: one the relay attributed to another peer never moves where the peer's relayed frames go.
- **Either side can rotate.** The side without the lower key starts a rotation 8 s after it was due. The lower key's exchange still wins a crossing, and it resends its Init to where the peer's came from. This is what keeps a pair rotating when the lower-key side can't reach the other's PQ port (a NAT that forgets an idle mapping within 120 s).
- An authenticated Init, a verified response, or a valid WireGuard initiation from the peer starts the retry backoff over.
- PSK and session ages count time asleep: they are the larger of the monotonic and the wall-clock difference. On wake, on a network change, or on a peer's handshake, overdue work is done at once.
- Failing closed also ends the peer's WireGuard sessions (finding #46).

### WireGuard device, userspace (§2; #48, #57, #99, P4, P6, P11, W1, W3)
- Tunnel MTU is **1280** on every platform (1420 before), and transport padding never grows a packet past it: a full packet is one datagram through a relay and over an IPv6 underlay.
- Timers fire when something is due; there is no periodic tick. A keepalive is sent 10 s after data that nothing answered; a received keepalive is not answered. A timer re-key within 2 s of a due PSK rotation waits up to 3 s for the rotation's handshake instead of handshaking twice.
- Only initiations with a valid mac1 count towards cookie mode. A cookie reply is answered by resending the same initiation with mac2, once.
- Handshake messages are handled on their own goroutine with a queue of 1024; transport packets never wait for a handshake's DH. In cookie mode, initiations with a valid mac2 are limited in two pools (rounds 6 and 7). A source a peer is expected at (its endpoint, a candidate endpoint from the map, an address one of its last 4 confirmed handshakes came from, or its relay address; address and port, round 8: another port on a peer's address, such as a stranger behind the same NAT, is a stranger; so is the peer itself behind a symmetric NAT, from a port none of these name, until a handshake from that port is confirmed by its first transport packet, after which the port is among its last 4) is charged to that peer: one budget for all of the peer's direct addresses and one for its relay address, each a fixed share of 1000 a second (min(20, 1000 / (2·peers + 1)) a second, burst min(5, max(1, ⌊100 / (2·peers + 1)⌋))), so the peers together never exceed 1000 a second and no peer's sources can use another's share. An address several peers are expected at may draw on each of their budgets. Every other source is limited per IPv4 address or IPv6 /64 to 5, then 20 a second, and to 1000 a second in all; that table holds 4096 sources, and a new source replaces the least recently admitted of 8 sampled. An initiation repeated byte for byte from the same source is dropped before any DH (the last 4096 are remembered); its timestamp can't be read without the DH.
- A handshake initiation is answered where it came from, but moves the peer's endpoint, and makes its source one the peer is expected at, only once the session is confirmed by the peer's first transport packet (round 8). An initiation can be replayed, and after a restart the device has forgotten the timestamps that would refuse the replay; a replayed one used to move the endpoint to the replayer until the peer's next packet.
- A packet from a relay address is accepted, and moves the endpoint, only for the peer that address stands for. Handshake answers through a relay: 3, then one a second per peer.
- A session past 180 s by either clock is ended and its keys overwritten.
- A packet for a mesh address no peer has is answered with an ICMP host or address unreachable (up to 10 a second) instead of being dropped silently.
- After 8 failed socket or TUN reads in a row the daemon is told and restarts the session; reads back off up to 1 s.
- WireGuard persistent keepalive (25 s) goes only to peers that may open connections to a node without a public address.

### Userspace filter and kernel rules (§4; #61, P5)
- TCP lifetimes in the userspace filter: 24 h once packets went both ways, 15 min unanswered, and 30 s after each packet this node sends once a FIN was seen. A connection the remote side opened is established only when it completes the handshake (sends something after this node's SYN-ACK); until then it lives 60 s past this node's last packet. The remote side alone cannot extend a flow.
- The userspace datapath drops this node's own packets on a connection the rules stopped allowing.
- The kernel datapath replaces its nftables table when its contents change or another program changed the ruleset, not on every map. It looks every 3 s, and whenever status is read, whether another program committed to the ruleset since its own commit, and installs the table again if so, without waiting for a map. A table that was gone (a flushed ruleset) is logged; one that can't be put back is the status guard error. The Linux userspace datapath does the same for its guard table (the drop of the mesh address on other interfaces), which before round 8 stayed gone after a flush while status showed it in place. On macOS the guard is a pf anchor, `com.apple/000.subspace`, which the stock `/etc/pf.conf` evaluates (`anchor "com.apple/*"`), so nothing in it is edited: for each mesh address, `pass in quick on lo0 ... no state` and `block drop in quick on ! <utun> ... to <address>`. pf goes through the anchors under `com.apple` in the order of their names and stops at the first quick rule that matches, so the name sorts before Apple's own (`200.AirDrop` and on): a pass quick rule in one of those can't let a packet for the mesh address in from another interface before the guard has refused it. The daemon enables pf with a reference of its own (`pfctl -E`, given back with `pfctl -X` on close; a killed daemon's reference, kept in `/var/run/subspace-pf.token`, is given back by the next start, and `RemoveLeftovers` empties the anchor; a start and `RemoveLeftovers` also empty `com.apple/subspace`, where pre-release builds put it), but not while the main ruleset doesn't evaluate `com.apple/*`: that would only switch on someone else's rules. Every 10 s it checks that pf is enabled, the main ruleset still evaluates `com.apple/*`, the anchor holds the rules and pf skips no interface but `lo0` and the utun (`set skip`); if not, it loads the rules again, with a new reference if pf was disabled (`pfctl -d` drops them all). That is logged, and a guard that can't be installed is logged once per reason. After another program removes the guard it is missing until the next check, up to 10 s; and connections pf already keeps state for are not checked again when the rules load. Rules the main ruleset evaluates before `anchor "com.apple/*"` (a custom `/etc/pf.conf`), and `rdr pass`/`nat pass` rules, are outside the guard's reach; only the stock, unrestricted `anchor "com.apple/*" all` line counts as evaluating it. Without the anchor the kernel's own check (`check_interface`) still applies, but XNU skips it while the Mac forwards (Internet Sharing, Docker, a VM's shared network), so the guard error is set only when the anchor is missing and forwarding is on or `check_interface` is off (round 8, #62).
- The kernel datapath limits each peer address to 4096 connections through the interface (`ct count`, the userspace filter's per-peer share of its flow table); a new connection beyond that is dropped. The count starts over when the table is replaced (a change of rules, peers or address, or another program's commit to the ruleset, after which the table is installed again), not when the lease below is renewed; on a host where other programs commit often, it bounds the connections opened since the last commit.
- **Lease.** The kernel datapath's table passes nothing through the interface, either way, once its lease has run out by the kernel's wall clock. The daemon renews it every minute for 10 minutes ahead (`datapath.Options.Lease`), by changing one element of the table. Kernel WireGuard and the table outlive the daemon: one that died and was not started again (a unit that gave up restarting) used to leave every peer reaching the node with its old keys and old rules, and no one to apply revocations; now that stops 10 minutes later at most. Under the systemd unit it stops at once: once the daemon has stopped, for whatever reason, the unit's `ExecStopPost` (`subspace service-stopped`) deletes the interface and the table and restores the system's DNS, as a clean stop does, unless a daemon still answers on the socket (one run by hand); a failure there neither fails the unit nor holds up `Restart=always` (round 8, #112). A daemon does not start while another one answers on its socket: it exits with status 3 before it touches anything, and the unit does not restart on that status (`RestartPreventExitStatus=3`), so `systemctl start subspace` beside a daemon run by hand leaves the unit failed with the reason in its log, instead of a second daemon taking over the socket and fighting the first for the interface. The lease stays for everything else (a unit that gave up, a daemon run outside systemd). A daemon that starts again replaces the interface and the table. A kernel without `meta time` or `connlimit` (before 5.4) gets the table without the lease and the per-source limit, and the daemon logs it.
- **Unreachable routes beneath the mesh ranges.** On Linux (both datapaths) each mesh range also gets a route of type unreachable with metric 2147483647, which is not used while the interface's own route is there and stays when the interface goes. A daemon that exits, crashes or restarts takes the interface and its routes with it; until the next one has routed the ranges again, mesh addresses used to follow the default route. `subspace down`, logout and `subspace uninstall` remove them (uninstall, with the daemon gone by then: the routes to the ranges of the network map the node kept, in the main table at that metric, and no other unreachable route, whatever its metric; a node with no kept map, or one its pinned coordinator did not sign, has none removed); a stop, restart or crash of the daemon leaves them, and otherwise they go with a reboot or `ip route del unreachable <range> metric 2147483647`. macOS has no equivalent yet: there a mesh address follows the other routes while the daemon is down.

### Mesh DNS and the client on its host (§0, §1a; #53, #54, #63, #64, #110, #113, P9, W2)
- The stub listens on TCP as well as UDP on each address, or not at all; no DNS hook is installed for an address it could not bind both on.
- Resolvers in a list are raced: the next is asked when the one before fails or after 250 ms, and the list gets its timeout once (1.5 s for the fallbacks, 3 s for the system's own). A resolver that does not answer is left out and probed with a query of the stub's own at once and after each 30 s pause.
- At most 256 forwarded UDP queries and 64 TCP connections are in progress.
- While failed closed, the short names the last map made resolvable answer NXDOMAIN.
- A daemon that died holding the system's DNS has it restored by the next daemon process and by `subspace uninstall`, on Linux under the systemd unit at once by its `ExecStopPost` (systemd-resolved's per-link settings go with the deleted interface), and on macOS at once by its DNS watchdog (§1a). On Linux the stub listens on `127.77.0.53:53` with systemd-resolved as with a managed `resolv.conf` (until round 8 resolved was pointed at `127.0.0.1:53530`, which any local user could bind while a dead daemon's interface and its per-link settings remained); `subspace doctor` warns when `net.ipv4.ip_unprivileged_port_start` makes port 53 bindable by everyone. On macOS a network service that no longer exists is dropped from the saved state, one whose DNS was changed since is left alone, and the tools run only when the system's network preferences changed.
- OS tools run by absolute path or from the system directories, never through `PATH`. `trust install` on macOS trusts the root for TLS and the basic policy only.
- The state file is synced before and after its rename. The macOS log is 0640 (root, group `admin`) and rotated at 16 MiB (`subspace daemon -log FILE`). CLI output escapes control, C1, bidi and format characters. `cert issue` refuses an output directory other users can write to unless it is the caller's own. `update` and `install` sync the binary before the swap.
- The Linux unit keeps its capabilities: the two this spec names in §1a are not enough for the stub's port, systemd-resolved's file and the CLI socket's group.

### Coordinator: store, sign-in, listeners (§3, §3a, §3d; #41–#44, #65–#69, #86, #92, #106, #123)
- No store call takes the state lock a second time: `Watch`, `Seq` and journal reads are lock-free, so a commit can no longer freeze the coordinator between two nested reads (finding #92). `/healthz` answers 503 when the store does not answer within 2 s, refuses commits, or the coordinator reports a problem of its own.
- A failed snapshot does not fail the commit: the store logs it, `hyperspace status` shows it, and it retries after a minute, doubling to an hour.
- **Backups** carry their store sequence and snapshot time in a sealed header and are named after the snapshot time. `hyperspace restore` prints both and, with `-newer-than`, refuses an older backup unless `-allow-older` is given. v0.5.7 cannot restore backups made by v0.5.8; older backups still restore. `hyperspace backup` keeps the newest 30 backups in its directory (`-keep N`, 0 for all), and publishing keeps the newest three releases and always the one on offer.
- **Sign-in.** A user holds at most 10 keys and adds at most 5 in 24 hours. Issuing a registration link voids the user's earlier unused ones. Suspending a user deletes their sessions and voids their links. A step-up replaces the session and its cookie. Expired sessions and used or expired links are deleted hourly. The decoy credentials of unknown usernames stay the same across restarts.
- **Limits.** Without a session: 6 ceremony starts at once per new address, one more every 2 s up to 30, and four times that per /24 or /48. Pending ceremonies: 16 per address, 64 per network, 8 per signed-in user; one younger than a minute is never dropped for room. Per user: 30 changes, then one per 30 s. All answer 429 and reset at restart.
- **Listeners.** TLS 1.3 only. API request bodies have 15 s to arrive. Each listener keeps three connection pools (v0.5.11):
  - *Node pool:* connections whose TLS handshake showed a node certificate that verifies (nodes, relays, gates) and, at the first request, is the current, unexpired certificate of a node still on record (round 6: deleted nodes, retired certificates and renew-only certificates in their grace period are served as anonymous connections); at most 8 per node. At most 1024, and 64 per client address (`-max-conns`, `-max-conns-per-client`). Anonymous connections can't take these slots; a certificate connection that doesn't fit is served as an anonymous one. They keep the server's 2-minute idle timeout.
  - *Anonymous pool:* every other connection once it has made its first request (browsers, enrollment, `/root`). At most 1024, and 8 per client address (`-max-anon-conns`, `-max-anon-conns-per-client`). Closed after 15 s idle, at the first idle moment after 1 minute, and after 5 minutes whatever they are doing, and as soon as one write of a response to them has made no progress for 15 s (the client takes none of it: over HTTP/2 a stream given no flow-control window, over HTTP/1 a response it doesn't read; on HTTP/2 the response is flushed and timed when the handler returns, so it carries no `Content-Length` unless the handler set one). A request that waits before it answers (a long-poll) is not timed while it waits. When the pool is full a newcomer displaces the connection idle longest (or, if none is idle, an active one past a minute; failing that, the oldest of the network, /24 or /48 first and then narrower, holding the most anonymous connections, if the newcomer's own would hold fewer even with it counted); when a client is at its own limit, it displaces that client's own (round-8 follow-up: before, connections kept active by a response never taken, each replaced before a minute, held the whole pool from 32 /24s; now that takes as many networks as the pool has slots, each connection lasting 15 s).
  - *Pending:* connections before their first request (TLS handshake), a quarter of the anonymous total (256), closed after 15 s. Per client they get the larger of the two per-client limits (64 by default), so every node behind one address can reconnect at once after a restart (round 7; before, the anonymous 8 applied and nodes behind one NAT closed each other's handshakes for minutes). A quarter of the pool (64) is kept for addresses that hold a node-pool connection or held one in the last hour; other connections can't take those slots or displace their holders, except from node addresses holding more than the reserve. Room for a newcomer comes from the network holding the most pending slots (widest prefix first), and within one address from a connection that has sent nothing before one in its handshake. A newcomer whose network would then hold more than that network is refused rather than displacing anyone. Between two networks (/24 or /48) that would hold as many, the one that has lately opened more pending connections that held their slot gives way (a count per network that halves every 10 minutes; a connection that leaves the pending pool by its first request, whatever happens to it next, is taken back off it by the share of 2 s it did not spend pending, so a quick handshake counts next to nothing and one that waited 2 s or more counts in full, as does one closed while pending; round 8 follow-ups: it used to be taken off in full at the first byte of a request, so one byte on every held connection kept a network's count near nothing, and then only at the connection's first idle moment, so clients that close after their answer, such as HTTP/1 `Connection: close`, and connections refused at a full anonymous pool counted in full). The counts of the 262,144 networks counted most recently are kept (16,384 until the round-8 follow-up). So an attacker opening every connection from a network not counted yet ties with every newcomer and keeps the general slots only for as long as it has such networks (each network's second connection is already counted: at the slowest redial that holds the general slots, about 15 networks a second, 65,536 /48s last a little over an hour), and for good only with more than 262,144 networks. On a tie the newcomer is refused; a connection pending for more than 5 s gives way to anyone (rounds 6–8; until v0.5.12 the oldest overall gave way, after round 6 it still did once every connection came from a /24 or /48 of its own, and after round 7 every tie was refused, so one connection per /24 from 192 /24s, reopened every 4 s, kept every newcomer out). New connections are also rate-limited per prefix: a burst of 64 (at least `-max-conns-per-client`) and 8 a second per address, four times that per /24 or /48; one over the rate is closed on arrival and displaces nobody. An address counts as a node address for the last 4 addresses of each node, and of those for as many of all the nodes of one owner as the owner has nodes, up to half of the reserve (32), and at least a quarter of it (16), connected now or not; past that, the owner gives up the oldest address of its node with the most (a node's certificate shown from more addresses doesn't make them all node addresses, and neither do one user's many nodes: round 8 follow-up, sixteen nodes of one member held the whole reserve; a flat 16 per owner then left an owner with more nodes than that with only 16 of them sure to get back in after a restart under attack). An owner with more than 32 nodes has the rest compete like any newcomer then; to protect more, split them over owners or raise `-max-anon-conns` (the reserve is a sixteenth of it). The node addresses are saved in `node-addrs.json` in the data directory every minute and at shutdown and read back at start, so the reserve works right after a restart (round 8; before, it started empty). A missing or damaged file starts it empty.
  - Per-client limits count an IPv4 address or IPv6 /64; a /56 gets twice as many, a /48 or IPv4 /24 four times. A 6to4 (`2002::/16`) or NAT64 (`64:ff9b::/96`) address counts as the IPv4 address it carries, here and in every other per-address limit. A full pool (refused, displaced, or a node served outside its pool) is logged once a minute as `connection pool full`.
- **Startup.** `hyperspace serve` refuses to start unless the KEK is mode 0400 and owned by the user it runs as, and `.env` is owned by root or that user and not writable by group or others. Every directory above `.env` and the KEK, and the backup upload hook (`backup-upload` next to `.env`, if present: a regular file), must be owned by root or that user and not writable by group or others (sticky directories such as `/tmp` excepted). Host commands that open the store themselves check the same. It warns when the clock looks unsynchronised.
- **Install.** `hyperspace install` runs `useradd` and `systemctl` from the system directories, never through `PATH`, creates its directories in Go, and writes the binary and units through a new temporary file that is synced before it is renamed into place. The backup unit runs with the server's sandbox (`NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, no capabilities, `ReadWritePaths=/var/lib/hyperspace`); rerun `hyperspace install` to update the unit on an existing host.
- A v0.5.7 coordinator refuses a store written by v0.5.8 (new tables): rolling back means restoring a backup from before the upgrade.

### Coordinator: enrollment, policy, host commands (§3c, §5; #55, #74, #85, #86, #89, #126)
- Approval gives one generic refusal for an unknown tranche, a tranche not permitted, or a name held by another user. `enroll/start` refuses a request whose Origin is not the coordinator's. A user owns at most 100 nodes.
- Nothing opens out of a gate tranche but a route. Nodes cannot be moved out of a gate tranche, and a route's target cannot be moved to a non-routable tranche.
- The audit actor of a host command is the control socket's peer, not what the client claims.
- With the server stopped, a host command run as root continues as the owner of the store directory (and refuses if it can't switch), and checks `.env` and the KEK as `serve` does. `release publish` publishes the manifest and signature bytes it verified, reads nothing through a link out of the source directory, and builds the copy in a fresh directory.
- `ssh_as` and requested principals must be POSIX login names. `hyperspace node restrict` sets `restrict_scope` (`self`, `user:`, `group:`, `node:`, `tranche:` targets; only the empty scope means unrestricted).
- Route rate, jail and methods are checked when a route is stored; an active route whose stored rules don't parse is left out of the gate configuration and shown as NOT SERVED.
- New host commands: `hyperspace node reauthorize <node> [-days N]`, `hyperspace node restrict`, `hyperspace backup -keep N`, `hyperspace restore -newer-than … [-allow-older]`.

### SSH (§7; #51, #107)
- A touch approval is one key ceremony bound to the request (id, source, target, principal). A session, however fresh, approves nothing, and an approval creates no session.
- If the store cannot record an SSH certificate, the certificate is still issued, its full record goes to the process log at error level, and the coordinator reports itself unhealthy until restarted.
- `setup-host` checks `sshd -T -C` for each local login user.

### Gate configuration and releases (§3e, §8; G3, G4)
- Gate configuration is a long-poll when the request names the version and lease held: answered on a change or at half that lease, 204 at the deadline; one poll per gate node. `GateConfig.Version` is a digest: compare for equality only.
- Routes gain `cross_origin` and `compress` (public routes only).
- Release binaries are also stored gzip-compressed and served that way to clients that accept it; hashes are over the decoded bytes. The download has its own timeout.

### The client daemon (§1a, §5; #40, #90, #93, #109, #111, #112, P1, W1)
- **Enrollment.** While an enrollment waits for approval, `subspace up` with no arguments returns it; with the same arguments it returns it after comparing a given fingerprint with the one shown; with other arguments it ends that request and starts a new one. An empty `--fingerprint` is an error. Status sent to callers that aren't root omits the pending code and URL. While it waits, a poll that gets no answer, a 429 or a 5xx is retried (wait doubling to 30 s, or `Retry-After`) until the request expires; only approval, denial, expiry or another answer about the request ends the wait (round 7).
- **The CLI socket** reads at most 64 KiB per request, allows 10 s to send it and 30 s per call, and serves 16 root, 32 group and 8 gate connections at a time.
- **Sync never ends.** On 401 the node fails closed and asks again: at once if the state holds another certificate, otherwise after a jittered wait from 30 s up to 15 minutes. On 409 it renews, then asks again. A failed sync (or failed renewal, refused map, or a "no change" answered within 5 s) is followed by a jittered wait from 1 s up to 1 minute (decorrelated jitter), or the coordinator's `Retry-After` if longer. That wait is not cut short by anything asking for a sync, except a change of network after a sync that got no answer or a 401 (round 7; before, a resync queued by a renewal skipped the wait, and a rate-limited renewal made the node loop at thousands of requests a second). Syncs start at least 1 s apart. The same sync error is logged at most every 5 minutes.
- **System sshd (`setup-host`, round 6 and 7).** The daemon keeps the drop-in bound to the node's current name and tranche CA. On a rename it fetches a new host certificate and user CA; if that fails it empties the user CA file (retried every 10 minutes by the clock, also with the built-in sshd off). If even that fails, it logs at every try that the old CA is still trusted and an administrator must act. A `--mesh-only` ListenAddress follows the mesh address configured on the interface and is never set to an address the host lacks (the CA is emptied instead, without a reload). The host certificate is renewed 7 days before it ends (or at half its life if shorter); a failed renewal keeps the current one.
- **Renewal** runs 3 days before the certificate's end (or at half its life if shorter), one at a time; failed renewals retry after 1 minute doubling to an hour; a `Retry-After` on a refused renewal lengthens the wait.
- **A restarted node is re-keyed by its peers.** Each daemon session sends a random token (`instance`) with its report. The coordinator passes it to the peers that may open connections to the node; when it changes, they replace the PQ PSK at once. A node that may only answer a peer has no address to start that exchange from, so without this the pair had no tunnel until the next rotation.
  - **The peer also starts the WireGuard handshake.** When the new PSK is installed, the peer that saw the restart drops its old session with the node (kernel WireGuard keeps sending into it otherwise) and sends one datagram to the node's mesh address, UDP port 9, so that its WireGuard handshakes at once. The restarted node has no address to handshake to, so a connection on which only it has something to say would otherwise wait for the peer to speak. Nothing listens on that port, and the node's filter drops the datagram unless its policy admits it.
  - **An update counts as a restart.** A token seen for the first time says nothing (the peer's own session may be the new one), so a node updated from a client that sent no token (before v0.5.8) is recognized by its client version, which the same maps carry: another version than the one before means its daemon started over.
  - **A v0.5.7 node sends no token and acts on none.** That is why its pairs keep the full entries (see "Reply-only peers" above): it starts the exchange itself, as before. With `-withhold-from-old-clients` set while v0.5.7 nodes are still present, such a pair can be without a tunnel for minutes after either node restarts.
- **Leases.** A lease is over when the wall clock reaches its end, or when the time it had left on arrival has passed on the monotonic clock, whichever is first.
- **Mesh ranges** must be canonical, /8 or narrower, and private from first address to last; peer and self addresses outside them are ignored and named in the status error. A mesh address the map gives to two peers, or to a peer and this node, leaves every peer holding it out of the configuration; they are named in the status error and logged. Fallback resolvers that are loopback or inside the mesh are refused.
- **Applying a map.** Each step reports failure; what failed is shown in status and retried after 2 s doubling to 5 minutes. A tunnel that failed to start is retried after 1 s doubling to 5 minutes.
- **Sleep and network change.** The daemon notices a sleep (the wall clock ran 10 s or more ahead of the monotonic clock) and a change of its addresses or default route, from the routing socket on macOS and rtnetlink on Linux, with a look once a minute as fallback. Either starts over what a pause breaks: a new control connection and a sync, relay registration, the direct-path search, due PQ exchanges, WireGuard sessions past their time, and a lease that ran out meanwhile.
- **No fixed tickers.** Maintenance sleeps until its next deadline. The path loop looks every second only while data passes, a peer is being tried or a kick is recent, and otherwise every 30 s (5 s on kernel WireGuard, where the daemon sees nothing as it happens); not at all with no peers. sshd is reconciled when it exits or a setting changes; the DNS hook is checked when the system reports a change and every 5 minutes.
- **Status** gains `route_errors`, `guard_error` and `key_warning` (from 30 days before the node's keys end). The managed sshd is not started while the mesh address is not shielded from other interfaces (from round 8 on macOS too, where it used to run with the guard error shown; a Mac that forwards is shielded by the pf anchor), unless `subspace ssh server unguarded` (round 8, #62).
- **Public address.** `subspace status` and `subspace peers` show where this node is seen from outside, each address with who says so: the coordinator (the map's `self.public_addr`, the source of the node's sync; status `public_addr`) and every registered relay (its `mapped`). Nothing is asked of anyone for it and no third party is involved. Each is that party's claim: sources that disagree are shown apart, an address only its own network reaches is marked as not public, and none is known is said as `unknown`. The address is printed from its parsed form; one with a zone, unspecified or multicast is left out.
- **Install (round 8, #90).** `subspace install` refuses when the binary the service runs as root (`/usr/local/bin/subspace`), or a directory on its path, belongs to a user other than root or can be written by a group other than root's or by everyone (Homebrew's `/usr/local/bin` on Intel Macs); `--accept-writable-bin-dir` installs anyway, with a warning. `update` warns and `doctor` reports the same. The install text says that the CLI group's members act for the node, with its owner's SSH rights.
- **Updates.** `subspace update` orders versions with `release.Order`: the offered version must be a release, and a running version that can't be placed is refused unless the daemon was started with `-allow-dev-update`.
- **The gate socket** holds a call that names the configuration version the daemon last handed out until the coordinator has another, and answers `unchanged` otherwise.

### zeropoint (§3e; #39, #72–#75, #88, #91, #114–#116, P8, G8)
- **Limits are per route and per client**, never across routes: rate, in-flight cap, strikes and jail. A client is an IPv4 address or an IPv6 /64; an IPv6 client also counts toward its /56 and /48, which get 4 and 16 times the route's allowance. A 6to4 (`2002::/16`) or NAT64 (`64:ff9b::/96`) address counts as the IPv4 address it carries, here and in the connection limits, as on the coordinator (round 8; before, each IPv4 address was a /48 of its own there). A route serves at most twice its burst (at least 16) requests of one client at a time; streams and WebSockets hold a slot while open.
- A strike is a path or method the route doesn't serve, a non-canonical path, or an oversize body. Being over the rate or the in-flight cap is one strike per jail window. A request the browser marks as sent by another site's or another route's page (`Sec-Fetch-Site: cross-site` or `same-site`) is refused as usual but is never a strike, so a web page can no longer get its visitors jailed.
- A route whose rate or jail can't be parsed answers 503 and is logged once (it used to fall back to the defaults). A route whose host is not one label directly under the gate domain is not a route. `zeropoint routes` lists both with the reason.
- A request body may stall 60 s between reads and a response 60 s in a write. Over a whole body or response, the time spent waiting on the client may not exceed 60 s plus 1 s per 2 KiB moved (round 6); time spent waiting on the upstream doesn't count. An upstream may take up to 5 minutes to send its response headers (`-upstream-header-timeout`; round 7), and once it has, it may stay quiet for as long as it likes, so long polls and quiet streams are unaffected up to that limit. Past the first minute, only 64 requests of one site (an IPv4 /24 or IPv6 /48) wait on at a time (`-max-long-waits-per-site`, 0: no limit); the site's others end with 504 at one minute, as every request did before round 7, so requests to an upstream path that hangs hold their connections no longer than they used to (round 8). On HTTP/2 no deadline runs on a stream until the gate first writes to it. Requests waiting on an upstream are bounded by the route's in-flight cap and the connection caps. A body whose declared length exceeds the limit gets 413 before the upstream is contacted; one without a declared length is cut at the limit and gets 413. Both are strikes.
- Stripped from client requests: client-address aliases (`X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP` and their kin), method-override headers, `X-Original-URL` / `X-Rewrite-URL`, and the headers authenticating proxies use to name the user or pass on a client certificate (`Remote-User`, `X-Remote-User`, `X-Forwarded-User`, `X-Auth-Request-*`, `X-Webauth-*`, `X-Authentik-*`, `X-Pomerium-*`, `Cf-Access-*`, `X-Ms-Client-Principal*`, `X-Ssl-Client*` and their kin; v0.5.11). Only what the gate sets (`Forwarded`, `X-Forwarded-*`, `Zeropoint-*`) says who or where the client is. A decoded path must be valid UTF-8 and may not contain control characters, `;`, `\`, `%`, or Unicode look-alikes of dot, slash, backslash, percent or semicolon.
- **Cross-site writes (finding #39).** On `user` and `mesh` routes a state-changing request or a WebSocket upgrade is refused with 403 unless `Sec-Fetch-Site` is `same-origin` or `none`, or, when that header is absent, `Origin` is absent or the route's own. `cross_origin` on the route opts out. The sign-in callback is exempt.
- The `Cookie` header reaches the upstream byte for byte minus cookies in the `__Host-zp_` namespace; upstream cookies in that namespace are dropped. Of an upstream's `Clear-Site-Data`, only origin-scoped directives pass.
- **Routes share a site (finding #39).** Every route is a name under the gate domain, so script on one route can set cookies for the gate domain (or a parent of it), and the browser sends them to every route. The `Cookie` header doesn't say which cookie was set where, so the gate can't tell them from the route's own and passes them on. Upstreams behind `user` and `mesh` routes should keep sessions and CSRF tokens in `__Host-` cookies, which no other name can set or shadow, and check `Origin` themselves; and the gate domain should be a registrable domain of its own, apart from the coordinator's and other sites', so that no page outside the gate can set cookies for it either.
- Each sign-in on a `user` route writes one log line: user, route, client address, auth strength, expiry.
- **Sign-in callback (v0.5.11).** The state cookie is `state.HMAC(gate secret, route host, state)`, so only a state this gate issued for this route counts; a cookie planted from elsewhere in the registrable domain does not. The coordinator names its origin in `GateConfig.callback_origin`, and its sign-in page is served with `Referrer-Policy: origin` so the POST carries that `Origin`; the gate then accepts the callback from that origin only. With a coordinator that doesn't name it (its page sends `Origin: null`), the gate accepts `null`, no `Origin`, or the origin of `sign_in_url`, and refuses any other.
- **Host and server name (v0.5.11).** A request over TLS whose `Host` is not the connection's server name is answered 421 Misdirected Request, so one route's certificate doesn't carry another route's requests; browsers that coalesced connections retry on a new one. A connection without a server name (possible only with a static certificate) is served by `Host`.
- **Connections (v0.5.11).** The HTTPS listener holds at most 4096 connections, 64 per client (IPv4 address or IPv6 /64) and 256 per IPv4 /24 or IPv6 /48 (`-max-conns`, `-max-conns-per-ip`, `-max-conns-per-site`); the HTTP listener a quarter of the total. A connection over a client's or site's share is closed on arrival, before TLS. A full listener closes the longest-idle connection of whoever holds the most to make room. When none is idle, it closes the longest-busy connection of the site holding the most, provided that site holds more than its fair share (the cap divided by the number of sites) and the newcomer's site holds less; otherwise the newcomer is refused (round 6). One site may hold at most 64 WebSockets (`-max-websockets-per-site`, 0: no limit); further upgrades get 429 and are not a strike.
- An upgraded connection ends with the session that admitted it (15 minutes at most), with the gate's lease, or when its route is removed or changed, or the certificate its upstream presented is revoked.
- A route keeps its upstream connections across configuration refreshes while target, scheme, certificate name and mesh root are unchanged. A change of the revoked serials applies to every new upstream connection at once, but replaces a route's connections, and ends the WebSockets on them, only when a certificate that route's upstream presented is among the newly revoked (round 7; before, any revocation, such as deleting any node, closed every WebSocket on the gate). Upstream TLS sessions are resumed, with chain, validity, revocation and name checked on resumed sessions too.
- With `compress` on a `public` route, the gate gzips text, JSON, JavaScript and XML responses of at least 1 KiB when the client accepts gzip and the upstream sent no `Content-Encoding`. `user` and `mesh` routes are never compressed (BREACH).
- The gate tells the local daemon the configuration version it holds; the daemon may hold the call and answer "unchanged". Only a full configuration renews the lease.
- A certificate is requested only for names in the route table and for the gate domain, and renewal stops when a route is removed. A TLS server name that is not a DNS name is refused before any lookup and is never written to a log unquoted. All names share one ACME account. Renewal starts at the smaller of 30 days and a third of the lifetime before expiry.

### Releases and scripts (§8; #71, #77, #96, #124)
- `scripts/publish.sh` uploads with `subspace ssh ec2-user@coordinator` (a security-key touch) into a `mktemp -d` directory; `--instance-connect` is the break-glass path. Until v0.5.7 the upload opened a root shell through Instance Connect with a session that had no MFA.
- `EXTRA_BINARIES` entries are `<os>-<arch>=<file>@<sha256>`, and the file is added only if it has that hash. Every platform's hash is printed and checked before any signature is asked for. The script warns loudly when HEAD is not the commit tagged with the version.
- A build described as `vX.Y.Z-N-g<commit>` is newer than `vX.Y.Z` and older than the next release. `subspace update` refuses to act on a version it cannot place.
- `scripts/release.sh` also builds zeropoint, with a fresh build cache every time and a Go toolchain that only root can change (`/usr/local/go`, or `SUBSPACE_RELEASE_GO`; one of the user's own only with `SUBSPACE_RELEASE_GO_OWNER=self`), never the `go` on `$PATH` (round 8). Its other tools, and `scripts/publish.sh`'s but for the AWS CLI, `ykman` and `subspace`, come from the system directories, not `$PATH`; the cache directory is checked to be new, empty and private; and a directory above the toolchain must belong to root even when it is sticky (round 8, second pass). Exported shell functions (`BASH_FUNC_...`, which macOS's bash-based `/bin/sh` imports) never run: `release.sh` restarts through `env -i` before anything a function could replace, and refuses a preset emptied environment; `publish.sh` refuses them (round 8, third pass). `scripts/test.sh remote` works in a `mktemp -d` directory whose owner it checks before anything runs as root.

### AWS (§3d; #117–#123, G1, G7)
Only changes that update in place are in the templates; nothing that replaces an instance. `docs/deploy-aws.md` has the order for the first update and the steps kept for the next rebuild (masking the Systems Manager agent at first boot, a retained data volume, a pinned AMI).
- The operator and restore roles need an MFA sign-in no older than `AccessMfaMaxAge` (one hour), like the release role.
- Both instances have termination protection.
- A backup expires 365 days after it was written; trail logs after 400 days. Backup versions can be deleted by nobody.
- Alerts also cover Systems Manager use and stop or terminate on every instance, backup copies, queries and deletes, batch secret reads, and the alert topic's data protection policy. An alert that can't be delivered waits in a dead-letter queue, and an alarm reports it. A daily message proves the alert path.
- Alarms report surplus CPU credit charges on the coordinator and the relay, and the relay's outbound bytes.
- Alert subscriptions are confirmed with `--authenticate-on-unsubscribe`, so the unsubscribe link in an alert email does nothing without credentials.
- This deployment reaches the coordinator host as a mesh node of its own tranche with `subspace ssh`, with Instance Connect as break-glass. §3d above still says the coordinator is never a mesh node; that text is not changed here.

