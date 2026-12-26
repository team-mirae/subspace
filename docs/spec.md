# subspace

A clean-room mesh VPN. WireGuard carries the traffic; a node-to-node key exchange under a hybrid post-quantum crypto suite feeds WireGuard's preshared key. It has built-in internal PKI, a user directory with four roles where every node belongs to a user, **trust tranches instead of separate tailnets**, sign-in with security keys, SSH that relies on identity, **a built-in inbound gate for publishing mesh services to the internet**, and exit nodes.

This spec describes the code as it is: the prototype of the redesign ("next"), which evolved the earlier system in place. Planned parts are marked as planned; §9 lists what is built and what is not.

| Component | Binary | Directory | Role |
|---|---|---|---|
| Node daemon + CLI | `subspace` | `client/` | Runs on every node: tunnel, key exchange, policy enforcement, cert renewal, `subspace ssh`, exit routing |
| Control plane | `master` | `master/` | User directory and sign-in, roles, tranches, node registry, policy, routes, exits, internal CAs, signed network maps, release hosting |
| Relay | `relay` | `relay/` | Forwards WireGuard ciphertext for nodes that can't reach each other directly (docs/relay.md) |
| Inbound gate | `midway` | `midway/` | Public entry point for routes under `gate_domain`: TLS, per-route rules, access checks, proxying to mesh services over the mesh (§3e) |

**Root of trust:** the master host, and so the AWS account it runs in (§3d). Whoever holds a root shell on the master host, or can get one, controls the mesh.

**Client platforms (§1a):** macOS on Apple silicon, Arch Linux (amd64), Amazon Linux 2023 and Debian.

---

## 0. Deployment variables

Each value is set by a flag of `master init`, and stored in the master's store. Clients get the ones they need with their network map (`mesh_domain`, `mesh_cidr`); a client keeps the address it enrolled with, and `gate_domain` reaches only gate nodes.

| Variable | `master init` flag | Example (no default) | Notes |
|---|---|---|---|
| `control_host` | `-control-host` | `master.example.com` | Public hostname of the master: sign-in page, enrollment, node API. Needs a publicly trusted cert. Must sit **outside** `mesh_domain` and `gate_domain`. |
| `webauthn_rp_id` | `-rp-id` | `control_host` | WebAuthn relying-party ID. `control_host` must be the RP ID or under it; the RP ID must not contain `mesh_domain` or `gate_domain`. |
| `mesh_domain` | `-mesh-domain` | `subspace.example.com` | Internal DNS suffix. Each tranche gets its own sub-zone (§3c). |
| `mesh_cidr` | `-mesh-cidr` (required) | none | Exactly one private IPv4 prefix and at most one IPv6 ULA prefix, comma-separated. **Must not overlap `100.64.0.0/10`** (below). Each tranche gets a /16 of the IPv4 prefix unless `tranche add -subnet` names one. |
| `gate_domain` | `-gate-domain` | `midway.example.com` | Public zone for routes published through midway (§3e). Must not overlap `mesh_domain` or contain `control_host`. |
| `relay_domain` | (none; `master config set`) | unset | Zone that relay endpoint names must sit under (docs/relay.md). Must not overlap `mesh_domain` or `gate_domain`, nor contain `control_host`. |

`master init` also takes `-admin NAME` (required; the first account, created as a superadmin), `-link-ttl` (the first registration link, default 24 h), `-chown USER` (hand the store and KEK to the service user) and `-hardware-keys enforce|warn` (default `enforce`; the network's `hardware_keys` setting, §3a "Key policy").

**Why `mesh_cidr` stays out of `100.64.0.0/10`:** Tailscale uses that range. On Linux it drops packets from it that arrive on any interface other than `tailscale0`, and it routes the range itself on macOS, so a subspace address inside it would be dropped or misrouted on any machine that also runs Tailscale. `master init` refuses an overlapping `mesh_cidr`. The prefix must also avoid the LANs the nodes sit on.

Nodes get an IPv4 mesh address. The data model has IPv6 mesh addresses and per-tranche IPv6 subnets, but nothing assigns them yet.

### Host environment (`.env` on the master host)

`master` reads `/etc/master/.env` (`-env`); its store is `/var/lib/master` (`-data`).

| Variable | Default | Notes |
|---|---|---|
| `MASTER_CLASSICAL_AUTH_SUNSET` | `2027-06-30` | **Last UTC day** on which classical (ECDSA / Ed25519) security-key sign-in is accepted. Format `YYYY-MM-DD`. See §3b. |
| `MASTER_KEK_FILE` | `/etc/master/kek` | The key-encryption key that seals every CA and signing key at rest (§3d): 32 bytes as hex. Mode `0400`, owned by the service user. |

- These are host settings: only someone with root on the master host can change them, never a signed-in user.
- `.env` is parsed by our own small parser: `KEY=VALUE` lines, `#` comments, no shell expansion. Unknown variables are logged at start.

### Namespace layout
```
CONTROL_HOST                     public DNS, publicly trusted cert (ACME or operator)
                                 → master: sign-in page, enrollment, node API, WebAuthn RP ID
GATE_DOMAIN                      public DNS, publicly trusted certs (ACME TLS-ALPN-01 on midway)
└── <route>.GATE_DOMAIN          one name per published route (§3e); wildcard A/AAAA → midway
MESH_DOMAIN                      mesh-only zone, internal CAs only, no public records
├── master.MESH_DOMAIN           the master's mesh TLS name (§5); no mesh address
├── core.MESH_DOMAIN             one sub-zone per tranche (§3c)
│   ├── <node>.core.MESH_DOMAIN
│   └── <service>.<node>.core.MESH_DOMAIN
├── cloud.MESH_DOMAIN
├── edge.MESH_DOMAIN
├── gate.MESH_DOMAIN             midway hosts' mesh names
└── relay.MESH_DOMAIN            relay identities (docs/relay.md)
```
- The root CA is name-constrained to `mesh_domain` and excludes `control_host` and `gate_domain`; each intermediate is constrained to its tranche's zone. So no internal CA can issue a certificate valid for the sign-in page or a published route.
- `master init` refuses any configuration where `control_host` or `webauthn_rp_id` falls inside `mesh_domain` or `gate_domain`, or where `gate_domain` overlaps `mesh_domain`. There is no override flag.

### Mesh naming
- Node: `<node>.<tranche>.<mesh_domain>`; service: `<service>.<node>.<tranche>.<mesh_domain>`.
- Short names work: the resolver adds every tranche the node can see as a search domain. The map lists them in the order to try: the node's own tranche first, then the other tranches by level (0 first) and name, and the mesh domain last. Node names are unique mesh-wide, enforced at enrollment.
- Service names resolve only under a name of a node's shape (`<node>.<tranche>.<mesh>`) whose first label is not a tranche name.
- The stub never answers a mesh name whose first label is `wpad` or `isatap`, nor a service name under one (NXDOMAIN).
- Where the system is given the search domains (Linux), the stub answers no service name under a node named like a top-level domain (`com`, `io`, `dev`, `lan`, `internal`, ...; the IANA list in `core/validate/tlds.txt` and the private-use ones): a lookup of `x.com` that failed as given is tried again as `x.com.<tranche>.<mesh>`, which would be a service of the node `com`. The node's own name resolves. Only nodes named before the master refused such names are affected (next item but one).
- An outside resolver's answer is read within bounds before it is passed on: a name of at most 255 bytes over all its compression pointers, at most 512 records; otherwise SERVFAIL.
- Reserved labels that can't be used as node, tranche, route or service names: `www`, `api`, `relay`, `_acme-challenge`, `_midway`, `master`, `subspace`, `midway`, `localhost`.
- A new node name (enrollment or rename) also can't be a tranche's name, nor one of the names resolvers, browsers and hosts files use on their own: `wpad`, `isatap`, `autodiscover`, `autoconfig`, `local`, `localdomain`, `broadcasthost`, `ip6-localhost`, `ip6-loopback`, `ip6-localnet`, `ip6-allnodes` and `ip6-allrouters`. Nor can it be a top-level domain's name (`com`, `dev`, `web`, `app`, `lan`, ...; `core/validate/tlds.txt`), except in the relay tranche, whose nodes have no name in the mesh's DNS: the refusal names one to take instead (`dev-1`). Nor can it be a name that answers for the short name of an operator-defined record (next item but one): with a record `git.<mesh>` or `x.git.<mesh>`, no node can newly be called `git`, because `git.<tranche>.<mesh>` and the services under it are tried first on every node that reaches it. The same goes for a record in another tranche's zone. A node that is the record's only target may have the name. A new tranche can't take a node's name. Nodes that already hold such a name keep it.
- **Split-horizon DNS:** on a mesh node, the `subspace` resolver answers the mesh domain itself, and **only for nodes that node may reach** (§3c). Nodes in a low-trust tranche can't look up the names of nodes in a higher one. Public DNS has no records under the mesh domain.
- **Operator-defined records** (`master dns list|get|set|add|remove|comment|delete|preview`): extra A/AAAA names under the mesh domain, with an optional comment (every change is also in the audit log). A record points at nodes (the answer follows the node's mesh address; a node can't be deleted while a record points at it) and/or addresses outside `mesh_cidr`, and can be limited to tranches. A node gets a record only if it may see the zone it sits under and reach the node it names. Node names, tranche zones, the mesh apex and `master.<mesh>` can't be taken. Records right under the mesh domain make it a search domain. Where a node had its name before the record was made, the node goes on answering for the short name; `master dns set|add|remove` and `master status` name such nodes. A demotion after which the node would answer for the short name of one more record is refused unless `-force` is given.
- **Overrides of outside names** (same commands): a record's name may be any name outside the mesh domain. `master dns set` takes a single label, or a name ending in a tranche name (`nas`, `nas.core`), as relative to the mesh domain; anything else, and any name with a trailing dot, as given. An override answers for its name **and every name under it**, on every node that receives it, before any resolver is asked; types it has no address for get an empty answer. `0.0.0.0` and `::` are allowed targets, so an override can block a domain mesh-wide. Only `-tranches` limits who gets an override. Refused: a name that contains the mesh domain, or that is or contains `control_host`, `webauthn_rp_id`, `gate_domain` or `relay_domain`. Changing `gate_domain` is refused while an override sits at or above the new domain.
- **Network-wide fallback resolvers** (`master dns upstream [set <ip[:port]>,… | default | off]`): by default Google (8.8.8.8, 8.8.4.4), then Cloudflare (1.1.1.1, 1.0.0.1). With a list set, clients route **all** of the system's DNS through their stub (macOS: the network services' DNS servers, saved and restored; systemd-resolved: routing domain `~.`; otherwise the managed `resolv.conf`), which answers mesh names itself and sends everything else to the fallbacks in order, then to the system's own resolvers. The system's own resolvers also get names that can only be local (single labels, `.local`, `.lan`, `.home.arpa`, `.internal`, private reverse zones), names the fallbacks answer NXDOMAIN for, and everything for 30 s after all fallbacks were unreachable (captive portals). `off`: only the mesh domain goes to the stub.
- **Failing closed keeps mesh traffic and names inside.** The map carries the mesh's address ranges (`mesh_ranges`); the node routes them to the mesh interface for as long as the tunnel is up. When the map lease runs out (24 h after it was issued), the node is quarantined, or the master rejects it, the node drops its peers, inbound rules and names but keeps its address, those routes and the mesh domain in the stub: traffic to a mesh address is dropped in the tunnel and mesh names answer NXDOMAIN. The same applies from the start of the daemon, from the cached map. The master sends a node its map again when the lease is half over, even if nothing changed.

### Changing these later
- Only `relay_domain`, `gate_domain` and `hardware_keys` can change after init (`master config set relay_domain|gate_domain <domain>`, `master config set hardware_keys enforce|warn`). The store refuses changes to the others.
- **`hardware_keys`:** takes effect with the commit, no restart (§3a "Key policy").
- **`gate_domain`:** checked like the deployment at init and against DNS overrides that would cover the new domain. The running master reads the deployment once, at start, so restart it afterwards; point `*.<new domain>` at midway first. midway gets certificates for the new names at its next route poll; user-route sessions start again. The root CA keeps the old gate domain among its excluded names, which is harmless: it permits nothing outside `mesh_domain`.
- **`relay_domain`:** every relay endpoint name must stay under the new domain. A new one may not lie inside `webauthn_rp_id` (a relay host could then ask users' keys for assertions in the master's name); one set before that rule stays.
- **`control_host` and `webauthn_rp_id`** can't change. Every registered credential is bound to the RP ID, so a new RP ID means every user registers keys again. Clients pin the master's identity key and root, not its hostname.
- **`mesh_domain` and `mesh_cidr`** can't change: a new network means new enrollments.

---

## 0a. Repository

- **License:** BSD 2-Clause (`LICENSE`). Every `.go` file starts with `// SPDX-License-Identifier: BSD-2-Clause`.
- **One Go module at the root:** `module github.com/team-mirae/subspace`, `go 1.27.5` (the oldest toolchain that builds it, §8), with no `require` or `replace` lines.
- The repository is meant to be public. Operator-specific material (real hostnames, addresses, account and resource ids, runbooks with real values, security findings) lives in the gitignored `local/`.

### Layout
```
./core      shared code; no main packages
./client    subspace  — node daemon + CLI    (client/cmd/subspace)
./master    master    — control plane       (master/cmd/master)
./relay     relay                            (relay/cmd/relay)
./midway    midway    — inbound gate         (midway/cmd/midway)
./deploy    systemd units, container images, AWS templates (deploy/next: the current deployment; deploy/aws: the earlier one)
./scripts   check.sh, test.sh, release.sh, release-docker.sh, publish.sh, deploy-next.sh
./test      Docker tests: mesh (test/mesh/run.sh), nat, paths, relay
./docs      this spec and the runbooks
./brand     the logo and the mascot (all rights reserved: TRADEMARKS.md)
```

| Folder | Holds |
|---|---|
| `core/` | The crypto module (`core/crypto/suite`) and self-written primitives (ChaCha20-Poly1305, BLAKE2s, SLH-DSA); the WireGuard handshake and transport (userspace path); the node key exchange (`core/keyx`); control-plane API types and wire formats; OpenSSH certificate format; **policy evaluation**, so `master policy test` and the node-side filter run the same code; name, label and CIDR validation; the `.env` parser; DNS wire format; the ACME client; WebAuthn verification; rate limiting; what a server's log says of failed handshakes and the like (`core/serverlog`); the release manifest format; UDP socket I/O in batches (`core/udpio`) |
| `client/` | Per-OS code behind build tags: kernel WireGuard over netlink and a TUN fallback (Linux), utun (macOS); userspace conntrack and packet filter; nftables (Linux) and pf (macOS) guards; DNS hooks; trust-store install; launchd / systemd install; daemon ↔ CLI Unix socket; cert renewal; `subspace ssh` and the built-in sshd; exit routing |
| `master/` | Embedded store, WebAuthn relying party and sign-in pages, roles (`master/identity`), CAs behind one `Authority`, enrollment, network maps, policy and route distribution, route sign-in assertions, relay registry, release hosting, audit log, backup / restore, host commands |
| `relay/` | The relay server: ticket checks, UDP and TLS transports, daily cap, usage reports (docs/relay.md) |
| `midway/` | Public TLS listener, route table, per-route rules, user sessions, header hygiene, reverse proxy to mesh targets |

- **Dependency direction:** `client`, `master`, `relay` and `midway` import only `core`, never each other; `core` imports none of them. `scripts/check.sh` enforces this with `go list -deps`, plus: no third-party imports, the SPDX header, gofmt, and, in `master` and `midway`, no public-key algorithm packages outside `core/crypto/suite` (`master/auth`, `master/ca` and `master/coord` are exempt for now: they speak X.509, OpenSSH and WebAuthn, and hold code still to be moved to the suite). In code that ships (not tests) it also allows turning TLS certificate verification off, a TLS minimum below 1.3, a `tls.Config` literal without `MinVersion`, and the `unsafe` package only in the files it lists; the same goes for assembly files, wherever they are.
- **The master's HTTP routes are in one table** (`master/routes`), each registered with who may call it: anyone, a signed-in user, or a node. The table asks for the caller before the route's handler runs, and a route it has no check for refuses every call. The tests call every route in it as a stranger (`master/web/routeauth_test.go`), and look for anything in `master/` that serves HTTP beside it.
- **midway doesn't embed the datapath.** It runs next to a `subspace` daemon on its host and reaches mesh targets through ordinary sockets over the mesh interface.
- **CI-only reference implementations** live in `core/xref/`, a nested module with its own `go.mod`, so the shipped binaries stay dependency-free.
- **No secrets in the repo:** release signing keys, Apple signing material, KEKs and deploy settings stay out of git (deploy settings in `local/`).

---

## 1. Language: Go

**Choice: Go, standard library only, `CGO_ENABLED=0`.** Every binary is static.

- **The standard library covers most of it:** `crypto/tls` (TLS 1.3), `crypto/x509`, `crypto/mlkem` (ML-KEM-1024), `crypto/mldsa` (ML-DSA-87), `crypto/ecdh` and `crypto/ecdsa` (P-521, P-256), `crypto/ed25519`, `crypto/hkdf`, `crypto/sha512`, `encoding/json`, `net/http`, `net/http/httputil` (midway's reverse proxy), `net/netip`, and raw `syscall` access for netlink, TUN and utun.
- **Implemented here (spec-driven, checked against test vectors):** ChaCha20-Poly1305 (RFC 8439; not exported by the standard library; see below); BLAKE2s (RFC 7693) for WireGuard; the Noise_IKpsk2 handshake and WireGuard transport for the userspace path; SLH-DSA-SHAKE-256s (FIPS 205, checked against NIST ACVP vectors); the OpenSSH certificate format; the embedded datastore (§3); the userspace packet filter with connection tracking (§4); nftables netlink messages (no dependency on the `nft` binary); WebAuthn verification (minimal CBOR, COSE keys, authenticator data; signatures checked with the standard library); an ACME client with HTTP-01 and TLS-ALPN-01, which sends requests only to the directory URL's origin; a DNS stub resolver; the `.env` parser.
- **Assembly in one place:** on arm64 and amd64, ChaCha20 computes eight or four blocks at once (`core/crypto/chacha20/wide_arm64.s`, NEON; `wide_amd64.s`, SSE2), because pure Go has no vector instructions and this is what the userspace datapath spends most of its own time on. Both use only what every CPU of the architecture has, so nothing is detected at run time. Each is one function on fixed-size arrays, without a branch or an address that depends on data; lengths, counters and overlap are checked in Go. The Go code computes the same thing (all of it with the build tag `purego`), and tests compare both with a plain implementation (`core/crypto/internal/reference`) and with `golang.org/x/crypto` (`core/xref`). They clear their registers and their stack frame before they return, and a test looks (`core/crypto/internal/registers`: two more assembly files, which only tests import). Poly1305 is Go everywhere.
- **OS tools we call rather than reimplement:** `ssh` and `sshd` (§7); on Linux `resolvectl`, `update-ca-certificates` / `update-ca-trust` / `trust`; on macOS `/usr/bin/security`, `launchctl`, `scutil`, `pfctl`, `route`. Each is run by absolute path with a fixed argument list (no shell); its absence is reported by `subspace doctor`. There is no D-Bus client.
- The `master` binary calls no AWS API. Fetching the KEK from Secrets Manager and uploading backups to S3 is host tooling (§3d).

---

## 1a. Platforms

### Client matrix (`subspace`)

| | macOS (Apple silicon) | Arch Linux | Amazon Linux 2023 | Debian 12 / 13 |
|---|---|---|---|---|
| Arch | `darwin/arm64` only | `linux/amd64` | `linux/arm64` and `linux/amd64` | `linux/amd64` and `linux/arm64` |
| WireGuard | userspace on `utun` | kernel (netlink); TUN fallback; userspace behind NAT | same as Arch | same as Arch |
| Packet filter | userspace conntrack in the WireGuard path | nftables + conntrack over netlink (userspace filter on the userspace path) | same as Arch | same as Arch |
| Mesh DNS hook | `/etc/resolver/<mesh_domain>` | `resolvectl` if systemd-resolved is active, otherwise a managed block in `resolv.conf` | `resolvectl` | same as Arch |
| Trust install | `/usr/bin/security add-trusted-cert` into the System keychain | `trust anchor --store` (p11-kit) | `/etc/pki/ca-trust/source/anchors/` + `update-ca-trust` | `/usr/local/share/ca-certificates/` + `update-ca-certificates` |
| Service | launchd daemon (`/Library/LaunchDaemons/dev.teammirae.subspace.plist`) | systemd unit | systemd unit | systemd unit |
| SSH | system OpenSSH | system OpenSSH | system OpenSSH | system OpenSSH |

- **Distro detection:** the trust-store and DNS method come from `/etc/os-release` (`ID` / `ID_LIKE`) plus what's present. Unknown distros fail with a clear message.
- **Linux userspace path:** when the `wireguard` module can't be loaded, and by default behind NAT (§2), the daemon runs the same userspace WireGuard and filter as macOS on `/dev/net/tun`. `subspace status` shows which path is active.
- **Privileges:** the daemon runs as root. The CLI talks to it over a Unix socket (group `subspace` on Linux, `admin` on macOS); the daemon checks each caller's peer credentials. Group members may run `status`, `peers`, `down`, `up` on an enrolled node (no flags), `ssh`, `ping`, `exit` and `update --check`; enrolling, `logout`, `cert issue`, `trust install`, `ssh server on|off|unguarded`, `ssh setup-host`, `evict-ssh`, `update`, `install` and `uninstall` need root. midway fetches its routes over a second socket (`/var/run/subspace-gate.sock`, group `midway` if it exists, else root only) that answers nothing else.
- **Firewall coexistence (Linux):** subspace uses its own nftables tables and never edits others. `subspace doctor` reports other active rulesets that could drop mesh traffic.
- **Tailscale coexistence:** supported, provided `mesh_cidr` stays out of `100.64.0.0/10` (§0).

### macOS specifics
- **utun as root:** the launchd daemon opens a `utun` control socket directly; no Network Extension entitlement, so the client is a plain binary.
- **Sleep / wake and network changes:** the daemon watches routing-socket events, rebinds its sockets, refreshes endpoints and redoes due key exchanges.
- **DNS:** the `/etc/resolver` file points the mesh domain at the daemon's stub on a loopback address. A watchdog process, in a session of its own, waits on a pipe only the daemon holds; when the daemon ends in any way, it removes the resolver files, gives the network services their DNS servers back and flushes the resolver cache. It holds a lock in the state directory, so a daemon that starts again sets up DNS only after the previous watchdog is done.
- **Keychain:** `subspace trust install` adds the root to the System keychain through `/usr/bin/security`, trusted for TLS and the basic policy only.

### macOS release signing (planned)
Planned: a Developer ID Application signature with the hardened runtime, a signed and notarized `.pkg`, and a self-update check of both the Apple signature (pinned Team ID) and the project's release signatures. **Not built:** there is no Developer ID or notarization pipeline; `darwin/arm64` releases are unsigned binaries, and macOS self-update checks the release signatures only (§8).

### Server-side platforms
- `master`: Linux with systemd (`master install`); the reference deployment is Amazon Linux 2023 on arm64 (§3d).
- `relay`: Linux (`relay install`), or the container in `deploy/relay-container`.
- `midway`: Linux, next to a `subspace` daemon enrolled in a gate tranche.

---

## 2. Crypto suite and datapath

### The crypto module (`core/crypto/suite`)
The one package meant to name public-key algorithms (enforced for `master` and `midway` by `scripts/check.sh`, with the exemptions in §0a). Callers ask for a `Suite` and handle opaque keys, ciphertexts and signatures. The master's identity key is stored and handed out tagged with its suite id (2 bytes), and key-exchange messages carry the id in their header, so a value of one suite isn't read as another's. A node's static key and a map's signature travel without a tag.

**`sx1`**, the only registered suite:

| | Classical | Post-quantum |
|---|---|---|
| KEM | P-521 ECDH | ML-KEM-1024 |
| Signature | ECDSA P-521 with SHA-512 | ML-DSA-87 |
| Root signature | the two above | + SLH-DSA-SHAKE-256s |
| AEAD / KDF / hash | ChaCha20-Poly1305 / HKDF-SHA-512 / SHA-512 | |

- **Hybrid KEM:** an encapsulation does both; the shared key is a SHA-512 hash over both shared secrets, both ciphertexts and the ECDH public key, so recovering it needs both broken. Encapsulation keys are 1701 bytes (1568 + 133).
- **Hybrid signature:** both halves sign a SHA-512 digest of a domain label, a context string and the message; both must verify. A context (at most 255 bytes) separates purposes: a signature made for one never verifies for another. Signing gives the ECDSA half an s no larger than half the group order; verification still accepts either s, as older signers made both.
- **Root signature:** the hybrid signature under its own label plus SLH-DSA over the same digest; all three must verify. The SLH-DSA half is computed twice and given out only if both results are the same: a computing error inside can leave a signature that verifies and still weakens the key. It is implemented for keys that sign rarely (root CA, release key, master identity) but **not used yet**: those keys are still as listed below.

**Where the suite is used today:**
- the node key exchange (`core/keyx`, below) and every node's static key;
- the master's identity key, which signs every network map (hybrid signature, context `subspace netmap`). Nodes pin it at enrollment.

**What is still classical** (later phases move these to the suite):
- the X.509 PKI: root CA, tranche intermediates, node and service certificates, the master's mesh TLS certificate (ECDSA P-256; §6);
- SSH CAs (Ed25519, OpenSSH format; stays);
- route sign-in assertions and relay tickets (Ed25519);
- release signatures (Ed25519 + ML-DSA-65 in AWS KMS; §8);
- WebAuthn credentials (ES256 / EdDSA; §3b).

**Suite migration (planned):** the network config would name an active suite and accepted ones, pairs would use the best common suite, and the master would re-issue under the new one. Not built: there is one suite, and `keyx.DefaultSuite` is a constant.

### Transport: WireGuard
- Linux: kernel WireGuard, configured over generic netlink (no `wg` binary). Falls back to userspace WireGuard on `/dev/net/tun` when the module is unavailable. **Behind NAT** (no public address on any interface) Linux nodes use the userspace datapath by default: kernel WireGuard owns its UDP port, so the daemon can't send or answer hole-punch probes from it. `subspace daemon -kernel` keeps kernel WireGuard anyway; `-userspace` forces userspace.
- macOS: userspace WireGuard on `utun`.
- On Linux the userspace path (and the relay) moves datagrams in batches (`core/udpio`): one system call reads what is waiting and one sends what a run of packets from the TUN became, up to 32 of them, with equally long datagrams to one address handed over as one packet that the kernel cuts up last (`UDP_SEGMENT`) and joined on arrival (`UDP_GRO`). What frames that arrive together on a node's TLS stream make the relay send over UDP leaves together too. The socket's receive buffer grows to 1 MiB, or as far as `net.core.rmem_max` allows, and what the userspace path has read waits for the device in a queue of 2048 datagrams (4 MiB at most), about two reads' worth; one that finds it full is dropped. Nothing ever waits for a batch to fill, each datagram is checked by itself as before, and nothing changes on the wire. Where the kernel or a sandbox has no such calls, and on other systems, it is one datagram per call; a path that takes no joined packets (an MTU below the datagrams') gets single ones.
- Tunnel MTU is 1280 on every platform.
- WireGuard's own handshake stays X25519 / ChaCha20-Poly1305 / BLAKE2s, so Linux can use the kernel module. Its preshared key comes from the exchange below.

### Key exchange (`core/keyx`)
There is no master secret anywhere: keys are agreed node to node and never pass through the master.

**Keys per node**
- **Static suite KEM key** (P-521 + ML-KEM-1024): for authentication. The private key never leaves the node; the public key is published in the signed network map.
- **Ephemeral KEM key**: fresh for every exchange, dropped once the PSK is derived.

**Exchange (initiator I, responder R)**
1. I → R (**Init**): suite id, session id, `epk_I`, `ct_R = Encaps(spk_R)`, and I's WireGuard key sealed under a key derived from `ss_R`, so a passive observer can't tell who started the exchange.
2. R → I (**Resp**): `ct_E = Encaps(epk_I)`, `ct_I = Encaps(spk_I)`, `confirm`. R keeps the PSK pending.
3. I → R (**Conf**): a tag from the derived key. I resends it every second until acknowledged (5 tries).
4. R → I (**Ack**): R installs the PSK only on a valid Conf, then acknowledges; I installs on the Ack. Each gives the other 10 s, the time it was asleep counted: a Conf or an Ack that comes later installs nothing.

An Init and a Resp have a second form, **Init2** and **Resp2** (type bytes `0x15` and `0x16`; an Init is `0x11`, a Resp `0x12`). An Init2 is an Init under the other type byte. A Resp2 is a Resp followed by a 32-byte tag over everything before it: `key = KDF(ss_R, session id, "keyx resp auth")`, `tag = KDF(key, Hash("keyx resp tag", Resp2 without the tag), "keyx resp tag")`, with the suite's KDF and hash. Only the responder the Init was made for can make the tag, and the initiator checks it with one hash before any KEM work. An Init2 is answered with a Resp2 and an Init with a Resp; the type byte is covered by the Init's MAC, its AEAD and the transcript, so the form can't be changed on the way. An initiator sends Init2 to a peer that lists `pq-resp-tag` (§10) and Init to any other, on every attempt, and takes only the form it asked for: there is no falling back from one to the other.

`psk = HKDF-SHA-512(ss_E ‖ ss_R ‖ ss_I, transcript)`; the transcript binds both WireGuard keys, both static keys, the Init and both response ciphertexts. Under sx1 each of the three secrets needs P-521 and ML-KEM-1024 broken.
- `ss_E` gives **forward secrecy**; `ss_R` and `ss_I` give **mutual authentication**.
- Breaking a session needs X25519 (WireGuard) **and** the PSK. WireGuard's own static-key authentication stays at X25519's level, but the exchange authenticates both peers under the suite.
- Even someone who fully controls the master cannot decrypt traffic recorded in the past. They can insert themselves into new sessions by distributing forged static keys in the maps they sign.

**Framing and cost control** (`client/pq`)
- The exchange has its own UDP port (the kernel datapath owns WireGuard's). Between two nodes on the userspace datapath its frames also travel **on WireGuard's own direct path**, from WireGuard port to WireGuard port, while there is one: the address WireGuard was last answered at. That is a path the NATs and firewalls between the two let through already; a hole punched for WireGuard's port is none for the exchange's, and where only WireGuard's port is open a relay would carry every exchange. A node starts an exchange there only with a peer that lists `pq-wg-port` (§10), and answers there whatever came from there. Frames begin with `SQ` and WireGuard's messages with a type from 1 to 4, so the socket can tell them apart. A frame that comes to WireGuard's port from any address but the one of exactly one peer's direct path is dropped. The address proves nothing about the sender: each message is checked as at the exchange's own port, on the worker and not on the socket's reader.
- An Init is 3486 bytes on the wire and a Resp 3445, so messages are cut into fragments (1100 or 1200 bytes of payload; both are accepted, the larger is sent to peers that list `pq-large-fragments`).
- **Sealed frames:** to a peer that lists `pq-sealed-frames` (§10) every fragment goes encrypted and authenticated for that peer: `"SQ" | 2 | nonce (12) | hint (4) | ChaCha20-Poly1305(fragment)`, with the 19 bytes before the ciphertext as additional data. The nonce is 11 random bytes, the message's id, and a byte of index and count (4 bits each). `HKDF-SHA256(X25519 static-static secret of the two WireGuard keys, salt = both keys in order, "subspace-pq-frames")` gives 128 bytes: a frame key and a hint key for what the lower key sends, then the same for the other direction. The hint is the first 4 bytes of `AES-256(hint key, nonce | 0000)`; it tells the receiver whose frame it is for one block per peer, and only the AEAD decides whether the frame is taken. An observer sees that two addresses exchange such frames and how long they are, and none of what the messages carry in clear (their types, the session id, the sender's clock); a fragment made by anyone who doesn't hold one of the two WireGuard keys is dropped before it is put with others, and the sender of an Init is known from its first fragment, wherever it comes from. A sealed message is cut at 1180 bytes (1100 on a retry), which keeps a frame within IPv6's minimum MTU, and costs 26 bytes a fragment more than one in the clear. Peers known at the source address are tried first; the search over all of them has a budget of 2 million hints a second, one for the whole node ([`operations.md`](operations.md#how-many-peers-a-node-has)). Sealing guards the exchange and adds nothing to the PSK: it rests on X25519 alone, and what is inside is checked as before.
- Whether to seal follows from the signed map alone, never from what arrives: there is no falling back. Frames of both kinds are accepted, reassembled apart, and answered in the kind they came in.
- Fragments in the clear carry no authentication of their own, the message does: when two different fragments come for one place of a message, both are kept (up to two extra, and for 2 s after the message was complete), and every message they make is checked, so a forged fragment raced in ahead of the real one doesn't cost the exchange.
- **Inits are authenticated before any KEM work:** each carries a timestamp and an HMAC keyed from the X25519 static-static secret of the two WireGuard keys. The responder finds the sender by that MAC (the peer expected at the source address first, then a scan over all peers with a budget of 4 a second per source and 32 in all), rejects replays, and only then decapsulates. The time is the mesh's (§10, "The mesh's time"), in nanoseconds since 1970. The first Init a node takes from a peer after a start must be dated within an hour of its own time; after that any newer one is taken, whatever the clocks say, and a high-water mark more than 2 minutes and 5 seconds ahead of the node's time stops counting. An Init dated more than 10 s ahead of the node's time doesn't move the mark: up to 256 such times are remembered one by one (`core/ahead`), until 2 minutes after they have come, so that each is taken once and none keeps out the Inits the peer dates after its clock was put right. A time of 2^63 ns or more is no time and is refused. The times a node sends only ever grow, unless its clock had been more than 2 minutes and 10 seconds ahead of what it is now. An Init without the MAC, or of another size, is never answered; the sender of a sealed one is known from its frames, and only that peer's MAC is tried.
- Responders take at most one Init per peer per second. An Init dated from 2 minutes before the node's own time to 10 s after it doesn't wait for one that was not, so old Inits sent again after a restart don't hold up the peer's next one (two in a second at most).
- A Resp can't be checked without two decapsulations (about 1 ms under sx1), and its session id travels in clear, so responses are budgeted: from the peer's known addresses 8, then 2 a second per peer, and 400, then 200 a second across all peers (about a fifth of a core at most); from anywhere else 4, then 1 a second per peer, also counted against a budget per source and one for all such sources. A response beyond the budget is dropped unchecked; the pending exchange is kept. A Resp2 is held against its tag first, and one that fails it is dropped without counting: of an exchange begun with an Init2 the budget counts only responses the peer itself made.
- Reassembly of frames in the clear holds 8 messages per source. An address and port a peer is known at (from the map, where its WireGuard packets go directly, where it last answered directly, where its last authenticated message came from, or its relay address) is a source of its own; anything else counts by IPv4 address or IPv6 /64, whatever the port. There are three pools, and a full one evicts only its own oldest: 256 messages for the addresses and ports peers are known at, 128 for other ports of those addresses, 128 for every other source. Sealed frames have pools of their own (128 messages per source and sender; 512, 256 and 256), which only the peers themselves, or copies of what they sent, can fill.
- Answering Inits and checking responses runs on a worker, in lanes served in turn: one per peer, and another for what a relay brings from it (two waiting messages in each at most). On the userspace datapath a relay's frames come in on WireGuard's socket, whose one reader has the tunnel's packets to read; it does none of this work and doesn't wait for a PSK to be installed.
- Through a relay, per peer: responses 3, then one per 10 s; Acks the same; own Inits 4, then one per 10 s.

**Operation**
- **Rotation every 30 s** (`keyx.Rotate`). The peer with the lower WireGuard key initiates; either side initiates when it has no PSK; the other side starts a rotation that is 8 s overdue. Often only one of the two can reach the other's exchange port, as when one has a public address and the other is behind a NAT. So after an exchange of the lower key's that needed the relay, although WireGuard's packets come directly, the other side starts the next one, 2 s before it is due, and goes on starting them for as long as its own need no relay. (Two nodes that both take the exchange on WireGuard's path have no need of this.) A crossing is won by the lower key, for as long as its exchange is in flight. If that exchange has drawn no response by the time its retry is due (5 s) and an Init of the peer's was left unanswered for it meanwhile, the lower-key side drops it and starts none of its own for 14 s, so the peer's next Init is answered; it is dropped before the peer's is answered, so the two never both complete. A side that holds the higher key, facing a peer that doesn't list `pq-resp-tag` and so may not make way, starts no second exchange into one of the peer's: after one attempt that crossed, the next waits until the peer has sent no Init for 11 s. The userspace datapath starts a WireGuard handshake when a new PSK is installed. The kernel datapath can't be told to rekey over netlink, so there a new PSK takes effect at the next handshake WireGuard makes on its own (about every 2 minutes while traffic flows).
- **Retries back off:** three attempts 5 s apart, then the wait doubles up to 5 minutes; an authenticated message from the peer, or new addresses for it in a map, starts over. A rotation's first Init goes only to the address the peer last answered from directly, if the map lists the peer at that address or its WireGuard packets come from there (a message of the exchange alone can be a copy sent from anywhere). If the last exchange needed the relay, it goes there and to one other address, each of the peer's in turn (an Init is about 3.7 kB at every address, and they have not worked so far). While WireGuard has a direct path, the likeliest address is tried first and two times in three: that path, or the one of the peer's addresses that its WireGuard packets come from. Otherwise, and on later attempts, it goes to every address (up to 4). WireGuard's direct path counts as one of these addresses while there is one, before the map's; after a sleep or a change of network it isn't used alone until an exchange has completed again.
- **Fail-closed:** a PSK older than 150 s (`keyx.MaxAge`) is replaced with a random one, which also ends the peer's WireGuard sessions. There is never a zero PSK.
- **A restarted node is re-keyed by its peers:** each daemon session sends a random token with its report; peers that may open connections to it replace the PSK at once when it changes (§10).
- **Zeroization caveat:** Go can't guarantee GC-managed memory is wiped, and `crypto/mlkem`, `crypto/ecdh` and `cipher.AEAD` keep key material in unexported fields. Byte-slice key material is overwritten explicitly; WireGuard session keys, cipher state and handshake KDF state are overwritten on expiry, peer removal and close; core dumps are off. `mlock` is not used.

---

## 3. Users, roles, ownership and access scope

**Rule: every node is owned by exactly one account and sits in exactly one tranche. A node can never reach more than its owner's access scope allows, and never more than its tranche allows (§3c).**

### Roles (`master/identity`)

Every account has exactly one role.

| Role | Signs in | Can |
|---|---|---|
| `superadmin` | attested hardware key of an approved model only (§3a "Key policy"); any security key while `hardware_keys` is `warn` | everything an admin can; **SSH from a level-0 device to every node, as any login, without a touch or a policy grant** (§7) |
| `admin` | as a superadmin | approve relay enrollments; what the role matrix reserves for admins |
| `user` | security key (passkey or hardware key) | enroll own devices into permitted tranches; approve own SSH touches; use the mesh as policy allows |
| `service` | never | own nodes (servers, midway hosts); never approves anything |

- **As built, administration is host commands on the master host** (`master user|node|tranche|policy|route|...`, §5), whose trust is host access (§3d). There is no admin interface in the browser, so "admin" mostly decides who may approve relay enrollments and who `master recover` serves.
- `master init` creates the first account as a superadmin. `master user add NAME -role R` sets a role at creation; there is no command to change a role afterwards.
- **Not wired yet** (rules exist in `master/identity`, unused): the role matrix for browser actions, the two-superadmin quorum for changes that make or remove a superadmin, touch approvals bound to role and policy changes, an admin-passkey setting, and the `release` capability of a release-bot service account.
- **Service accounts** can't sign in or get registration links. They get nodes by `master node transfer` after a person enrolled them (the deploy script does this for midway). Single-use enrollment tokens (`subspace up --token`) are planned, not built, although `master user add -role service` already mentions them.
- `svc-relay` is a built-in account (role `user`) that owns relays and nothing else (docs/relay.md).
- **Groups** exist in the store and can be named in policy and route access lists, but there is no command to create or edit them yet.

### Data model
```
user        id, username (unique, immutable), display_name, status(active|suspended),
            roles[one of superadmin|admin|user|service],
            enroll_tranches[]          -- tranches this account may own nodes in
            created_at
credential  id, user_id, rp_id, credential_id, cose_alg (PQ derived from it), public_key (COSE), aaguid,
            kind (hardware|passkey, decided at registration; empty when the master had no attestation roots), sign_count, nickname,
            status(active|retired|removed), position, flagged, created_at, last_used_at
            -- removed keys keep their row so audit records and node records still resolve
session     id, user_id, credential_id, auth_class(classical|pq), issued_at, expires_at (12 h)
group       id, name, members[]
tranche     id, name (DNS label), level (0 = most trusted), exposed, routable, gate, relay,
            description, subnet4 (carved from mesh_cidr), subnet6 (unused), created_at
            -- routable: midway routes may target it; never at level 0, never a gate or relay tranche
            -- relay: the one built-in relay tranche (docs/relay.md): no subnet, no SSH CAs
node        id, owner_user_id, tranche_id, name (unique mesh-wide), mesh_ip4 (none for relays), mesh_ip6 (unused),
            os, arch, datapath(kernel|userspace), client_version,
            wg_pubkey, mlkem_static_pubkey (the sx1 static KEM key; name kept from before),
            node certs on record (current, previous, all unexpired; service certs; revoked),
            restrict_scope (optional, may only narrow), exit_users[] (§3g),
            key_expires_at, last_seen, status(active|disabled|quarantined),
            enroll_credential_id (the key whose touch approved the enrollment),
            last_credential_id/at, held_ip4[] (addresses left in a move, §3c)
policy      rules: { from: "*" | user:<x> | group:<x>,
                     to: self | user:<x> | group:<x> | node:<x> | tranche:<t>,
                     ports: [proto/port-range], ssh_as: [logins], require_touch, ssh_forwarding }
            -- default: {"from":"*","to":"self","ports":["*"]}: everyone reaches their own nodes
pinhole     id, from: node|tranche, to: node, ports, reason, created_by, created_at, renewed_at, expires_at (≤ 90 days)
route       id, host (label under gate_domain), gate (a gate node | a gate tranche), target_node, target_port,
            upstream_scheme(http|https), access(public|user|mesh), allowed_users[], allowed_groups[],
            paths[], methods[], body_limit, rate, jail, geo, deny_anonymizers, cross_origin, compress,
            review_at (≤ 180 days), created_by, created_at, renewed_at, status(active|disabled)
relay       node_id (a relay-tranche node owned by svc-relay), priority, endpoints[] (udp|tls host:port),
            serves[] (tranche ids; empty = all), status(active|disabled)
dnsrecord   name, nodes[], addrs[], tranches[], comment
keys        sealed CA and signing keys (§3d)
audit       append-only journal (not in snapshots): who, credential, auth class, action, target, before/after, time
```

### Effective access
- **A connection from node A to node B is allowed only if all of these hold:**
  1. **Tranche ceiling (§3c):** A's tranche may open connections to B's tranche, or a live pinhole or active route covers this A → B on this port.
  2. **Owner scope:** a policy rule grants B on this port to A's owner (directly, through a group, or `*`). A route is its own grant on its port.
  3. **Node restriction:** A's `restrict_scope` doesn't exclude B.
- **The tranche ceiling always wins.** No policy or role overrides it; only a pinhole or route can, each scoped to one destination node and port. The one exception is the fixed superadmin SSH rule (§7): a superadmin's level-0 device gets tcp/22 on every node, still subject to its own `restrict_scope`.
- **Servers are owned too.** Use a service account rather than ownerless nodes.
- A user owns at most 100 nodes.

### Lifecycle
- **Suspend an account** (`master user suspend`): its nodes leave every peer's map, its sessions and unused registration links end for good, and SSH certificate issuance for it stops. Routes targeting its nodes stop serving.
- **Lose every key:** `master user reset-keys NAME` removes every key, ends sessions and links, and prints a new registration link. `master user register-link` issues a link without removing keys.
- **Policy, route and exit changes** reach nodes and midway at once through long polls, versioned. A node or midway that misses updates fails closed when its lease runs out.

### Storage (clean-room)
- A single-writer embedded store inside `master`: an append-only log of checksummed JSON records, `fsync`ed on every commit; periodic snapshots; the log is replayed at start.
- **What a start accepts at the end of the log.** A last record that is shorter than its header says, or that ends in zeros the filesystem added, is an append a crash interrupted: it was never acknowledged, and it is dropped. A last record that is there in full and fails its checksum is not what a crash leaves, and neither is a journal that holds a commit the log does not (a commit's journal record is written only after its log record is synced). (The journal is not flushed at every commit, so a power cut can leave its end damaged: its last record, or a hole with whole records behind it. That is written again from the log while the log holds every commit from there on. The store refuses damage anywhere else in the journal too: `store: corrupt data: journal: damaged at byte N`. A journal that has lost its end doesn't keep it from opening, though the log no longer holds those rows: `master status` names their commits until the next start.) In both cases a commit that had finished would be lost, so the store refuses to open (`store: corrupt data: the newest commits are damaged or missing`) and changes nothing. The operator restores a backup, or runs `master repair -accept-lost-commits`: it discards what can't be read, never gives the sequence numbers of the lost commits to later ones, and writes an audit row (`store.accept-loss`, by the caller) saying what was given up. The store can't tell a log that someone cut short on purpose from a crash; the comparison with the journal catches that only while the journal still has the commit.
- Foreign keys, uniqueness and cross-row rules (tranche ceilings, owners per tranche, immutable keys) are enforced in the store layer.
- The audit log and the SSH issuance log are **journal tables**, appended to `journal` in the store directory and rotated at 16 MiB. The newest 16 rotated files are kept, and older ones too while their newest record is less than 30 days old, up to 64 (1 GiB); when that cap removes a file younger than 30 days, `master status` says so. `master audit` reads them newest first. A commit whose journal rows can't be written (a full disk) has been made all the same, and is not reported as failed as long as the log can still be synced: the log holds the rows, and they are written at the next start. Until then the store takes no other commit.
- **Per-user journal budget.** Every commit writes an audit row with the before and after of each row it changed, so a cheap request repeated (a key reorder rewrites every key of the user) could fill the journal and push out recent history. Commits made in a user's name from a browser session therefore have a budget of journal bytes per day: a sixteenth of what the journal can take per day while still keeping 30 days (about 2.1 MiB with the defaults). Past it the commit is refused (HTTP 429) until the budget fills again, which it does continuously over 24 hours. Using a key, signing in and out and removing a key have a second budget of the same size, so a stolen session can't spend the owner's way back in. Service certificates and renames that a user's nodes ask for under their own certificates have a third, for all of the user's nodes together and four times that size (about 8.5 MiB): busy nodes use up nothing of the browser's. Host commands, everything else nodes do under their own certificates (renewals and reports), and SSH certificate records are not budgeted; SSH certificates are instead limited in number, per node (30 at once, then one every 2 s) and for all of one owner's nodes together (1000 at once, then one every 2 s: about 45 MiB of journal a day at most). Host certificates have limits of their own: 10 at once and then one every 10 minutes per node, 1000 at once and then one a minute for all of one owner's nodes (about 1.5 MiB a day). The budget is kept in memory and starts full at a restart.
- A commit, snapshot or backup over the 256 MiB frame limit is refused before anything is written.
- **Backup** (`master backup`) = a KEK-sealed snapshot plus the newest 64 MiB of the journal; the KEK is never in it. A journal record that is damaged on the disk is left out, and `master status` says so; a restore takes only a backup in which everything checks out.

---

## 3a. Sign-in on the master

Sign-in uses a username and a FIDO2/WebAuthn security key. Keys are classical (ES256 / EdDSA) **until the sunset** (§3b). There are **no passwords**, TOTP or recovery codes.

### Where the sign-in happens
- `master serve` hosts the sign-in page at `https://<control_host>`, with a publicly trusted certificate (ACME TLS-ALPN-01 on the listener, HTTP-01 on port 80 as fallback, or `-tls-cert/-tls-key`). A new machine doesn't need to trust the internal root to sign in.
- WebAuthn: RP ID = `webauthn_rp_id`; user verification **required**; discoverable credentials preferred.
- The pages: sign-in, registration link, the account page (keys), device approval (`/device`), SSH touch approval (`/ssh-approve`), and midway sign-in (`/midway/authorize`). Sessions last 12 hours.
- The sign-in page is **never** published through midway.

### Flows
- **Bootstrap:** `master init` creates the first superadmin and prints a one-time registration link (24 h by default). It works once `master serve` runs.
- **Adding people:** `master user add NAME [-role R]` prints a one-time link (1 h by default). Issuing a link voids the account's earlier unused ones.
- **Enrolling a node:** `sudo subspace up --server https://<control_host> --tranche T [--name N]` prints a short code, a URL and the master's fingerprint. The owner signs in in any browser, **types the code shown on the device** (the link never carries it), checks the name, tranche and source address (a warning shows when the request came from another network than the browser's), and approves with a key touch: an assertion over a challenge bound to that request (its code and the device's identity key), good for that approval only. A session approves nothing on its own. The node is enrolled **owned by the approver, in that tranche**, only if the tranche is in their `enroll_tranches`; one generic refusal covers an unknown tranche, a tranche not permitted and a name held by someone else. Relay enrollments go to `svc-relay` and need an admin (docs/relay.md). Rate limits and caps on enrollment starts are in §10.
- **Managing keys:** on the account page a user adds, renames (up to 64 characters, no control characters), reorders and removes keys. Adding is two touches (an existing key approves, then the new key registers); removing needs a touch of any of the user's keys, bound to the key being removed. Removing the key the session signed in with ends that session. Removed keys stay recorded as `removed` and can't sign in. The last key that can still sign in can't be removed (under the enforced hardware-key rule, a superadmin's or admin's last hardware key). A user holds at most 10 keys and adds at most 5 in 24 hours. The account page warns while a user has only one key.
- **Renaming a node:** an admin renames any node with `master node rename`. An owner renames their own node in two ways. On the node, `sudo subspace rename NEW` asks the daemon, which sends `POST /api/v1/node/rename` (`{"name": NEW}`, answered `{"old_name", "name", "fqdn"}`) with the node certificate: the node is the one the certificate names, never one named in the request. On the account page, a key touch approves it: the assertion is bound to that node and that new name, for one use. All three take the same path: the store's name checks (§0, "Mesh naming"), the old name's certificates revoked, the change audited as `node.rename`. The owner can't rename a relay or midway host, or a node that is not active (an admin can). A name the owner already uses elsewhere, or someone else's, is refused as taken: 409 on the account page, 403 for the node's own call, because a node takes any 409 as "renew first". An invalid name gets 400. An owner can rename each node twice at once, then once a day, shared between the node and the account page, and all their nodes together 120 times at once, then once every 2 hours (429 past that). A node makes two of these calls at once, then one every 2 hours, whatever the answer. A rename is also refused (429) while the certificates it would revoke could not all be issued again under the bounds of §10. None of this holds for an admin. The account page answers for a name before any touch, so there a user asks for 20 names, then one every 5 minutes, free or taken (429 past that): it doesn't list the mesh's names. The node renews its certificate into the new name on its next call. `subspace rename` does that at once. **A freed name is held:** for 24 hours (a map lease) after a rename or a node's deletion, no node of another owner can take the old name, by enrollment or rename, an admin's included; it is refused as taken. The host may answer to the old name that long (its sshd accepts logins for the old FQDN until the daemon has heard of the change), and whoever holds a name is who certificates for it are issued to. The same owner's nodes take it at once.
- **SSH touch approvals:** `require_touch` rules (§7) send the user to `/ssh-approve`, where a touch bound to that request approves it.
- **midway sign-in:** `user` routes (§3e) send the browser here; the master answers with a short-lived signed assertion for the route.

### Key policy
- **Hardware keys.** A key is a *hardware key* if, when it registered, its "packed" attestation chained to one of the operator's attestation roots, its attestation certificate named its model (the FIDO AAGUID extension, equal to the AAGUID the key reported), that model was on the operator's list, and it was not backup-eligible (not a synced passkey). Every other key is a *passkey*: synced passkeys, keys built into a phone or computer, keys that send no attestation, models not on the list. The certificates between the attestation certificate and the root come from the key; at most eight certificates are accepted, and a chain is followed through RSA keys of up to 8192 bits. The kind is decided once, at registration, and stored with the key (`kind`; empty if the master had no roots then, which counts as a passkey).
- **The rule:** superadmins and admins register and sign in with hardware keys only; users with any key. It holds for the account's role as it is now, at every point a key is used: registration through a link, adding a key on the account page, sign-in, a session (one made with a key that would no longer sign its user in is over), and the assertion that approves an act (adding or removing a key, an enrollment, an SSH touch; a touch window or an unredeemed approval made with a key that no longer signs its owner in is void). The commit that makes the approved change asks once more: the user must be active then, and the touched key one they could sign in with. A user who is made an admin is held to it from that commit.
- **`hardware_keys`** (a setting in the store, like the deployment variables) says whether the rule refuses anything: `enforce`, or `warn` (worked out and reported, nothing refused). `master init` sets it (`-hardware-keys`, default `enforce`); `master config set hardware_keys enforce|warn` changes it, at once and without a restart. Setting `enforce` when no superadmin has a hardware key while one can sign in today is refused without `-force`. A store from before the setting gets it recorded at the next start of `master serve`, as the rule stood: `enforce` if the server has attestation roots (which used to switch the rule on) and that locks out no superadmin who signs in today, otherwise `warn`. An upgrade therefore never starts refusing keys by itself.
- **What the server is given:** `master serve -attestation-roots FILE` (PEM, the vendors' attestation root certificates), `-allowed-aaguids UUID,...` and `-allowed-aaguids-file FILE` (the models; one per line, `#` comments; both add up). `master install` and `deploy/next/install-master.sh` start the server with `/etc/master/attestation-roots.pem` and `/etc/master/allowed-aaguids`, and `master install` creates both without a certificate or a model if they don't exist; the repository ships neither. A named file must exist; one that holds nothing configures nothing. With roots, every registration asks the browser for `attestation: "direct"`, whatever the role (a user's hardware key is then recorded as one); without, `"none"`. Under `enforce`, an account that needs a hardware key also gets `authenticatorSelection.authenticatorAttachment: "cross-platform"`. A registration excludes every key its user ever registered, except that for a superadmin or admin, on a server with roots and models, keys that are not hardware keys are left out of the list: a security key from before attestation was checked registers again to be recorded as what it is. A key that sends no or untrusted attestation still registers, as a passkey (earlier versions refused it for every role once roots were given, so ordinary users lost their passkeys).
- **Refusals:** `403` with "this account signs in with hardware security keys of an approved model only, and this key is not one ..." at registration, sign-in (after the signature verified) and approvals; `403` with "... this server has no approved models yet; ask its operator" when such an account begins a registration and the server has no roots or no models.
- **Reporting:** `master serve` logs at every start, at error level, when the rule is not enforced (naming the superadmins and admins it would refuse), when it is enforced but the server has no roots or models, and when no superadmin can sign in; `master status` shows the same, `master user list` counts hardware keys, and the account page tells a superadmin or admin without one. While not enforced, each registration and sign-in of such an account with another key is logged as a warning.
- `sign_count` regression is treated as a possible clone: the credential is flagged and can't sign in any more. Nothing clears a flag yet; `master user reset-keys` removes the user's keys, flagged ones included. An assertion that is past the counter stored when its challenge was issued, but not past one recorded since (two tabs), is refused without flagging.
- **Recovery:** a person who lost every key gets `master user reset-keys`. `master recover ADMIN` prints a registration link for an admin or superadmin (break-glass, run on the host); under `enforce` the link registers a hardware key only. Planned, not built: a recovery kit of the root key split 2-of-3 under the first superadmin's keys.

---

## 3b. Classical authentication sunset

**Rule:** classical security-key authentication is accepted **through the end of `MASTER_CLASSICAL_AUTH_SUNSET` (UTC)**, and refused from the next UTC midnight on. The default `2027-06-30` makes the cutoff `2027-07-01T00:00:00Z`.

- **Classical** = any credential whose `cose_alg` is not a PQ signature algorithm. No PQ algorithm is accepted yet (`model.IsPQAlg` is false for everything), so today every credential is classical.
- The comparison uses the master's clock; `master serve` warns at start when the clock looks unsynchronized or behind the store's newest record.

At and after the cutoff a classical credential can't sign in, register, approve an enrollment, approve an SSH touch or sign in to a midway route; classical sessions are capped at the cutoff. **Not affected:** enrolled nodes, the datapath, key exchanges, node mTLS, certificate renewal, SSH certificates without a touch (including superadmin SSH) and `public` routes.

- **Variable missing:** the default applies, and `master serve` logs that. **Malformed:** `master serve` refuses to start. There is no "disable" value; postponing means writing a later date.
- **Changed between restarts:** recorded in the audit log (old → new); moving it later logs a warning.
- **Readiness:** `master status` shows the days left, the users without a PQ credential, whether every admin has one, and from 30 days before the cutoff a critical line when one doesn't (also logged at start). The account page warns a user without a PQ credential at 90, 30, 7 and 1 days.
- **Risk:** the cutoff assumes FIDO2 authenticators with a PQ algorithm, browser support for it, and our own support (not built) exist before 2027-07-01. If not, everyone loses sign-in at the cutoff while the datapath keeps running. Review by 2027-03-31.

---

## 3c. Network tranches (trust zones)

**Purpose:** one master, one mesh, with nodes split into **tranches by how much we trust where they run** (provider, jurisdiction, exposure to the internet). A compromise in a low-trust tranche must not give a path into a higher one.

### The usual tranches (`deploy/next/install-master.sh` creates them; names and number are configurable)

| Level | Tranche | Typical nodes | Flags |
|---|---|---|---|
| 0 | `core` | personal machines; superadmins' devices | — |
| 1 | `cloud` | servers with tight security groups | `-routable` |
| 2 | `edge` | public-facing or less-trusted servers | `-exposed -routable` |
| 3 | `gate` | midway hosts only (§3e) | `-gate` (exposed, never routable) |
| — | `relay` | relays (built in) | exposed, never routable, no mesh addresses |

A lower `level` means more trusted. `exposed` marks nodes that accept traffic from the internet; SSH to them always needs a touch (§7). `routable` marks tranches whose nodes may be published through midway; never at level 0.

`master tranche add NAME -level N [-exposed] [-routable] [-gate] [-desc TEXT] [-subnet CIDR]` creates a tranche with its intermediate CA and SSH CAs; `master tranche list` shows them. Tranches can't be edited or deleted yet.

### Flow rule: trust flows downhill
- **Same tranche:** allowed, subject to policy. Nodes in a gate tranche don't talk to each other.
- **More-trusted → less-trusted:** **may open** connections, subject to policy. Replies come back over the same connection (stateful).
- **Less-trusted → more-trusted:** **can never open** a connection, whatever the policy says, except through:
  - a **pinhole** (`master pinhole add <from-node|tranche:NAME> <to-node> <ports> -reason TEXT [-expires 30d]`): one source node or tranche → one destination node, on specific ports, with a written reason and an expiry of at most 90 days;
  - a **route** (§3e): a gate node or gate tranche → one target node on one port, with a review date at most 180 days out. Routes are the only standing path out of a gate tranche, may target only routable tranches, and don't count for SSH.
- Enforcement is on the **destination node** with connection tracking (§4).

### What isolation each tranche gets
- **Peer visibility:** a node receives WireGuard keys, static keys, addresses and DNS records only for nodes it may exchange traffic with. A peer that may only answer it (`may_open: false`) is described with its keys and mesh address only when `-withhold-from-old-clients` is set (§10).
- **Separate address block:** each tranche has its own /16 of `mesh_cidr` (or `-subnet`). A node's tranche shows in its address.
- **Separate certificate authorities:** one intermediate per tranche, name-constrained to `<tranche>.<mesh_domain>`; one SSH host CA and one SSH user CA per tranche. Hosts trust only their own tranche's user CA.
- **Relays:** mesh nodes never relay for each other. Relays are dedicated nodes in the `relay` tranche, and a node uses only relays whose `serves` list is empty or contains the peer's tranche (§3f).

### Moving a node between tranches
- **A mesh address is not reused at once.** The address of a deleted node, and the one a demoted node leaves in its old tranche, is given to no other node for 24 hours (a map lease: as long as a peer may still act on a map, firewall state or `source-address` that ties the address to the old node). When a tranche has no other address left, enrolling into it is refused until the hold ends. A restored master doesn't know the nodes that were enrolled after its backup; the addresses they had are the ones that come next in each tranche, so it passes over 256 of them (over a quarter of a tranche that has fewer than 1024), and over a random part of another quarter, because the same backup may be restored more than once. The names of those nodes are free. (A tranche that breaks a rule newer than itself, a name reserved since for instance, can't be written: the restore leaves it as it was and names it. No node can be enrolled into it.)
- **Demotion** (`master node demote NODE TRANCHE`, toward less trusted): immediate. Its certificates are revoked; it renews into the new tranche's identity. Not into or out of a gate or relay tranche, and not while a route publishes it unless the new tranche is routable. If the node's name would hide a DNS record from its new zone (§0, "Mesh naming"), only with `-force`.
- **Promotion is never done in place.** Delete the node and enroll again with fresh keys.
- **Quarantine** (`master node quarantine|release NODE`): the node stays in its tranche but gets no peers, relays or routes; it talks only to the master. Quarantining a midway node stops every route it serves.
- Other node commands: `list`, `rename`, `disable`, `enable`, `delete`, `transfer`, `restrict`, `reauthorize`, `exit` (§5).

### What tranches do *not* give you
- **There is one master and one AWS account above every tranche.** If either is compromised, every tranche is exposed. Tranches protect tranches from each other, not from the control plane.

---

## 3d. Master hosting and trust model

**As built:** `master` runs on one dedicated host and holds **every CA and signing key on that host**, sealed with a KEK. Whoever gets root on the host, or controls the AWS account it runs in, controls the mesh. There is no offline root, enclave or HSM.

### Reference deployment (`deploy/next`, `scripts/deploy-next.sh`, docs/deploy-next.md)
Everything runs from the operator's terminal: the `aws` CLI, CloudFormation and SSM. No console steps, no CloudShell, no SSH port.
- **Base stack** (`base.yaml`): one S3 bucket (release artifacts and master backups; versioned, TLS-only, backups expire after 365 days) and the master's KEK, generated by Secrets Manager. The resource policies of the two refuse a read of the KEK or of a backup by anyone but the master's instance role, named exactly, a session signed in with MFA, and one more role if the settings name it. With `KEK_CHANGES_NEED_MFA=true`, which the settings file of a new network has, they also refuse changes of the KEK, of its policy and of the bucket's policy, lifecycle rules and versioning without MFA, except to the account's root. Whoever administers the account can still become that role or change the policies: the account is trusted.
- **Alert stacks** (optional; `alerts.yaml`, and `deploy/aws/iam-alerts.yaml` in `us-east-1`, where IAM's events arrive): a CloudTrail trail with the backups' data events, and EventBridge rules that mail every read or change of the KEK, every read or deletion of a backup, changes of the policies and rules that guard them, of IAM, of the trail and of the alerts themselves, and a daily sign of life. `deploy-next.sh status` and `check` say loudly when nobody is subscribed. They report, and refuse only one thing: without MFA nobody deletes the old version that a deleted log file of the trail leaves.
- **Operator guard** (optional; `guard.yaml` and `deploy/aws/instance-guard.yaml`, `deploy-next.sh guard`): managed policies that the operator attaches to the identity they work as. Without an MFA sign-in from the last hour that identity then changes no MFA device, no IAM, none of the policies above and no alert, and opens no shell on a host.
- **Host stack** (`host.yaml`), one per role (master, relay, midway): one instance (Amazon Linux 2023 arm64, a fixed image id), IMDSv2 required, an encrypted root volume, a separate encrypted **data volume kept when the stack or instance goes** (mounted at `/var/lib/<role>`), the SSM agent for shells, an alarm that recovers the instance when its system check fails, and a security group with 443 (and 80 for the master and midway, UDP for the relay) open. No port 22.
- **Instance role:** reads `artifacts/`; the master's also reads and writes `backups/` and reads the KEK secret.
- **Elastic IPs** are allocated outside every stack, never referenced by a template and never released. A new instance takes an address over with `aws ec2 associate-address --allow-reassociation`; the old instance loses it in the same call.
- `install-master.sh` (run through SSM) verifies the binary's hash, runs `master install`, writes the KEK from Secrets Manager to `/etc/master/kek` (mode 0400, owner `master`), installs a backup upload hook, installs the attestation roots and approved models from the operator's settings if they give any (`ATTESTATION_ROOTS`, `ALLOWED_AAGUIDS`; the roots only if their hash is the one `deploy-next.sh` took of the file it uploaded), starts `master serve -attestation-roots /etc/master/attestation-roots.pem -allowed-aaguids-file /etc/master/allowed-aaguids -withhold-from-old-clients`, and on a fresh host runs `master init -hardware-keys HARDWARE_KEYS` (default `enforce`) and creates the usual tranches. An upgrade passes no `hardware_keys`: the network keeps its setting.
- The master host is **not** a mesh node: its shell is an SSM session.

### Keys (`master/ca`)
- **Root CA** (ECDSA P-256, 10 years), created at `master init`, name-constrained to the mesh domain (IP SANs only inside `mesh_cidr`). Its key is unsealed only while signing intermediates and the master's mesh TLS certificate.
- **Tranche intermediates** (ECDSA P-256, 90 days, rotated automatically about 30 days before expiry; `master ca rotate` does it early), **SSH CAs** (Ed25519), the **master identity key** (sx1, signs maps), the **route-assertion key** (Ed25519) and the **relay ticket key** (Ed25519; `master relay rotate-ticket-key`): sealed with the KEK, unsealed at start.
- **KEK:** 32 bytes, AES-GCM sealing, in `MASTER_KEK_FILE`. `master init` creates one if the file doesn't exist and prints how to escrow it; the reference deployment generates it in Secrets Manager instead.
- **Backups:** the `master-backup.timer` unit runs `master backup` daily and passes the file to `/etc/master/backup-upload` if present (the reference deployment uploads to S3). Backups are named `master-<time>-seq<N>.ssbk`; the newest 30 are kept locally (`-keep N`). The KEK is never in a backup.
- All signing goes through one `Authority`, the place to move keys into an enclave or HSM later.
- **Planned, not built:** a pluggable KEK source (AWS KMS, or unwrapped at start by a superadmin touch), and a recovery kit (the root key split 2-of-3 under the first superadmin's keys).

### What the trust model means
- **Anyone with a root shell on the master host, or AWS rights to get one (SSM, the KEK secret plus the backups), controls the mesh:** they can issue certificates, add accounts, change policy and routes, and sign maps.
- **What they still can't do:** decrypt traffic recorded before they got in (§2). Nor can root on the master host sign a client release: the release keys are not on it (§8).
- **Nor give a peer a node already knows other keys:** a node's keys never change on the master (a node that enrolls again is another node id), and every client remembers the SHA-256 of the WireGuard and ML-KEM keys each node id was first seen with (`pins` in its state, also after the peer left the map; 4096 ids, a full store forgets only a peer in no map for 90 days). A signed map that shows a known id with other keys is taken **without that peer**: it is not configured, nothing is admitted from its address, `subspace status` names it, and the node reports the ids with its next sync (`key_changes`), which the master logs. `subspace logout` forgets the pins. A node id the client has not seen before is taken on first sight: a new node with the attacker's keys is not caught by this.
- **Whoever controls the AWS account the release keys are in can sign a client release:** the keys are KMS keys, and an administrator of an account can change who may use its keys. The reference setup keeps them in the master's account (`deploy/aws/hyperspace.yaml`), so there the account's administrator can also put code on every node that updates. The MFA rules on the keys and their role are against a stolen session, not against that administrator.

### Disaster recovery
1. Build a new master host from the stack; the data volume can be reattached, or start empty.
2. Put the KEK back (`install-master.sh` does it from Secrets Manager) and fetch the latest backup from S3.
3. `master restore <backup> [-newer-than REF [-allow-older]]` into an empty store directory, then start the service. The store is put together in a directory inside it (`.restore`) and moved to its place when it is complete and has the restore recorded, so a restore that is cut short leaves nothing that a server opens.
4. The root, intermediates and master identity are unchanged, so nodes and midway reconnect without re-enrolling. A node that renewed its certificate after the backup renews again on first contact, for 7 days after the restore. Changes made after the backup are gone, revocations included: a node deleted or quarantined since, a user suspended, a key removed has to be again. The restore ends every session and voids every registration link, because it can't know which were ended or used after the backup.

### Availability
The datapath needs nothing from the master: key exchanges are node to node, and nodes keep the last signed map (valid 24 h). While the master is down, sign-in, enrollment, policy and route changes, new midway sessions, SSH certificates and release fetches pause. The master's state is on the data volume, so a restart or reboot keeps it. A restart takes about a second: a master that is told to stop answers the long polls that wait for a change (503) and gives other requests in progress up to 10 s to finish; nodes ask again after 1 to 3 s, relays after 5 s. Planned (plan phase 9): version skew across components, relay drain, two warm relays, a midway pair and a one-command host update.

---

## 3e. Inbound gate: `midway`

**Purpose:** one built-in way to publish a mesh service to the internet. A service never opens its own public port, holds its own public cert or DNS token, or runs a sidecar. It gets a **route** on midway, and midway reaches it over the mesh.

### Naming
- Routes are published at `<route>.<gate_domain>`. Public DNS: a wildcard `*.<gate_domain>` → midway's address. A route label follows the node-label rules (DNS label, unique, not reserved); a host that is not one label directly under the gate domain is not served.
- midway **never fronts the master**.

### Placement and trust
- midway runs on a dedicated Linux host next to a `subspace` daemon enrolled in a **gate tranche** and owned by a service account. It holds **no CA key and no user credential**. It fetches routes from that daemon over the gate socket; the daemon fetches them from the master over mTLS (long poll; lease 10 minutes).
- It reaches route targets as an ordinary mesh peer. Traffic from the internet is decrypted only on the midway host and re-encrypted onto the mesh at once.
- **Routes are the only way out of a gate tranche.** A route is a standing grant: one gate node (`-gate-node`) or the whole gate tranche → one target node, one port. The destination enforces it.
- Routes may target only routable tranches. **Level 0 is never routable.**
- Routes carry a **review date** (at most 180 days; `master route renew` pushes it out). `master status` lists routes due; at the date the route stops.
- **Blast radius of a compromised midway:** the routed ports on the routed nodes, as an HTTP client. It can't see other peers, mint certificates, or get SSH certificates (gate nodes get no SSH access).

### Routes
```
master route add <label> -to NODE:PORT [-https] -access public|user|mesh [-users a,b] [-groups g]
                 -paths /p,/q [-methods GET,POST] [-body-limit N] [-rate 10/s] [-jail 20/10m]
                 [-cross-origin] [-compress] [-review 180d] [-gate-node NODE]
master route list|edit|enable|disable|renew|delete
```
- `-https` makes midway verify the target's mesh service certificate (§6).
- `-compress` has midway gzip what a `public` route's upstream sends uncompressed. It is only for a route that gives everyone the same bytes, not for an application with a sign-in of its own (§10, midway).
- `paths` is a prefix allowlist; a route with no paths serves nothing. Methods default to GET and HEAD.
- midway proxies a route only to a private address (RFC 1918 or unique local), as every mesh address is: a route whose target is the midway host itself, a link-local or a public address answers 503 and is listed by `midway routes` as not served.
- midway keeps one certificate per route name and one for the gate domain. When a name has had no route for a day (a deleted route, or every old name after `gate_domain` changed), its stored certificate and key are removed from midway's disk.
- **Header hygiene:** client-sent forwarding, client-address, method-override and URL-rewrite headers, headers authenticating proxies use, any `Midway-*` header and any header whose name contains `_` are stripped, and `__Host-mw_*` cookies are removed. Among them are the names by which other proxies hand on the client's address (`X-Original-Forwarded-For`, `X-Azure-ClientIP`, `Fly-Client-IP`, `CF-Connecting-IPv6`, `Proxy-Client-IP`, `WL-Proxy-Client-IP`), the host, method and path (`X-Host`, `X-Original-Host`, `X-Original-Method`, `X-Original-URI`) and the user (`Tailscale-User-*`, `X-Vouch-User`, `X-SSO-User`); the whole list is in `midway/gate/headers.go`. A name counts as one of these also with other characters where it has `-` (`Midway.User`), which some applications read as the same. The names the gate used before it was renamed (`Zeropoint-*` headers, `__Host-zp_*` cookies) are stripped the same way and never set: an application published through the earlier gate must read `Midway-User` and `Midway-Client-IP` instead. `Forwarded`, `X-Forwarded-*` and `Midway-Client-IP` are set from the accepted connection, and `Midway-User` on user routes. `Host` stays the public route name. Trailers of a request are neither passed on nor announced to the upstream.
- An upstream may trust `Midway-Client-IP` **only** when the connection's mesh source is a midway node, which its filter guarantees for routed ports.
- **Geo and anonymizer rules are not built:** the fields exist in the route record, but `route add` has no flags for them and a route that sets them answers 403 (fail closed).
- Limits, jail and connection handling are in §10.

### Access modes
- **`public`:** anyone, subject to the route's rules.
- **`user`:** the browser needs a midway session for a user or group the route allows.
  1. No session on a top-level navigation → redirect to `/midway/authorize` on the master (security key; PQ only after the sunset). Other requests get 401. A navigation started by another site's or another route's page gets a page with a link instead.
  2. After sign-in, the master returns an **auto-submitting form POST** to `https://<route>/_midway/callback` with an assertion signed by the route-assertion key: audience = route host, subject, nonce, a unique id, expiry at most 60 s after issue. The form submits itself only when the navigation came from that route's own origin, or was typed or bookmarked; otherwise it shows a button naming the route. For a browser that had to sign in first, it is the request that sent it to sign in that counts: when that came from the route, a short-lived cookie bound to the route and its `state` lets the return from sign-in submit itself once.
  3. midway verifies it against the pinned key, checks audience, state (from a pre-login cookie bound by HMAC to this gate and route) and that the id is unused, then sets `__Host-mw_session` (HMAC, `HttpOnly`, `Secure`, `SameSite=Lax`, 15 minutes) and redirects with 303 to the saved same-origin path. The callback POST must come from the master's origin.
- **`mesh`** (the browser's own device must be a live mesh node of an allowed user): **not built.** Routes with this mode answer 403. Its design (a loopback assertion from the local daemon, or a mesh-only issuer) is open.
- **For every mode:** no IP allowlists, a replay cache for assertion ids, same-origin relative redirects only, and refuse-all when the master's key or the route config is missing or past its lease.

### Certificates
- Public certificates for route names come from the ACME client via **TLS-ALPN-01** on midway's own 443, so no DNS API token lives on the gate. `-tls-cert/-tls-key` serves a static certificate instead. `-acme-directory` names another ACME server, for the master too: an `https` URL (plain `http` only on a loopback address), and the client sends requests to no other origin.
- A certificate is requested only for names in the route table (and the gate domain), never for arbitrary SNI.
- Route names appear in Certificate Transparency logs. Mesh names never pass through midway.

### Host
- Public ports: 443/tcp and 80/tcp (redirect only). Admin shell through SSM in the reference deployment.
- `midway serve` runs as user `midway` with `CAP_NET_BIND_SERVICE` only, under a sandboxed systemd unit (`deploy/next/install-midway.sh`).
- `midway routes` shows the route table the daemon returns and which routes this version won't serve.

### Failure behavior (fail closed)
- **Master down:** midway keeps serving from the configuration it holds until its lease ends, then refuses everything. The lease is 10 minutes from the last configuration, so sessions, which last 15, end with it; no new ones start.
- **Target unreachable:** 502.
- **midway down:** its routes are down. Planned: two midways behind DNS.

### Planned, not built
TLS-passthrough routes (midway routes by SNI and never sees plaintext), a midway CA and enrollment token (`midway up`), custom hostnames, raw TCP/UDP routes, shared certificates between two midways.

---

## 3f. NAT traversal and relays

Nodes find direct paths with endpoint candidates from the map (their own reports, relay-seen mappings and addresses peers confirm) and UDP hole punching. A node's own report is passed on for private addresses (peers on its LAN need them) and for a public address only where the master sees the node itself (the IPv4 address or IPv6 /64 its syncs come from) or once a peer has met it there: on its word alone, its peers would send their handshakes to any host and port it named. Nodes fall back to **relays** when no direct path is found. A peer on a relay is asked through it to probe this node's addresses (a punch call, v0.5.16), which opens the path to a peer behind a NAT that nothing gets into from outside, and to one that is given none of this node's addresses. A call lists the addresses of this node's interfaces and the mappings relays showed it. A gate host that may only answer this node is the exception: the map withholds this node's addresses from it and marks it (`call_mapped_only` in the peer entry, set by the master), and it is told the mappings alone, in a call and in the answer to a call of its own. Other peers that may only answer do get the interface addresses in a call, although the map withholds them: one behind a NAT on this node's own network is reached by them alone. Relays forward WireGuard ciphertext only; they hold a ticket key to check signed per-node ticket bundles, never a network secret. The relay binary, enrollment (`relay enroll`, approved by an admin, owned by `svc-relay`), `master relay set|list|show|enable|disable|rotate-ticket-key`, tickets, the daily cap and path selection are in **docs/relay.md**.

Planned (plan phase 4): `relay up` with a single-use token, forwarding by opaque session ids, and one relay serving several networks.

---

## 3g. Exit nodes

An exit node carries other nodes' internet traffic and NATs it out.

- **On the master:** `master node exit NODE USER[,USER...]` makes NODE an exit for those users' nodes; `off` ends it; no users shows it. Only a Linux node can be an exit, and service accounts' nodes can't use one.
- **Who may use an exit:** an active node of a listed user, not the exit itself, not in a gate or relay tranche, without a `restrict_scope`, and not owned by a service account. The exit and its users become peers whatever the policy says about connections between them; the exit's own address stays as closed to them as the rules have it.
- **On the exit** (Linux, userspace datapath only): the filter passes packets from its clients' mesh addresses to **public IPv4 addresses only** (never private, shared, loopback, link-local, multicast, benchmarking or mesh ranges, and never an address of the exit host itself, on any of its interfaces), of their ICMP errors only those about a packet the client itself was sent, and back to them only what was forwarded from outside the mesh. An nftables table `subspace_exit` forwards and masquerades for the granted clients' addresses and nobody else's (a client's UDP packet leaves from the port it came with where that is free, but never from a port of the node's own WireGuard or key-exchange socket), drops anything from the tunnel back into it, all IPv6, and packets conntrack calls invalid (they would leave without NAT, from a mesh address), admits into the tunnel only replies, limits what one client can take of the host's conntrack table (below), and on the input side lets the tunnel reach the host's mesh address only, so a client gets to none of the host's other addresses or local services. The kernel tells the daemon when the ruleset changes (§10, "Filter, guards and routes"; where it can't, the daemon looks four times a second), and the daemon installs the table again if another program flushed it; until it is in place the filter forwards nothing. IPv4 forwarding is turned on for as long as the node is an exit and put back as it was found when the role ends or the daemon stops (a note in the state directory covers a daemon that died in between).
- **What one client of an exit can take:** 4096 connections open, or a quarter of what the host's conntrack table holds (`nf_conntrack_max`) if that is less, and new ones at 100 a second after a burst as large as the first number. A closed connection stays in the table for up to 2 minutes without counting as open, so the rate is lowered on a small table until burst and rate fill no more than half of it. One client never has more than three quarters: 31 % of 65536 entries (a host with 1 to 4 GB of memory), and at 4096 entries (half a gigabyte) 1024 open and 8 a second. For comparison, roughly: a heavy web page opens 50 to 100 connections with its lookups, a browser that restores a hundred tabs some thousands at once, a busy household or an office of thirty 10 to 20 a second over minutes. Beyond a limit a connection's first packet is dropped, so it is slow to open (TCP tries again after a second); what is open goes on. Both numbers outlive the table being applied again, not a restart of the daemon. A kernel that can't count connections (`nft_connlimit`) or hold them to a rate (`nft_limit`) gets the table without that limit, with a warning in the log and in `subspace status` on the exit. (The master isn't told: it knows only which node it named as an exit.)
- **On a client:** `subspace exit NODE` (any member of the CLI group) chooses the exit and persists the choice; `subspace exit off` goes back to direct; `subspace exit` shows it. The choice is taken only for an exit the map has for this node. With the exit in use, the daemon routes `0.0.0.0/1` and `128.0.0.0/1` into the tunnel, and `::/1` and `8000::/1` too, so IPv6 is dropped there rather than leaving outside (an IPv6 route that can't be added is a warning in `subspace status`; IPv4 still goes through the exit). The daemon's own sockets (control channel, relays, WireGuard, key exchange) are pinned to the physical interface that has the default route (`IP_BOUND_IF` on macOS, `SO_BINDTODEVICE` on Linux) and follow it when the network changes; the names they need are looked up over pinned sockets as well.
- **What the exit peer is given:** IPv4 without the mesh ranges and the other ranges an exit never forwards to, in both directions, never `0.0.0.0/0`. Every mesh address stays with the peer that holds it, and one that no peer holds goes nowhere. A packet from a peer is accepted only if that peer is the longest-prefix match for its source address, as it would be chosen for a packet sent there, so the exit can't send with another node's address.
- **Held to the tunnel:** the routes that send everything to the exit are only as good as the next more specific one, and the network a node is on can hand it such routes (DHCP option 121, IPv6 router advertisements). So while an exit is used the node also drops what would leave by any other interface for a public address. Out beside the tunnel go only the daemon's own traffic (WireGuard to peers, the coordinator, relays, its lookups) and what is addressed off the internet (the LAN, link-local, multicast; a DHCP client may always ask); an address in the mesh's ranges goes through the tunnel or nowhere; traffic leaving by another VPN's interface is held too. On Linux this is the nftables table `subspace_out`, which knows the daemon's sockets by a packet mark (they are marked as well as bound to the interface); it has a 10-minute lease, renewed every minute, after which it passes everything, so a daemon that died does not leave the host without the internet (what stays of it across a stop or a restart is below). On macOS it is rules in the pf anchor, which pass what root's sockets send (pf can't tell the daemon's sockets from other root processes', which are therefore not held); the watchdog empties the anchor when the daemon ends without doing so. Where the guard can't be put in place (the sockets can't be marked, the table is refused, pf doesn't evaluate the anchor) the exit is used all the same and `subspace status` says that not everything is held to it.
- **An exit that turned forwarding on keeps the host's other networks apart:** IPv4 forwarding is one switch for the whole host. Where it was off before the exit role, the exit table forwards nothing between the interfaces the host had when the role began (a second LAN, a management network); interfaces that appear later (a container runtime's bridge) and a host that forwarded already are left alone.
- Only the **userspace datapath** can use an exit (macOS, and Linux on the userspace path); a Linux node whose traffic is held to an exit uses it. The kernel datapath never routes a default route into the tunnel, and a choice of exit is refused there.
- **When the chosen exit is unavailable** (it left the map, the node's lease ran out, the node is quarantined, no default route to reach it by): internet traffic is **held back**. The routes into the tunnel stay, nothing carries the traffic, and `subspace status` says it is blocked and why; `subspace exit off` is the way out. It is held from the start of the daemon, before the first map. While traffic is held to an exit the DNS stub takes all of the system's DNS and asks only resolvers that are reached through the tunnel, so the local network's resolver sees no names; status warns if there is no such resolver. `subspace exit --fallback NODE` chooses the other behaviour: while the exit is unavailable traffic goes out directly, and names are looked up as without an exit. A choice saved by a version before this distinction is kept as `--fallback` until it is made again.
- **While the daemon is stopped or restarts** (Linux), a node held to its exit stays held. A daemon that ends, for good or for a restart or an update, or whose tunnel has to start anew, leaves the table `subspace_out` in place with a lease of one minute. The next one takes the table over as it starts, so nothing goes out beside the exit in between but what may with the exit on: the daemon's own traffic, the LAN. **After a plain stop there is therefore no internet for up to 60 seconds**; then traffic goes out directly. A daemon that was killed leaves the table with the lease it had, and the systemd unit's `ExecStopPost` cuts that to the same minute; where nothing runs it (a container, a daemon started by hand) it is up to 10 minutes. `subspace exit off`, `subspace down`, `subspace logout` and `subspace uninstall` take the table away at once, and an exit chosen with `--fallback` leaves none. On macOS nothing stays: pf's rules have no lease, and one left without a daemon would keep the Mac off the internet, so while its daemon restarts a Mac's traffic goes out directly. (Nor is there a table after a boot, until the daemon has started.)
- **The choice is of a node, not of a name:** the client keeps the chosen exit's node id. The same name under another id (the exit was enrolled again, or another exit took the name) carries nothing: traffic is held as for an unavailable exit until `subspace exit NODE` is run again. A choice from before the id was kept takes the first node the map shows under the name.
- `subspace logout` forgets the choice, in the running daemon as in the saved state.
- **Planned:** exits on midway, DNS through the exit's own resolver, fallback to another exit.
- An exit sees its clients' internet traffic in the clear, as any exit does.

---

## 4. Policy enforcement on the datapath

- WireGuard `AllowedIPs` only says which addresses a peer may claim; it knows nothing about ports or direction.
- **Rules are enforced at the destination node.** The receiving daemon drops packets outside policy, so a compromised source can't bypass its own filter.
  - Linux kernel WireGuard: nftables rules with conntrack on the subspace interface, in subspace's own table.
  - macOS and the Linux userspace path: a stateful filter inside the userspace WireGuard path, before packets reach utun / TUN. Same `core/policy` code, same conntrack semantics. It lets no IP fragment in, the first one included, on an exit too: a packet larger than the tunnel's MTU (1280 bytes) that its sender's system splits doesn't arrive here. TCP and QUIC don't send any; a datagram of more than 1252 bytes over IPv4 has to be split by the program. (The kernel datapath puts fragments together before its rules see them.)
- Evaluation order for a new connection: **tranche ceiling / pinhole / route → owner scope → node restriction** (`master policy test FROM TO tcp/PORT` shows which step decided). Anything not part of an established connection that fails a step is dropped.
- Peers outside a node's policy and ceiling aren't configured at all: no handshake, nothing to scan. Nodes that may only answer a peer get it configured, but their filter allows only established return traffic toward it.
- A route target gets its midway node(s) as peers, with new connections allowed **only** on the routed port.
- ICMP may start a connection only as an echo request; other ICMP passes only as an error related to a connection, coming from the connection's far end and addressed to the node's own mesh address. The same policy vectors run against both filter implementations.
- The mesh address is guarded on the machine's other interfaces: an nftables table on Linux, a pf anchor on macOS (§10). On Linux that includes what the host publishes on the address by rewriting the destination (a container's port): a host on the machine's other networks doesn't reach it, and a mesh peer does where the policy allows it (on the userspace datapath; the kernel datapath forwards no new connection from the mesh).

---

## 5. CLIs

### `master`
```
master init -admin NAME -control-host H -mesh-domain D -gate-domain G -mesh-cidr C [-rp-id R] [-link-ttl 24h] [-chown USER]
            [-hardware-keys enforce|warn]
master serve [-listen :443] [-http-listen :80] [-tls-cert F -tls-key F] [-acme-directory URL] [-acme-email E]
             [-attestation-roots FILE [-allowed-aaguids UUID,...] [-allowed-aaguids-file FILE]]
             [-node-api-mesh-only] [-withhold-from-old-clients]
             [-max-conns N] [-max-conns-per-client N] [-max-anon-conns N] [-max-anon-conns-per-client N] [-dev ADDR]
master restore <file> [-newer-than REF [-allow-older]]
master install                       # (root) binary, service user, master.service, daily backup timer,
                                     # /etc/master/attestation-roots.pem and allowed-aaguids if absent
master key-policy [-attestation-roots FILE] [-allowed-aaguids UUID,...] [-allowed-aaguids-file FILE]
                                     # reads the files as master serve would and counts what they hold
master version

master status                        # health, store, sunset countdown, hardware-key rule, CA expiry, routes due, node keys expiring
master config show
master config set relay_domain|gate_domain <domain>
master config set hardware_keys enforce|warn [-force]
master user add NAME [-role superadmin|admin|user|service] [-display NAME] [-ttl 1h]
master user list|suspend|resume|register-link|reset-keys
master user tranches NAME [+tranche|-tranche ...]
master recover ADMIN [-ttl 1h]
master tranche add NAME -level N [-exposed] [-routable] [-gate] [-desc TEXT] [-subnet CIDR]
master tranche list
master node list|delete|disable|enable|quarantine|release NODE
master node rename NODE NEW | transfer NODE USER | demote NODE TRANCHE [-force]
master node restrict NODE [TARGET,...|none]   # self, user:NAME, group:NAME, node:NAME, tranche:NAME
master node reauthorize NODE [-days N]
master node exit NODE [USER,...|off]
master pinhole add|list|revoke
master policy set FILE.json [-moved] | show | test FROM TO tcp/PORT
master route add|list|edit|enable|disable|renew|delete
master dns list|get|set|add|remove|comment|delete|preview|upstream
master relay list|show|set|enable|disable|rotate-ticket-key
master release list|publish DIR|offer VERSION
master ca status|rotate
master audit [-n 30] [-user NAME]
master backup [-dir DIR] [-keep N]
```
- Host commands run through the running server's control socket (mode 0600 in the 0700 store directory), or straight against the store when no server runs: as root, the command continues as the store's owner and checks `.env` and the KEK as `serve` does. The audit actor is the socket peer, not what the client claims.
- `-data DIR` and `-env FILE` work on every host command.
- There is no `master login`, no browser admin interface, no step-up for host commands: host access is the authority (§3d).
- Not built from earlier plans: `user delete`, `group` commands, `tranche edit|delete`, `route test`, role changes.

### `subspace`
```
subspace install                     # (root) launchd daemon / systemd unit, CLI socket group; waits until the daemon answers.
                                     #   Refuses when /usr/local/bin/subspace, or a directory on its path, is writable by others
                                     #   (--accept-writable-bin-dir installs anyway)
subspace uninstall                   # (root) daemon, routes, DNS hook, nftables tables, trusted root, setup-host's sshd config
subspace up --server URL --tranche T [--name N] [--fingerprint F]   # (root) enroll: device code, approved with a key touch
subspace up                          # bring an enrolled node's tunnel back up
subspace down
subspace logout                      # (root) discard keys, the trusted root and setup-host's sshd config; the master lists the node until it is deleted there
subspace status [--json]             # node, tranche, datapath, map, exit, errors, fingerprint, public address
subspace peers                       # peers with path, handshake and PSK state
subspace doctor                      # platform, datapath, DNS, firewalls, Tailscale overlap, clock
subspace cert issue NAME [--out DIR] # (root) service cert for NAME.<node>.<tranche>.<mesh>
subspace rename NEW                  # (root) rename this node (the owner's own); renews its certificate into the new name
subspace trust install|uninstall     # (root) the mesh root, system-wide
subspace ssh [-l user] [user@]node [ssh args]
subspace ssh server on|off|unguarded|status
subspace ssh setup-host [--mesh-only] # (root) use the system sshd instead
subspace evict-ssh [-n]              # (root) end every SSH session that came in over the mesh
subspace exit [--fallback] [NODE|off]
subspace path [--json] [NODE]        # the direct routes to each peer: in use, latency, last tested speed (docs/relay.md, "Routes and their order")
subspace path test [--time 3s] NODE [ROUTE...]
subspace path order NODE ROUTE...|auto   # which routes to prefer; any member of the CLI group, like exit
subspace ping [ping options] node
subspace update [--check] [--force]  # (root) install the master's signed release and reconnect
subspace daemon [-userspace|-kernel] [-log FILE] [-v] [-allow-dev-update]
```
- On a terminal, a first enrollment, `subspace` without a command, `subspace version` and `subspace down` also show the mascot (`client/cmd/subspace/art/sub.txt`). `status`, `peers`, `--json` and anything written to a pipe or a file never do.
- Node ↔ master traffic uses mTLS with the node identity certificate. Security keys are used only for user actions.
- **Enrolled nodes never trust the public web PKI for the master.** The master serves the node API under two certificates chosen by SNI: the public one for `control_host` (browsers, first contact) and one from the mesh root for `master.<mesh_domain>` (30 days, renewed automatically, key only in memory). Enrolled nodes and relays dial `control_host`, send the mesh name as SNI and verify only against the root pinned at enrollment. `master serve -node-api-mesh-only` refuses node and relay API requests that don't use the mesh name. Nodes and relays follow no redirects, at first contact either: an answer that is one is an error.
- **First contact** (`subspace up`, `relay enroll`) can only use the public PKI. Both print the master's fingerprint (128 bits of SHA-256 over the mesh root and the master's identity key); the approval page shows the same value, and the client refuses to pin a root and key that don't match it. A master that sends no fingerprint is refused. `--fingerprint F` enrolls only with the master whose fingerprint is F.
- **An enrollment belongs to the keys it was requested with.** `logout` makes new keys and ends a pending request. A node stores an enrollment only if the certificate is for its own identity key.
- **A change that can't be saved is reported.** When the new state can't be written (a full or read-only disk), `logout` removes the old file, so that the next start finds no enrollment, and tries again; if the file can't be removed either, it says that the keys are still there. `down` and `ssh server on|off` take effect and say that the daemon's next start doesn't know of it. All of them then exit with an error.
- State from the earlier network (before the `keyx` exchange) is discarded on load: the node gets fresh keys and enrolls again.
- The node reports `os`, `arch`, `datapath` and `client_version` at enrollment, and its datapath, version and session token on each sync.

### `midway`
```
midway serve [-socket PATH] [-listen :443] [-http-listen :80] [-data /var/lib/midway] [-acme-directory URL]
             [-tls-cert F -tls-key F] [-refresh 30s] [-max-conns N] [-max-conns-per-ip N] [-max-conns-per-site N]
             [-max-websockets-per-site N] [-upstream-header-timeout D] [-max-long-waits-per-site N]
             [-max-header-bytes N] [-max-memory MIB]
midway routes
midway version
```
midway has no commands that change routes: routes change only through `master route`.

### `relay`
`relay enroll|serve|status|install|version`; see docs/relay.md.

---

## 6. Internal HTTPS certificates

- The **root CA lives on the master**, sealed, used only to sign tranche intermediates and the master's mesh TLS certificate (§3d). Every tranche has an **intermediate** name-constrained to `<tranche>.<mesh_domain>` (90 days, rotated automatically).
- Every node gets:
  - a **node identity certificate** (ECDSA P-256 key generated on the node) for `<node>.<tranche>.<mesh_domain>`, issued by its tranche's intermediate: mTLS to the master. Its subject encodes the node id, and the owner and tranche as `OU` attributes.
  - **service certificates** on request: `subspace cert issue grafana` → `grafana.<node>.<tranche>.<mesh_domain>`. A node gets certificates only for its own names. midway routes with `-https` verify these.
- Lifetimes are 7 days, renewed by the daemon. Revocation is a master-pushed denylist plus expiry.
- Name constraints keep each tranche's certificates inside its zone; the root permits IP SANs only inside `mesh_cidr`, and every intermediate excludes all IP addresses.
- These certificates are **not** publicly trusted and never appear in CT logs. Public ACME is never used for mesh names.
- Root trust install is an explicit `subspace trust install` (§1a). Before installing, it reads the pinned root's name constraints and refuses a root that is not held to this node's mesh: the constraints must be critical, permit exactly one DNS domain, which is the mesh domain of the node's own name, permit no e-mail or URI names, and limit IP addresses (all excluded, or permitted ranges inside private address space). It prints the domain and ranges it read. Apps with their own trust stores (Firefox, Node, Java) are listed by `subspace doctor`, not modified.
- The only publicly trusted certificates are the master's for `control_host` and midway's per-route ones.

---

## 7. SSH (`subspace ssh`)

Goal: no long-lived SSH keys, no TOFU prompts, every session tied to a user, the tranche boundary and policy.

- `subspace ssh user@node`:
  1. resolves `node` (short name or FQDN) to its mesh address;
  2. asks the master for a **5-minute OpenSSH user certificate signed by the target's tranche user CA**. It is issued only if the flow rule lets the calling node reach tcp/22 on the target (routes don't count) and a rule whose ports include tcp/22 grants the *calling node's owner* that login through `ssh_as`. A refusal gives its reason only for a target the calling node may open some connection to; for every other node, one that may only open connections to the caller included, the answer is the one for a name that doesn't exist. If any matching rule has `require_touch`, or the target's tranche is exposed, the user approves with a key touch on `/ssh-approve` (PQ only after the sunset). An approval answers for the public key it was asked for and for the local user who asked (the daemon tells the master which local user that is, and passes an approval's id on only for the user it was given to): knowing the id from the URL is not enough to collect the certificate. Each local user has four pending approvals of their own on the master, and a fifth replaces that user's oldest, nobody else's. A touch also covers the same login (same calling node, target and principal) for 10 minutes, for the local user who asked only: the touched certificate comes with a window token the daemon keeps for that user. The window lives in the master's memory and ends early if the key is removed or flagged, its owner is no longer active, or the key is classical and the cutoff has passed;
  3. runs the **system `ssh`** with an ephemeral key, the certificate, and the target tranche's host CA in a temporary `known_hosts`, the only source of host keys: other `known_hosts` files, a `KnownHostsCommand` and fingerprints from DNS are off whatever `ssh_config` says (this needs OpenSSH 8.5 or later on the calling node). The key is never added to the user's ssh-agent (`AddKeysToAgent=no`) and is deleted when `ssh` ends; an interrupt, hangup, termination or quit signal is passed on to `ssh`, so it is deleted then too, and `subspace ssh` ends as `ssh` did, by the signal if that is what ended it. Agent, X11 and port forwarding, GSSAPI delegation, tunnel devices and connection sharing are turned off on the command line whatever `ssh_config` says, unless the `subspace ssh` command line itself asks for them.
- **Superadmins (fixed rule):** from a superadmin's own device, meaning a node in a level-0 tranche that is neither exposed nor a gate, `subspace ssh` reaches **every node, as any login, with no touch and no policy grant**, forwarding allowed. The certificate still lasts 5 minutes and is bound to that target and the device's mesh address, and it is audited. A server a superadmin owns in another tranche gets no such right.
- **Gate nodes get no SSH certificates.**
- Target hosts trust **only their own tranche's** user CA and present **host certificates** (30 days) from their tranche's host CA.
- **Certificates are bound to one target and one source.** The principal for login `L` on node `N` is `L@<N's FQDN>`, and every subspace sshd accepts only `<login>@<its own FQDN>` (`AuthorizedPrincipalsCommand`, run as `nobody`). The `source-address` option holds the requesting node's mesh address. Extensions are `permit-pty` only; agent, X11 and port forwarding only where the matching rule sets `ssh_forwarding`, never `permit-user-rc`. Logins must be POSIX login names.
- **Built-in mesh sshd (default on):** the daemon runs its own OpenSSH `sshd` on the mesh address, port 41822 or the next free one up to 41837, else 822, with its own config, host key, host certificate and tranche user CA under the state directory. The system sshd and `/etc/ssh` are untouched. Certificate logins only. Under systemd it is a unit of its own; elsewhere it is the daemon's child and ends with it, on Linux also when the daemon is killed (open sessions stay). It stops on `subspace down`, on quarantine and with `subspace ssh server off`, and doesn't run while the mesh address is reachable from the machine's other networks (the status `guard_error`) unless the node's root ran `subspace ssh server unguarded`. Nodes report the port; the master opens it wherever policy grants tcp/22 and returns it with each certificate. What it trusts is the answer of one master to one enrollment: the cached host certificate and user CA are reused after a daemon restart only under the enrollment they were received in, `subspace logout` removes them with the host key, and a cache from another enrollment (or one an older version left without saying which, or one with a file cut short) is dropped and fetched again. A host key file with no key in it is replaced by a new key. When the node's tranche or name changes and the master can't be asked for the new certificate and CA, the sshd stops instead of serving on the old ones; it starts again when the master answers.
- **What a node takes from the master for its sshd**, the built-in one or the system's, at setup and at every later change: one host certificate line for that sshd's key and one user CA line that is a plain public key. An answer with anything else is not written to the files sshd reads.
- **System sshd** (`sudo subspace ssh setup-host`): a drop-in for the system sshd instead, with `AuthorizedPrincipalsFile none`, checked with `sshd -T` and `sshd -T -C` for the logins in `/etc/passwd` (up to 128). `--mesh-only` adds `ListenAddress <mesh address>`; as sshd adds up the `ListenAddress` lines of every file, and a socket-activated sshd (systemd's `ssh.socket`, launchd's Remote Login on macOS) listens where its socket says, setup-host warns when `sshd -T` still lists another address or such a socket is active.
- `subspace evict-ssh` ends every SSH session that came in over the mesh.
- Audit: the master logs every certificate it issues (user, node, tranche, target, principal, lifetime, approving key).
- The master host is reached with SSM, **not** with `subspace ssh` (it is not a mesh node). midway hosts are mesh nodes, but gate nodes reach no one by SSH; superadmins reach them from their devices.

---

## 8. Releases and self-update

- **As built:** a release manifest (version, per-platform SHA-256 and size, an expiry 180 days after signing, a sequence that grows with every manifest, and the git commit and Go toolchain the binaries were built from) carries two signatures, Ed25519 and ML-DSA-65, from two AWS KMS keys whose public halves are compiled into the client (`core/release/keys.go`). Clients require both. `scripts/release.sh` builds; `scripts/publish.sh` signs through an MFA-gated release role and uploads; `master release publish DIR` verifies both signatures and every hash before offering the release, and serves files only to enrolled nodes: a node may ask for 6 at once and then one every half hour, and the whole binaries of one owner's nodes together are limited to 200 at once and then one every ten minutes. `master release offer VERSION` switches between published releases; nodes never install a lower version.
- `scripts/publish.sh` hands a signed release to the master host through the base stack's bucket and Systems Manager: the host fetches the archive, checks it against the SHA-256 in the command, and runs `master release publish`. `--mesh` (`subspace ssh`) and `--instance-connect` are the upload paths of the earlier deployment.
- `sudo subspace update` verifies again, swaps the binary (keeping the old one as `.prev`, also when the command is run again after it was cut short; the copy it puts in place is itself checked against the signed manifest as it is written), re-execs the daemon, waits for it to reconnect and rolls back otherwise. A node remembers the highest sequence it was offered and refuses a manifest with a lower one, or with none once it has seen one: both were signed, so whoever offers the older one is taking the node back to a release that was replaced (`update`, `update --check` and `doctor` say so; they also say when that record can't be read or written, and an older offer would pass unnoticed). An expired manifest is installed with a warning, so that a node that was off for long can still update. Manifests without expiry and sequence are refused after 2027-06-01, and one that has only one of the two is malformed.
- **A release can be checked by building it:** the build gives the same bytes every time (`-trimpath`, no VCS stamp, no cgo, an empty cache). `scripts/release.sh` builds everything twice, into two directories with two empty caches, and leaves nothing in `dist` when the two differ. The manifest names the commit and the toolchain (`commit`, `go`; shown by `releasetool show` before signing and by `subspace update`), so anyone can build that commit with that Go and compare hashes with the manifest. Clients added from other repositories (`EXTRA_BINARIES`) are not covered by them. `go.mod`'s `go` line is the oldest toolchain a release is built with: the build runs with `GOTOOLCHAIN=local` and refuses an older one, in `--check-env` already.
- **The same build in a container:** `scripts/release-docker.sh` runs the unchanged `scripts/release.sh` in an image that holds busybox and the Go toolchain from go.dev and nothing else (`deploy/build/Dockerfile`: the base image is named by its digest, the Go archive by the SHA-256 go.dev publishes for it), so the result does not depend on the Go a machine has. The image is run by the id it had when the script built it on this machine, never by its name, which anything that uses Docker can move. The container gets one commit as a `git archive` stream, out of an empty repository that git copied the commit into and that computed its hashes; it has no network, no directory of the machine, and is not root. Where the machine has a root-owned Go of the image's version, the same export is built there too, and the result is refused unless both gave the same files (`SUBSPACE_RELEASE_CROSSCHECK`: `auto`, `require`, `no`; `publish.sh` requires the second build unless told otherwise). The result is checked against its `SHA256SUMS` and put in a new directory under `dist` (`dist/docker/<version>`; one that is already there is refused, never replaced), and `-c SHA256SUMS` compares it with a build made elsewhere, by file. The image's Go version follows `go.mod`'s `go` line: `scripts/scripttest` refuses an older one, and a base or an archive that is not pinned. `scripts/publish.sh` and `scripts/deploy-next.sh build` build in the image by default, and `publish.sh` runs `releasetool` there too (`SUBSPACE_RELEASE_BUILD=native`: on the machine itself, with `scripts/release.sh`); the two give the same bytes, and either is the second build to compare the other with.
- **Updates download the difference:** the master keeps, next to each binary of the release on offer, a delta to it from the same binary of every earlier release it still has (the newest four are kept, so the three before a new one), made in the background after a release is published or offered. When a node downloads `GET /api/v1/node/release/<version>/<os>-<arch>/subspace` it names the binary it runs in `Subspace-Delta-From` (SHA-256, lower-case hex). A master with the delta from that one answers with it and repeats the header; any answer without the header is the binary itself, gzip-compressed if the node takes that. Neither side needs the other to know the header. The node makes the binary from its own and the delta and checks it against the signed manifest, as it does a whole download; if a delta doesn't make it, the node downloads the whole file. A whole download that fails ends the update. It downloads nothing when the binary is in its state directory from an update that wasn't finished, or is the one it runs (`update --force`). From v0.5.17 to v0.5.18 the delta is 522 to 606 kB, where the compressed binary is 3.8 to 4.2 MB. The delta's format is described in `core/release/delta.go`.
- macOS updates are checked with the release signatures only (no Apple signature, §1a).
- **Planned:** signing on the master after a superadmin's touch bound to the manifest hash (`subspace release push`), a release-bot service account whose releases are signed without a touch, auto-update channels per group, a bootstrap installer served by the master, `relay update` / `midway update`.

---

## 9. Build status

The phases of the redesign plan (docs/plan.md) and where the code stands:

| Phase | Built | Not built |
|---|---|---|
| 0. Skeleton | layout, `scripts/check.sh` rules | — |
| 1. Crypto module | `sx1`, SLH-DSA, suite-tagged values | a second suite and the migration procedure; root signatures in use |
| 2. master core | store, PKI, four roles, WebAuthn with hardware keys for superadmins and admins, touches bound to enrollment, SSH and key changes, audit | role changes and their quorum, touch-bound policy and role changes, admin passkey setting |
| 3. Nodes | enrollment, control channel, policy, WireGuard + `keyx` PSK every 30 s, suite-signed maps, mesh DNS | — |
| 4. relay | relays as in docs/relay.md (device-code enrollment, Ed25519 tickets) | token enrollment, opaque session ids, multi-network relays |
| 5. Releases | dual-signed manifests (KMS), hosting on the master, update with rollback | push and touch approval on the master, release-bot |
| 6. midway | inbound HTTP routes, `public` and `user` access; exit nodes (any Linux node) | `mesh` access, geo/anonymizer rules, TLS passthrough, exits on midway |
| 7. SSH and service accounts | SSH CAs, `subspace ssh`, built-in sshd, superadmin SSH without a touch | single-use enrollment tokens |
| 8. Recovery | encrypted backups, restore, re-admission of renewed nodes | recovery kit |
| 9. Rolling restarts | — | version skew guarantees, relay drain, two warm relays, midway pair, `subspace-host update` |
| 10. Security cycle | — | the whole cycle |

Not on the plan's critical path: Windows, iOS and Android clients; Intel Macs; distro packages; a Prometheus metrics endpoint; ephemeral nodes; subnet routers; master HA; macOS Developer ID signing.

The Docker mesh test (`test/mesh/run.sh`) is the prototype's acceptance test, including superadmin SSH without a touch and exit nodes.

---

## 10. Implementation notes

Details of how the parts behave, by component. Relay frames and limits are in docs/relay.md.

### Node certificates and re-admission
- A node's certificate authenticates every call if it is the current one, or the previous one until the new one is first used and one minute longer.
- Renewal also takes: the current or previous certificate up to **30 days after it expired**; any other unexpired certificate issued to the node that is on record; a retired certificate (renamed, transferred or demoted nodes renew into their new identity); and, for **7 days after `master restore`**, a chain-valid certificate newer than the recorded one that names the node as the restored record does (adopted and audited). Deleted and inactive nodes don't renew.
- A renewal asked again with the same certificate returns the same chain while that chain is current, so a lost answer doesn't lock a node out. A current certificate that is not due gets 429.
- A certificate good only for renewing gets 409 on every other call; 401 means it will never be accepted. The TLS layer lets a certificate expired within 30 days through the handshake; every endpoint verifies again.
- A peer presents its certificate with at most three others (nodes, relays and services send one, their tranche's intermediate); a longer chain is refused before any of it is verified, and of those others only the ones with an ECDSA P-256 key, which the root and every intermediate have, are looked at (`core/api/peerchain.go`).
- Every issued node certificate is on record until it expires. Demotion, transfer, rename and deletion revoke all of them.
- **How many are on record.** Revoked certificates are in every map and every relay and gate configuration until they expire, so the unexpired certificates on record are bounded, node and service certificates, the revoked ones counted. At 256 for a node, or 2048 for one owner's nodes together, no further service certificate is issued (429, with `Retry-After` until the first of them expires; besides, a node holds at most 64 valid service certificates and 12 unexpired node certificates, 403). The numbers are read off the store, so a restart changes nothing. A renewal is never refused for them, and neither is anything that revokes. One owner with 100 nodes can thus add at most about 3,150 serials (110 kB) to a map. SSH host certificates are in no such list.
- **Node keys expire** 90 days (exposed tranches) or 180 days after enrollment. `master node reauthorize NODE [-days N]` extends them; `master status`, `master node list` and `subspace status` warn from 30 days before. Expired nodes are out of the mesh until reauthorized. Planned: re-authorization by the owner with a touch.

### Network maps and sync
- Maps are signed with the master's sx1 identity key and verified against the key pinned at enrollment. Lease: 24 h.
- **Reply-only peers** (`may_open: false`): with `master serve -withhold-from-old-clients` (set by the reference deployment), and otherwise between two nodes that both send a session token, the entry carries only node id, WireGuard key, static key (or its hash) and mesh addresses: no name, tranche, endpoints, ports or client version. Without the flag a pair with a node that sends no token gets the full entry. The flag and the token rule exist for clients older than the redesign; the new network has none.
- **Endpoint candidates**, in order: the node's own endpoints; its relay-seen mappings, only if its NAT is endpoint-independent and the mapping matches the address the master sees (IPv4) or its /64 (IPv6); that address with the WireGuard port; addresses peers confirm. An observation never adds an address the node didn't report.
- **What a report may name:** endpoints, mappings and observations must be unicast with a port, without a zone, outside `mesh_cidr`, and not unspecified, loopback, link-local, multicast, in 0/8, 100.64/10, 192.0.0/24, 198.18/15, 240/4, 100::/64, 2001:2::/48 or the relay paths `fd73:7562:7370::/48`. Private addresses are kept (two peers on one LAN reach each other only there). A key-exchange port must be the WireGuard port + 1 or a port from 1024 other than the WireGuard port, and an SSH port 22, 822 (the managed sshd's fallback) or from 1024. A client version is passed on to peers only in the form of a build's (`v1.2.3`, `v1.2.3-4-g<commit>`, either with `-dirty`); the master's own lists show it as it was reported.
- **Report churn:** a new session token or client version reaches maps 5 times, then once per 5 minutes per node. All of one owner's nodes together make 100 map changes, then one per 2 s. Changes within 500 ms wake the waiting syncs once. A woken sync builds its node's map only for a change that can show in it: an expiry, a new ticket key, a change of the live state of the node itself or of a peer its map holds, or a commit, unless the commit changed nothing maps are made from (renewed and service certificates, key approvals) or only rows of nodes (up to 32) that are neither the node itself nor were or are among its peers. A change to a relay, to a node with an operator-defined DNS record at or under its name, or to the list of revoked certificates still builds every map.
- **What the master keeps from one commit to the next:** who a node's peers are, and with what grants, is the policy's answer for the rows of the store and the time. It is kept as long as those stand: a commit to users, groups, tranches, rules, pinholes or routes, and the first expiry to pass, have every answer worked out again, and a commit to some nodes' rows the answers of those nodes. What changed is found by comparing the rows themselves; the code that commits says nothing about it.
- **Capabilities:** a client lists what it understands in `SyncRequest.caps`; the master answers with `Subspace-Sync-Caps`. `kem-hash`: a peer's static key the node already holds comes as a SHA-256 hash, and the node asks again with `need_kem` on a mismatch. `report-hash`: an unchanged report may be replaced by its hash; 428 asks for it in full. `map-delta`: the node takes a map as what changed in the one it holds (below).
- **Peer capabilities:** each peer entry may carry `caps`, the forms the node may use with that peer: `punch2` and `pq-large-fragments`. With `-withhold-from-old-clients` every peer has both. `pq-resp-tag` (the peer answers an Init2 with a Resp2, and makes way as §2 describes) is apart from those: a peer has it only while its own reports list `pq-resp-tag` in `SyncRequest.caps`, never by its version and never for a deployment as a whole, because a client without it ignores an Init2. `pq-sealed-frames` (the peer takes the key exchange in sealed frames, §2) goes by the same rule. A master that doesn't know a name passes nothing on, and the pair uses Init and Resp, in the clear. `pq-wg-port` (the peer takes the key exchange at its WireGuard port, §2) is there on the peer's own word as well, which a client gives only on the userspace datapath; without it the pair uses the exchange's own port and the relays, as before.
- Node API answers carry no store or CA error text; the detail goes to the log.
- **Maps as changes** (`map-delta`): a node names the signed map it has at hand by the SHA-256 of its payload (`SyncRequest.map_hash`), also after that map's lease ran out. If the same request lists the capability and the master still has that map, it may answer with `Content-Type: application/vnd.subspace.map-delta`: the two payloads' hashes, the new map's signature, and which parts of the new payload to copy from the old one (`core/delta`; the layout is at `ContentTypeMapDelta` in `core/api`). A random 0 to 255 zero bytes follow, steps that do nothing, so that the answer's length says little of what changed. The master signs every map whole, as before; the node rebuilds that payload byte for byte and then treats it as any other map: signature, lease and issue time are checked before anything in it is used, and the signed map is what is stored. If the changes don't fit, the node asks again without `map_hash` in the same call, and names no map for an hour. The master keeps, in memory only and at most 64 MiB in all, the map each such node holds and the one sent since; without them it sends the map whole.
- **Which keys go by hash:** those of the peers in the map the node holds, as its request says. If the master has no record of that map (it restarted, or an answer got lost on the way to a node that went to sleep), the keys of all peers enrolled at least 24 h ago, provided the node says it holds a map; a node that lacks one after all asks with `need_kem` and gets every key at once.
- **Compression:** maps that go out whole, gate configurations and relay configurations are gzipped from 1 KiB up for a caller whose `Accept-Encoding` takes gzip, which Go's HTTP client asks for and undoes by itself. A client's limit on an answer's size counts decompressed bytes. An answer that carries a secret is never compressed: enrollment (the device code) and SSH certificates (the touch window's token) go out plain, and so does everything else the node API answers but release files (§8). A compressed answer is padded by a random 0 to 255 bytes, so that its length says little of what is in it. The files the pages link to (script, style sheet, logos) say the same to everyone and go out gzipped to a browser that takes it; the pages themselves and what their API answers never.
- A node has one sync at a time: a newer one ends the older. Of its sync requests over 64 KiB (a report from a mesh of about a thousand nodes) one at a time is read; another meanwhile gets 429 and ends the wait for the rest of the one before. The master decodes two of those at a time. While a sync waits for a change, nothing is kept of its report but what went into the live state.
- Map builds are paced per node (one per 3 s, burst 30), and the maps sent whole to one owner's nodes also for all of them together (one per second, burst 3000; what goes as a change to the map a node holds isn't counted; the nodes that wait have their turns in the order they asked). The same map is resent once to a node that says it lacks it, then at most once a minute. For 5 s after a start, nodes that hold a map are not sent one. Commits to credentials, sessions, links and other records that don't change maps wake no long poll.
- Maps carry ticket bundles per relay and each relay's `serves`, limited to the tranches the node sees.

### Key exchange details
- A message comes in three fragments of 1200 bytes (1180 when sealed) or four of 1100; both are accepted. The larger form is used for the first Init of an exchange to a peer with `pq-large-fragments`; a retry uses the smaller form, a response the form its Init came in.
- A rotation's first Init goes only to the address the peer last answered from directly, or, if the last exchange needed the relay, to the relay and one of the peer's addresses (§2). Any other attempt goes to every address. The relay is never the only one while the peer has others. So a relay sees nothing of the exchanges of a pair whose WireGuard path is direct, once the first exchange on that path has completed. If a relay's copies finish an exchange before the direct ones are handled, or meanwhile, the response's direct copy still says, up to 5 s afterwards, that the direct way works, and the next rotation begins there.
- When a relay takes the node's registration, the Init of each exchange under way goes out through it at once: a daemon's first exchanges begin before any relay is there. This counts toward the limit on Inits through a relay (a burst of 4 a peer, then one in 10 s).
- A message through a relay counts as the peer's only if the relay delivered it as that peer's.
- **Either side can rotate** (§2), which keeps a pair rotating when the lower-key side can't reach the other's port (a NAT that forgets idle mappings), and off the relay when only the other side reaches its peer.
- PSK and session ages count time asleep: the wall clock's difference where it is larger than the monotonic clock's, but only as far as a clock that runs during sleep bears it out, so setting the wall clock ages nothing. A system without such a clock takes the wall clock's. On wake, a network change or a peer's handshake, overdue work is done at once.

### WireGuard device, userspace
- Transport padding never grows a packet past the 1280 MTU, so a full packet is one datagram through a relay and over an IPv6 underlay.
- Timers fire when something is due; there is no periodic tick. A keepalive goes 10 s after data nothing answered. A timer re-key within 2 s of a due PSK rotation waits up to 3 s for the rotation's handshake.
- Only initiations with a valid mac1 count toward cookie mode; a cookie reply is answered once by resending with mac2.
- A response is worked on only if it names the initiation in flight and has a valid mac1. Responses have a cookie mode of their own: once more than 64 of them failed the handshake within a second, a response needs a valid mac2 for its source (one without is answered with a cookie reply, which the peer keeps for its next response, as every WireGuard implementation does), and those with one are limited as initiations are below. Responses that complete a handshake never count, and neither mode changes how the other kind of message is treated.
- Handshakes run on their own goroutine with a queue of 1024. In cookie mode, initiations with a valid mac2 are limited in two pools: a source a peer is expected at (its endpoint, a map candidate, one of its last 4 confirmed handshake sources, or its relay address; address and port) is charged to that peer, each peer's direct and relay sources sharing a fixed share of 1000 a second; every other source is limited per IPv4 address or IPv6 /64 to 5, then 20 a second, and to 1000 a second in all. An initiation repeated byte for byte from the same source is dropped before any DH.
- An initiation is answered where it came from, but moves the peer's endpoint only once the session is confirmed by the peer's first transport packet.
- Initiations are dated, and the peers' held against, the mesh's time (below).
- The timestamps of this node's initiations to a peer only ever grow: after its clock is set back they go on from the last one sent, in steps of 2^24 ns, until the clock has passed them. They don't wrap around: after TAI64N's last timestamp a node sends that peer no more initiations. This is remembered while the daemon runs: after a restart, a peer that does not count timestamps ahead of its clock apart refuses this node's initiations until the clock has passed the last one it took (a subspace that is not updated), or for a little over three minutes (kernel WireGuard, below).
- An initiation is taken if its timestamp is later than any taken from the peer before. Timestamps more than 10 s ahead of this node's time are counted apart, one by one (up to 256, `core/ahead`): none of them is taken again, and once the peer's clock is right its initiations are held against the latest of the others. One more than 2 minutes ahead has to be later than all of those too. When this node's time gets to them they count like any other. If this node's time is set back, so that the latest one taken is itself more than 2 minutes and 10 seconds ahead, that one is counted apart too and the end of the 2 minutes takes its place: a peer that has started again since is heard 2 minutes after its first try. An initiation from while the time was ahead, recorded and sent again when its time comes, can then be taken once more if the peer has sent nothing later; it gets a response, no session comes of it, and the peer's own are heard all along. Kernel WireGuard has no such rule and refuses the peer until the time has come. So on the kernel datapath a peer whose last handshake is more than 190 s old while its key exchanges still complete is removed and configured again, which makes the kernel forget the timestamp. An idle pair looks the same, and goes through it once after its last handshake; it has no session to lose by then.
- A packet from a relay address is accepted, and moves the endpoint, only for the peer that address stands for.
- A session past 180 s by either clock is ended and its keys overwritten.
- An initiation that is not followed by another has 5 s (and the retry's random part) to be answered, like one that is; then, and when its peer is removed or the device closed, the state of its handshake is wiped and a response to it refused.
- A packet for a mesh address no peer has gets an ICMP unreachable (up to 10 a second).
- Persistent keepalive (25 s) goes only to peers that may open connections to a node without a public address.

### The mesh's time (`client/meshtime`)
A node dates what another node checks by the time (Inits of the key exchange, WireGuard initiations on the userspace datapath, punch probes and calls) by the master's clock, not by its own system's, so a node whose clock is wrong keeps its connections. No message changes: a node that doesn't do this dates the same messages by its system's clock.
- **Where it comes from:** the `Date` header of the master's answers, over the connection the pinned mesh root authenticates. The master dated an answer after the request left and before the answer came, so at that moment its clock showed at least the date, and at most the date, one second (the header has whole ones) and the time the exchange took. The time kept is moved only if it is outside that interval, and then to its nearer end. An answer that was held up widens the interval and moves nothing; if it shows all the same that the master's clock was set, and the interval is wider than 20 s, the time is asked for (below) and not guessed.
- **Between answers** it runs on with the monotonic clock and the time asleep, as ages do ("Key exchange details"), so setting the system's clock doesn't move it. When the daemon stops it writes the time, if the master told it in that run, to `meshtime` in its state directory (not when it replaces itself with the binary of an update: the new one asks the master within seconds). The next start reads that file once and removes it. Until the first answer, the time is the system's clock or what the file said (and the time since the start), whichever is later: peers refuse what is dated before the last message they took, which a system's clock that is behind would be. A daemon that was killed, or stopped before the master had answered, leaves no such time; with a clock that is behind and no master to ask, its peers refuse it until the clock has caught up.
- **Asking:** an idle node's answers are long-polls', which say little. When the time is uncertain by more than 10 s (no answer yet, only late ones for about half a day or since the master's clock was set, or a sleep), the node sends `HEAD /healthz`: at once when the tunnel comes up, later 2 s after the next sync began.
- **A step of more than 2 minutes** is not taken at once, for the nodes that had heard of it would be parted from the others. It is taken if the node's own system clock says the same, or after the master has said so for 10 minutes, which run on through an answer so slow that it agrees with both times. Until then the node keeps its time and logs a warning. Shorter steps are taken as they come; if those of ten minutes come to more than 2 minutes, that is logged (once an hour). The first answer is taken whatever it says; from 30 s on, the difference to the system's clock is logged.
- A date before 2025 or from 2200 on is ignored. Times are counted in ways that don't wrap around: a clock before 1970 or past 2262 gives the first or the last value, which other nodes refuse.
- **What doesn't go by it:** ages (sessions, PSKs, budgets), leases, certificates (TLS, SSH), and kernel WireGuard's own handshakes, which the kernel dates by the system's clock. The first contact with the master checks its certificate by the system's clock. So nodes still need time synchronization.

### Filter, guards and routes
- TCP lifetimes in the userspace filter: 24 h once packets went both ways, 15 minutes unanswered, 30 s after each packet this node sends once a FIN was seen. A connection the remote side opened is established only when it completes the handshake; until then it lives 60 s past this node's last packet. The remote side alone can't extend a flow. A peer's share of the table is 4096 flows opened from each side. When it is full, what has expired gives way first (looked for once a second), then connections that both sides have closed, once each has acknowledged it; then, among those this node opened, one that nobody has answered, while they are more than a quarter or it has waited for 5 seconds; then the one this node has sent nothing on for longest. A UDP flow the rules have cut stays until it expires, because this node's next datagram would open it again; a share full of those takes no new flow of the peer's. The userspace datapath drops this node's own packets on a connection the rules stopped allowing.
- **Kernel datapath:** the nftables table is replaced when its contents change or another program changed the ruleset. The kernel announces every commit to the ruleset to the daemon (netlink group `NFNLGRP_NFTABLES`), which looks at once and on every status read; it doesn't poll for them. It announces changes of the interfaces too (`RTNLGRP_LINK`), which the guard's list of bridges is made from (below). It installs the table again at once up to three times in 3 s (a restart of the host's firewall is two commits: one that removes every table, one that loads its own); after that the next look waits until the 3 s are over, so another program that commits all the time doesn't have it installed without end. Where the kernel can't be asked, the daemon looks every 3 s, and logs why. When it has to install a table that was gone, it cuts the connections peers opened in the meantime that the table would not admit (to the mesh address on a port the rules don't allow, to another address of the host, or forwarded through it), as it does when the rules change. A connection that was cut goes on once the rules allow it again, on both datapaths; on this one not if the peer's mesh address has gone to another node since, because the kernel keeps a silent connection for five days and an address rests for 24 hours, and not if it was cut before the daemon started, which doesn't know who had the address then. The kernel may have tracked no connections in that time and take one up from the host's own packet, as if the host had opened it. So TCP leaves through the mesh interface only on a connection the kernel knows or with a SYN, and after a gap the daemon also deletes the entries of TCP connections towards peers that the kernel first saw in the middle, and of everything towards them that isn't TCP. A TCP connection this node opened itself ends too if the kernel loses its record of it (`conntrack -F`, or nothing was sent on it for `nf_conntrack_tcp_timeout_established`, five days by default) or it was opened while the table was gone; a UDP flow of its own goes on with its next datagram. It limits each peer address to 4096 connections through the interface: a new one beyond that is dropped, what the address has goes on, and it stays counted when the table is applied again (not over a restart of the daemon, nor after another program removed the table). **Lease:** the table passes nothing once its lease has run out by the kernel's clock; the daemon renews it once a minute of it is gone (it looks every 30 s) for 10 minutes ahead, so a daemon that died stops serving its old rules within 10 minutes. A jump of the wall clock (a sleep, a time service's first step) is announced by the kernel too, and the lease renewed at once. Under systemd the unit's `ExecStopPost` (`subspace service-stopped`) deletes the interface and the table and restores DNS at once. A daemon doesn't start while another answers on its socket (exit status 3, which the unit doesn't restart on).
- **Linux userspace datapath:** a guard table drops the mesh address on other interfaces, re-installed when another program flushes it, in the same way as the kernel datapath's. An exit node's table too: nothing is forwarded from the announcement until the table is back, and the interval that stands in for the 3 s above is 250 ms.
- **The guard on Linux** (the same rules in both tables) drops a packet for the mesh address that arrives on another interface than the mesh's or loopback, twice: in prerouting (priority -450, before fragments are put together, connection tracking and any NAT), so a rule of the host's own that rewrites the destination can't lead it past the guard, and in input. The host's own bridges are let through in prerouting and not in input: a container or virtual machine on the host reaches a port published on the mesh address, and no service of the host itself there. A bridge is the host's own while it has ports and every one of them is a veth, tun, tap or dummy device; one with a network card, a VLAN, a bond or a tunnel on it is a way in from outside. The daemon reads the interfaces again when the kernel announces a change of one, at once but no more often than every 3 s, and whenever the ruleset changed.
- **The daemon learns of a lost guard from the datapath**, on every platform: it stops the managed sshd when the datapath finds the guard gone and can't put it back, and starts it when the guard is back.
- **macOS:** the guard is the pf anchor `com.apple/000.subspace`, which the stock `/etc/pf.conf` evaluates; it passes the mesh address on `lo0` and drops it on every interface but the utun. The daemon enables pf with a reference of its own and gives it back on close; every 10 s it checks pf is enabled, the anchor holds the rules and nothing skips them, and reloads if not. While the anchor can't be put in place it reads the forwarding and `check_interface` switches every 5 s, which then decide. Rules evaluated before `anchor "com.apple/*"` in a custom `pf.conf`, and `rdr pass`/`nat pass` rules, are outside its reach. Without the anchor the guard error is set only when forwarding is on or `check_interface` is off.
- **Unreachable routes beneath the mesh ranges (Linux):** each mesh range also gets an unreachable route with metric 2147483647, which stays when the interface goes, so mesh addresses don't follow the default route while the daemon restarts. `down`, `logout` and `uninstall` remove them. macOS has no equivalent yet.

### Mesh DNS and the client on its host
- The stub listens on TCP and UDP on each address, or not at all. On Linux it listens on `127.77.0.53:53`; `subspace doctor` warns when unprivileged users may bind port 53.
- Resolvers in a list are raced: the next is asked when the one before fails or after 250 ms; the list gets 1.5 s (fallbacks) or 3 s (the system's own). A resolver that doesn't answer is left out and probed every 30 s. Each is asked under a query id the stub makes for it (and, over UDP, from a port of its own); the answer gets the asker's id back.
- At most 256 forwarded UDP queries and 64 TCP connections are in progress.
- A forwarded answer that names a mesh name or an overridden name anywhere, or can't be parsed that far, is replaced by SERVFAIL. Query names with a dot inside a label are dropped.
- While failed closed, the short names the last map made resolvable answer NXDOMAIN.
- A daemon that died holding the system's DNS has it restored by the next daemon, by `subspace uninstall`, by the systemd unit's `ExecStopPost` on Linux, and by the watchdog on macOS.
- OS tools run by absolute path, never through `PATH`. The state file is synced before and after its rename. The macOS log is 0640 (root, group `admin`) and rotated at 16 MiB. CLI output escapes control, bidi and format characters. `cert issue` refuses an output directory others can write to.

### Master: store, sign-in, listeners
- No store call takes the state lock twice. `/healthz` answers 503 when the store doesn't answer within 2 s, refuses commits, or the master reports a problem.
- A failed snapshot doesn't fail the commit; it is logged, shown by `master status`, and retried after a minute, doubling to an hour.
- **Backups** carry their store sequence and snapshot time in a sealed header; `master restore` prints both and, with `-newer-than`, refuses an older backup unless `-allow-older`. Publishing keeps the newest four releases and the one on offer.
- **Sign-in limits:** without a session, 6 ceremony starts at once per new address, one more every 2 s up to 30, four times that per /24 or /48. Pending ceremonies: 16 per address, 64 per network, 256 per allocation (IPv4 /16 or IPv6 /32) and 10,000 in all without a session, 8 per signed-in user; an allocation at its cap, and the table when it is full, make room as the enrollment table does, from whoever holds the most, and a ceremony under a minute old is never dropped for a newcomer whose own allocation would hold as many. Per user: 30 changes, then one per 30 s. Refused calls of the pages' API are logged up to 30 per address, then one every 10 s, four times that per /24 or /48; a line says how many were left out since the last one (`unlogged`). Expired sessions and used or expired links are deleted hourly. The decoy credentials shown for unknown usernames stay the same across restarts (derived from the KEK).
- **Enrollment limits:** `enroll/start` is rate limited per client address and network as sign-in is (3 at once from a new IPv4 address or IPv6 /64, one more every 20 s up to 10; twice that per /56, four times per /48 or IPv4 /24). At most 10 requests wait per address, 40 per network, 160 per allocation (IPv4 /16 or IPv6 /32) and 1000 in all; when a cap is reached, the oldest request of the most-represented network or allocation makes room under rules that keep one network from pushing out the others; otherwise 503 with `Retry-After`. A request being approved is never dropped, and a start that is refused leaves the device's earlier request in place. `enroll/poll` is rate limited per client address (20 at once, then 8 a second; twice that per /56, four times per /48 or IPv4 /24; 429 with `Retry-After`), and both calls bound their bodies (16 KiB and 4 KiB). One signed request is taken once (409 for a repeat); the static key must be a valid sx1 key, and no other node may hold the device's WireGuard or static key. Both refuse a request whose Origin is not the master's.
- **Memory:** `master.service` may use three quarters of the host's memory (`MemoryMax`). The Go runtime's soft limit is three quarters of that, or of what the host or the control group has if there is no such unit; the start-up log has it as `soft_mb`. `GOMEMLIMIT` replaces it.
- **Listeners.** TLS 1.3 only. Request bodies have 15 s to arrive, those of the pages' API 20 s (64 KiB take 16 at the slowest pace below); it reads one only when the request is within its caller's limit and has the session it needs. On connections outside the node pool, an address (for IPv6 a /64) has 100 requests answered at once and then 20 a second, twice that per /56, four times that per /24 or /48; what comes faster is answered half a second later. What an address sends on these connections is read at a pace, too: 16 KiB as they come and then 4 KiB a second, four times that per /24 or /48, and past it 2 KiB of each connection every half second. While no more than an eighth of the anonymous pool is taken, it is four times as much. Port 80 has the same pools and the same paces, and its redirects have no body. A request's headers may hold 16 KiB in 224 fields, and announce 224 trailers (more gets 431), and an HTTP/2 connection may have 4 requests open, or 32 if its certificate is one the node pool takes. One that the client gives up counts until its handler is done, and one that the server refuses until no request of the connection is open. As long as there is no room for another, the server reads nothing further from the connection; it closes the connection after 2 s if refused ones are in the way. (A node's connection without a place in the node pool has room for 4.) Each listener keeps three connection pools:
  - *Node pool:* connections whose TLS handshake showed a valid, current node certificate (nodes, relays, gates); at most 8 per node, 1024 in all, 64 per client address (`-max-conns`, `-max-conns-per-client`) and, for the nodes of one owner together, a quarter of the total (at least 200). Anonymous connections can't take these slots. The connections are judged again every 30 s: one whose node was deleted, or whose certificate was retired or has run out, is served as an anonymous connection from then on. Closed when a response write makes no progress for 2 minutes.
  - *Anonymous pool:* everything else after its first request (browsers, enrollment). At most 1024, and 8 per client address (`-max-anon-conns`, `-max-anon-conns-per-client`). Closed after 15 s idle, at the first idle moment after a minute, after 5 minutes regardless, and when a response write makes no progress for 15 s (long polls are not timed while they wait). An HTTP/1.1 request answered before its body was read has 2 s for the rest of the body, in every pool; the connection is closed when the rest doesn't arrive in that time or is over 256 KiB. A full pool displaces the longest-idle connection, or one of the allocation (IPv4 /16, IPv6 /32) and then the network holding the most.
  - *Pending:* connections before their first request, a quarter of the anonymous total, closed after 15 s. A quarter of it is kept for addresses nodes connected from in the last hour (saved in `node-addrs.json` and read back at start), up to half of the reserve per owner. Room for a newcomer comes from the allocation (IPv4 /16 or IPv6 /32), and in it the network, holding the most pending slots; ties go against the one that lately opened more connections that held their slot. New connections are also rate limited per prefix.
  - Per-client limits count an IPv4 address or IPv6 /64; a /56 gets twice as many, a /48 or IPv4 /24 four times. A 6to4 or NAT64 address counts as the IPv4 address it carries, here and in every per-address limit.
  - Failed TLS handshakes are at most one log line a minute for each client, and other messages of net/http one for each kind, as at midway (below).
- **Startup:** `master serve` refuses to start unless the KEK is mode 0400 and owned by its user, and `.env`, the backup upload hook and every directory above them are owned by root or that user and not writable by others.
- **Install:** `master install` runs `useradd` and `systemctl` from the system directories, creates its directories in Go, and writes the binary and units (`master.service`, `master-backup.service`, `master-backup.timer`, all sandboxed) through synced temporary files.

### Master: enrollment, policy, host commands
- Nothing opens out of a gate tranche but a route. Nodes can't be moved into or out of a gate or relay tranche, and a route's target can't be moved to a non-routable tranche.
- `ssh_as` and requested principals must be POSIX login names.
- `master policy set` refuses `ssh_as` and `ssh_forwarding` on a rule whose ports leave out tcp/22 (a stored policy with such a rule still loads, its logins count for nothing, and `master serve` warns at start), and takes one JSON value, nothing after it, with every key spelled exactly as documented and none twice in an object. The file names nodes, the stored policy means them, and owners rename their nodes: when a `node:NAME` stands for another node than when the policy was last set, the command refuses and names both, unless `-moved` says that every name in the file means the node that has it now. A rule the stored policy has in the same form is no reason to refuse, as long as the node that had the name before keeps all its rules: what `master policy show` prints can always be set. It lists the nodes that the policy names for the first time, with owner and tranche.
- Route rate, jail (its duration at most 876000h) and methods are checked when a route is stored; an active route whose rules don't parse is left out of the gate configuration and shown by `master status` as NOT SERVED.
- If the store can't record an SSH certificate, the certificate is still issued, its record goes to the process log at error level, and the master reports itself unhealthy until restarted.

### The node daemon
- **Enrollment:** while an enrollment waits, `subspace up` with no arguments returns it; with the same arguments it returns it after comparing a given fingerprint; with other arguments it starts a new one. Status for callers that aren't root omits the code and URL. A poll that gets no answer, a 429 or a 5xx is retried until the request expires.
- **The CLI socket** reads at most 64 KiB per request, allows 10 s to send it and 30 s per call, and serves 16 root, 32 group and 8 gate connections at a time.
- **Sync never ends.** On 401 the node fails closed and asks again (at once with another certificate in its state, otherwise after a jittered wait from 30 s to 15 minutes). On 409 it renews. A failed sync is followed by a jittered wait from 1 s to a minute, or the master's `Retry-After` if longer. Syncs start at least 1 s apart.
- **Renewal** runs 3 days before the certificate ends (or at half its life if shorter); failures retry after a minute, doubling to an hour.
- **A restarted node is re-keyed by its peers:** peers that may open connections to it replace the PSK when its session token changes, drop their old WireGuard session with it and send one datagram to its mesh address (UDP port 9) so that the handshake starts at once. A change of client version counts as a restart too.
- **System sshd (`setup-host`):** the daemon keeps the drop-in bound to the node's current name and tranche CA; on a rename it fetches a new host certificate and user CA, and empties the user CA file if it can't. The host certificate is renewed 7 days before it ends.
- **Leases:** a lease is over when the wall clock reaches its end, or when the time it had left on arrival has passed on the monotonic clock, whichever is first.
- **Mesh ranges** must be canonical, /8 or narrower, and private; peer addresses outside them are ignored and named in the status error. A mesh address the map gives to two nodes leaves every node holding it out. Fallback resolvers that are loopback or inside the mesh are refused.
- **Applying a map:** each step reports failure; what failed is shown in status and retried after 2 s, doubling to 5 minutes.
- **Sleep and network change:** noticed from the clocks (10 s or more apart) and the routing socket (macOS) or rtnetlink (Linux), with a look once a minute as fallback. Either starts over what a pause breaks: the control connection and a sync, relay registration, the direct-path search, due key exchanges, stale WireGuard sessions, and the exit's socket pinning.
- **Status** includes `route_errors`, `guard_error`, `key_warning`, the exit state, and where this node is seen from outside (the master's view and each relay's, shown apart when they disagree).
- **Install:** `subspace install` waits until the daemon answers before returning, and on Linux restarts a running daemon.
- **Updates** order versions with `release.Order`; a running version that can't be placed is refused unless the daemon was started with `-allow-dev-update`.
- **The gate socket** holds a call that names the configuration version the daemon last handed out until the master has another.

### midway
- **Limits are per route and per client:** rate, in-flight cap, strikes and jail. A client is an IPv4 address or an IPv6 /64; an IPv6 client also counts toward its /56 and /48 (4 and 16 times the route's allowance). A route serves at most twice its burst (at least 16) requests of one client at a time.
- A strike is a path or method the route doesn't serve, a non-canonical path, or an oversize body; being over the rate or the in-flight cap is one strike per jail window. A request another site's or route's page sent (`Sec-Fetch-Site: cross-site` or `same-site`) is refused as usual but never a strike, and neither is a `GET` or `HEAD` under `/.well-known/` that the route doesn't serve (the discovery lookups of an MCP or OAuth client, often from an address many share): it gets the same 404.
- A request body may stall 60 s between reads and a response 60 s in a write; over a whole body or response, time waiting on the client may not exceed 60 s plus 1 s per 2 KiB. An upstream may take up to 5 minutes to send its headers (`-upstream-header-timeout`); past the first minute only 64 requests of one site (IPv4 /24 or IPv6 /48) wait on (`-max-long-waits-per-site`), the others end with 504. A body whose declared length exceeds the limit gets 413 before the upstream is contacted; one without a declared length is cut at the limit.
- A decoded path must be valid UTF-8 and may not contain control characters, `;`, `\`, `%`, or Unicode look-alikes of dot, slash, backslash, percent or semicolon.
- **Cross-site writes:** on `user` routes a state-changing request or WebSocket upgrade is refused with 403 unless `Sec-Fetch-Site` is `same-origin` or `none`, or, without that header, `Origin` is absent or the route's own. `-cross-origin` opts out.
- The `Cookie` header reaches the upstream minus `__Host-mw_*` cookies; upstream cookies in that namespace are dropped, and only origin-scoped `Clear-Site-Data` directives pass.
- **Routes share a site:** every route is a name under the gate domain, so script on one route can set cookies for the gate domain that the browser sends to every route. Upstreams behind `user` routes should keep sessions and CSRF tokens in `__Host-` cookies and check `Origin`; the gate domain should be a registrable domain of its own.
- **Host and server name:** a TLS request whose `Host` isn't the connection's server name gets 421.
- **Connections:** at most 4096 on the HTTPS listener (by default fewer on a host with less than 1.75 GiB of memory: one for each 112 KiB of the memory bound below, but at least 256; the start-up log line has the number as `max_conns`), 64 per client and 256 per IPv4 /24 or IPv6 /48 (`-max-conns`, `-max-conns-per-ip`, `-max-conns-per-site`); the HTTP listener a quarter of that. A client or a site that holds its share makes room for its next connection with its own longest-idle one, or if none is idle with the one longest without a request at an upstream; the newcomer is refused only when all of them have a request at an upstream (an address is often many people's). When the listener is full, whoever holds more than a share of it makes room: the allocation (an IPv4 /16 or an IPv6 /32) holding the most, if that is over a sixteenth, or else the site holding the most, if that is over its fair share. The longest-idle connection there goes, or else the longest-idle one of anybody, or else a busy one there. A newcomer from there gets in the same way, but takes a busy one's place only if its site holds fewer than the biggest, so nobody comes by the places of others by opening a connection for each one that was closed. If nobody holds more than a share, the longest-idle connection goes, and if none is idle the newcomer is refused. A connection counts as idle here after 3 seconds without a request, in a full listener also when more than a quarter of all have none, so that a visitor who is still shaking hands isn't the first to go. While none has been idle for 3 seconds, one counts as many times as its allocation has idle ones: a crowd that opens its connections again faster than a visitor far away shakes hands closes those, not the visitor's. One site may hold at most 64 WebSockets (`-max-websockets-per-site`). A proxied request in progress, upgraded or not (a WebSocket, an event stream, a chunked download, a long poll), ends when the session that opened it does, when its route is removed or changes what it admits or where it leads, and when the gate's lease on its configuration runs out; one the upstream had not answered yet gets 503. When midway is told to stop, WebSockets and event streams that answer a `GET` end at once, and other requests in progress have 10 s to finish; new connections are refused from then until it runs again.
- **Requests:** a request's headers may hold 64 KiB (`-max-header-bytes`; more gets 431, or over HTTP/2 mostly a closed connection), and an HTTP/2 connection may have 100 requests open and sends frames of 16 KiB at most. The headers of an upstream's answer may hold 64 KiB too; an answer with more is a 502. A request with a body where applications look for none (any method but `POST`, `PUT` and `PATCH`) is passed on, and its connection to the upstream closes after it (`Connection: close`). What no route's rate counts has a pace too: a client is told 100 times at once and then 20 times a second that a request is refused (over the rate, jailed, no such route or name) or that port 80 is the wrong one, four times that per IPv4 /24 or IPv6 /48; past that, the connection waits a second before its next request is taken up. The requests of an HTTP/2 connection are taken up one after the other, and then run side by side: the next at once when a route has admitted this one or the client was told within that pace, and a second later if neither happens, as for a request that Go's HTTP server refuses by itself (headers over the limit, no path). An address may be many people's: while one of them is refused all the time, each request of another's that is refused too (what a page asks for beyond the route's rate) holds up what comes after it on that connection for a second; what is admitted holds up nothing. The redirects of port 80 have no body.
- **Memory:** what midway holds has a bound, a quarter of the memory of the host or of its control group (`-max-memory`, in MiB; the start-up log line has it as `memory_limit_mb`). The bound is where midway starts to make room, not a ceiling. While it is over it, HTTP/2 connections hold back their next request and the next part of an upload (for 10 s at most), and midway collects garbage and, if that isn't enough, closes connections until it is under the bound again: those that hold the most, on sites that hold the most. Room that was made goes first to the requests on connections that hold nothing, then to the others in the order of what theirs hold, so a visitor's request waits for one round of this and not for its luck among a flood's; for a tenth of a second no more are read every 5 ms than an eighth of the bound holds. Where the bound hasn't room for a request on every open connection (380 KiB each), there is no such order. What a connection holds is estimated from its requests at an upstream, the answers it hasn't taken and those being compressed; a busy one with nothing at an upstream for a tenth of a second counts for the most a connection can hold. One with nothing at an upstream goes before one that holds a little more but has a request there, so a visitor with one request or stream goes last. It logs `over the memory limit` with how many it closed. Everything else (HTTP/1.1, handshakes, what waits to be sent to a client) counts towards the bound but is not held back, so until enough connections are closed midway can hold more than the bound, and the more connections it has, the more that can be. This is why the default of `-max-conns` goes by the bound, and why the bound is only a quarter of the host's memory. A value the operator sets for either is used as it is, with a warning at start (`-max-conns is above what the memory limit has room for`) where it is more than one connection for each 112 KiB of the bound. The Go runtime's soft memory limit is one and a half times the bound, unless `GOMEMLIMIT` is set.
- An upgraded connection ends with the session that admitted it, with the gate's lease, when its route changes, or when the certificate its upstream presented is revoked. Up to 64 connections to an upstream stay open for 90 s after use, so the parts of the next page need no new ones, and 16 for ten minutes when an upstream has no room for another: it refuses a new one or closes it without an answer, or it may have a worker for each connection and none left (a request, the TLS handshake before it or a part of an upload has waited a second on a new connection, and no other new one is answered). The idle ones there are closed then. One that was only slow counts as any other again once it has answered on more connections at once. The gate doesn't notice while its requests need as many connections as there are workers and no more: who comes to such an upstream by another way may then wait until it closes idle ones itself (Apache: `KeepAliveTimeout`). When the host has no local port left for another connection to an upstream, requests that need one wait up to a second for one that another request is done with, and get 502 if none is. The kernel is asked again after a second, not by each of them (it looks through all ports each time), so other routes go on. Upstream connections are kept across configuration refreshes while target, scheme, certificate name and mesh root are unchanged; upstream TLS sessions are resumed with every check repeated.
- With `-compress` on a `public` route, the gate gzips responses of at least 1 KiB (or of a length the upstream doesn't state) whose type is one that shrinks (text, JSON, JavaScript, XML, WebAssembly, TrueType and OpenType fonts, icons; not an event stream) when the client accepts gzip and the upstream sent no `Content-Encoding`. `user` routes are never compressed (BREACH). The gate can't tell whether an application behind a `public` route has a sign-in of its own, and compresses its answers like any other. **Set the flag only on a route that gives everyone the same bytes:** the length of a compressed page that holds a secret (a CSRF token, a key) next to text the request chose gives the secret away to someone who sees the lengths. Answers being compressed may hold a quarter of the memory bound together (the start-up log line has it as `compress_limit_mb`), one client half of that and one site three quarters; each counts for 1.25 MiB until the upstream has sent all of it, then for what the client has yet to take. An answer over any of the three goes out as the upstream sent it, at once.
- Each sign-in on a `user` route writes one log line: user, route, client address, auth class, expiry.
- Failed TLS handshakes are at most one log line a minute for each client (an IPv4 address or an IPv6 /64): the first at once, then every minute with any more their number (`count`) and the last reason. Past 1024 clients at a time the rest share a line (`client=others`). Whatever else net/http reports about the server (broken HTTP/2 connections, say) is the same for each kind of message, whoever caused it. The master's log is written the same way (`core/serverlog`).
- A certificate is requested only for names in the route table and the gate domain; renewal stops when a route is removed. All names share one ACME account; renewal starts at the smaller of 30 days and a third of the lifetime before expiry. A certificate the CA issues that lacks one of the names asked for is refused, and the one held stays in use. So is one that has ended or not begun by the host's clock, while the one held is valid; the CA is then asked again after twelve hours, or when the one held ends. A stored certificate that is due for renewal is served from the start until there is another. One that is already due for renewal when it is issued is served, and the next is asked for after a minute, doubling to an hour. One that can't be written to the disk is served too, and the write is tried again after a minute, doubling to an hour; the CA isn't asked for another.

### Releases and scripts
- `EXTRA_BINARIES` entries in `scripts/publish.sh` are `<os>-<arch>=<file>@<sha256>`; every platform's hash is printed and checked before any signature is asked for.
- `scripts/publish.sh` and `scripts/deploy-next.sh build` build only a commit that is on `origin/main`, and a release (`vX.Y.Z`) only when its tag is that commit's, carries a signature and is the one `origin` has (`scripts/release-commit.sh`; `SUBSPACE_RELEASE_ANY_COMMIT=1` goes on without). The signature is verified where git has a list of the keys to take (`gpg.ssh.allowedSignersFile`), and called unchecked elsewhere. Offline, what the clone fetched last decides.
- What the release keys sign is the manifest text `scripts/publish.sh` compared, whole, with the one it expects of the version, the commit it started from, and the hashes and sizes the files have on that machine, with a sequence within 15 minutes before and 1 minute after that machine's clock. The text is passed to the AWS CLI on its standard input, not by file name.
- A build described as `vX.Y.Z-N-g<commit>` is newer than `vX.Y.Z` and older than the next release.
- `scripts/release.sh` builds with a fresh build cache and a Go toolchain only root can change (`/usr/local/go`, or `SUBSPACE_RELEASE_GO`), never the `go` on `$PATH`, and restarts itself through `env -i` before anything an exported shell function could replace.
- `scripts/deploy-next.sh` builds `dist/next/<version>` (Linux arm64/amd64 and the macOS client), pushes binaries and `SHA256SUMS` to the bucket, and runs the install scripts over SSM; each install script checks every binary's hash and keeps the previous binary as `*.prev`; the master takes a backup before an upgrade.
