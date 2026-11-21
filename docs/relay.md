# NAT traversal and relays (milestone 8, spec §3f)

Status: being implemented (2026-11-20). Requirements: Terraform note "subspace: NAT traversal
missing". This document fixes the contracts between the coordinator, relays and nodes. Wire
format: `core/relayproto`; JSON types: `core/api` (`Relay`, `RelayEndpoint`, `Tickets`,
`SignedTickets`, `RelayRegister(ed)`, `RelaySync*`, `ObservedEndpoint`); model: `core/model`
(`Tranche.Relay`, `Relay`, `RelayEndpoint`); naming: `core/validate` (`Deployment.RelayDomain`,
`RelayHost`).

## Roles and trust
- **Relay tranche:** built in, one per mesh, `name=relay`, `Relay=true`, exposed, never routable,
  lowest trust, no subnet. Created by `hyperspace init` (and by a one-time migration on existing
  deployments). Its nodes are relays, owned by the service user `svc-relay`; they are **not mesh
  peers**: no mesh IP, no WireGuard peers, no DNS records, no SSH CAs, no flows/pinholes/routes.
- **Relay identity:** a node certificate from the `relay` intermediate, DNS name
  `<name>.relay.<mesh_domain>` (e.g. `aws.relay.subspace.teammirae.dev`), client+server auth.
  Nodes verify relays against the pinned mesh root and `Relay.Identity`; relays verify nodes
  against the root they got at enrollment (same rule as the coordinator: chain to root,
  `api.ParseIdentity`). No public CA, no ACME, nothing in CT logs.
- **Relay public names** (where to connect) are `<name>.<relay_domain>` = `*.relay.teammirae.dev`,
  or IP literals, enforced by `validate.RelayHost` with no override. Never `sjun.me`.
- **Tickets:** the coordinator has an online Ed25519 **ticket key** (like the route key, KEK
  encrypted). Each node's map carries `SignedTickets{SrcNode, SrcKey, Dsts = exactly its WireGuard
  peer set incl. reply-only peers, Expires <= map lease}`. Relays pin the ticket public key (from
  `RelaySyncResponse`) and forward a Data frame only if dst ∈ the sender's registered tickets,
  neither side is denylisted, and dst ∈ serves (enforced coordinator-side: a node only gets relays
  whose `Serves` is empty or contains its tranche, and only tickets to peers it may talk to).

## Coordinator
- Store: `relays` table (`model.Relay`), keyed by node id; relay tranche; `relay_domain`.
- `hyperspace relay list|show <name>|set <name> --priority N [--serves t1,t2] [--endpoint udp:host:port] [--endpoint tls:host:port]|disable <name>|enable <name>` (host commands; `list` shows usage).
  `set` validates every endpoint host with `validate.RelayHost`. Relay name = node name.
- Relay enrollment: the normal device-code enrollment with `--tranche relay`; approving it creates
  the node owned by `svc-relay` (created on demand, no credentials, can't sign in) and a disabled
  relay record until `relay set` gives it endpoints and a priority.
- `BuildNetMap`: `Relays` = active relays serving the node's tranche (none if quarantined);
  `Tickets` signed per node. Relay-tranche nodes never appear as peers.
- `POST /api/v1/relay/sync` (node mTLS, active relay-tranche node only; others get 403): stores the
  usage report (in memory; persisted at most hourly, or at once on a new day / new cap hit),
  answers `RelaySyncResponse{TicketKey, Denylist, RevokedSerials, Enabled, Version}`. Long-poll like node sync:
  answers at once when `RelaySyncRequest.KnownVersion` isn't the current `Version` (0 never is),
  else when the config changes, else 204 at the deadline, so quarantine/disable reach relays within
  seconds. `Version` grows whenever ticket key, denylist or enabled change. Relays renew their
  certificate with `POST /api/v1/node/renew` like any node (409 from relay sync = renew first).
- `hyperspace config set relay_domain <d>` (validated by `Deployment.Check`; refused if a
  configured relay name would fall outside it); `config show`.
- Sync: `SyncRequest.Observed` (where a node sees each peer) are merged into that peer's
  candidates; `Mapped`/`NAT` stored in dyn state and shown in `node list`. **Candidates keep
  their order** (no sorting): node-reported order (default-route address first), then
  peer-observed mappings, then the node's own `Mapped` addresses if its `NAT` is
  `endpoint-independent` (such NATs need not keep the WireGuard port), then the
  coordinator-observed public IP with the WireGuard port.

## Relay binary (`relay/`, imports `core` only)
- `relay enroll --server URL --name aws [--state DIR]`: device-code enrollment into the relay
  tranche (prints the approval link), keeps identity key + cert + pinned root/coordinator key in
  the state dir (0700/0600).
- `relay serve --state DIR --udp :41900 --tls :443`: env `RELAY_DAILY_CAP` (e.g. `1GB`, `10GB`,
  `0` = refuse all relaying; 1 GB = 10^9 B), `RELAY_NODE_SHARE` (part of the cap one node may use
  per day, default `25%`), `RELAY_DAY_UTC_OFFSET` (default `+09:00`).
  - TLS listener: mutual TLS, server cert = relay identity, client cert required = node cert.
    First message: JSON `RelayRegister` (length-prefixed via `relayproto.AppendStream` framing
    with a JSON payload); reply `RelayRegistered{Session, Key, Expires}`. After that, the stream
    carries relayproto frames (Data without session/MAC; Deliver; Status) both ways.
    Connection budgets: until the TLS handshake completes (3 s at most) a connection holds a slot
    of a small pre-handshake budget (256, at most 8 per source IPv4 address or IPv6 /64); with a
    verified node certificate it moves to the main budget (4096, at most 4 per node) and has 5 s
    to send its registration. Idle connects can't hold the slots registered nodes need.
  - UDP listener: Echo → EchoReply (anyone; the request is padded to the size of the largest
    reply, and answers are rate limited per source address); Bind/Keepalive attach the UDP source
    to the session; Data → forward. Bind, Keepalive and Data carry `session | counter | … | MAC`
    (HMAC-SHA256/128 with the session key over the whole frame); the relay checks the MAC, then
    the counter against a 1024-frame sliding window (like WireGuard's), so captured frames can't be
    replayed from any address. Only a Bind/Keepalive with a counter above the one that set the
    binding moves it. Deliveries go to the destination's bound UDP address if fresh (< 60 s since
    its last keepalive), else over its TLS stream. Over UDP, Deliver and Status are authenticated
    for the receiving node: `counter | … | MAC` with that node's session key (which only it and
    the relay know) and the relay's per-session counter; on the TLS stream they carry neither.
  - Responses: forward silently on success; `Status(LimitReached, resume_at)`,
    `Status(NotRegistered)`, `Status(Denied)` to an authenticated frame (rate limited per node,
    never larger than the frame), `Status(BadSession)` on the TLS stream only. **Frames that fail
    authentication (unknown session, bad MAC, replayed or too old counter, malformed) get no answer.**
  - Limits: per source address (IPv4 address or IPv6 /64) a packet budget checked before any MAC;
    per node a share of the daily cap (`RELAY_NODE_SHARE`, reset with the cap day, in memory) and
    an egress rate (100 Mbit/s, 2 MB burst; frames beyond it are dropped silently).
  - Cap: counts bytes sent in Deliver frames (whole datagram / stream frame) per day in the
    configured offset; persisted (day + counter) and fsynced at least every 10 s and on exit;
    at the cap answer LimitReached with the next day boundary; control traffic exempt.
  - Coordinator connection: `relay/sync` every 30 s (long-poll), reporting usage; applies
    denylist (drops registrations of denylisted keys), revoked certificate serials (refuses
    registrations with a revoked client certificate and drops live ones; cached with the config)
    and enabled flag.
  - `relay status`: cap usage, registrations, ticket key age, coordinator reachability.
- Deploy: AWS host `relay-aws` stack (`deploy/aws/relay.yaml`, systemd unit installed by
  `relay install`), Cafe24 box `deploy/relay-container/` (`--network host`, state volume).

## Node (daemon)
- Registers with every relay in its map over TLS; keeps UDP Bind + Keepalive every 20 s per relay.
- Endpoint discovery: Echo to each relay's UDP endpoint from the WireGuard socket (userspace
  datapath) or the PQ socket (kernel datapath); two relays on different hosts classify the NAT
  (same mapping = endpoint-independent, different = symmetric). Reported in `SyncRequest.Mapped`
  and `NAT` only on the userspace datapath: on the kernel datapath the echoes leave from the PQ
  socket, whose mapping is not WireGuard's, so offering it as a WireGuard candidate would send
  peers to the wrong port (Linux nodes behind NAT default to the userspace datapath for this).
- Relay frames over UDP: Deliver and Status from a relay's address are accepted only with a valid
  MAC under the current session key and a fresh counter (sliding window); anything else is
  dropped. Deliveries whose source key isn't a current WireGuard peer are dropped too (the daemon
  passes the predicate), so neither the userspace datapath nor the kernel forwarder creates
  state (sockets, virtual addresses) for unknown keys.
- Path per peer: direct (LAN → mapping → punched) if a handshake completes within ~5 s; else
  relays by priority, then RTT, then name; LimitReached → mark exhausted until resume_at (at most
  25 h from now, whatever the relay says);
  NotRegistered/unreachable → next; re-check the lowest-priority relay every 60 s; keep probing
  direct and switch without resetting WireGuard sessions.
  - Userspace datapath: `client/magicsock` owns the WireGuard socket: WireGuard, relay frames,
    echo and punch probes share it (demux on relayproto magic).
  - Punch probes are authenticated: `Punch = sender key | txid | MAC`, `PunchAck = txid | observed
    address | MAC`, MAC key = HKDF(X25519(our WG key, peer WG key), both keys sorted,
    "subspace-punch"). A node answers only a Punch whose sender is a current peer and whose MAC
    is valid; the answer names no key and is never larger than the probe, so scanners learn
    nothing (not even the WireGuard key). A PunchAck counts only for our own txid, from the
    address probed, with the probed peer's MAC. v0.2.1 nodes' unauthenticated probes (wire
    version SR1) are ignored; punching is an optimisation, relays still work.
  - Kernel datapath: relayed peer → kernel endpoint `127.0.0.1:<forwarder port>`; the forwarder
    wraps/unwraps relay frames. Direct: candidates incl. peer-observed mappings; WireGuard's own
    handshake retries act as simultaneous-open probes.
- PQ exchange messages to a relayed peer go through the same relay (channel PQ).
- `subspace peers`: PATH column `direct` / `punched` / `relay:aws` / `none (…)`; `doctor`: NAT type,
  mapped addresses, relays with registration state and cap status.
