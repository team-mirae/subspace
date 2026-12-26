# NAT traversal and relays (spec §3f)

Status: implemented. On AWS a relay is a host of its own, built and enrolled by
`scripts/deploy-next.sh` ([`deploy-next.md`](deploy-next.md)); on any other Linux host with a
public address it runs from `deploy/relay-container/` or as a plain systemd service (`relay
install`). This document fixes the contracts between the master, relays and nodes. Wire
format: `core/relayproto`; JSON types: `core/api` (`Relay`, `RelayEndpoint`, `Tickets`,
`SignedTickets`, `RelayRegister(ed)`, `RelaySync*`, `ObservedEndpoint`); model: `core/model`
(`Tranche.Relay`, `Relay`, `RelayEndpoint`); naming: `core/validate` (`Deployment.RelayDomain`,
`RelayHost`).

The master is the coordinator of a network. The relay's own code and output still call it
"the coordinator" (`relay/coordclient`, the `coordinator:` line of `relay status`).

## Roles and trust
- **Relay tranche:** built in, one per mesh, `name=relay`, `Relay=true`, level 1000 (the least
  trusted), exposed, never routable, no subnet. The master creates it, with the relay
  intermediate and the ticket key, at `master init` and checks for it at every start. Its
  nodes are relays, owned by the service user `svc-relay`; they are **not mesh peers**: no
  mesh IP, no WireGuard peers, no DNS records, no SSH CAs, no flows/pinholes/routes.
- **Relay identity:** a node certificate from the `relay` intermediate (constrained to
  `relay.<mesh_domain>`), DNS name `<name>.relay.<mesh_domain>` (e.g.
  `aws.relay.subspace.example.com`), client+server auth. Nodes verify relays against the
  pinned mesh root and `Relay.Identity`; relays verify nodes against the root they got at
  enrollment (same rule as the master: chain to root, `api.ParseIdentity`). No public CA, no
  ACME, nothing in CT logs.
- **Relay public names** (where to connect) are host names under `relay_domain` (e.g.
  `aws.relay.example.com`), or IP literals, enforced by `validate.RelayHost` with no override.
  A name is refused while `relay_domain` is unset.
- **Tickets:** the master has an online Ed25519 **ticket key** (like the route key, KEK
  encrypted). Each node's map carries `SignedTickets{SrcNode, SrcKey, Dsts = exactly its WireGuard
  peer set incl. reply-only peers, Expires <= map lease}`. Relays pin the ticket public key (from
  `RelaySyncResponse`) and forward a Data frame only if dst ∈ the sender's registered tickets,
  neither side is denylisted, and dst ∈ serves (enforced master-side: a node only gets relays
  whose `Serves` is empty or contains its tranche, and only tickets to peers it may talk to).

## Master
- Store: `relays` table (`model.Relay`), keyed by node id; relay tranche; `relay_domain`.
- Host commands (as root on the master host, like every `master` host command):

  ```
  master relay list                          relays with their last usage report
  master relay show <name>
  master relay set <name> [--priority N] [--serves t1,t2|all] [--endpoint udp:HOST:PORT]... [--endpoint tls:HOST:PORT]...
  master relay disable <name>
  master relay enable <name>                 refused while the relay has no endpoints
  master relay rotate-ticket-key [--overlap 24h]
  master config set relay_domain <domain>
  master config show
  ```

  `set` needs at least one of its flags; `--endpoint` replaces the whole list, `--serves all`
  (or empty) clears it. Every endpoint host is checked with `validate.RelayHost`. Relay
  name = node name. `rotate-ticket-key`: see "Ticket key rotation" below.
- Relay enrollment: the normal device-code enrollment with `--tranche relay` (`relay
  enroll`). Only an admin (or superadmin) may approve it; approval creates the node owned by
  `svc-relay` (created on demand, no credentials, can't sign in) and a disabled relay record.
  The first `relay set` that gives a fresh relay both endpoints and a priority makes it
  active; a relay an admin disabled stays disabled until `relay enable`.
- `BuildNetMap`: `Relays` = active relays serving the node's tranche (none if quarantined);
  `Tickets` signed per node. Relay-tranche nodes never appear as peers.
- `POST /api/v1/relay/sync` (node mTLS, active relay-tranche node only; others get 403): stores the
  usage report (in memory; persisted at most hourly, or at once on a new day / new cap hit),
  answers `RelaySyncResponse{TicketKey, PreviousTicketKeys, Denylist, RevokedSerials, Serves, Enabled, Version}` (gzipped from 1 KiB up, if
  the relay's `Accept-Encoding` takes it, as Go's client's does). Long-poll like node sync:
  answers at once when `RelaySyncRequest.KnownVersion` isn't the current `Version` (0 never is),
  else when the config changes, else 204 at the deadline, so quarantine/disable reach relays within
  seconds. `Version` is a digest of the configuration (ticket keys, enabled, denylist, revoked
  serials, serves), so it changes with any of them. Relays renew their
  certificate with `POST /api/v1/node/renew` like any node (409 from relay sync = renew first).
- `config set relay_domain <d>` is validated by `Deployment.Check` and refused if a
  configured relay endpoint would fall outside the new domain.
- Sync: `SyncRequest.Observed` (where a node sees each peer) are merged into that peer's
  candidates; `Mapped`/`NAT` stored in dyn state and shown in `node list`. **Candidates keep
  their order** (no sorting): node-reported order (default-route address first), then
  peer-observed mappings, then the node's own `Mapped` addresses if its `NAT` is
  `endpoint-independent` (such NATs need not keep the WireGuard port), then the
  master-observed public IP with the WireGuard port.

## Relay binary (`relay/`, imports `core` only)

```
relay enroll  --server URL --name NAME [--state DIR] [--ca FILE] [--fingerprint FP]
relay serve   [--state DIR] [--udp :41900] [--tls :443]
relay status  [--state DIR] [--json]
relay install [--bin /usr/local/bin/relay] [--state DIR]      (Linux, root)
relay version
```

The state directory defaults to `RELAY_STATE`, else `/var/lib/relay`.

- `relay enroll`: device-code enrollment into the relay tranche. It prints the approval link,
  the code and the master's fingerprint (the approval page must show the same one;
  `--fingerprint` refuses any other master), and waits until the code expires, also while the
  master is away or busy. A relay is not a mesh peer, so the
  WireGuard and ML-KEM keys enrollment asks for are throwaway keys whose private halves it
  doesn't keep. On approval it writes `identity.json` (P-256 identity key, certificate chain,
  pinned root, coordinator key) to the state directory (0700, files 0600, written atomically
  and fsynced). It refuses to run over an existing identity. `--ca` adds a CA for the control
  host's TLS certificate at first contact only: once enrolled, the relay accepts only the
  master's mesh certificate under the pinned root.
- `relay serve`: flags, or env `RELAY_UDP` and `RELAY_TLS`. Other settings from the environment:
  `RELAY_DAILY_CAP` (default `1GB`; e.g. `10GB`; `0` = refuse all relaying; 1 GB = 10^9 B),
  `RELAY_NODE_SHARE` (part of the cap the nodes of one owner may use together per day,
  default `25%`, or a fraction such as `0.25`), `RELAY_DAY_UTC_OFFSET` (default `+09:00`),
  `RELAY_REQUIRE_BIND_CHECK`, `RELAY_REFUSE_ANY_RELAY_TICKETS` (both `true` unless set to
  `false`; see below), `SUBSPACE_UDP_BATCH` (`false` sends and reads UDP datagrams one at a time
  on Linux; [operations](operations.md) says when). A value of the `RELAY_*` variables that doesn't parse, or is out of range, NaN or infinite, stops the relay at
  startup. Besides `identity.json` it keeps `usage.json` (the cap counter), `config.json` (the
  last configuration from the master, so it serves on it while the master can't be reached)
  and `status.json` (written every 5 s, read by `relay status`).
  - TLS listener: mutual TLS, server cert = relay identity, client cert required = node cert.
    First message: JSON `RelayRegister` (length-prefixed via `relayproto.AppendStream` framing
    with a JSON payload, up to 65,535 bytes); reply `RelayRegistered{Session, Key, Expires}`.
    After that, the stream carries relayproto frames (Data without session/MAC; Deliver;
    Status) both ways, each at most `relayproto.MaxStreamFrame` (4096) bytes.
    Connection budgets: until the TLS handshake completes (3 s at most) a connection holds a slot
    of a small pre-handshake budget (256, at most 8 per source IPv4 address or IPv6 /64, whose
    oldest makes room for the next once it is a second old); with a verified node certificate it
    moves to the main budget (4096, at most 4 per node) and has 5 s to send its registration. Idle
    connects can't hold the slots registered nodes need.
  - UDP listener: Echo → EchoReply (anyone; the request is padded to the size of the largest
    reply, and answers are rate limited per source address); Bind/Keepalive attach the UDP source
    to the session; Data → forward. Bind, Keepalive and Data carry `session | counter | … | MAC`
    (HMAC-SHA256/128 with the session key over the whole frame); the relay checks the MAC, then
    the counter against a 1024-frame sliding window (like WireGuard's), so captured frames can't be
    replayed from any address. Only a Bind/Keepalive with a counter above the one that set the
    binding moves it. Deliveries go to the destination's bound UDP address if fresh (< 60 s since
    its last keepalive), else over its TLS stream. Over UDP, Deliver and Status are authenticated
    for the receiving node: `counter | … | MAC` with that node's session key (which only it and
    the relay know) and the relay's per-session counter; on the TLS stream they carry neither. In a
    session that agreed on `compact-deliver`, Deliver has a shorter form ("Compact Deliver").
  - On Linux the UDP listener reads what is waiting with one system call and sends
    the deliveries they cause together, 64 at a time at the most (`core/udpio`). Each frame is
    still checked, counted and answered by itself, in the order of arrival, and none waits for
    others to come.
  - Responses: forward silently on success; `Status(LimitReached, resume_at)`,
    `Status(NotRegistered)`, `Status(Denied)` to an authenticated frame (rate limited per node,
    never larger than the frame), `Status(BadSession)` on the TLS stream only. **Frames that fail
    authentication (unknown session, bad MAC, replayed or too old counter, malformed) get no answer.**
  - Limits: per session a packet budget for frames that pass its MAC and a smaller one for frames
    that name it and fail it; per source address (IPv4 address or IPv6 /64) a packet budget for
    frames that name no live session or fail the MAC (see "Limits on UDP frames" under v0.5.11);
    per owner a share of the daily cap (`RELAY_NODE_SHARE`, reset with the cap day, in memory);
    per node an egress rate (100 Mbit/s, 2 MB burst; frames beyond it are dropped silently).
  - Cap: counts bytes sent in Deliver frames (whole datagram / stream frame) per day in the
    configured offset; persisted (day + counter) and fsynced at least every 10 s and on exit;
    at the cap answer LimitReached with the next day boundary; control traffic exempt.
  - Master connection: `relay/sync`, reporting usage. The master holds each request until the
    configuration changes or its long-poll deadline passes. The relay asks again a second
    after a change, at once after a wait of 30 s or more, and otherwise 30 s after the last
    request started, so a master that answers at once is asked every 30 s; errors back off
    from 5 s to 60 s. The
    relay applies ticket keys (drops registrations made under a key no longer accepted),
    denylist (drops registrations of denylisted keys), revoked certificate serials (refuses
    registrations with a revoked client certificate and drops live ones; cached with the
    config), serves and the enabled flag. A disabled relay refuses data and still answers
    echoes.
  - Certificate: renewed when less than three days are left (checked hourly), and at once when
    the master answers 409; the new chain is saved to `identity.json` and used for new
    connections. A chain that is not for the relay's own key, does not chain to the pinned root
    for client and server use, or names no relay in the relay's own domain is refused, and the
    relay keeps the certificate it has.
- `relay status`: cap usage, registrations, ticket key age, master reachability, certificate
  expiry, and a few `relay_*` metric lines at the end; `--json` prints the raw status file. It
  says the relay is not running when the status file is more than 30 s old.
- `relay install` (as root): copies the binary to `--bin`, writes `/etc/relay/relay.env` with
  the defaults if there is none, gives the state directory to the user `relay` (which must
  exist: `useradd --system --home-dir /var/lib/relay --shell /sbin/nologin relay`), writes
  and enables `relay.service` (runs `relay serve` as `relay`, `CAP_NET_BIND_SERVICE` only,
  read-only system, after `time-sync.target`), and restarts it if the relay is enrolled.

## Deploying a relay

- **AWS** ([`deploy-next.md`](deploy-next.md)): `scripts/deploy-next.sh host relay` builds a
  t4g.small from `deploy/next/host.yaml` (security group: TCP 443 and UDP 41900 from
  anywhere, IPv4 and IPv6; no port 22, shells through Systems Manager) with an 8 GiB data
  volume at `/var/lib/relay`. `install-relay` runs `deploy/next/install-relay.sh` on it: the
  binary from the build in S3 (hash checked), `relay install`, `RELAY_DAILY_CAP` from
  `RELAY_CAP` (default `10GB`), `RELAY_REQUIRE_BIND_CHECK=true` and
  `RELAY_REFUSE_ANY_RELAY_TICKETS=true` (a new network has no client older than v0.5.8), and
  on first install `relay enroll` in the background, which prints the code to
  `/var/lib/relay/enroll.log`. After you approve it, `relay-approved` starts the relay and
  runs `master relay set NAME --priority 0 --endpoint udp:NAME.RELAY_DOMAIN:41900 --endpoint
  tls:NAME.RELAY_DOMAIN:443` and `master relay enable NAME`. `takeover relay` moves the relay's
  Elastic IP to it; point `NAME.RELAY_DOMAIN` at that address. Running `install-relay` again
  upgrades in place (the previous binary is kept as `/usr/local/bin/relay.prev`).
- **Any other Linux host:** `deploy/relay-container/` (`--network host`, a state volume, a
  uid of its own chosen at build time: `RELAY_UID` has no default; TLS on 8443 unless given
  `NET_BIND_SERVICE`), or the binary with `relay install` as above, then `relay enroll` as the
  `relay` user and `systemctl start relay`. Then `master relay set` with its endpoints and a
  priority on the master.
- A relay enrolls with one master; it serves that network only.

## Node (daemon)
- Registers with every relay in its map over TLS; keeps UDP Bind + Keepalive every 20 s per relay.
  A registration that ended or failed is made again after 2 s, then after waits that double up to
  60 s, each shortened by a random part of up to half: nodes that lose a relay together (it
  restarts) come back spread out, not all at once.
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
  NotRegistered/unreachable → next (for how long: "Path selection on the node"); re-check the
  lowest-priority relay every 60 s; keep probing direct and switch without resetting WireGuard
  sessions. From v0.5.16 a relayed peer is also asked, through the relay, to probe this node
  ("v0.5.16 additions").
  - Userspace datapath: the magic socket (`client/relaynet/magicsock.go`) owns the WireGuard socket: WireGuard, relay frames,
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
    The forwarder hands the kernel a relayed datagram only if it is the named peer's: an
    initiation must carry that peer's static key (one X25519 per relayed initiation, at most 10,
    then 5 a second per peer), and a response, cookie reply or transport message must carry a
    receiver index the kernel sent that peer through the forwarder (the last 48 per peer). A
    session made over a direct path that moves to a relay passes again after the next handshake
    through the relay, which WireGuard starts within 15 s of getting no answer.
- PQ exchange messages to a relayed peer go through the same relay (channel PQ). A pair whose
  WireGuard path is direct doesn't need it, on the userspace datapath at both ends: the exchange
  then uses that path, from WireGuard port to WireGuard port (`pq-wg-port`, spec §2), also where
  the exchange's own port is not open. With kernel WireGuard at either end the exchange has only
  its own port (WireGuard's + 1). It goes there directly if one of the two nodes can reach the
  other's, whichever that is: it starts the exchanges (spec §2). If neither can, a relay carries
  them, about 8 KB every 30 s.
  `subspace status --json` shows which way it went: `pq_path` is `wireguard`, `direct` or `relay`.
- While the node uses an exit node, its relay connections (TLS and UDP) are pinned to the
  physical interface with the default route (`client/bypass`), so they don't go into the tunnel
  they carry.
- `subspace peers`: PATH column `direct` / `punched` / `relay:aws` / `none (…)`; `doctor`: NAT type,
  mapped addresses, relays with registration state and cap status.

## v0.5.8 additions

Everything here is optional and negotiated: a v0.5.8 relay still serves v0.5.7 nodes, and a v0.5.8 node still works with a v0.5.7 relay. Unknown capability names and unknown frame types are ignored, never fatal.

### Capabilities
- `RelayRegister.caps` lists what the node understands; `RelayRegistered.caps` lists what the relay uses with the session. There are two: `bind-check` and, since v0.5.19, `compact-deliver` ("Compact Deliver" below).

### Bind check (`bind-check`; findings #100, #36)
- **BindCheck**, type 0x12, node → relay, UDP: `magic | type | session(16) | counter(8) | nonce(8) | zero(4) | MAC(16)`, 56 bytes. Counter and MAC as for Bind. The nonce is the one from the relay's last BindAck, all zero before the first.
- **BindAck**, type 0x13, relay → node, UDP only: `magic | type | counter(8) | flags(1) | nonce(8) | family(1) addr(4|16) port(2) | MAC(16)`, 44 or 56 bytes. Counter and MAC as for Deliver and Status, sharing their replay window. Flag bit 1 means the BindCheck it answers confirmed the binding. The address is the source the relay saw: it is the node's authenticated mapping.
- The relay answers every BindCheck at its source address with a fresh nonce. It delivers over UDP to an address only after a BindCheck from that address echoed the nonce last sent there, and only while that repeats within 60 s. Until then it uses the last confirmed address or the TLS stream.
- In such a session Bind and Keepalive do nothing, and the node sends no Echo: one BindCheck and one BindAck per 20 s beat replace Bind, Echo and EchoReply.
- A node that gets "not confirmed" sends the next BindCheck at once, at most 3 extra per beat. BindAcks are paced at 2 a second, burst 10, per node.
- Without the capability an EchoReply still counts, but only from the relay's own address.
- A node that doesn't list the capability is served as in v0.5.7, which leaves the unchecked binding open for it. `RELAY_REQUIRE_BIND_CHECK` (on unless set to `false`) gives such sessions no UDP binding and serves them on the stream. Set it to `false` only on a network that still has v0.5.7 nodes and needs them served over UDP; the relay logs a warning at start while it is off.

### Punch probes without the static key (finding #58)
- **Punch2**, type 0x32, node → node: `magic | type | tag(8) | time(8) | txid(12) | zero(4) | MAC(16)`, 52 bytes.
- Tag: the first 8 bytes of HMAC-SHA256(PunchKey, `"subspace-punch-tag"` | epoch as 8 bytes big-endian | sender's WireGuard public key), epoch = unix seconds / 3600. Time: unix milliseconds by the mesh's time as the sender knows it (`docs/spec.md` §10), strictly increasing per peer; the epoch is of the same time. Only when the sender's clock had been more than 2 minutes and 10 seconds ahead do its times go back, to the right one: the peer refused the others, or took them while its own time was ahead. MAC: HMAC-SHA256/128 with PunchKey over the frame.
- The receiver accepts tags for the current epoch and both neighbours, a time within 2 minutes of its own, and each time value once per peer (a 1024-wide replay window; times more than 10 s ahead of its own are remembered one by one instead, up to 256, and don't move the window). If its own clock had been ahead and the window with it, the window starts over at 2 minutes from now (once its last time is more than 2 minutes and 5 seconds ahead), and the peer is heard again by then. A probe from while the clock was ahead can then be answered once more, when its time comes, if the peer has sent nothing later. The answer is the existing PunchAck.
- Send Punch2 only to peers on v0.5.8 or later; answer Punch2 from any peer; answer the old Punch only from peers not known to be on v0.5.8. PunchAcks: 1 a second, burst 16, per peer; 2 a second, burst 16, per source.
- Probes back off after unanswered rounds (30 s, 1, 2, 5 min) and start over when candidates change or the network does. A peer whose traffic is going through the relay is probed at least once a minute.

### Tickets, serves and registration (findings #38, #103, #50)
- The master sends each relay its `serves` (tranche ids) and each node a ticket bundle per relay in `relay_tickets` (by relay name), whose `relay` field is that relay's node id and whose destinations are only peers in tranches the relay serves. The legacy `tickets` bundle is still sent.
- The relay refuses a bundle whose `relay` is set and isn't its own node id. With a non-empty serves list it refuses, and drops, nodes whose certificate tranche id isn't listed.
- A node offers a relay for a peer only if the relay's `serves` (tranche names, in the map) is empty or holds the peer's tranche, and the bundle it registered there names the peer. The map's `serves` lists only tranches the node sees (its own and its named peers'); the relay's own configuration has the full list.
- No node's report may name a relay path (`fd73:7562:7370::/48`) as its endpoint: the master drops such addresses.
- A registration is kept while a new bundle has the same source, relay and destination set and less than half of the registered bundle's lifetime has passed; the newer bundle is registered at that midpoint or 30 s before expiry. Until v0.5.7 every map meant a new TLS registration with every relay.
- The relay configuration's version is a digest of its content (compare for equality only). Its denylist includes the keys of deleted nodes for 24 hours.

### Limits on the relay (findings #95, #102, #59)
- Accepted connections: 4 a second, burst 32, per source, and 16 a second, burst 128, per IPv6 /48, before any TLS work. Pre-handshake slots: 8 per source, 32 per /48, 256 in all; when all are taken, the allocation (IPv4 /16 or IPv6 /32) holding the most makes room, if it has more than 16, or else any; in either case it is the oldest connection of the source holding most that goes. A source that holds its share makes room for its next connection with its own oldest, and a /48 with the oldest of the /64 in it that holds most, once that is a second old, longer than a node's handshake takes; while all are younger the newcomer is refused.
- Echo: 10 a second, burst 20, per source, and 100 a second, burst 200, for the whole relay; a registered node's bound address has its own bucket. Per-source limits are a fixed hashed table that cannot fill.
- Status: 20 a second per node, UDP and stream together. Since v0.5.19 also one per burst: frames for the same destination refused for the same reason within 250 ms of an answer get none of their own (the fragments of a key exchange message to a peer that is away drew three or four, at every retry). A node believes one answer for 5 s, or until the cap resets. Until v0.5.7 Status answers on the stream were unlimited and uncounted.
- A stream frame of 0 or more than 65,535 bytes is an error. A relay's `Expires` brings a node back at most once a minute.
- The relay's certificate and its client-certificate request are sent only when the SNI is one of the certificate's DNS names. That name, `<name>.relay.<mesh_domain>`, is not secret and can be guessed from the relay's public name and the mesh domain: this keeps the relay out of indiscriminate scans and is not access control. A client may present at most four certificates (a node sends two); a longer chain is refused before any of it is verified. The accept loop survives transient errors. The cap day only moves forward, except from a day more than one day ahead of the clock (v0.5.11).
- TCP keep-alive is 45 s idle, 45 s interval, 4 probes on node ↔ relay and relay ↔ master connections (Go's default is 15 s).

### Path selection on the node (findings P3, W6)
With traffic counters from the datapath (the daemon supplies them; without them the v0.5.7 rules apply):
- **Idle is not broken.** A peer nothing was sent to for 12 s is idle: its endpoint rests on the one that last answered, else the best candidate.
- **No session:** the last-good endpoint gets 2 handshake messages, any other direct candidate 1, a relay 3; each gets 3 s to answer.
- **No session, and a relay carried the key exchange:** the handshake begins at the relay as well. The exchange's first message went to the peer's own addresses too, or to one of them, and none answered sooner. The search for a direct path begins with it. (Only on a node with the userspace socket, which has probes to search with.)
- **With a session:** the last-good endpoint is given up after 20 s of unanswered sends and the relay goes next; any other endpoint after 13 s.
- **Candidates** are ordered by usefulness before the walk is cut: mapped, observed and public addresses first; private addresses only when the peer shares this node's public address or a subnet; IPv6 only when this node has a global IPv6 address. More candidates are probed than walked.
- **A relay is passed over** for a peer after 3 rounds of 15 s in a row, not sooner, with frames going out through it and nothing delivered or answered; and for its own word, if that is contradicted (the next point). An offline peer does not move traffic to a lower-priority relay. A relay that is passed over comes after the other relays, but before one that is gone.
- **A relay that can't reach the peer** is not used for that peer for 5 s after it said so (NotRegistered or Denied). If no other relay reaches the peer either, it is asked again every 5 s. Nodes that a relay's restart cut off come back one after the other. So in the half minute after a node registered at a relay, its NotRegistered counts for 1 s only.
  - After NotRegistered it comes after the other relays for a minute, for what is sent there is lost until the answer comes. When it delivers something from the peer, it can be used at once and has its place back. A delivery is only the relay's word, though: it gives the place back at most once in 5 minutes, and not if WireGuard heard the peer by another way within the last minute.
  - If WireGuard hears the peer by another way after either answer, the relay is passed over for a minute, and each further time for twice as long, up to an hour.
  - Relays without the peer are asked in turn, a second each, for it may be back at any of them. One that is passed over for its answer is among them, and one that has delivered something from the peer since its answer comes first.
- **A relay that is gone** (its host, or the way there) is known by its silence, long before its TLS stream ends. While a frame that went to it over UDP waits and nothing at all has come from it for 3 s, the node asks with a BindCheck a second; when three have no answer the relay is the last choice for every peer until something comes from it again. A timer asks, for a connection that waits for an answer sends less and less itself. Each end finds out on its own, from its first frame that has no answer: a pair is on the next relay within about 10 s, or 15 s where the two send only in turn, if both ends do this. An older client goes on answering through the relay that is gone for as long as its stream lasts. With no other relay the frames take the silent one's stream, for it may be only UDP that no longer gets through. A relay that never answered over UDP is not silent: some networks let no UDP out.
- **Leaving a relay without a punch.** On a node with the userspace socket, a relayed peer's WireGuard datagrams are also sent to its direct candidates, one after the other for 1 s each (four at most), and after that to one of them for 1 s at 30 s, 1, 2, then 5 minute spacing while traffic flows. If the direct copy arrives first, both ends roam to the direct path with no packet lost; the duplicate is rejected by WireGuard's replay window. On a kernel-datapath node, an idle relayed peer's endpoint is parked on a direct candidate on the same schedule.


## v0.5.11 additions

As in v0.5.8, everything here works with older relays, nodes and masters: new fields are ignored by those that predate them.

### Limits on UDP frames
- A datagram is looked up by the session it names before anything is charged. A frame naming a live session is paid for by that session: 20,000 frames a second (burst 20,000) that pass its MAC, and 50 a second (burst 100) that fail it. Only frames that name no live session, are malformed, or fail the MAC take from the per-source budget (20,000 a second per IPv4 address or IPv6 /64). Junk sent from a forged copy of a node's address therefore no longer takes the node's own frames away.
- While a session's MAC failures are over their pace, a frame naming it is checked only within the budget of the address it comes from: someone who knows a session id (on the path) can't make the relay compute MACs at any rate.
- Echo from the address a registered node is bound to is paced by that binding alone (10 a second, burst 20); other Echo by the per-source, per-source Echo and whole-relay budgets as before.

### Daily share per owner
- `RELAY_NODE_SHARE` is counted per owner (the `owner=` of the node certificate), not per node: all nodes of one member share one part of the cap. The per-node egress rate is unchanged.
- `RELAY_NODE_SHARE` and `RELAY_DAILY_CAP` refuse values that are NaN, infinite or out of range; the relay does not start with one.

### Cap day and the clock
- A persisted cap day at most one day after the clock's is believed (a clock stepped back across midnight) and counted against until the clock passes it, as before. A day further ahead came from a clock that was wrong: the counter goes on under the clock's day, with the bytes counted so far, and the relay logs it once.
- A clock set back by more than a second doesn't hold up the packet, echo and connection limits: their buckets fill again from the time it is then.
- The unit `relay install` writes starts after `time-sync.target` (and wants it).

### Ticket bundles
- A relay remembers, per WireGuard key, when the newest bundle it registered was issued (until that bundle expires) and refuses an older one. Clients register a newer bundle as soon as it allows something else, and never go back. What it remembers of a bundle goes when the ticket key that signed it is retired.
- Peer sets are mutual, so a pair is relayed only if the newer of the two registered bundles lists it: when the destination registered a bundle issued after the sender's and it doesn't list the sender, the frame is answered `Status(Denied)`. A pair removed from the policy stops at a relay as soon as either side registers its new bundle, not when the other side's old one expires.
- `RELAY_REFUSE_ANY_RELAY_TICKETS` (on unless set to `false`) refuses bundles that name no relay (the legacy `tickets` bundle) with `tickets name no relay; update the client`. Clients since v0.5.8 register the per-relay bundle, and the master puts one in the map for every relay it lists, so no current client registers the legacy one. Set it to `false` only on a network that still has older clients. The master still signs the legacy bundle into every map; it is to be dropped later.
- Bundle lifetime stays the map lease (24 h): clients get new maps only at half-lease when nothing changes, so shorter bundles would need maps renewed as often.

### Ticket key rotation
- `master relay rotate-ticket-key [--overlap D]` (default and maximum: the map lease, 24 h) stores a new ticket key, which signs from then on. Every node is sent a map with tickets under it at once.
- `RelaySyncResponse.previous_ticket_keys` lists the key before it until the overlap ends (the new key's `not_before`). A relay accepts bundles signed with the current key or a listed previous one, and drops registrations whose bundle verifies under neither as soon as it applies a configuration without that key. Relays before v0.5.11 accept the current key only.
- `--overlap 0` is for a key that must not be trusted any more: relays drop registrations made under it at their next sync, and nodes register again with their new maps. The new key has no `not_before` then, so the old one is not listed again if the clock is set back.
- The newest key by creation time signs. A rotation dates the new key after every ticket key before it, so it signs even if one of those was made while the master's clock ran ahead.

### Relay sync on the master
- One waiting poll per relay: a newer one ends the older with 429 (Retry-After 1), as for node sync and gate polls.
- Configurations are computed once per mesh view and set of ticket keys, not on every wake-up of every waiting poll.
- The denylist and the revoked serials name only nodes in the tranches the relay serves (all tranches when it serves all). Revoked certificates of nodes that changed tranche, and of deleted nodes, go to every relay, since the tranche they were issued in is not recorded with them. Tombstones record the tranche; rows from before go to every relay.

## v0.5.16 additions

Optional like the ones before: a node sends a punch call only to a peer the map shows on v0.5.16 or later, and a node, a relay or a client that doesn't know one drops it.

### What it is for
A punch probe finds only a path the prober can open. Two cases had none, and stayed on a relay for good, even on one switch or one machine:
- A peer behind a NAT that lets in nothing it didn't begin: a container on a bridge network, a guest behind its host, a stateful firewall. It is reached at no address it reports.
- A peer that may only answer this node. Since v0.5.8 it is given none of this node's addresses, so it never probes.

### Punch call
- **PunchCall**, type 0x33, node → node **through a relay**, as the payload of a Data frame on channel 1: `magic | type | time(8) | nonce(12) | sealed(flags(1) | count(1) | addresses) | tag(16)`. Addresses are `family(1) addr(4|16) port(2)` each, 8 at the most, best first. Flag bit 1: this call answers one.
- Sealed with ChaCha20-Poly1305. Key: HMAC-SHA256(PunchKey, `"subspace-punch-call"` | sender's WireGuard public key), so each direction of a pair has its own. Nonce: 12 random bytes. Additional data: magic, type and time. The relay that carries a call can't read it, make one up or turn one round.
- Channel 1 now means "what a node would send to the peer's WireGuard port". A payload that starts with the relay magic is a frame of this protocol and is never handed to WireGuard; a WireGuard message can't start with it. The relay is not changed and doesn't look for one.
- **Sending.** With each round of punch probes to a relayed peer (30 s, 1, 2, 5 min; at least once a minute while traffic goes through the relay), once the relay has delivered something from that peer in the last 150 s. A round that came earlier leaves the call owed, and it goes as soon as the peer is heard. A peer with no candidate to probe has rounds for the call alone. Only on the userspace datapath: kernel WireGuard owns the port the answers would come to.
- **What it lists:** the node's interface addresses with its WireGuard port, those on a point-to-point subnet first (IPv4 /30 and /31, IPv6 /126 and /127), then the default route's, then the rest; then up to two mappings relays showed it, which always have a place.
- **Receiving.** The sender must be a current peer and the call must open under that peer's key. Its time must be within 2 minutes of the receiver's and not taken before, as for a Punch2 (a window, and the times well ahead, of its own per peer). At most one call per 10 s per peer is acted on, burst 3. The node then sends a Punch2 to each listed address that it would accept as a map candidate (nothing inside the mesh, no loopback, link-local, multicast or relay path), and, unless the call was an answer, sends a call of its own with the answer flag. So both ends probe the other's mapping at the same moment, with addresses no map listed.
- **What it gives away.** A node's interface addresses and mapping, to a peer it is exchanging traffic with through a relay, including one that may only answer it. Nothing to the relay.

### Probing back
A valid probe from a relayed peer that arrives from an address is answered as before, and that address is then probed in turn unless a probe went there in the last 5 s. For a peer behind a NAT it is the address its NAT made for this path, which no map lists: this is how the calling node moves to the path too, without waiting for the peer to send something over it. Only for an address better than what is already confirmed, so two nodes don't keep each other probing.

### Which address wins
- Every probe has a rank: first by the node's own view of the address (on a point-to-point subnet of its own, on another subnet of its own, elsewhere), then by its place in the list it came from (the map's candidates, a call's addresses, or the one address a probe came from). A relayed peer moves to the first address confirmed and then to a better-ranked one if that answers after the move. Until v0.5.15 the last answer won, whatever it was.
- Candidate order (v0.5.8, "Path selection on the node") puts an address on a point-to-point subnet of this node before one on a shared subnet. A peer lists its default route's address first, so a cable between two machines on the same LAN was never used.
- A punch-confirmed address is the endpoint that last answered: an idle peer's endpoint rests there. Until v0.5.15 it rested on the relay until a packet of the session was answered directly, so a punch confirmed while nothing was being said was undone at the next look, and a peer with little to say stayed on its relay through every round.
- What a probe confirms moves the endpoint at once, not at the path loop's next look (up to 30 s on a node that only answered a call).

### What stays on a relay
Two peers that are both behind such a NAT with nothing between them that either can open, for example two containers on different bridge networks of one host: neither probe gets in, and their shared public address would need the router to hairpin. Put them on one network, or let the host forward to them.

## Routes and their order (`subspace path`, since v0.6.1)

A peer may be reachable directly in more than one way: over the LAN, over a cable (a Thunderbolt bridge), through its NAT. Each direct address the map lists for it is a route. Left to itself a node takes the first that works and keeps it for as long as it does; `subspace path order NODE ROUTE...` says which it should prefer.

### Asking the routes
- A node on the userspace datapath sends Punch2 probes to the routes of a peer it is talking to, four at the most: all of them once a minute, for their latency. Nothing is asked of an idle peer. `subspace path` asks at once, but a peer no more than every 5 s: a peer answers one probe a second.
- With an order, the route in use and those before it are asked every 4 s; every second, and the other routes too, while the one in use owes an answer. Of more than three others, those not asked for the longest have their turn. Silence alone, which is also what one-way traffic sounds like, has only the route in use asked.
- These probes don't move the node that sends them. (A peer that is on a relay, or was, may probe back and move, as after any probe.) They work with every peer that answers Punch2 (v0.5.8 and later). Kernel WireGuard answers none: its routes are listed and can't be told apart, and a node that runs it has no `subspace path`.

### The order
- It is a list of addresses without ports, kept by node id in the node's state. An address that the peer doesn't report is passed over. Routes that are not in it come after those that are; a relay is always last. An address that leads nowhere from the network this node is on (a home address, away from home) is asked once a minute, and no handshake is tried there.
- **Up:** the node moves to an earlier route once that has answered for 10 s without a miss. A route that fails within 5 minutes of being gone back to has to answer twice as long the next time, up to 5 minutes. Right after the order was given the first answers decide.
- **Down:** a route is left after three probes in a row without an answer (0.9 s each) if nothing came from the peer over it meanwhile, after eight in any case, for the next one that answers. Without another that does, the usual rules apply (20 s, then the relay).
- **A route that answers probes and carries nothing else** (somebody on the way can make one, and some firewalls are one) is left by the usual rules, or when the peer leaves it for the relay, and barred for 10 s, twice as long each time, up to 5 minutes. While it is, and the route in use works, the peer's packets don't take this node back there either. When it is gone back to it is on trial for 30 s: 4 s of silence from a peer that was being heard, or 5 s of the doubt below, and it is barred again. For as long as such a route is first in the order that costs a few seconds of traffic every 5 minutes, more for a peer that is sent little; without an order it costs nothing after the first time. A new order lifts the bars.
- **It is this node's own,** and says where this node sends. The peer isn't told. Its WireGuard follows, as it does any roaming peer, and a keepalive goes out after each move so that it does at once. If the peer has an order too, each end sends by its own; so while a node is on a route of its order that answers, packets that take a later one don't move its endpoint there (`Paths.MayRoam`). That ends 11 s after the route's last answer: a peer little is said to is not asked, and roams as without an order.
- **A peer heard by another way** than the one it is sent to has an order of its own, or hears nothing of what this node sends. Every 3 s it gets a keepalive on the route in use and is asked whether packets arrive there (a ping with code 1, below). If it hasn't said so for 12 s the route counts as one that carries nothing. An older client has no orders and doesn't answer the question.
- **With an exit node in use** the socket is pinned to the interface of the default route, so a route over any other interface doesn't answer.

### Tests
`subspace path test` sends 10 pings on a route and then has a TCP connection carry as much as it can through the tunnel on that route, 3 s each way. The figures are what a program gets: through both nodes' interfaces, with the acknowledgements coming back. (Until v0.6.1 they were the route's alone, which on a link of several Gbit/s says little: the tunnel is what limits it there, and more so where packets arrive one by one.)

- **Through the tunnel.** The asker asks with code 1. The other node listens at its mesh address, on a port of the system's choice, and answers with the port and a salt. The asker shows the salt from the address it asked from (a report); only then does the other node send there, for the ask may be a copy that somebody on the way sent ahead of it from elsewhere. Both hold each other to the route under test (`Paths.Pin`: neither the order, nor what answers, nor roaming moves the peer) and let go when the test ends, or after its time. Each then goes back to the route it was on and is held to that for 2 s more: the other end lets go a moment sooner or later, and its last packets would take this one along. The asker connects from its mesh address and says the salt first.
- **The port** is open to the asker's mesh address alone, by a pinhole in the packet filter that ends with the test and takes the connection with it. One connection is taken; what arrives on it is counted and thrown away. The test ends when the peer may not ask any more. Whoever may ask (below) may open connections to this node anyway, only not to every port.
- **With a client from v0.6.1,** which takes such an ask for one of the older kind, the test is of the route alone, with the data below, and `subspace path` says so. The rest of this section but the limits is about that kind.

- **PathMsg**, type 0x34, node → node at the WireGuard port: `magic | type | tag(8) | time(8) | nonce(12) | sealed(kind(1) | code(1) | down(1) | millis(2) | id(8) | packets(8) | seq(8) | token(8) | micros(8)) | tag(16)`. The first tag and the time are a Punch2's and are checked like them, in a window of their own. Sealed with ChaCha20-Poly1305 under HMAC-SHA256(PunchKey, `"subspace-path-msg"` | sender's WireGuard public key), with what precedes the nonce as additional data. Kinds: 1 ping (code 1: do my WireGuard packets arrive from here? code 2, in a pack: are these welcome?), 2 pong (code 1: they do; code 2: they are), 3 ask (code 1: through the tunnel), 4 answer (0 yes, 1 busy, 2 refused, 3 enough sent for today; through the tunnel, packets is the port and token the salt), 5 report, 6 stop (code 1: cut short). One from an address inside the mesh, or one a map's candidate couldn't have, is dropped.
- **PathData**, type 0x35: `magic | type | id(8) | seq(8) | sealed(token(8) | zeros) | tag(16)`, 1312 bytes. Key: HMAC-SHA256(the sender's PathMsg key, `"subspace-path-data"` | id | salt). The salt is the data's sender's, random for each test, and is the token of the ask or, for a test that is to send to the asker, of the answer. Nonce: 4 zero bytes and seq; no seq is used twice.
- **Proof.** The token in the data is random to all but its sender, and changes every 32 datagrams. The receiver reports every 20 ms what arrived, with the highest seq and the token that came with it, or with the salt while nothing has. The sender sends nothing before a report shows the salt, which went to that address alone or came from there; it waits 2 s for it. The sender drops a report whose token is wrong or whose numbers can't be true, and answers, reports and stops count only from the peer and the address the test is with. So a peer can't have a node send to an address that doesn't get the data.
- **Pace.** The sender begins with 8 datagrams every 100 ms until one is shown to arrive. Then it speeds up while less than 2% is lost, falls back to what arrives above 5% (so a route that loses that much by itself shows less than it carries), is never further ahead than 64 datagrams and four times what arrived, and stops after 500 ms without a report.
- **A test cut short** (the route fails, the asker calls it off, a user of the other node begins one) gives an error and no figure. Two nodes that begin to test each other at the same moment are busy for each other; the one that goes on asking longer has its test.
- **Who may ask:** a peer that the map lets open connections to this node. One test at a time, 24 in a row and then one every 30 s, 5 s each way at the most; a test of the node's own ends a peer's. An ask from before the node started, or not after the peer's last, is taken for a copy and answered with "busy": so is that of a peer whose clock is behind, for as long as it is, after a start.
- **What it may cost.** To an address that isn't private and on a network the node is on itself, a test sends 100 MiB at the most, and a node 1 GiB a day for one peer's tests and 2 GiB for all. On its own networks that is 8 GiB, 64 GiB and 128 GiB. The count is in memory and starts over with the tunnel.
- An older client drops both frames, and the test says so. Relays are not tested: their traffic counts against the daily cap.

## Packs (several messages in one datagram)

A system without batched socket calls (macOS) spends most of the tunnel's time on one system call per datagram, at both ends, and over a Thunderbolt bridge, which hands packets over one by one, on a wakeup for each as well. There the messages that are ready together go in one datagram of up to 8000 bytes, which IP cuts up and joins for far less.

- **Pack**, type 0x36: `magic | type | (length(2) | message) ...`, 32 messages at the most, of 32 bytes or more. Only WireGuard transport messages are taken out of one. Nothing else in it is sealed: whoever can write a pack could send its messages one by one. Nothing waits for a message to go with another, and one that is alone goes as it is. Handshakes always do.
- **What the kind of link has to do with it.** Measured with the tunnel's MTU of 1280 between Macs, and a Mac and a Linux host; "plain" is one message per datagram:

  | Link | Plain | Packs | |
  |---|---|---|---|
  | Thunderbolt bridge | 0.78 Gbit/s | 2.8 Gbit/s | the calls and wakeups are the limit |
  | Ethernet, by a switch (1 Gbit/s) | 0.93 | 0.93 | the wire is the limit; the receiver takes half the CPU time |
  | Ethernet, one cable (1 Gbit/s, USB adapter) | 0.65 | 0.93 | |
  | Wi-Fi | 0.9 | 0.5 | a lost fragment loses six messages |

  (Without the TUN, whose calls are one per packet as before: a transfer gains less than this over Thunderbolt.)
- **So both ends have to be on a wired interface** of a network they share, on a private address, and each says so for itself: the sender by not asking, the receiver by not answering. macOS: what `networksetup -listallhardwareports` lists and isn't a radio. Linux: an Ethernet interface that is no radio and no bridge or bond with one in it. If more than one interface is on that network, all of them. Anything not known to be wired isn't.
- **Asking.** While there are messages to put together, a node asks the peer every 2 s with a pack of the full length that has a ping (PathMsg, code 2) first in it. The pong (code 2) says that such a pack arrived and is welcome, and is good for 5 s (the other node takes packs from that address for 10 s, and from no other): if fragments stop getting through, packs end by themselves. Three asks without an answer, a second apart, and the next is 5 minutes later (30 s if the peer took packs before). A handshake message to the peer ends them until the next yes, for the peer may have become an older client, which drops the frame. Each direction is asked for by itself.
- **Two ends that both batch** (Linux, package `udpio`) don't pack: the ask says whether its sender does (packets 1), and such a node doesn't answer another.
- `subspace path --json` shows a route that has them with `"packs": true`.

## Compact Deliver (`compact-deliver`, since v0.5.19)

What a relay sends is what it costs. A full Deliver over UDP spends 61 bytes around the payload: magic and type (4), counter (8), the sender's WireGuard key (32), channel (1), MAC (16). The compact form says the same in 21, and leaves out the bytes of a WireGuard transport header that are always the same.

- **Agreed per session.** A node lists `compact-deliver` in `RelayRegister.caps`; a relay that has it lists it in `RelayRegistered.caps` and may then use the form in that session. It takes it only together with `bind-check` (see *counter*). Without both ends, nothing changes. The node goes on accepting the full form in every session.
- **Over UDP:** `lead(1) | sender(1 or 2) | counter(3) | body | MAC(16)`. **On the TLS stream** (inside the usual 2-byte length): `lead(1) | sender(1 or 2) | body`.
- **lead** is binary `1000wkkk` (0x80 to 0x8f). WireGuard messages start with 1 to 4, everything else on the socket with `S`. With `w` set, sender takes two bytes, big-endian, else one. `kkk` is what body is:

  | kkk | Payload | Body |
  |---|---|---|
  | 0 | channel 1 | the payload |
  | 1 | channel 2 | the payload |
  | 2 to 5 | channel 1, a WireGuard transport message (`04 00 00 00`, receiver(4), counter(8) little-endian, rest) whose counter fits in kkk − 1 bytes | receiver(4), the low kkk − 1 bytes of the counter, rest |
  | 6, 7 | not used; dropped | |

  The node puts the payload together again byte for byte before anything reads it. A transport message whose reserved bytes aren't zero, or whose counter needs more than 4 bytes, goes as 0.
- **sender** is the place, from 0, of the sender's key in `dsts` of the ticket bundle the session was registered with. Both ends read the list from the same signed payload before the first frame, and it stands as long as the session does, so no mapping is announced that could be lost, late or stale. While one registration replaces another, each TLS stream goes by its own bundle. A sender the bundle doesn't name (only a newer bundle does, see "Ticket bundles") is delivered in the full form.
- **counter** is the low 24 bits, big-endian, of the per-session counter that Deliver, Status and BindAck share. The node takes the value nearest to the one after the highest it has accepted (the later of two equally near), then checks the replay window as for any frame. That could go wrong only after 2^23 frames in a row that never arrived. A binding is good for 60 s without a BindCheck, and the BindAck of the next beat carries the counter in full: that is why the form needs `bind-check`.
- **MAC** is HMAC-SHA256/128 with the session key over `the frame before the MAC | the whole counter(8, big-endian) | the sender's key(32)`: what the full form's covers. A frame whose counter or sender the node would work out wrong fails it. The first byte of the input differs from every other frame's under that key, so no form passes for another.
- **What an observer sees.** The hop from the relay to the node no longer shows the sender's WireGuard key, only a number that means something in that session. (Data frames still name the destination's key: see below.)

| Payload | Full form | Compact | IPv4 packet |
|---|---|---|---|
| Full packet: 1312 bytes of WireGuard | 1373 | 1324 | 1401 → 1352 (−3.5%) |
| TCP ACK: 96 bytes | 157 | 107 | 185 → 135 (−27%) |
| WireGuard keepalive: 32 bytes | 93 | 42 | 121 → 70 (−42%) |
| Handshake initiation: 148 bytes | 209 | 169 | 237 → 197 (−17%) |
| PQ exchange fragment: 1209 bytes | 1270 | 1230 | 1298 → 1258 (−3.1%) |

The daily cap counts the frames as they are sent, so the same cap carries that much more.

## Planned: compact Data header

The other direction, node → relay, still has the full form: a UDP Data frame names the session (16 bytes) and the destination's WireGuard key (32). Bytes into the relay are free on AWS, so this is for the node's own link, and so that the destination's key is no longer in clear there. The same scheme fits: a capability of its own, the first bytes 0x90 to 0x9f, the destination by its place in the node's bundle, a short session number the relay hands out in `RelayRegistered`, the counter's low 24 bits and the MAC over all of it in full. A full Data frame has 77 bytes around the payload; such a one would have 25.
