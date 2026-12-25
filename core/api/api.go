// SPDX-License-Identifier: BSD-2-Clause

// Package api defines the control-plane wire formats between subspace
// nodes (and midway) and master (docs/spec.md §3a "Enrolling a node",
// §3c peer visibility, §5).
//
// Transport: HTTPS to control_host (publicly trusted certificate). Nodes
// authenticate with their node identity certificate (mTLS, issued by their
// tranche's intermediate CA). Every network map is signed with the
// coordinator's Ed25519 identity key, which nodes pin at enrollment; nodes
// trust the map because of that signature, not because of the TLS
// certificate, so the control host's name and certificate can change
// without re-enrollment.
package api

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/team-mirae/subspace/core/crypto/suite"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/release"
)

// API paths.
const (
	PathEnrollStart  = "/api/v1/enroll/start"
	PathEnrollPoll   = "/api/v1/enroll/poll"
	PathSync         = "/api/v1/node/sync"
	PathRenew        = "/api/v1/node/renew"
	PathServiceCert  = "/api/v1/node/service-cert"
	PathSSHCert      = "/api/v1/node/ssh-cert"
	PathSSHHostCert  = "/api/v1/node/ssh-host-cert"
	PathRelease      = "/api/v1/node/release"  // POST: current signed manifest
	PathReleaseFiles = "/api/v1/node/release/" // GET <version>/<os>-<arch>/<name>
	PathRename       = "/api/v1/node/rename"
	PathRoot         = "/api/v1/root.pem"
	PathDevicePage   = "/device"
	ProtocolVersion  = 1
	MaxRequestBody   = 1 << 20
	DefaultLongPoll  = 55 * time.Second
	NetMapLeaseValid = 24 * time.Hour
)

// RelayPathPrefix holds the addresses clients give their relay paths, one
// per peer ("this peer, through a relay"; docs/relay.md). No node is
// reached at one directly: the coordinator drops them from what nodes
// report as their endpoints, and clients don't take them as candidates.
var RelayPathPrefix = netip.MustParsePrefix("fd73:7562:7370::/48")

// EnrollStart begins device-code enrollment. The node generates its keys
// first and proves possession of the identity key with Sig.
type EnrollStart struct {
	Name          string `json:"name"`
	Tranche       string `json:"tranche"` // tranche name
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	ClientVersion string `json:"client_version"`
	Datapath      string `json:"datapath"`
	WGPublicKey   []byte `json:"wg_pubkey"`
	MLKEMStatic   []byte `json:"mlkem_static_pubkey"`
	// IdentityKey is the PKIX DER of the node's ECDSA P-256 identity key,
	// used for its node certificate (mTLS) and mesh-access assertions.
	IdentityKey []byte `json:"identity_key"`
	// Sig is an ASN.1 ECDSA signature by the identity key over
	// SHA-256(SigningBytes()).
	Sig []byte `json:"sig"`
}

// SigningBytes is the canonical encoding Sig covers (the request without Sig).
func (e EnrollStart) SigningBytes() []byte {
	e.Sig = nil
	b, _ := json.Marshal(e)
	return append([]byte("subspace-enroll-v1\x00"), b...)
}

// EnrollStartResponse tells the node what to show its user.
type EnrollStartResponse struct {
	DeviceCode      string    `json:"device_code"` // secret, for polling
	UserCode        string    `json:"user_code"`   // shown to the user, e.g. "WDJB-MJHT"
	VerificationURL string    `json:"verification_url"`
	ExpiresAt       time.Time `json:"expires_at"`
	Interval        int       `json:"interval"` // seconds between polls
	// Fingerprint is CoordinatorFingerprint of the root and coordinator key
	// the node will pin; the client shows it and checks the EnrollResult
	// against it. Empty from coordinators before the mesh-TLS change.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// PollEvery is Interval as a time, at least a second and at most a minute,
// whatever number the answer carries.
func (r *EnrollStartResponse) PollEvery() time.Duration {
	return time.Duration(min(max(r.Interval, 1), 60)) * time.Second
}

// EnrollPoll asks whether the user has approved.
type EnrollPoll struct {
	DeviceCode string `json:"device_code"`
}

// EnrollResult is returned once approved. Pending polls get HTTP 202.
type EnrollResult struct {
	NodeID         string    `json:"node_id"`
	FQDN           string    `json:"fqdn"`
	CertChain      [][]byte  `json:"cert_chain"` // DER: node cert, intermediate
	RootCA         []byte    `json:"root_ca"`    // DER
	CoordinatorKey []byte    `json:"coordinator_key"`
	KeyExpiresAt   time.Time `json:"key_expires_at"`
}

// SyncRequest is a node's long-poll for its network map.
type SyncRequest struct {
	KnownVersion uint64           `json:"known_version"`
	Endpoints    []netip.AddrPort `json:"endpoints,omitempty"` // local candidates
	WGPort       uint16           `json:"wg_port"`
	PQPort       uint16           `json:"pq_port"`
	// SSHPort is the port of the daemon's managed sshd on the mesh address
	// (0: not running). SSH is authorized as tcp/22; the coordinator maps
	// grants of tcp/22 onto this port.
	SSHPort uint16 `json:"ssh_port,omitempty"`
	// Observed are the source addresses this node currently sees its peers
	// at (from completed WireGuard handshakes). An observation confirms an
	// address the peer reported itself and adds none (v0.5.8, finding #36):
	// it makes a candidate of a mapping the peer reported, on the address
	// its syncs come from, when the peer's NAT isn't known to keep mappings.
	Observed []ObservedEndpoint `json:"observed,omitempty"`
	// Mapped is this node's own public mapping as relay echoes reported it;
	// NAT classifies it by comparing two relays.
	Mapped        []netip.AddrPort `json:"mapped,omitempty"`
	NAT           string           `json:"nat,omitempty"` // "", "none", "endpoint-independent", "symmetric", "unknown"
	ClientVersion string           `json:"client_version"`
	// SSHHostLegacy reports that the system sshd was set up by an older
	// `subspace ssh setup-host` that accepts the plain login principal
	// only. It is diagnostic: the coordinator neither keeps nor acts on
	// it, and certificates always carry "<login>@<fqdn>" only (v0.5.7).
	// A host that still reports it needs setup-host run again.
	SSHHostLegacy bool   `json:"ssh_host_legacy,omitempty"`
	Datapath      string `json:"datapath"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	// Caps are optional protocol features this client understands (SyncCap*;
	// v0.5.8). A coordinator uses a feature only with clients that list it,
	// and ignores names it doesn't know.
	Caps []string `json:"caps,omitempty"`
	// ReportHash (SyncCapReportHash) stands for the report fields above when
	// they are what the coordinator last accepted from this node: the client
	// then sends only ReportHash, Caps, KnownVersion and the two fields
	// below, and the coordinator keeps the stored report. A coordinator that
	// holds no report with this hash (a restart, a change) answers
	// SyncReportNeeded and the client repeats the request in full. See
	// ReportDigest.
	ReportHash []byte `json:"report_hash,omitempty"`
	// NeedKEM asks for every peer's ML-KEM key in full (SyncCapKEMHash):
	// set after a map named a key by hash that this node doesn't hold.
	NeedKEM bool `json:"need_kem,omitempty"`
	// MapHash (SyncCapMapDelta) is the SHA-256 of the payload of the signed
	// map this node has at hand, with its peers' ML-KEM keys: the
	// coordinator may send the next one as what changed in it
	// (ContentTypeMapDelta). It is the map of KnownVersion, or, when that
	// is 0 because the map's lease ran out or the node was refused, the one
	// the node held before: it stands for bytes the next map can be made
	// from, and says nothing about the map being in force. Like the two
	// fields above it is no part of the report (ReportDigest).
	MapHash []byte `json:"map_hash,omitempty"`
	// Instance is a random token the daemon makes each time it brings the
	// tunnel up (v0.5.8). A node that started over holds no PQ PSKs and no
	// WireGuard sessions, and towards peers it may only answer it has no
	// address to start a new exchange from (finding #37): the coordinator
	// passes the token on to the peers that may open connections to this
	// node (Peer.Instance), and they start one when it changes.
	Instance string `json:"instance,omitempty"`
	// KeyChanges are the node ids of the peers this node left out of the
	// map it holds, because their keys are not the ones their node id was
	// first seen with. A coordinator never changes a node's keys, so one
	// that is told this logs it: either its store was tampered with, or
	// the maps the node gets are not the ones it sends.
	KeyChanges []string `json:"key_changes,omitempty"`
}

// Sync capabilities (SyncRequest.Caps).
const (
	// SyncCapKEMHash: the client keeps peers' ML-KEM keys (immutable per
	// node id) and accepts Peer.MLKEMHash in place of a key it was sent
	// before.
	SyncCapKEMHash = "kem-hash"
	// SyncCapReportHash: the client may send ReportHash instead of an
	// unchanged report.
	SyncCapReportHash = "report-hash"
	// SyncCapPQRespTag says nothing of the sync: it is the client's word
	// about its own key exchange, that it has what PeerCapPQRespTag names.
	// A coordinator that knows the name puts PeerCapPQRespTag on this node's
	// entry in its peers' maps, for as long as the node's reports list it;
	// one that doesn't ignores it, and the node's peers go on as before.
	SyncCapPQRespTag = "pq-resp-tag"
	// SyncCapPQSealed is another such word: the client opens sealed
	// key-exchange frames (PeerCapPQSealed), and is told of peers that do.
	SyncCapPQSealed = "pq-sealed-frames"
	// SyncCapPQWGPort is likewise the client's word about its own key
	// exchange, that it has what PeerCapPQWGPort names. A client lists it
	// only while its WireGuard socket is its own (the userspace datapath):
	// kernel WireGuard takes nothing but its own messages there.
	SyncCapPQWGPort = "pq-wg-port"
)

// SyncReportNeeded is the HTTP status a coordinator answers a sync with when
// the request carried only a ReportHash it has no report for: repeat it
// with the full report.
const SyncReportNeeded = 428

// HeaderSyncCaps is the response header in which a coordinator lists the
// sync capabilities (SyncCap*) it implements, comma-separated, on every
// answer to a sync (v0.5.8). A client sends ReportHash in place of its
// report only when its sync before this one was answered (200 or 204) with
// SyncCapReportHash listed: a coordinator from before v0.5.8 ignores the
// field and would take the request as a report with nothing in it, and
// after a sync that failed the coordinator may be another one by now.
const HeaderSyncCaps = "Subspace-Sync-Caps"

// HeaderDeltaFrom names the binary a release delta is from, by its SHA-256
// in lower-case hex. A node that downloads a release binary sends it with the
// one it has; a coordinator that holds a delta from that one to the binary
// asked for answers with the delta (release.ApplyDelta) and the same header.
// Any other answer, and any from a coordinator that doesn't know the header,
// is without it and holds the binary itself.
const HeaderDeltaFrom = "Subspace-Delta-From"

// HasCap reports whether a capability list (SyncRequest.Caps, or the
// value of HeaderSyncCaps) names c.
func HasCap(list []string, c string) bool {
	for _, l := range list {
		for _, x := range strings.Split(l, ",") {
			if strings.TrimSpace(x) == c {
				return true
			}
		}
	}
	return false
}

// ReportDigest is the hash a client sends as ReportHash for the report in
// r: SHA-256 over the JSON of r with KnownVersion, ReportHash, NeedKEM and
// MapHash cleared.
func ReportDigest(r SyncRequest) []byte {
	r.KnownVersion, r.ReportHash, r.NeedKEM, r.MapHash = 0, nil, false, nil
	b, _ := json.Marshal(r)
	h := sha256.Sum256(b)
	return h[:]
}

// KEMHash is how a map names an ML-KEM key it doesn't repeat
// (Peer.MLKEMHash): the SHA-256 of the key.
func KEMHash(key []byte) []byte {
	h := sha256.Sum256(key)
	return h[:]
}

// ResolveKEM fills in the ML-KEM keys that a map names by hash, from the
// keys the client keeps: held returns the key kept for a node id, or nil.
// A kept key is used only if it has the named hash. missing lists the node
// ids of the peers that are still without a key afterwards: the client
// then leaves the map it holds in place and syncs again with NeedKEM.
func (m *NetMap) ResolveKEM(held func(nodeID string) []byte) (missing []string) {
	for i := range m.Peers {
		p := &m.Peers[i]
		if len(p.MLKEMStatic) != 0 || len(p.MLKEMHash) == 0 {
			continue
		}
		if key := held(p.NodeID); len(key) != 0 && bytes.Equal(KEMHash(key), p.MLKEMHash) {
			p.MLKEMStatic = key
			continue
		}
		missing = append(missing, p.NodeID)
	}
	return missing
}

// SignedNetMap carries a NetMap and the coordinator's signature over it.
type SignedNetMap struct {
	Payload []byte `json:"payload"` // JSON NetMap
	Sig     []byte `json:"sig"`     // the master's suite signature over Payload, context netMapContext
}

const netMapContext = "subspace netmap"

// SignNetMap signs a map with the coordinator identity key.
func SignNetMap(key suite.PrivateKey, m *NetMap) (SignedNetMap, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return SignedNetMap{}, err
	}
	sig, err := key.Sign(netMapContext, b)
	if err != nil {
		return SignedNetMap{}, err
	}
	return SignedNetMap{Payload: b, Sig: sig}, nil
}

// ErrBadSignature means a map was not signed by the pinned coordinator key.
var ErrBadSignature = errors.New("api: network map signature invalid")

// Verify checks the signature against the pinned key and decodes the map.
func (s SignedNetMap) Verify(pinned []byte) (*NetMap, error) {
	pk, err := suite.ParsePublicKey(pinned)
	if err != nil || pk.Verify(netMapContext, s.Payload, s.Sig) != nil {
		return nil, ErrBadSignature
	}
	var m NetMap
	if err := json.Unmarshal(s.Payload, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// NetMap is everything a node needs to configure its datapath. It only
// contains peers the node may exchange traffic with (spec §3c peer
// visibility). It holds no secret, and may hold none: it travels compressed
// (docs/spec.md §10, "Compression").
type NetMap struct {
	Version      uint64    `json:"version"`
	Issued       time.Time `json:"issued"`
	LeaseExpires time.Time `json:"lease_expires"` // fail closed after this
	MeshDomain   string    `json:"mesh_domain"`
	Self         Self      `json:"self"`
	Peers        []Peer    `json:"peers"`
	// Inbound lists the new connections this node accepts; everything
	// else arriving on the mesh interface that isn't a reply is dropped.
	Inbound []InboundRule `json:"inbound"`
	// DNS maps names this node may resolve to mesh addresses.
	DNS []DNSRecord `json:"dns"`
	// SearchDomains are the tranche zones this node can see.
	SearchDomains []string `json:"search_domains"`
	// DNSUpstreams are the resolvers the node sends non-mesh queries to, in
	// order, before its own (v0.5.0). When set, the client routes all of
	// the system's DNS through its stub. Empty: the node keeps its own
	// resolvers and only the mesh domain goes to the stub.
	DNSUpstreams []netip.AddrPort `json:"dns_upstreams,omitempty"`
	// RevokedSerials are node/service certificate serials (hex) to reject.
	RevokedSerials []string `json:"revoked_serials,omitempty"`
	// Quarantined is set when the node may talk only to the coordinator.
	Quarantined bool `json:"quarantined,omitempty"`
	// Relays this node registers with and may relay through (nodes sort by
	// Priority, then measured RTT, then Name). Empty for quarantined nodes.
	// (docs/relay.md)
	Relays []Relay `json:"relays,omitempty"`
	// MeshRanges are the mesh's address ranges (the deployment's mesh_cidr;
	// v0.5.7). The node routes them to the mesh interface for as long as
	// the tunnel is up, so traffic to a mesh address it has no peer for
	// (lease over, quarantine, a peer that left) is dropped there instead
	// of leaving in clear by another route (finding #28).
	MeshRanges []netip.Prefix `json:"mesh_ranges,omitempty"`
	// Tickets authorize this node to send to its peers through relays:
	// exactly its WireGuard peer set (reply-only peers included), signed by
	// the coordinator's ticket key, valid until at most LeaseExpires.
	Tickets *SignedTickets `json:"tickets,omitempty"`
	// RelayTickets are ticket bundles per relay, by relay name (v0.5.8):
	// each names its relay (Tickets.Relay) and lists only the destinations
	// that relay serves, so a relay learns no more of a node's peers than
	// it may carry (findings #38, #103). A node registers at a relay with
	// that relay's bundle when there is one, else with Tickets (which
	// coordinators keep sending while relays or clients from before v0.5.8
	// remain).
	RelayTickets map[string]*SignedTickets `json:"relay_tickets,omitempty"`
	// ExitClients, in an exit node's map (Self.Exit), are the mesh
	// addresses of the nodes that may send internet traffic through it.
	// The exit forwards packets from them to public addresses only.
	ExitClients []netip.Addr `json:"exit_clients,omitempty"`
}

// Relay is one relay in a node's map.
type Relay struct {
	Name      string          `json:"name"`     // "aws"
	NodeID    string          `json:"node_id"`  // the relay's node identity
	Identity  string          `json:"identity"` // its certificate's DNS name: <name>.relay.<mesh_domain>
	Priority  uint32          `json:"priority"` // lower is tried first
	Endpoints []RelayEndpoint `json:"endpoints"`
	// Serves are the names of the tranches this relay carries traffic for
	// (v0.5.8); empty means all. A node sends to a peer through a relay
	// only if the relay serves the peer's tranche (finding #38).
	Serves []string `json:"serves,omitempty"`
}

// RelayEndpoint is where a relay listens. Host is a name under the
// deployment's relay_domain, or an IP literal; never anything else.
type RelayEndpoint struct {
	Transport string `json:"transport"` // "udp" | "tls"
	Host      string `json:"host"`
	Port      uint16 `json:"port"`
}

// Tickets is the payload of SignedTickets.
type Tickets struct {
	SrcNode string    `json:"src_node"`
	SrcKey  []byte    `json:"src_key"` // the node's WireGuard public key
	Dsts    [][]byte  `json:"dsts"`    // WireGuard public keys it may send to
	Issued  time.Time `json:"issued"`
	Expires time.Time `json:"expires"`
	// Relay is the node id of the one relay this bundle is for (v0.5.8);
	// empty means any relay. A relay refuses a bundle that names another.
	Relay string `json:"relay,omitempty"`
}

// SignedTickets is a ticket bundle signed (Ed25519) by the coordinator's
// ticket key, which relays pin.
type SignedTickets struct {
	Payload []byte `json:"payload"`
	Sig     []byte `json:"sig"`
}

// Verify checks the signature and decodes the bundle (expiry is the
// caller's to check).
func (s *SignedTickets) Verify(ticketKey ed25519.PublicKey) (*Tickets, error) {
	if len(ticketKey) != ed25519.PublicKeySize || !ed25519.Verify(ticketKey, s.Payload, s.Sig) {
		return nil, errors.New("tickets: bad signature")
	}
	var t Tickets
	if err := json.Unmarshal(s.Payload, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

// ---- node <-> relay control: JSON over the mutually authenticated TLS
// stream, then binary relayproto frames on the same stream ----

// RelayRegister is the node's first message after the TLS handshake.
type RelayRegister struct {
	Tickets SignedTickets `json:"tickets"`
	// Caps are optional relay protocol features this node understands
	// (RelayCap*; v0.5.8). The relay answers with the ones it will use.
	Caps []string `json:"caps,omitempty"`
}

// Relay protocol capabilities (RelayRegister.Caps, RelayRegistered.Caps).
const (
	// RelayCapBindCheck: UDP bindings are confirmed before use. The relay
	// answers a Bind with an authenticated BindAck (a nonce and the source
	// address it saw) sent to that address, and delivers there only after
	// the node echoes the nonce (finding #100). The BindAck's address is
	// also the node's authenticated mapping, replacing the unauthenticated
	// Echo for registered nodes (finding #36).
	RelayCapBindCheck = "bind-check"
	// RelayCapCompactDeliver: what the relay delivers to this node comes in
	// the compact form (relayproto.AppendCompact), about 50 bytes less per
	// packet, with the sender named by its place in the ticket bundle the
	// session was registered with. The node still takes the full form: the
	// relay uses it for a sender that bundle doesn't name. Used only
	// together with bind-check.
	RelayCapCompactDeliver = "compact-deliver"
)

// RelayRegistered answers it.
type RelayRegistered struct {
	Session []byte    `json:"session"` // relayproto.SessionLen bytes
	Key     []byte    `json:"key"`     // 32-byte MAC key for UDP frames
	Expires time.Time `json:"expires"` // re-register (new tickets) before this
	Error   string    `json:"error,omitempty"`
	// Caps are the capabilities from RelayRegister.Caps this relay uses
	// with the session.
	Caps []string `json:"caps,omitempty"`
}

// ---- relay <-> coordinator ----

// PathRelaySync is where an enrolled relay reports usage and fetches its
// configuration (node mTLS, relay tranche only).
const PathRelaySync = "/api/v1/relay/sync"

// RelaySyncRequest reports a relay's state.
type RelaySyncRequest struct {
	Day           string `json:"day"` // the cap day, YYYY-MM-DD in the relay's day zone
	EgressBytes   uint64 `json:"egress_bytes"`
	CapBytes      uint64 `json:"cap_bytes"`
	CapReached    uint64 `json:"cap_reached_total"`
	Registrations int    `json:"registrations"`
	Version       string `json:"version"`
	// KnownVersion is the RelaySyncResponse.Version the relay last applied
	// (0: none yet). Like node sync, the coordinator answers at once when
	// its configuration for this relay is at another version, and otherwise
	// holds the request until it changes, answering 204 (unchanged) when the
	// long-poll times out.
	KnownVersion uint64 `json:"known_version"`
}

// RelaySyncResponse configures a relay. It holds no secret, and may hold
// none: it travels compressed (docs/spec.md §10, "Compression").
type RelaySyncResponse struct {
	TicketKey []byte `json:"ticket_key"` // Ed25519 public key tickets are signed with
	// PreviousTicketKeys are ticket keys the coordinator retired but still
	// accepts while a rotation overlaps (v0.5.11): bundles signed with one
	// register as before. A relay drops registrations whose bundle verifies
	// under none of TicketKey and these. Relays before v0.5.11 ignore it and
	// accept TicketKey only.
	PreviousTicketKeys [][]byte `json:"previous_ticket_keys,omitempty"`
	// Denylist: WireGuard keys of quarantined/disabled/suspended nodes, and
	// of nodes deleted less than a map lease ago, in the tranches the relay
	// serves (since v0.5.11; every tranche before).
	Denylist [][]byte `json:"denylist"`
	// RevokedSerials: node certificates (hex serials) to refuse at TLS
	// registration, as in the network map.
	RevokedSerials []string `json:"revoked_serials,omitempty"`
	Enabled        bool     `json:"enabled"`
	// Serves are the ids of the tranches this relay may carry traffic for
	// (v0.5.8); empty means all. The relay refuses registrations of nodes
	// in other tranches (the tranche id is in the node certificate) and
	// ticket bundles made for another relay (finding #103).
	Serves []string `json:"serves,omitempty"`
	// Version of this configuration (ticket key, denylist, revoked serials,
	// enabled, serves): another value whenever any of them changes, never
	// 0. Send it back as KnownVersion. It is a digest of the content since
	// v0.5.8 (until then a counter): compare it for equality only.
	Version uint64 `json:"version"`
}

// Self describes the receiving node.
type Self struct {
	NodeID       string       `json:"node_id"`
	Name         string       `json:"name"`
	FQDN         string       `json:"fqdn"`
	Tranche      string       `json:"tranche"`
	TrancheLevel int          `json:"tranche_level"`
	Exposed      bool         `json:"exposed"`
	Owner        string       `json:"owner"` // username
	MeshIP4      netip.Addr   `json:"mesh_ip4"`
	MeshIP6      netip.Addr   `json:"mesh_ip6,omitzero"`
	Prefix4      netip.Prefix `json:"prefix4"` // the tranche subnet
	KeyExpiresAt time.Time    `json:"key_expires_at"`
	// PublicAddr is the address the coordinator sees this node's requests
	// come from (its NAT's public address, when behind one). A peer with
	// the same public address is behind the same NAT, and is reached on its
	// LAN address instead (most home routers don't hairpin).
	PublicAddr netip.Addr `json:"public_addr,omitzero"`
	// Exit: this node is an exit node (master node exit): it forwards and
	// NATs internet traffic for the nodes in ExitClients.
	Exit bool `json:"exit,omitempty"`
}

// Peer is a node this node exchanges traffic with.
//
// A peer this node may not open connections to (MayOpen false: it only
// answers the peer's connections) comes with NodeID, WGPublicKey, the
// ML-KEM key (or its hash) and the mesh addresses, and nothing else
// (v0.5.8, finding #37): no name, FQDN, tranche, endpoints, ports or client
// version. The peer's own handshake brings its address.
type Peer struct {
	NodeID      string `json:"node_id"`
	Name        string `json:"name"`
	FQDN        string `json:"fqdn"`
	Tranche     string `json:"tranche"`
	WGPublicKey []byte `json:"wg_pubkey"`
	MLKEMStatic []byte `json:"mlkem_static_pubkey,omitempty"`
	// MLKEMHash is the SHA-256 of the peer's ML-KEM key, sent in place of
	// MLKEMStatic to a client that lists SyncCapKEMHash and was sent the
	// key before (v0.5.8): the key never changes for a node id, and it is
	// most of a map. The client uses the key it holds if its hash matches,
	// and asks again with NeedKEM otherwise.
	MLKEMHash []byte `json:"mlkem_static_sha256,omitempty"`
	// Instance is the peer's SyncRequest.Instance (v0.5.8; only for peers
	// this node may open connections to). When it changes from one
	// non-empty value to another, the peer's daemon restarted: this node
	// replaces the PQ PSK with it at once and handshakes anew, instead of
	// leaving the peer unreachable until the next rotation.
	Instance  string           `json:"instance,omitempty"`
	MeshIP4   netip.Addr       `json:"mesh_ip4"`
	MeshIP6   netip.Addr       `json:"mesh_ip6,omitzero"`
	Endpoints []netip.AddrPort `json:"endpoints,omitempty"`
	PQPort    uint16           `json:"pq_port"`
	SSHPort   uint16           `json:"ssh_port,omitempty"` // managed sshd, if running
	// ClientVersion is the peer's last reported client version ("" if it
	// hasn't synced since the coordinator started, or reported one that is
	// neither a release nor a build after one: "dev"). A node goes by it for
	// what Caps doesn't say: whether the peer answers punch calls (from
	// v0.5.16 on), and that it was updated, so that it started over.
	ClientVersion string `json:"client_version,omitempty"`
	// MayOpen is true when this node may open connections to the peer;
	// false means the peer is configured only so replies can flow.
	MayOpen bool `json:"may_open"`
	// Ports this node may open on the peer (informational; the peer
	// enforces).
	Ports []model.PortRange `json:"ports,omitempty"`
	// Caps are the wire forms this node may use with the peer (PeerCap*;
	// v0.5.11). A client that reads them chooses forms by them and not by
	// ClientVersion; one that finds none falls back to ClientVersion.
	// When the deployment declares that no client before v0.5.8 is left
	// (master serve -withhold-from-old-clients) every peer gets every
	// form, whatever it reports; otherwise they follow what the peer itself
	// reports, so a peer that understates them affects only its own pairs.
	Caps []string `json:"caps,omitempty"`
	// Exit: this node may send internet traffic through the peer (an exit
	// node it is allowed to use). The node does so only when its user
	// chose that exit (subspace exit NAME).
	Exit bool `json:"exit,omitempty"`
	// CallMappedOnly: in a punch call to the peer, and in the answer to
	// one of its calls, this node lists only the mappings relays showed it,
	// none of its interfaces' addresses. Set for a gate host that may not
	// open connections to this node: the map gives such a host none of
	// this node's addresses, and a call would hand it those of the node's
	// LAN, bridges and other tunnels all the same. A gate host is on the
	// public internet, so the mapping is all it could use. A client that
	// doesn't know the field lists everything, as before it existed.
	CallMappedOnly bool `json:"call_mapped_only,omitempty"`
}

// Peer capabilities (Peer.Caps): forms a client takes from v0.5.8 on.
const (
	// PeerCapPunch2 is the authenticated, time-bound punch probe. With a
	// peer that has it, the old Punch form is neither sent nor answered.
	PeerCapPunch2 = "punch2"
	// PeerCapPQLargeFragments: the peer takes key-exchange messages in
	// fragments of 1200 bytes, one fewer to a message than at 1100.
	PeerCapPQLargeFragments = "pq-large-fragments"
	// PeerCapPQRespTag: the peer answers a key-exchange Init2 with a Resp2,
	// whose tag an initiator checks before any KEM work (core/keyx), and as
	// the pair's designated initiator it makes way for the other side's
	// exchange when its own ends unfinished (docs/spec.md §2). A node sends
	// such a peer only Init2s. Unlike the forms above, this one is in a
	// peer's entry only on the peer's own word (SyncCapPQRespTag in its
	// reports), never for a deployment as a whole and never by its version:
	// a client that doesn't have it ignores an Init2.
	PeerCapPQRespTag = "pq-resp-tag"
	// PeerCapPQSealed: the peer opens sealed key-exchange frames
	// (docs/spec.md §2), which only the pair can make or read. A node sends
	// such a peer nothing of the key exchange in the clear. Like the tag, it
	// is in a peer's entry only on the peer's own word (SyncCapPQSealed): a
	// client that doesn't have it drops a sealed frame.
	PeerCapPQSealed = "pq-sealed-frames"
	// PeerCapPQWGPort: the peer takes key-exchange frames at its WireGuard
	// port too, from the address its WireGuard session with the sender is
	// at. While WireGuard has a direct path to such a peer, a node offers it
	// the exchange on that path, from its own WireGuard port, beside the
	// other ways. That path is one a NAT or a firewall lets through already;
	// the exchange's own port may be shut there, and the exchange was then
	// left to a relay for good (docs/spec.md §2). Like PeerCapPQRespTag it
	// is there only on the peer's own word (SyncCapPQWGPort): a client
	// without it, and kernel WireGuard, drop such a frame.
	PeerCapPQWGPort = "pq-wg-port"
)

// InboundRule admits new connections from Sources to Ports.
type InboundRule struct {
	Peer    string            `json:"peer"` // node id, for diagnostics
	Sources []netip.Prefix    `json:"sources"`
	Ports   []model.PortRange `json:"ports"`
}

// DNSRecord is an A/AAAA record in the mesh zone.
type DNSRecord struct {
	Name string     `json:"name"` // FQDN without trailing dot
	Addr netip.Addr `json:"addr"`
}

// RenameRequest asks to rename the calling node (PathRename): the node is
// the one whose certificate makes the call.
type RenameRequest struct {
	Name string `json:"name"`
}

// RenameResponse is the node's name before and after the rename, and its
// new FQDN. Its certificates name the old FQDN and are revoked: every call
// but a renewal is answered 409 until the node has renewed.
type RenameResponse struct {
	OldName string `json:"old_name"`
	Name    string `json:"name"`
	FQDN    string `json:"fqdn"`
}

// ServiceCertRequest asks for a service certificate for <name>.<node fqdn>.
type ServiceCertRequest struct {
	Name      string `json:"name"`
	PublicKey []byte `json:"public_key"` // PKIX DER
}

// CertResponse returns a certificate chain.
type CertResponse struct {
	CertChain [][]byte  `json:"cert_chain"`
	NotAfter  time.Time `json:"not_after"`
}

// RenewRequest renews the node certificate for the same identity key.
//
// Since v0.5.8 a renewal can be asked again: with the certificate it was
// asked with, the coordinator answers with the chain it issued the first
// time, for as long as that is the node's current certificate. Until the
// new certificate has been used (and a minute longer), the one the renewal
// was asked with keeps working for every call. A node's current or
// previous certificate also renews for 30 days after it expired, and any
// other unexpired certificate issued to the node renews too. A certificate
// that is good for renewing only (expired, superseded by one already in
// use, or retired because the node's owner, tranche or name changed) gets
// HTTP 409 on every other call: renew, then repeat the call. 401 means the
// certificate will never be accepted (the node was deleted, or the
// certificate is not on record for it).
type RenewRequest struct{}

// Error is the JSON error body.
type Error struct {
	Error string `json:"error"`
}

// Node identity certificates carry the identity in their subject: the
// serialNumber attribute is the node id, and two OU attributes are
// "owner=<user id>" and "tranche=<tranche id>". (The DNS SAN carries the
// node's FQDN; name constraints don't apply to these subject attributes.)

// NodeIdentity is what a node certificate asserts.
type NodeIdentity struct {
	NodeID, OwnerID, TrancheID string
}

// Subject returns the certificate subject for a node identity.
func (id NodeIdentity) Subject(fqdn string) pkix.Name {
	return pkix.Name{
		CommonName:         fqdn,
		SerialNumber:       id.NodeID,
		OrganizationalUnit: []string{"owner=" + id.OwnerID, "tranche=" + id.TrancheID},
		Organization:       []string{"subspace node"},
	}
}

// ParseIdentity extracts the node identity from a verified certificate.
func ParseIdentity(c *x509.Certificate) (NodeIdentity, error) {
	id := NodeIdentity{NodeID: c.Subject.SerialNumber}
	if len(c.Subject.Organization) != 1 || c.Subject.Organization[0] != "subspace node" {
		return NodeIdentity{}, errors.New("api: not a node identity certificate")
	}
	for _, ou := range c.Subject.OrganizationalUnit {
		if v, ok := strings.CutPrefix(ou, "owner="); ok {
			id.OwnerID = v
		} else if v, ok := strings.CutPrefix(ou, "tranche="); ok {
			id.TrancheID = v
		}
	}
	if id.NodeID == "" || id.OwnerID == "" || id.TrancheID == "" {
		return NodeIdentity{}, errors.New("api: certificate carries no node identity")
	}
	return id, nil
}

// SSHCertRequest asks for a user certificate to log in to a node.
type SSHCertRequest struct {
	Target    string `json:"target"`     // node name, FQDN or mesh IP
	Principal string `json:"principal"`  // login name
	PublicKey string `json:"public_key"` // authorized_keys line of the ephemeral key
	Approval  string `json:"approval,omitempty"`
	// WindowToken is the token an earlier touched certificate for this
	// same login returned (SSHCertResponse.WindowToken): with it, the
	// coordinator issues without a new touch until ten minutes after that
	// touch. Without it (older clients) every certificate needs a touch.
	WindowToken string `json:"window_token,omitempty"`
	// Requester says which local user of the node asks ("uid:501"). The
	// node's daemon sets it from the peer credentials of its CLI socket,
	// over whatever the caller sent. The coordinator keeps each
	// requester's pending touch approvals apart: one local user can
	// neither use nor push out another's. Empty from
	// older clients, and where the daemon can't tell its callers apart.
	Requester string `json:"requester,omitempty"`
}

// MaxSSHRequester bounds SSHCertRequest.Requester.
const MaxSSHRequester = 64

// SSHCertResponse returns the certificate, or a touch URL (HTTP 428).
type SSHCertResponse struct {
	Certificate string    `json:"certificate,omitempty"` // OpenSSH cert line
	KnownHosts  string    `json:"known_hosts,omitempty"` // @cert-authority line for the target tranche
	FQDN        string    `json:"fqdn,omitempty"`
	Address     string    `json:"address,omitempty"`
	Port        uint16    `json:"port,omitempty"` // target's managed sshd; 0 means the system sshd on 22
	ValidBefore time.Time `json:"valid_before,omitzero"`
	ApproveURL  string    `json:"approve_url,omitempty"`
	Approval    string    `json:"approval,omitempty"`
	// WindowToken comes with a certificate a touch approved: presented
	// again in SSHCertRequest.WindowToken, it covers the same login without
	// a touch until ten minutes after the touch. Whoever holds it can use
	// that window, so it stays with the caller that asked.
	WindowToken string `json:"window_token,omitempty"`
}

// SSHHostRequest asks for a host certificate for the caller's sshd key.
type SSHHostRequest struct {
	PublicKey string `json:"public_key"`
}

// SSHHostResponse returns the host certificate and the tranche's user CA.
type SSHHostResponse struct {
	Certificate string    `json:"certificate"`
	UserCA      string    `json:"user_ca"` // TrustedUserCAKeys line
	ValidBefore time.Time `json:"valid_before"`
	// FQDN is the host name user certificates for this node are bound to:
	// their principal for login L is "L@FQDN" (sshcert.TargetPrincipal),
	// so the node's sshd must accept exactly that (AuthorizedPrincipals
	// Command printing %u@FQDN). Empty from coordinators before v0.2.1,
	// whose certificates carry the plain login.
	FQDN string `json:"fqdn,omitempty"`
}

// ---- midway (spec §3e) ----

// PathGateConfig is where a gate node fetches its route table.
const PathGateConfig = "/api/v1/node/gate"

// GateConfigRequest asks for the gate configuration. With KnownVersion and
// LeaseExpires set to the Version and LeaseExpires of the GateConfig the
// caller holds (v0.5.8), the coordinator holds the request like a sync: it
// answers at once when the configuration is at another version or that
// lease is half over, and with 204 (unchanged) when the long-poll times
// out. A request without both, and requests from before v0.5.8 (an empty
// body), are answered at once.
//
// The caller names the lease because the coordinator can't know which of
// its answers arrived: going by the lease it last sent, a gate whose answer
// was lost would be kept waiting until the lease it really holds had run
// out.
type GateConfigRequest struct {
	KnownVersion uint64    `json:"known_version,omitempty"`
	LeaseExpires time.Time `json:"lease_expires,omitzero"`
}

// GateRoute is one published route as midway needs it.
type GateRoute struct {
	ID             string     `json:"id"`
	Host           string     `json:"host"` // full public name: <label>.<gate_domain>
	TargetFQDN     string     `json:"target_fqdn"`
	TargetIP       netip.Addr `json:"target_ip"`
	TargetPort     uint16     `json:"target_port"`
	UpstreamScheme string     `json:"upstream_scheme"`
	Access         string     `json:"access"` // public | user | mesh
	Paths          []string   `json:"paths"`
	Methods        []string   `json:"methods,omitempty"`
	BodyLimit      int64      `json:"body_limit,omitempty"`
	Rate           string     `json:"rate,omitempty"`
	Jail           string     `json:"jail,omitempty"`
	Geo            string     `json:"geo,omitempty"`
	DenyAnonymizer bool       `json:"deny_anonymizers,omitempty"`
	ReviewAt       time.Time  `json:"review_at"`
	// CrossOrigin and Compress: see model.Route (v0.5.8).
	CrossOrigin bool              `json:"cross_origin,omitempty"`
	Compress    bool              `json:"compress,omitempty"`
	Extra       map[string]string `json:"extra,omitempty"`
}

// GateConfig is a gate node's view: its routes, the key that signs user
// assertions, and the mesh root for verifying upstream service certs. It
// holds no secret, and may hold none: it travels compressed (docs/spec.md
// §10, "Compression").
type GateConfig struct {
	// Version identifies the configuration apart from its times (routes,
	// keys, revoked serials): never 0, and since v0.5.8 a digest, so
	// compare it for equality only. Send it back as
	// GateConfigRequest.KnownVersion, with LeaseExpires, to long-poll.
	Version      uint64      `json:"version"`
	Issued       time.Time   `json:"issued"`
	LeaseExpires time.Time   `json:"lease_expires"` // refuse everything after this
	GateDomain   string      `json:"gate_domain"`
	SignInURL    string      `json:"sign_in_url"`   // https://control_host/midway/authorize
	AssertionKey []byte      `json:"assertion_key"` // Ed25519 public key
	MeshRoot     []byte      `json:"mesh_root"`     // DER
	Routes       []GateRoute `json:"routes"`
	// RevokedSerials are certificate serials (hex) upstreams must not
	// present, as in the network map.
	RevokedSerials []string `json:"revoked_serials,omitempty"`
	// CallbackOrigin is the origin the coordinator's sign-in page posts
	// assertions from (v0.5.11): its page sends that origin in the Origin
	// header, and a gate refuses a sign-in callback from any other. Empty
	// from older coordinators, whose page sends "Origin: null"; a gate then
	// accepts null, no Origin, or the origin of SignInURL.
	CallbackOrigin string `json:"callback_origin,omitempty"`
}

// RevokedSet indexes revoked serials (hex, as the coordinator lists them).
type RevokedSet map[string]bool

// NewRevokedSet builds a set from a list of hex serials.
func NewRevokedSet(serials []string) RevokedSet {
	s := RevokedSet{}
	for _, x := range serials {
		s[strings.ToLower(x)] = true
	}
	return s
}

// Has reports whether the certificate is revoked.
func (s RevokedSet) Has(c *x509.Certificate) bool {
	return c != nil && c.SerialNumber != nil && s[c.SerialNumber.Text(16)]
}

// Assertion is what the coordinator signs after a user signs in for a
// route (spec §3e "user" access): audience-bound, single use, short-lived.
type Assertion struct {
	Aud   string    `json:"aud"`  // route host
	Sub   string    `json:"sub"`  // user id
	Name  string    `json:"name"` // username
	Nonce string    `json:"nonce"`
	JTI   string    `json:"jti"`
	IAT   time.Time `json:"iat"`
	EXP   time.Time `json:"exp"`
	Auth  string    `json:"auth"` // classical | pq
	// SessionMax is the latest a midway session from this assertion may
	// last: 15 minutes, and never past the classical-auth cutoff (spec §3b).
	SessionMax time.Time `json:"session_max"`
}

const assertionContext = "subspace-midway-assertion-v1\x00"

// MaxAssertionLifetime bounds exp - iat.
const MaxAssertionLifetime = 60 * time.Second

// SignAssertion encodes and signs an assertion as payload.signature
// (both base64url).
func SignAssertion(key ed25519.PrivateKey, a Assertion) string {
	b, _ := json.Marshal(a)
	sig := ed25519.Sign(key, append([]byte(assertionContext), b...))
	return b64(b) + "." + b64(sig)
}

// VerifyAssertion checks the signature, audience and lifetime.
func VerifyAssertion(key ed25519.PublicKey, token, aud string, now time.Time) (Assertion, error) {
	var a Assertion
	p, s, ok := strings.Cut(token, ".")
	if !ok || len(key) != ed25519.PublicKeySize {
		return a, errors.New("api: malformed assertion")
	}
	payload, err1 := unb64(p)
	sig, err2 := unb64(s)
	if err1 != nil || err2 != nil || !ed25519.Verify(key, append([]byte(assertionContext), payload...), sig) {
		return a, errors.New("api: assertion signature invalid")
	}
	if err := json.Unmarshal(payload, &a); err != nil {
		return a, errors.New("api: malformed assertion")
	}
	switch {
	case a.Aud != aud:
		return a, errors.New("api: assertion is for another route")
	case a.EXP.Sub(a.IAT) > MaxAssertionLifetime || !now.Before(a.EXP) || now.Before(a.IAT.Add(-time.Minute)):
		return a, errors.New("api: assertion expired or not yet valid")
	case a.JTI == "" || a.Nonce == "" || a.Sub == "":
		return a, errors.New("api: incomplete assertion")
	}
	return a, nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// ReleaseResponse carries the current signed release manifest
// (verified by the node with its compiled-in keys, core/release).
type ReleaseResponse struct {
	Signed release.Signed `json:"signed"`
}

// ObservedEndpoint is where a node sees one of its peers.
type ObservedEndpoint struct {
	Peer string         `json:"peer"` // node id
	Addr netip.AddrPort `json:"addr"`
}
