// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/ratelimit"
)

// Rate limits on node API calls that sign something or commit to the store
// (finding #13), per node id, and on unauthenticated enrollment starts, per
// client address (#20). All in memory: a restart resets them.
type limitClass int

const (
	limitRenew limitClass = iota
	limitHostCert
	limitHostCertOwner
	limitServiceCert
	limitSSHCert
	limitSSHCertOwner
	limitSyncMap
	limitSyncChange
	limitSyncIdentity
	limitSyncOwner
	limitSyncWhole
	limitRelaySync
	limitSync
	limitGateConfig
	limitRelease
	limitReleaseFile
	limitReleaseFileOwner
	limitRename
	limitRenamed
	limitRenamedOwner
	limitNameAsk
	limitWarn
	numLimits
)

// limitSpec is one class's bucket: burst calls at once, then one more per
// every.
var limitSpecs = [numLimits]struct {
	every time.Duration
	burst int
}{
	limitRenew:    {time.Hour, 3},         // renewals are also refused when not due
	limitHostCert: {10 * time.Minute, 10}, // on daemon start and sshd changes
	// The SSH host certificates of all of one owner's nodes together, on top
	// of the limit per node. Each is recorded in the journal as an SSH
	// certificate for a login is (limitSSHCertOwner), and the record is never
	// refused. A node needs one or two in three weeks, and one more after a
	// rename or for a new host key: with a hundred nodes an owner has room for
	// ten each at once, and 1440 a day after that, some 1.5 MiB of journal.
	limitHostCertOwner: {time.Minute, 1000},
	limitServiceCert:   {5 * time.Minute, 10}, // per service, weekly
	limitSSHCert:       {2 * time.Second, 30}, // interactive logins and scripts
	// The certificates issued to all of one owner's nodes together, on top
	// of the per-node limit. Each is recorded in the journal (an audit row
	// and an SSH log row, about 1 KiB), which no journal budget counts, so
	// that no certificate goes unrecorded: with the per-node limit alone, a
	// user with a hundred nodes could push everything else out of the
	// journal within hours (round 11). Sustained, one owner gets what one
	// node does: about 43 000 certificates, some 45 MiB of journal, a day.
	limitSSHCertOwner: {2 * time.Second, 1000},
	limitSyncMap:      {3 * time.Second, 30}, // network maps built for one node; paced, never refused
	// Changes to what a node reports about itself (endpoints, ports,
	// observations): each one re-sends every node's map. Past the burst a
	// change is held back until the node's next sync, never refused.
	limitSyncChange: {30 * time.Second, 20},
	// Of those, a new session token or client version: each one has every
	// peer that may open connections to the node start a new key exchange
	// with it. A daemon restart or an update is one; past the burst the
	// old values stay in maps until a token is free again.
	limitSyncIdentity: {5 * time.Minute, 5},
	// All changes of one owner's nodes together, on top of the per-node
	// limit: a user's many nodes can't add up to a change every moment.
	limitSyncOwner: {2 * time.Second, 100},
	// The maps sent whole to all of one owner's nodes together, on top of the
	// pace of each (limitSyncMap): a change of one of them has all of them
	// ask, and with a hundred nodes a map is up to 400 KB, where what changed
	// in it is a few (mapdelta.go) and isn't counted. A node needs a whole
	// one when it starts and when the master did; one that reads no changes
	// needs one each time, and a hundred of those 25,000 on a busy day.
	limitSyncWhole: {time.Second, 30 * model.MaxNodesPerUser},
	limitRelaySync: {2 * time.Second, 30}, // a relay long-polls about once a minute
	// Sync requests of one node (finding #27): one per map it is sent
	// (limitSyncMap) and one per long-poll that ends without one, so a node
	// that behaves stays far below this. Refused, unlike the map pacing: each
	// request costs a decode of the store before it can wait.
	limitSync:        {2 * time.Second, 100},
	limitGateConfig:  {5 * time.Second, 20}, // midway long-polls; before v0.5.8 it asked every 30 s
	limitRelease:     {time.Minute, 10},     // subspace update, by hand or from a timer
	limitReleaseFile: {30 * time.Minute, 6}, // one binary per update; each range request counts
	// The whole binaries all of one owner's nodes download together, on top
	// of the limit per node. One is up to 15 MB, which the network pays for
	// sending. With as many nodes as one may have, an owner has two for each
	// at once, and 144 a day after that; an update by the difference
	// (releasedelta.go) isn't counted.
	limitReleaseFileOwner: {10 * time.Minute, 2 * model.MaxNodesPerUser},
	// A node's calls to rename itself, whatever the answer: what is refused
	// says that a name is taken.
	limitRename: {2 * time.Hour, 2},
	// Renames of one node that go through, by the node and on its owner's
	// account page together (an admin's are not counted). Each revokes the
	// node's certificates, changes the list of revoked certificates that
	// every node holds, and has the node renew: kept well below limitRenew
	// and below maxNodeCerts a week, a node is never renamed out of the
	// renewals it needs to stay connected.
	limitRenamed: {24 * time.Hour, 2},
	// The same for all nodes of one owner together, on top of the limit per
	// node: enough to rename every device one may have, and some of them
	// again, on one day. One node can't use it up.
	limitRenamedOwner: {2 * time.Hour, model.MaxNodesPerUser + 20},
	// Names one user asks for on the account page, to rename a node to
	// (BeginRenameNode), whatever the answer: enough to rename every device
	// one has, too few to find out what the mesh has.
	limitNameAsk: {5 * time.Minute, 20},
	// Log lines about something that lasts: one an hour for each thing they
	// are about.
	limitWarn: {time.Hour, 1},
}

const limitMaxKeys = 20000

// syncSlots holds the one long-poll each node may have open (finding #27):
// a node's new sync ends its previous one, so a node can't stack waiting
// requests that each get a map built and signed when the pacing lets go.
type syncSlots struct {
	mu sync.Mutex
	m  map[string]*syncSlot
}

type syncSlot struct{ replaced chan struct{} }

// enter makes the caller node's only sync and returns its slot; leave must
// be called when the request ends.
func (s *syncSlots) enter(nodeID string) *syncSlot {
	slot := &syncSlot{replaced: make(chan struct{})}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*syncSlot{}
	}
	if old := s.m[nodeID]; old != nil {
		close(old.replaced)
	}
	s.m[nodeID] = slot
	return slot
}

// wholeTurns are the turns of one owner's nodes for a map that is sent whole
// (limitSyncWhole), in the order they ask. A node that has to wait keeps its
// turn, also for its next sync. So none waits longer than the others need to
// have one each, whatever they ask for and however often: a map may say that a
// node is quarantined, and has to come to all of them.
type wholeTurns struct {
	mu   sync.Mutex
	next map[string]time.Time // for each owner, when the next turn to be given is due
	due  map[string]time.Time // for each node that waits, when its turn is
}

// wait is how long node id has to wait for its turn. 0: it is its turn now,
// and the turn is used.
func (t *wholeTurns) wait(id, owner string, now time.Time) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	due, waits := t.due[id]
	if !waits {
		s := limitSpecs[limitSyncWhole]
		due = t.next[owner]
		if first := now.Add(-time.Duration(s.burst-1) * s.every); due.Before(first) {
			due = first
		}
		if t.next == nil {
			t.next, t.due = map[string]time.Time{}, map[string]time.Time{}
		}
		t.next[owner] = due.Add(s.every)
	}
	if d := due.Sub(now); d > 0 {
		t.due[id] = due
		return d
	}
	delete(t.due, id)
	return 0
}

// prune forgets the turns of nodes that are gone.
func (t *wholeTurns) prune(nodes map[string]model.Node) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for id := range t.due {
		if _, ok := nodes[id]; !ok {
			delete(t.due, id)
		}
	}
}

// sentMaps remembers the map each node was last sent, so a version that
// changes nothing for a node isn't sent to it. The version counts every
// change of any node's live state (addresses, ports, observations), and
// each one used to go to every node as a full signed map: megabytes a day
// per node of the same map, growing with the square of the mesh.
type sentMaps struct {
	mu sync.Mutex
	m  map[string]sentMap
}

type sentMap struct {
	version uint64
	digest  [sha256.Size]byte
	lease   time.Time
	sentAt  time.Time
	// resent: this was the same map again, for a node that said it didn't
	// hold the one it had been sent.
	resent bool
	// peers are the node ids of the map's peers: a node that holds this
	// map holds their ML-KEM keys.
	peers map[string]struct{}
	// hashed: the map named keys by hash. Only a client that reads hashes
	// holds such a map.
	hashed bool
	// What the map was last found to be the current one for: the snapshot
	// of the store (meshView.gen; 0: not known) and the count of live-state
	// changes. Coordinator.mapStands reads them.
	gen, mark uint64
}

func (s *sentMaps) get(nodeID string) (sentMap, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sm, ok := s.m[nodeID]
	return sm, ok
}

func (s *sentMaps) put(nodeID string, sm sentMap) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]sentMap{}
	}
	s.m[nodeID] = sm
}

// confirm records that the map sent to a node as version is still the
// node's map for a later state: built again and found the same, or known to
// be (Coordinator.mapStands).
func (s *sentMaps) confirm(nodeID string, version, gen, mark uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sm, ok := s.m[nodeID]; ok && sm.version == version {
		sm.gen, sm.mark = gen, mark
		s.m[nodeID] = sm
	}
}

// prune forgets the maps sent to nodes that are no longer in nodes
// (deleted, or enrolled again under a new id): nothing would ever look
// them up again.
func (s *sentMaps) prune(nodes map[string]model.Node) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.m {
		if _, ok := nodes[id]; !ok {
			delete(s.m, id)
		}
	}
}

// mapDigest hashes what a map tells its node: everything but the version
// and the issue and lease times, with the relay tickets as they will say
// (plan) in place of the signed ones (the peer set again, under those
// times).
func mapDigest(m *api.NetMap, plan *ticketPlan) [sha256.Size]byte {
	c := *m
	c.Version, c.Issued, c.LeaseExpires, c.Tickets, c.RelayTickets = 0, time.Time{}, time.Time{}, nil, nil
	// Encoded straight into the hash: no copy of the whole map. (The
	// digest is only ever compared with others made here.)
	h := sha256.New()
	json.NewEncoder(h).Encode(&c)
	if plan != nil {
		list := func(dsts [][]byte) {
			binary.Write(h, binary.BigEndian, uint32(len(dsts)))
			for _, k := range dsts {
				h.Write(k)
			}
		}
		h.Write(plan.key) // a rotated ticket key makes the map new
		list(plan.dsts)
		for _, rb := range plan.relays {
			h.Write([]byte(rb.nodeID))
			h.Write([]byte{0})
			list(rb.dsts)
		}
	}
	return [sha256.Size]byte(h.Sum(nil))
}

func (s *syncSlots) leave(nodeID string, slot *syncSlot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m[nodeID] == slot {
		delete(s.m, nodeID)
	}
}

type limits struct {
	once sync.Once
	l    [numLimits]*ratelimit.Limiter
	// enroll limits unauthenticated enrollment starts per client address
	// and per network (/64, /56, /48; an IPv4 address and its /24), as web
	// sign-in limits ceremony starts: a client address can be had for
	// nothing, so a new one starts with a few tokens, not a full burst.
	enroll *ratelimit.Tiered
	// poll limits enrollment polls the same way.
	poll *ratelimit.Tiered
}

// Enrollment starts per client address (an IPv4 address, an IPv6 /64):
// enrollStartFirst at once from one not seen lately, one more every
// enrollStartEvery, up to enrollStartBurst saved up. A /56 gets twice that,
// a /48 or an IPv4 /24 four times, in all.
const (
	enrollStartEvery = 20 * time.Second
	enrollStartBurst = 10
	enrollStartFirst = 3
)

// Enrollment polls per client address (an IPv4 address, an IPv6 /64):
// pollLimitFirst at once from one not seen lately, one more every
// pollLimitEvery, up to pollLimitBurst saved up; a /56 gets twice that, a
// /48 or an IPv4 /24 four times. The limit is there for whoever polls
// without an enrollment, not for devices: a device polls once in
// enrollPollEvery seconds, an address has at most maxPendingPerHost
// requests waiting and a network maxPendingPerNet, and a network's may all
// sit in one /56. That is 3.4 polls a second from an address where 8 are
// allowed, and 13.4 from a /56 or a network where 16 and 32 are, so
// devices that poll as they are told are not refused however many of them
// share an address. It matters that they are not: clients poll on through
// a 429, but a relay built before this limit ends its enrollment at one.
const (
	pollLimitEvery = 125 * time.Millisecond
	pollLimitBurst = 40
	pollLimitFirst = 20
)

func (c *Coordinator) initLimits() {
	c.limits.once.Do(func() {
		for i, s := range limitSpecs {
			c.limits.l[i] = ratelimit.New(s.every, s.burst, limitMaxKeys)
		}
		c.limits.enroll = ratelimit.NewTiered(enrollStartEvery, enrollStartBurst, enrollStartFirst, limitMaxKeys)
		c.limits.poll = ratelimit.NewTiered(pollLimitEvery, pollLimitBurst, pollLimitFirst, limitMaxKeys)
	})
}

// take takes a token from class for key. When there is none, wait is how
// long until the next one.
func (c *Coordinator) take(class limitClass, key string) (ok bool, wait time.Duration) {
	c.initLimits()
	return c.limits.l[class].Allow(key, c.Now())
}

// allowEnrollStart takes an enrollment-start token for a client address
// (an http.Request.RemoteAddr). When there is none it answers 429 with
// Retry-After and returns false.
func (c *Coordinator) allowEnrollStart(w http.ResponseWriter, remoteAddr string) bool {
	c.initLimits()
	ok, wait := c.limits.enroll.Allow(remoteAddr, c.Now())
	if !ok {
		tooMany(w, wait)
	}
	return ok
}

// allowEnrollPoll takes an enrollment-poll token for a client address.
// When there is none it answers 429 with Retry-After and returns false.
func (c *Coordinator) allowEnrollPoll(w http.ResponseWriter, remoteAddr string) bool {
	c.initLimits()
	ok, wait := c.limits.poll.Allow(remoteAddr, c.Now())
	if !ok {
		tooMany(w, wait)
	}
	return ok
}

func tooMany(w http.ResponseWriter, wait time.Duration) {
	secs := max(int(math.Ceil(wait.Seconds())), 1)
	tooManyFor(w, wait, fmt.Errorf("too many requests; try again in %ds", secs))
}

// tooManyFor answers 429 with Retry-After and a reason of its own: a node
// that is refused for one keeps what it has and asks again later (409 would
// have it renew first).
func tooManyFor(w http.ResponseWriter, wait time.Duration, err error) {
	w.Header().Set("Retry-After", strconv.Itoa(max(int(math.Ceil(wait.Seconds())), 1)))
	apiErr(w, http.StatusTooManyRequests, err)
}

// allow takes a token from class for key. When there is none it answers
// 429 with Retry-After and returns false.
func (c *Coordinator) allow(w http.ResponseWriter, class limitClass, key string) bool {
	ok, wait := c.take(class, key)
	if !ok {
		tooMany(w, wait)
	}
	return ok
}
