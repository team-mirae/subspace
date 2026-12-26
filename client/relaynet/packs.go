// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/wireguard"
)

// Packs (relayproto.Pack): on a wired link between two nodes of one network
// the messages that are ready together go in one datagram of up to 8000 bytes,
// which IP cuts up. On macOS each datagram costs a system call at both ends,
// and over a Thunderbolt bridge a wakeup as well, so that is what limits the
// tunnel there. Packing is worth it where fragments aren't lost: over Wi-Fi, where one
// lost fragment takes six messages with it, it halves what a link carries. So
// both ends have to be on a wired interface, each says so for itself, and a
// pack has to have arrived a short while ago.
//
// Two ends that both move many datagrams per system call (package udpio) don't
// pack: that costs less still.
const (
	packEvery = 2 * time.Second  // an address that takes packs is asked again
	packFor   = 5 * time.Second  // and is sent none this long after its last yes: what is lost till then holds up a connection
	packTake  = 2 * packFor      // packs are taken from an address this long after it was told yes
	packWant  = 10 * time.Second // nobody is asked this long after messages were last ready together
	packAgain = time.Second      // one that didn't answer is asked again after this,
	packTries = 3                // so often,
	packRest  = 5 * time.Minute  // and then after this,
	packLook  = 30 * time.Second // or this if it did before; and how often it is seen whether a link is wired

	packAnswerRate, packAnswerBurst = 1, 6
)

type packs struct {
	mu    sync.Mutex
	wired func(netip.Addr) bool // SetWired; nil: no packs
	asks  map[Key]*packAsk
	pace  map[Key]*tokens
	// to are the addresses that take packs, and until when: replaced, never
	// changed, for the sender reads it for every batch. nil: none.
	to   atomic.Pointer[map[netip.AddrPort]time.Time]
	many atomic.Int64 // when messages were last ready together (Unix seconds)
	// from are the addresses this node said yes to, and until when it takes
	// packs from them; kept like to.
	from atomic.Pointer[map[netip.AddrPort]time.Time]
}

// with is a copy of the addresses in m that still count, and a until then.
func with(m *map[netip.AddrPort]time.Time, a netip.AddrPort, until, now time.Time) *map[netip.AddrPort]time.Time {
	out := map[netip.AddrPort]time.Time{a: until}
	if m != nil {
		for o, u := range *m {
			if o != a && now.Before(u) {
				out[o] = u
			}
		}
	}
	return &out
}

// packAsk is what a peer was asked last.
type packAsk struct {
	addr  netip.AddrPort
	id    uint64
	next  time.Time
	tries int  // without an answer
	took  bool // it did answer once
}

// SetWired has the socket pack messages for peers on links that f says are
// wired: networks this node is on by a cable.
func (s *Sock) SetWired(f func(netip.Addr) bool) {
	s.packs.mu.Lock()
	s.packs.wired = f
	s.packs.mu.Unlock()
}

// PackRoutes are the peers this node is talking to directly on a network it is
// on itself, and where it sends to them.
func (p *Paths) PackRoutes(now time.Time) map[Key]netip.AddrPort {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out map[Key]netip.AddrPort
	for k, pp := range p.peers {
		if a, ok := pp.current(); ok && p.punches && !p.info[k].NoPunch && pp.talking(now) && p.onLinkLocked(a.Addr()) {
			if out == nil {
				out = map[Key]netip.AddrPort{}
			}
			out[k] = a
		}
	}
	return out
}

// AskPacks asks a peer whether it takes packs at the address it is sent to, if
// it is time to. Call it at every look, for Paths.PackRoutes.
func (s *Sock) AskPacks(peer Key, to netip.AddrPort, now time.Time) {
	k := &s.packs
	if now.Unix()-k.many.Load() > int64(packWant/time.Second) {
		return
	}
	k.mu.Lock()
	if k.wired == nil {
		k.mu.Unlock()
		return
	}
	a := k.asks[peer]
	if a == nil || a.addr != to {
		if k.asks == nil || len(k.asks) >= 4096 {
			k.asks = map[Key]*packAsk{}
		}
		a = &packAsk{addr: to}
		k.asks[peer] = a
	}
	if now.Before(a.next) {
		k.mu.Unlock()
		return
	}
	if !k.wired(to.Addr()) {
		a.next = now.Add(packLook)
		k.forgetLocked(to)
		k.mu.Unlock()
		return
	}
	a.id = newPathID()
	m := relayproto.PathMsg{Kind: relayproto.PathPing, Code: relayproto.PathPacks, ID: a.id}
	if s.out.w.Batches() {
		m.Packets = 1
	}
	if a.tries++; a.tries >= packTries {
		if a.tries, a.next = 0, now.Add(packRest); a.took {
			a.next = now.Add(packLook)
		}
	} else {
		a.next = now.Add(packAgain)
	}
	k.mu.Unlock()
	if b, err := s.pathFrame(peer, m); err == nil {
		s.udp.WriteToUDPAddrPort(relayproto.PackAsk(b), to)
	}
}

// packsWanted reports whether this node takes packs from a peer at an address,
// having got one there.
func (s *Sock) packsWanted(peer Key, from netip.AddrPort, m relayproto.PathMsg, now time.Time) bool {
	if m.Packets == 1 && s.out.w.Batches() {
		return false
	}
	k := &s.packs
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.pace == nil {
		k.pace = map[Key]*tokens{}
	}
	if k.wired == nil || !paced(k.pace, peer, now, packAnswerRate, packAnswerBurst) || !k.wired(from.Addr()) {
		return false
	}
	k.from.Store(with(k.from.Load(), from, now.Add(packTake), now))
	return true
}

// packsTaken notes a peer's answer to AskPacks.
func (s *Sock) packsTaken(peer Key, from netip.AddrPort, id uint64, now time.Time) {
	k := &s.packs
	k.mu.Lock()
	defer k.mu.Unlock()
	a := k.asks[peer]
	if a == nil || a.addr != from || a.id != id || id == 0 {
		return
	}
	a.id, a.tries, a.next, a.took = 0, 0, now.Add(packEvery), true
	k.to.Store(with(k.to.Load(), from, now.Add(packFor), now))
}

// Packs reports whether what is sent to an address goes in packs now.
func (s *Sock) Packs(to netip.AddrPort, now time.Time) bool {
	m := s.packs.to.Load()
	return m != nil && now.Before((*m)[unmapPort(to)])
}

// noPacks has an address sent no packs until it says again that it takes them:
// the peer may not be the client it was, for it is shaking hands, or the system
// wouldn't send one.
func (s *Sock) noPacks(to netip.AddrPort) {
	to = unmapPort(to)
	k := &s.packs
	if m := k.to.Load(); m == nil || (*m)[to].IsZero() {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.forgetLocked(to)
	for _, a := range k.asks {
		if a.addr == to {
			a.id, a.tries, a.next = 0, 0, time.Time{}
		}
	}
}

func (k *packs) forgetLocked(to netip.AddrPort) {
	was := k.to.Load()
	if was == nil || (*was)[to].IsZero() {
		return
	}
	m := map[netip.AddrPort]time.Time{}
	for o, until := range *was {
		if o != to {
			m[o] = until
		}
	}
	if len(m) == 0 {
		k.to.Store(nil)
		return
	}
	k.to.Store(&m)
}

// unpack takes a pack that arrived. Only transport messages are taken out of
// one, and only from an address this node said yes to: a stranger would fill the
// device's queue with a datagram for every 32 it takes otherwise. The ask that
// comes in one is taken from anybody, and says itself whose it is.
func (s *Sock) unpack(b []byte, from netip.AddrPort) {
	first, ask := true, false
	yes := false
	if m := s.packs.from.Load(); m != nil {
		yes = time.Now().Before((*m)[unmapPort(from)])
	}
	relayproto.Unpack(b, func(m []byte) {
		if first && relayproto.IsFrame(m) {
			ask = true
			s.takePathMsg(m, unmapPort(from), true)
		}
		if first = false; yes && !ask && m[0] == wireguard.MessageTransportType {
			s.push(m, from)
		}
	})
}

// pack makes o.ps of o.ds, with the messages to addresses that take packs
// (to) in packs, and o.in, which of o.ps each of o.ds is in. A message that has
// none beside it goes as it is.
func (o *batch) pack(to map[netip.AddrPort]time.Time, now time.Time) {
	open, n, used := -1, 0, 0 // the last of o.ps if more may go in it, and how many are in it
	for _, d := range o.ds {
		if len(d.B) == 0 || d.B[0] != wireguard.MessageTransportType || !now.Before(to[unmapPort(d.Addr)]) {
			o.ps, o.in = append(o.ps, d), append(o.in, len(o.ps))
			open = -1
			continue
		}
		if open >= 0 && o.ps[open].Addr == d.Addr && n < relayproto.PackMost {
			p := &o.ps[open]
			have := len(p.B)
			if n == 1 {
				have += 4 + 2
			}
			if relayproto.PackFits(have, len(d.B)) {
				if n == 1 {
					if used == len(o.packs) {
						o.packs = append(o.packs, make([]byte, 0, relayproto.PackLen))
					}
					p.B = relayproto.AppendPacked(relayproto.Pack(o.packs[used]), p.B)
					used++
				}
				p.B = relayproto.AppendPacked(p.B, d.B)
				n++
				o.in = append(o.in, open)
				continue
			}
		}
		open, n = len(o.ps), 1
		o.ps, o.in = append(o.ps, d), append(o.in, open)
	}
}

// send puts the batch on the socket, in packs where they are taken.
func (s *Sock) send(o *batch, now time.Time) {
	if len(o.ds) < 2 {
		o.w.Send(o.ds)
		return
	}
	if t := now.Unix(); s.packs.many.Load() != t {
		s.packs.many.Store(t)
	}
	to := s.packs.to.Load()
	if to == nil {
		o.w.Send(o.ds)
		return
	}
	o.pack(*to, now)
	o.w.Send(o.ps)
	for i, in := range o.in {
		o.ds[i].Err = o.ps[in].Err
		if o.ps[in].Err != nil {
			s.noPacks(o.ps[in].Addr)
		}
	}
	clear(o.ps)
	o.ps, o.in = o.ps[:0], o.in[:0]
}
