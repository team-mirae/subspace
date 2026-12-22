// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
)

// putBack are buffers for the payloads of compact Delivers that have to be
// put together again (relayproto.ParseCompact). Nothing keeps a payload
// longer than the call it is passed in (Config.Deliver), so one buffer
// serves the next datagram.
var putBack = sync.Pool{New: func() any { return new([relayproto.MaxPayload]byte) }}

// handleCompact handles a compact Deliver that came over UDP from r's
// address, by the rules of handleFrame: the MAC under r's current session
// key, a fresh counter, a sender that is a current peer. It is dropped if
// the session didn't agree on the form.
func (m *Manager) handleCompact(r *relay, f []byte) {
	r.mu.Lock()
	key, macs, senders, last := r.key, r.macs, r.senders, r.rx.Last()
	r.mu.Unlock()
	if macs == nil || senders == nil {
		return
	}
	buf := putBack.Get().(*[relayproto.MaxPayload]byte)
	defer putBack.Put(buf)
	mac := macs.get()
	ctr, src, ch, payload, err := mac.ParseCompact(f, last, senders, buf[:])
	macs.put(mac)
	if err != nil || !r.accept(key, ctr) {
		return
	}
	m.delivered(r, src, ch, payload)
}

// handleStreamCompact handles a compact Deliver from the TLS stream of the
// registration that was made with the bundle senders comes from. (Not r's
// current one: while a registration replaces another, both streams are
// read, and a place means something else in each.)
func (m *Manager) handleStreamCompact(r *relay, f []byte, senders []Key) {
	buf := putBack.Get().(*[relayproto.MaxPayload]byte)
	defer putBack.Put(buf)
	src, ch, payload, err := relayproto.ParseCompactStream(f, senders, buf[:])
	if err != nil {
		return
	}
	m.delivered(r, src, ch, payload)
}

// delivered passes on a payload r delivered as src's, if src is a current
// peer.
func (m *Manager) delivered(r *relay, src Key, ch byte, payload []byte) {
	if m.cfg.Deliver != nil && m.cfg.IsPeer != nil && m.cfg.IsPeer(src) {
		r.hears(src, time.Now())
		m.cfg.Deliver(src, ch, payload)
	}
}
