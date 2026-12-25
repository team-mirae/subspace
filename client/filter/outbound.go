// SPDX-License-Identifier: BSD-2-Clause

package filter

import "slices"

// OutboundAllowed is Outbound with a verdict: it records a packet this node
// sends and reports whether it may be sent.
//
// A packet on a tuple whose connection the rules stopped allowing (a
// revoked flow) may not: nothing the peer sends on it is accepted any more,
// yet a server here that is still sending would keep reaching the peer
// (finding #61). The kernel datapath drops both directions of a cut
// connection the same way.
//
// Nor may a packet from an address that is not this node's own, which the
// host only forwarded into the tunnel (from another of its networks, with
// forwarding on): the mesh is for this node's packets. The one exception
// is what an exit node forwards back to its clients, from outside the mesh.
// Neither starts a flow.
func (f *Filter) OutboundAllowed(pkt []byte) bool {
	p := parse(pkt)
	f.mu.Lock()
	defer f.mu.Unlock()
	if p.src.Addr().IsValid() && !slices.Contains(f.local, p.src.Addr()) {
		return f.exitOpen && slices.Contains(f.exit.Clients, p.dst.Addr()) && !containsAddr(f.exit.Mesh, p.src.Addr())
	}
	if !p.ok {
		return true // nothing the filter tracks
	}
	if p.icmpErr {
		return true // an error this node sends starts nothing
	}
	now := f.now() // once per packet, never kept for the next one
	k := flowKey{p.proto, p.dst, p.src}
	fl := f.lookup(k, now)
	if fl != nil && fl.revoked {
		f.touch(fl, now) // keep the tombstone while we keep sending
		return false
	}
	if p.isEchoReply && fl == nil {
		return true // only an echo request starts tracking an ICMP flow
	}
	if p.proto == protoTCP {
		switch {
		case p.rst:
			if fl != nil {
				f.remove(fl)
			}
			return true
		case fl == nil && (p.fin || !p.syn || p.ack):
			// Only an opening SYN starts tracking an outbound TCP flow.
			// (A reply to a dropped inbound packet must not open a hole.)
			return true
		case fl != nil && p.syn && !p.ack:
			// This node opens a new connection on a tuple it used before:
			// it is neither closing nor answered yet.
			fl.reopen()
			fl.in = false
			f.place(fl)
		}
	}
	if fl == nil {
		// A flow only toward where an answer can come from: a peer's own
		// address, or one a peer carries (SetPeers).
		far := false
		if !f.hosts[p.dst.Addr()] {
			if far = containsAddr(f.nets, p.dst.Addr()); !far {
				return true
			}
		}
		fl = f.add(k, false, far, now)
	}
	fl.out = true
	if p.proto == protoTCP {
		fl.fin(&p, false)
	}
	f.touch(fl, now)
	return true
}
