// SPDX-License-Identifier: BSD-2-Clause

package filter

// OutboundAllowed is Outbound with a verdict: it records a packet this node
// sends and reports whether it may be sent. A packet on a tuple whose
// connection the rules stopped allowing (a revoked flow) may not: nothing
// the peer sends on it is accepted any more, yet a server here that is
// still sending would keep reaching the peer (finding #61). The kernel
// datapath drops both directions of a cut connection the same way.
func (f *Filter) OutboundAllowed(pkt []byte) bool {
	revoked := false
	if p := parse(pkt); p.ok && !p.icmpErr {
		f.mu.Lock()
		fl := f.lookup(flowKey{p.proto, p.dst, p.src})
		revoked = fl != nil && fl.revoked
		f.mu.Unlock()
	}
	f.Outbound(pkt) // the bookkeeping: a tombstone lives while this node sends
	return !revoked
}
