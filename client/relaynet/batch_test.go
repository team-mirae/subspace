// SPDX-License-Identifier: BSD-2-Clause

package relaynet

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/udpio"
)

// WriteBatch does for each datagram what WriteToUDPAddrPort does: the
// direct ones go to their addresses, those to a virtual address into Data
// frames for the peer's relay, each with a counter and a MAC of its own,
// and a copy to the candidate that is being tried. Those to one address
// stay in order, and one that can't go has the same error.
func TestWriteBatchDoesWhatWritesDo(t *testing.T) {
	for _, batched := range []bool{false, true} {
		a := newPunchNode(t)
		relayed, direct, relay := newRawPeer(t), newRawPeer(t), newRawPeer(t)
		cand := newRawPeer(t)
		a.paths.SetPeers(map[Key][]netip.AddrPort{relayed.key: {cand.addr}, direct.key: {direct.addr}})
		r := a.sock.rel.relays["r"]
		mac := bytes.Repeat([]byte{7}, 32)
		r.udpAddr, r.udpOK, r.key, r.macs = relay.addr, time.Now(), mac, newMACers(mac)
		a.sock.rel.cfg.SendUDP = a.sock.SendUDP
		virt := a.paths.Virtual(relayed.key, VirtualWGPort)
		nobodys := virt.Addr().As16()
		nobodys[15] += 100
		gone := netip.AddrPortFrom(netip.AddrFrom16(nobodys), VirtualWGPort)
		a.paths.SetPeers(map[Key][]netip.AddrPort{relayed.key: {cand.addr}, direct.key: {direct.addr}})
		var ds []udpio.Datagram
		for i := range 12 {
			ds = append(ds, udpio.Datagram{B: append([]byte{4, 0, 0, byte(i)}, make([]byte, 100)...), Addr: []netip.AddrPort{virt, direct.addr, virt}[i%3]})
		}
		ds = append(ds, udpio.Datagram{B: []byte{4, 0, 0, 99}, Addr: gone})
		if batched {
			a.sock.WriteBatch(ds)
			if len(a.sock.out.ds) != 0 || len(a.sock.out.of) != 0 {
				t.Fatal("the batch was not emptied")
			}
		} else {
			for i := range ds {
				_, ds[i].Err = a.sock.WriteToUDPAddrPort(ds[i].B, ds[i].Addr)
			}
		}
		for i, d := range ds[:12] {
			if d.Err != nil {
				t.Fatalf("batched %v: datagram %d: %v", batched, i, d.Err)
			}
		}
		if err := ds[12].Err; !errors.Is(err, ErrNoRelay) {
			t.Fatalf("batched %v: a datagram for nobody: %v", batched, err)
		}
		var last uint64
		for i, d := range ds[:12] {
			if d.Addr == direct.addr {
				if got := direct.recv(); !bytes.Equal(got, d.B) {
					t.Fatalf("batched %v: direct datagram %d arrived as %x", batched, i, got)
				}
				continue
			}
			f := relay.recv()
			df, err := relayproto.ParseData(f, true)
			_, ctr, _ := relayproto.SessionOf(f)
			if err != nil || !relayproto.CheckMAC(mac, f) || ctr <= last || df.Dst != relayed.key || df.Channel != relayproto.ChannelWG || !bytes.Equal(df.Payload, d.B) {
				t.Fatalf("batched %v: relayed datagram %d arrived as %x (counter %d after %d, %v)", batched, i, f, ctr, last, err)
			}
			last = ctr
			if got := cand.recv(); !bytes.Equal(got, d.B) {
				t.Fatalf("batched %v: the copy of datagram %d arrived as %x", batched, i, got)
			}
		}
		// Without UDP to the relay they wait for its stream, each in a
		// buffer of its own.
		r.udpOK = time.Time{}
		r.sendq = make(chan []byte, 2)
		if ds = ds[:3]; batched {
			ds[1].Addr = virt
			a.sock.WriteBatch(ds)
			if ds[0].Err != nil || ds[1].Err != nil || !errors.Is(ds[2].Err, errQueueFull) {
				t.Fatalf("on the stream: %v, %v, %v; want the third refused", ds[0].Err, ds[1].Err, ds[2].Err)
			}
			for i := range 2 {
				if df, err := relayproto.ParseData((<-r.sendq)[2:], false); err != nil || !bytes.Equal(df.Payload, ds[i].B) {
					t.Fatalf("on the stream: datagram %d is %x (%v)", i, df.Payload, err)
				}
			}
		}
	}
}
