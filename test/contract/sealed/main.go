// SPDX-License-Identifier: BSD-2-Clause

// Command sealed prints sealed key-exchange frames (06 §6.4) with every
// intermediate value, computed by an independent implementation of the text
// (Go standard library, and ChaCha20-Poly1305 written out in aead.go), and
// checks them against live client/pq managers at commit 3447d07 (tag
// v0.5.22): as responder, as initiator, and on WireGuard's direct path with a
// frame carried in a compact Deliver (06 §7.11 to §7.13).
//
//	go run .     print the vectors (compare with expected-output.txt)
//
// The live checks bind 127.0.0.1 on ephemeral UDP ports and take about
// fifteen seconds. Nothing random is printed.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/team-mirae/subspace/client/pq"
	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/wireguard"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func check(ok bool, what string) {
	if !ok {
		panic(what)
	}
}

func hx(b []byte) string { return hex.EncodeToString(b) }
func sh(b []byte) string { s := sha256.Sum256(b); return hx(s[:]) }

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func fill(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// ---------------------------------------------------------------- keys (06 §6.4)

// dir are the keys of the frames one node of the pair sends.
type dir struct{ aead, hint []byte }

type pair struct {
	ss, salt, okm []byte
	low, high     dir // sent by the node with the lower key, by the other
}

func derive(priv wireguard.PrivateKey, self, peer wireguard.PublicKey) pair {
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	must(err)
	pub, err := ecdh.X25519().NewPublicKey(peer[:])
	must(err)
	ss, err := k.ECDH(pub)
	must(err)
	lo, hi := self[:], peer[:]
	if bytes.Compare(lo, hi) > 0 {
		lo, hi = hi, lo
	}
	salt := cat(lo, hi)
	okm, err := hkdf.Key(sha256.New, ss, salt, "subspace-pq-frames", 128)
	must(err)
	return pair{ss, salt, okm, dir{okm[:32], okm[32:64]}, dir{okm[64:96], okm[96:]}}
}

// from returns the keys for what node a sends to node b.
func (p pair) from(a, b wireguard.PublicKey) dir {
	if bytes.Compare(a[:], b[:]) < 0 {
		return p.low
	}
	return p.high
}

// ---------------------------------------------------------------- frames

func hintBlock(key, nonce []byte) (in, out []byte) {
	c, err := aes.NewCipher(key)
	must(err)
	in, out = cat(nonce, make([]byte, 4)), make([]byte, 16)
	c.Encrypt(out, in)
	return in, out
}

func sealFrame(d dir, id []byte, idx, count int, part []byte) []byte {
	nonce := append(bytes.Clone(id), byte(idx<<4|count))
	_, h := hintBlock(d.hint, nonce)
	header := cat([]byte("SQ"), []byte{2}, nonce, h[:4])
	return append(header, aeadSeal(d.aead, nonce, part, header)...)
}

func seal(d dir, id, msg []byte, size int) (out [][]byte) {
	count := (len(msg) + size - 1) / size
	for i := range count {
		out = append(out, sealFrame(d, id, i, count, msg[i*size:min((i+1)*size, len(msg))]))
	}
	return out
}

// openFrame is steps 1 to 4 of "Receiving" in 06 §6.4 for one peer whose
// frames have the keys d. why says what refused the frame.
func openFrame(d dir, f []byte) (id string, idx, count int, part []byte, why string) {
	if len(f) < 4 || !bytes.Equal(f[:3], []byte{'S', 'Q', 2}) {
		return "", 0, 0, nil, "not a frame of version 2"
	}
	if len(f) <= 35 || len(f) > 35+1200 {
		return "", 0, 0, nil, "length"
	}
	nonce := f[3:15]
	idx, count = int(nonce[11]>>4), int(nonce[11]&15)
	if count < 1 || count > 4 || idx >= count {
		return "", 0, 0, nil, "index and count"
	}
	if _, h := hintBlock(d.hint, nonce); !bytes.Equal(h[:4], f[15:19]) {
		return "", 0, 0, nil, "hint"
	}
	part, ok := aeadOpen(d.aead, nonce, f[19:], f[:19])
	if !ok {
		return "", 0, 0, nil, "AEAD"
	}
	return string(nonce[:11]), idx, count, part, ""
}

// ---------------------------------------------------------------- live helpers

type node struct {
	priv   wireguard.PrivateKey
	pub    wireguard.PublicKey
	static *keyx.Static
}

func newNode(start byte) *node {
	n := &node{}
	copy(n.priv[:], fill(32, start))
	n.pub = n.priv.Public()
	var err error
	n.static, err = keyx.GenerateStatic(n.pub)
	must(err)
	return n
}

func randomID() []byte { b := make([]byte, 11); rand.Read(b); return b }

// initAuth wraps an Init2 (06 §3.4).
func initAuth(from, to *node, init []byte) []byte {
	p := derive(from.priv, from.pub, to.pub)
	key, err := hkdf.Key(sha256.New, p.ss, p.salt, "subspace-pq-init-auth", 32)
	must(err)
	ts := binary.BigEndian.AppendUint64(nil, uint64(time.Now().UnixNano()))
	m := hmac.New(sha256.New, key)
	m.Write(from.pub[:])
	m.Write(ts)
	m.Write(init)
	return cat([]byte{7}, ts, m.Sum(nil)[:16], init)
}

// collector puts frames of one sealed direction together.
type collector struct {
	d     dir
	parts map[string][][]byte
	clear bool // a frame of version 1 was seen
}

func (c *collector) add(f []byte) (msg []byte, count int) {
	if len(f) > 3 && f[0] == 'S' && f[1] == 'Q' && f[2] == 1 {
		c.clear = true
		return nil, 0
	}
	id, idx, count, part, why := openFrame(c.d, f)
	check(why == "", "a frame of upstream's does not open: "+why)
	if c.parts == nil {
		c.parts = map[string][][]byte{}
	}
	if c.parts[id] == nil {
		c.parts[id] = make([][]byte, count)
	}
	c.parts[id][idx] = part
	for _, p := range c.parts[id] {
		if p == nil {
			return nil, 0
		}
	}
	return bytes.Join(c.parts[id], nil), count
}

func listen() *net.UDPConn {
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	must(err)
	return c
}

// read collects one message from c; nil after wait.
func read(c *net.UDPConn, col *collector, wait time.Duration) (msg []byte, count int, from netip.AddrPort) {
	c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 2048)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return nil, 0, netip.AddrPort{}
		}
		if m, cnt := col.add(bytes.Clone(buf[:n])); m != nil {
			return m, cnt, from
		}
	}
}

func manager(n *node) (*pq.Manager, chan wireguard.PresharedKey) {
	psks := make(chan wireguard.PresharedKey, 8)
	m, err := pq.New(n.static, netip.MustParseAddrPort("127.0.0.1:0"), func(_ wireguard.PublicKey, psk wireguard.PresharedKey, _ bool) { psks <- psk }, nil)
	must(err)
	must(m.SetIdentity(n.priv))
	return m, psks
}

func wantPSK(c chan wireguard.PresharedKey, psk wireguard.PresharedKey) {
	select {
	case p := <-c:
		check(p == psk, "another PSK installed")
	case <-time.After(3 * time.Second):
		panic("no PSK installed")
	}
}

// ---------------------------------------------------------------- main

type alteration struct {
	name string
	do   func([]byte) []byte
}

func main() {
	aeadSelfTest()
	I, R := newNode(0x10), newNode(0x30)
	p := derive(I.priv, I.pub, R.pub)
	q := derive(R.priv, R.pub, I.pub)
	check(bytes.Equal(p.okm, q.okm), "the two ends derive different keys")
	low, high := "A", "B"
	if bytes.Compare(I.pub[:], R.pub[:]) > 0 {
		low, high = "B", "A"
	}

	fmt.Println("=== keys")
	fmt.Println("wg_priv_A", hx(I.priv[:]))
	fmt.Println("wg_pub_A ", hx(I.pub[:]))
	fmt.Println("wg_priv_B", hx(R.priv[:]))
	fmt.Println("wg_pub_B ", hx(R.pub[:]))
	fmt.Println("ss = X25519(A, B)", hx(p.ss))
	fmt.Printf("lower key: %s's\n", low)
	fmt.Println("salt = lower | higher", hx(p.salt))
	fmt.Println("info \"subspace-pq-frames\"", hx([]byte("subspace-pq-frames")))
	fmt.Println("okm (128)", hx(p.okm))
	fmt.Printf("sent by %s: aead_key %s\n", low, hx(p.low.aead))
	fmt.Printf("sent by %s: hint_key %s\n", low, hx(p.low.hint))
	fmt.Printf("sent by %s: aead_key %s\n", high, hx(p.high.aead))
	fmt.Printf("sent by %s: hint_key %s\n", high, hx(p.high.hint))

	toB, toA := p.from(I.pub, R.pub), p.from(R.pub, I.pub)
	show := func(who string, d dir, id, msg []byte, size int, full bool) [][]byte {
		fs := seal(d, id, msg, size)
		var back []byte
		for i, f := range fs {
			nonce := f[3:15]
			in, out := hintBlock(d.hint, nonce)
			gotID, idx, count, part, why := openFrame(d, f)
			check(why == "" && gotID == string(id) && idx == i && count == len(fs), "own round trip")
			back = append(back, part...)
			fmt.Printf("frame %d of %d, sent by %s: %d bytes, %d of the message\n", i, len(fs), who, len(f), len(part))
			fmt.Println("  nonce ", hx(nonce))
			fmt.Println("  hint  AES-256(hint_key,", hx(in)+") =", hx(out), "-> hint", hx(out[:4]))
			fmt.Println("  header (= aad)", hx(f[:19]))
			fmt.Println("  plaintext_sha256", sh(part), " tag", hx(f[len(f)-16:]))
			if full {
				fmt.Println("  frame", hx(f))
			} else {
				fmt.Println("  frame_sha256", sh(f))
			}
		}
		check(bytes.Equal(back, msg), "own reassembly")
		return fs
	}
	msg := make([]byte, 3486)
	for i := range msg {
		msg[i] = byte(i % 251)
	}
	msg[0] = 7
	fmt.Println("=== a message as long as an InitAuth, in the larger cut (1180)")
	fmt.Println("message: 3486 bytes, byte i = i mod 251, but byte 0 = 07 (filler: the frames don't look inside). SHA-256", sh(msg))
	idA, idB, idC := fill(11, 0xa0), fill(11, 0xb0), fill(11, 0xc0)
	fmt.Println("message id", hx(idA))
	first := show("A", toB, idA, msg, 1180, true)
	fmt.Println("=== the same message in the smaller cut (1100)")
	fmt.Println("message id", hx(idB))
	show("A", toB, idB, msg, 1100, false)
	fmt.Println("=== a Conf (43 bytes, filler tag), sent by B")
	conf := cat([]byte{0x13, 0, 1}, fill(8, 0x01), fill(32, 0x40))
	fmt.Println("message", hx(conf))
	fmt.Println("message id", hx(idC))
	confFrame := show("B", toA, idC, conf, 1180, true)[0]

	// ---- refused
	flip := func(i int, x byte) func([]byte) []byte {
		return func(f []byte) []byte { f = bytes.Clone(f); f[i] ^= x; return f }
	}
	alterations := []alteration{
		{"version 3 (byte 2)", flip(2, 1)},
		{"bit 0 of byte 3 (message id) flipped", flip(3, 1)},
		{"byte 14 from 03 to 13 (index 1)", flip(14, 0x10)},
		{"byte 14 from 03 to 04 (count 4)", flip(14, 0x07)},
		{"bit 0 of byte 15 (hint) flipped", flip(15, 1)},
		{"bit 0 of byte 19 (ciphertext) flipped", flip(19, 1)},
		{"bit 0 of the last byte (tag) flipped", func(f []byte) []byte { return flip(len(f)-1, 1)(f) }},
		{"the last byte missing", func(f []byte) []byte { return f[:len(f)-1] }},
		{"cut to 35 bytes", func(f []byte) []byte { return f[:35] }},
	}
	fmt.Println("=== refused: the first frame of the larger cut, altered (A to B, opened by B with the keys for what A sends)")
	refuse := func(name string, d dir, f []byte) {
		_, _, _, _, why := openFrame(d, f)
		check(why != "", name+" was taken")
		s := hx(f)
		if len(f) > 100 {
			s = hx(f[:24]) + "... SHA-256 " + sh(f)
		}
		fmt.Printf("%-52s %-26s %s\n", name, why, s)
	}
	for _, a := range alterations {
		refuse(a.name, toB, a.do(first[0]))
	}
	refuse("the frame with B's Conf, come back to B", toB, confFrame)
	fmt.Println("the next five are sealed properly, by A for B, under the message id of the larger cut")
	refuse("a fragment of 0 bytes, index 0 of 1", toB, sealFrame(toB, idA, 0, 1, nil))
	refuse("the 43 bytes of the Conf, index 0, count 0", toB, sealFrame(toB, idA, 0, 0, conf))
	refuse("the same 43 bytes, index 1, count 1", toB, sealFrame(toB, idA, 1, 1, conf))
	refuse("the same 43 bytes, index 0, count 5", toB, sealFrame(toB, idA, 0, 5, conf))
	refuse("1201 zero bytes, index 0, count 3", toB, sealFrame(toB, idA, 0, 3, make([]byte, 1201)))

	// ---- against upstream
	fmt.Println("=== against client/pq")
	responder(I, R, toB, toA, alterations)
	initiator(I, R, toB, toA)
	wgPath(I, R, toB, toA)
	fmt.Println("ALL CROSS-CHECKS PASSED")
}

// responder: the frames above, made for a real exchange, against a manager
// for B that is not told that A opens sealed frames.
func responder(I, R *node, toB, toA dir, alterations []alteration) {
	m, psks := manager(R)
	defer m.Close()
	m.SetPeers([]pq.Peer{{WG: I.pub, SPK: I.static.Public()}}) // no endpoints: B only answers
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), m.Port())
	c := listen()
	defer c.Close()
	send := func(fs [][]byte) {
		for _, f := range fs {
			_, err := c.WriteToUDPAddrPort(f, dst)
			must(err)
		}
	}
	exchange := func(size, frags int, try func(msg []byte)) {
		init, pend, err := I.static.Initiate2(R.pub, R.static.Public())
		must(err)
		msg := initAuth(I, R, init)
		if try != nil {
			try(msg)
		}
		send(seal(toB, randomID(), msg, size))
		col := &collector{d: toA}
		resp, n, _ := read(c, col, 5*time.Second)
		check(resp != nil && resp[0] == 0x16 && len(resp) == 3477 && n == frags && !col.clear, "no sealed Resp2 in the cut of its Init")
		done, err := I.static.Finish(pend, resp)
		must(err)
		send(seal(toB, randomID(), done.Conf(), size))
		ack, _, _ := read(c, col, 3*time.Second)
		check(ack != nil && done.CheckAck(ack) && !col.clear, "no sealed Ack")
		wantPSK(psks, done.PSK)
		fmt.Printf("a sealed InitAuth in %d fragments: a sealed Resp2 in %d fragments, sealed Conf, sealed Ack, the same PSK (the map says nothing of A's capability)\n", frags, n)
	}
	exchange(1180, 3, func(msg []byte) {
		silent := func(what string, fs [][]byte) {
			send(fs)
			r, _, _ := read(c, &collector{d: toA}, 300*time.Millisecond)
			check(r == nil, "answered: "+what)
			fmt.Println("no answer to a sealed InitAuth whose first frame has:", what)
		}
		for _, a := range alterations {
			fs := seal(toB, randomID(), msg, 1180)
			fs[0] = a.do(fs[0])
			silent(a.name, fs)
		}
		silent("been sealed with the keys of the other direction (all frames)", seal(toA, randomID(), msg, 1180))
	})
	time.Sleep(1100 * time.Millisecond) // one Init per peer per second
	exchange(1100, 4, nil)
}

// initiator: a manager for A whose map lists pq-sealed-frames for B.
func initiator(I, R *node, toB, toA dir) {
	for _, large := range []bool{true, false} {
		c := listen()
		m, psks := manager(I)
		me := c.LocalAddr().(*net.UDPAddr).AddrPort()
		m.SetPeers([]pq.Peer{{WG: R.pub, SPK: R.static.Public(), Endpoints: []netip.AddrPort{me}, RespTag: true, Sealed: true, LargeFragments: large}})
		col := &collector{d: toB}
		frags := 4
		if large {
			frags = 3
		}
		msg, n, from := read(c, col, 5*time.Second)
		check(len(msg) == 3486 && msg[0] == 7 && msg[25] == 0x15 && n == frags && !col.clear, "initiator: not the sealed InitAuth expected")
		answer(I, R, msg, n, func(fs [][]byte) {
			for _, f := range fs {
				c.WriteToUDPAddrPort(f, from)
			}
		}, func() []byte { r, _, _ := read(c, col, 3*time.Second); return r }, toA, psks)
		check(!col.clear, "initiator sent a frame in the clear")
		fmt.Printf("a peer listed with pq-resp-tag and pq-sealed-frames (and pq-large-fragments: %v): the InitAuth comes sealed in %d fragments, nothing in the clear; sealed Resp2, sealed Conf, sealed Ack, the same PSK\n", large, n)
		m.Close()
		c.Close()
	}
}

// answer plays B: a sealed Resp2 to msg, a sealed Ack to the Conf that next returns.
func answer(I, R *node, msg []byte, frags int, send func([][]byte), next func() []byte, toA dir, psks chan wireguard.PresharedKey) {
	resp, done, err := R.static.Respond(msg[25:], func(wg wireguard.PublicKey) ([]byte, bool) { return I.static.Public(), wg == I.pub })
	must(err)
	size := 1100
	if frags == 3 {
		size = 1180
	}
	send(seal(toA, randomID(), resp, size))
	conf := next()
	check(conf != nil && done.CheckConf(conf), "no sealed Conf")
	send(seal(toA, randomID(), done.Ack(), size))
	wantPSK(psks, done.PSK)
}

// wgPath: a manager for A on the userspace datapath, whose map lists
// pq-wg-port and pq-sealed-frames for B, and to which WireGuard has a direct
// path. Each frame it sends there is also carried through a relay's compact
// Deliver, as it would be on channel 2.
func wgPath(I, R *node, toB, toA dir) {
	m, psks := manager(I)
	defer m.Close()
	way := netip.MustParseAddrPort("[fd73:7562:7370::1]:3") // stands for the path inside the client; never on the wire
	out := make(chan []byte, 16)
	m.SetVia(func(to netip.AddrPort, frame []byte) bool {
		if to == way {
			out <- bytes.Clone(frame)
			return true
		}
		return false
	})
	m.SetWGPath(func(a netip.AddrPort) bool { return a == way }, func(k wireguard.PublicKey) bool { return k == R.pub })
	other := listen() // B's own exchange port, which nothing answers at
	defer other.Close()
	m.SetPeers([]pq.Peer{{WG: R.pub, SPK: R.static.Public(), Endpoints: []netip.AddrPort{other.LocalAddr().(*net.UDPAddr).AddrPort()},
		RespTag: true, Sealed: true, LargeFragments: true, WGPath: way, WGPort: true}})
	col := &collector{d: toB}
	key := fill(32, 0x20)
	dsts := [][]byte{I.pub[:], R.pub[:]}
	mac, ctr := relayproto.NewMACer(key), uint64(0)
	next := func() (msg []byte, frags int) {
		for {
			select {
			case f := <-out:
				check(f[0] == 'S' && f[1] == 'Q' && !relayproto.IsFrame(f) && !relayproto.IsCompact(f), "first bytes")
				ctr++
				for _, d := range [][]byte{relayproto.AppendCompact(nil, mac, ctr, 0, I.pub, relayproto.ChannelPQ, f), relayproto.AppendCompact(nil, nil, 0, 0, I.pub, relayproto.ChannelPQ, f)} {
					check(d[0] == 0x81 && relayproto.IsCompact(d), "compact Deliver of a sealed frame")
				}
				d := relayproto.AppendCompact(nil, mac, ctr, 0, I.pub, relayproto.ChannelPQ, f)
				_, src, ch, back, err := mac.ParseCompact(d, ctr-1, relayproto.SenderKeys(dsts), nil)
				check(err == nil && src == I.pub && ch == relayproto.ChannelPQ && bytes.Equal(back, f), "a sealed frame changed in a compact Deliver")
				if msg, n := col.add(back); msg != nil {
					return msg, n
				}
			case <-time.After(5 * time.Second):
				panic("nothing sent on WireGuard's path")
			}
		}
	}
	msg, n := next()
	check(len(msg) == 3486 && n == 3 && !col.clear, "WireGuard's path: not the sealed InitAuth expected")
	answer(I, R, msg, n, func(fs [][]byte) {
		for _, f := range fs {
			m.InjectWG(R.pub, f)
		}
	}, func() []byte { c, _ := next(); return c }, toA, psks)
	check(m.Path(R.pub) == "wireguard", "pq_path")
	fmt.Println("a peer listed with pq-resp-tag, pq-large-fragments, pq-wg-port and pq-sealed-frames, WireGuard with a direct path: the InitAuth goes there among other ways, sealed, and the exchange is finished there: pq_path", m.Path(R.pub))
	fmt.Println("each of those frames as the payload of a compact Deliver (kind 1, first byte 81), over UDP and on the stream: the same frame comes out")
}
