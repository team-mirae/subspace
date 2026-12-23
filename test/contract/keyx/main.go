// SPDX-License-Identifier: BSD-2-Clause

// Command keyx prints a deterministic keyx exchange (06 §3–§6) computed by an
// independent implementation (Go standard library only), in both forms (Init
// and Resp; Init2 and the tagged Resp2 of 06 §3.5), and checks it against
// upstream core/keyx, its known answers (core/keyx/testdata/keyx_kat.txt) and
// live client/pq managers, as responder and as initiator, at commit 70205de
// (tag v0.5.21).
//
//	go run .     print the vectors (compare with expected-output.txt)
//
// The live checks bind 127.0.0.1 on ephemeral UDP ports and take about ten
// seconds.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/team-mirae/subspace/client/pq"
	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

const (
	suiteName = "subspace-sx1"
	ekSize    = 1568 + 133 // ML-KEM-1024 ek ‖ P-521 point
	ctSize    = 1568 + 133 // ML-KEM-1024 ct ‖ ephemeral P-521 point
	hdrSize   = 1 + 2 + 8  // type, suite id, session id
	tagSize   = 32

	typeInit, typeResp, typeConf, typeAck = 0x11, 0x12, 0x13, 0x14
	typeInit2, typeResp2                  = 0x15, 0x16 // the tagged form (06 §3.5)
	typeInitAuth                          = 7
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func fill(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func hx(b []byte) string { return hex.EncodeToString(b) }
func sh(b []byte) string { s := sha256.Sum256(b); return hx(s[:]) }

// ---------------------------------------------------------------- sx1 (06 §2)

func lpInput(label string, parts ...[]byte) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, uint32(len(label)))
	b = append(b, label...)
	for _, p := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return b
}

func suiteHash(label string, parts ...[]byte) []byte {
	s := sha512.Sum512(lpInput(suiteName+" "+label, parts...))
	return s[:]
}

func kdf(secret, salt []byte, info string, n int) []byte {
	k, err := hkdf.Key(sha512.New, secret, salt, suiteName+" "+info, n)
	must(err)
	return k
}

// kemKey is a hybrid decapsulation key: ML-KEM-1024 seed (64) ‖ P-521 scalar (66).
type kemKey struct {
	raw []byte
	pq  *mlkem.DecapsulationKey1024
	dh  *ecdh.PrivateKey
}

func newKEM(raw []byte) *kemKey {
	pq, err := mlkem.NewDecapsulationKey1024(raw[:64])
	must(err)
	dh, err := ecdh.P521().NewPrivateKey(raw[64:])
	must(err)
	return &kemKey{raw, pq, dh}
}

func (k *kemKey) ek() []byte {
	return append(k.pq.EncapsulationKey().Bytes(), k.dh.PublicKey().Bytes()...)
}

func combine(ssPQ, ssDH, ctPQ, ctDH, pkDH []byte) []byte {
	return suiteHash("kem", ssPQ, ssDH, ctPQ, ctDH, pkDH)[:32]
}

// encaps is a hybrid encapsulation with fixed randomness: m for ML-KEM, eph
// as the ephemeral P-521 scalar.
func encaps(ek []byte, r encRand) (ss, ct []byte) {
	pqEK, err := mlkem.NewEncapsulationKey1024(ek[:1568])
	must(err)
	dhPub, err := ecdh.P521().NewPublicKey(ek[1568:])
	must(err)
	ssPQ, ctPQ, err := mlkemtest.Encapsulate1024(pqEK, r.m)
	must(err)
	e, err := ecdh.P521().NewPrivateKey(r.eph)
	must(err)
	ssDH, err := e.ECDH(dhPub)
	must(err)
	ctDH := e.PublicKey().Bytes()
	return combine(ssPQ, ssDH, ctPQ, ctDH, ek[1568:]), append(append([]byte{}, ctPQ...), ctDH...)
}

func (k *kemKey) decaps(ct []byte) []byte {
	ssPQ, err := k.pq.Decapsulate(ct[:1568])
	must(err)
	e, err := ecdh.P521().NewPublicKey(ct[1568:])
	must(err)
	ssDH, err := k.dh.ECDH(e)
	must(err)
	return combine(ssPQ, ssDH, ct[:1568], ct[1568:], k.dh.PublicKey().Bytes())
}

type encRand struct{ m, eph []byte }

func p521Scalar(start byte) []byte {
	b := fill(66, start)
	b[0] = 0 // below the group order
	return b
}

// ---------------------------------------------------------------- keyx (06 §3–§5)

func header(t byte, sid []byte) []byte {
	return append([]byte{t, 0x00, 0x01}, sid...) // suite id 1 (sx1), big-endian
}

func idKey(ssR, sid []byte) []byte { return kdf(ssR, sid, "keyx identity", 32) }

func seal(key, aad, pt []byte) []byte {
	a, err := chacha20poly1305.New(key)
	must(err)
	return a.Seal(nil, make([]byte, 12), pt, aad)
}

func open(key, aad, ct []byte) ([]byte, error) {
	a, err := chacha20poly1305.New(key)
	must(err)
	return a.Open(nil, make([]byte, 12), ct, aad)
}

func transcript(wgI, wgR, spkI, spkR, init, ctE, ctI []byte) []byte {
	return suiteHash("keyx transcript", wgI, wgR, spkI, spkR, init, ctE, ctI)
}

// derive = KDF(ssE ‖ ssR ‖ ssI, salt = th, "keyx psk", 128): psk ‖ confirm ‖ conf ‖ ack.
func derive(ssE, ssR, ssI, th []byte) (okm, psk, confirm, conf, ack []byte) {
	ikm := append(append(append([]byte{}, ssE...), ssR...), ssI...)
	okm = kdf(ikm, th, "keyx psk", 32+3*tagSize)
	return okm, okm[:32], okm[32:64], okm[64:96], okm[96:128]
}

// respKey = KDF(ss_R, salt = sid, "keyx resp auth", 32): the key of a Resp2's tag.
func respKey(ssR, sid []byte) []byte { return kdf(ssR, sid, "keyx resp auth", tagSize) }

// respTag = KDF(key, salt = Hash("keyx resp tag", body), "keyx resp tag", 32),
// body = the Resp2 without its last 32 bytes.
func respTag(key, body []byte) []byte {
	return kdf(key, suiteHash("keyx resp tag", body), "keyx resp tag", tagSize)
}

// preCheck is what an initiator can tell of a response before any KEM work:
// the form its Init asked for (a Resp2 for an Init2, a Resp for an Init), the
// suite id and session id of the Init, and, for a Resp2, the tag.
func preCheck(init, resp, ssR []byte) bool {
	want, size := byte(typeResp), hdrSize+2*ctSize+tagSize
	if init[0] == typeInit2 {
		want, size = typeResp2, size+tagSize
	}
	if len(resp) != size || resp[0] != want || !bytes.Equal(resp[1:hdrSize], init[1:hdrSize]) {
		return false
	}
	if want == typeResp {
		return true
	}
	body := resp[:len(resp)-tagSize]
	return hmac.Equal(respTag(respKey(ssR, init[3:hdrSize]), body), resp[len(body):])
}

type node struct {
	wgPriv wireguard.PrivateKey
	wg     wireguard.PublicKey
	kem    *kemKey
}

func newNode(wgStart, kemStart byte) *node {
	n := &node{}
	copy(n.wgPriv[:], fill(32, wgStart))
	n.wg = n.wgPriv.Public()
	n.kem = newKEM(append(fill(64, kemStart), p521Scalar(kemStart+0x40)...))
	return n
}

// buildInit: Init = hdr(t, sid) ‖ epk ‖ ct_R ‖ AEAD(idKey, nonce 0, aad = all before, WG_I);
// t = 0x11 (Init) or 0x15 (Init2).
func buildInit(t byte, I, R *node, esk *kemKey, sid []byte, rR encRand) (init, ssR []byte) {
	ssR, ctR := encaps(R.kem.ek(), rR)
	init = header(t, sid)
	init = append(init, esk.ek()...)
	init = append(init, ctR...)
	return append(init, seal(idKey(ssR, sid), init, I.wg[:])...), ssR
}

// respond: the responder's side with fixed randomness for ct_E and ct_I. An
// Init is answered with a Resp, an Init2 with a Resp2 (the Resp under type
// 0x16, followed by the tag).
func respond(R *node, init []byte, spkOf func([]byte) []byte, rE, rI encRand) (resp []byte, who []byte, okm, psk, conf, ack []byte) {
	if len(init) != hdrSize+ekSize+ctSize+32+16 || (init[0] != typeInit && init[0] != typeInit2) || init[1] != 0 || init[2] != 1 {
		panic("not an Init")
	}
	sid := init[3:hdrSize]
	epk := init[hdrSize : hdrSize+ekSize]
	ctR := init[hdrSize+ekSize : hdrSize+ekSize+ctSize]
	ssR := R.kem.decaps(ctR)
	who, err := open(idKey(ssR, sid), init[:hdrSize+ekSize+ctSize], init[hdrSize+ekSize+ctSize:])
	must(err)
	spkI := spkOf(who)
	ssE, ctE := encaps(epk, rE)
	ssI, ctI := encaps(spkI, rI)
	th := transcript(who, R.wg[:], spkI, R.kem.ek(), init, ctE, ctI)
	okm, psk, confirm, conf, ack := derive(ssE, ssR, ssI, th)
	if init[0] == typeInit2 {
		resp = header(typeResp2, sid)
		resp = append(append(append(resp, ctE...), ctI...), confirm...)
		resp = append(resp, respTag(respKey(ssR, sid), resp)...)
		return
	}
	resp = header(typeResp, sid)
	resp = append(append(append(resp, ctE...), ctI...), confirm...)
	return
}

// finish: the initiator's side over any response: a Resp for an Init, a
// Resp2 (whose tag is checked first) for an Init2.
func finish(I, R *node, esk *kemKey, init, resp, ssR []byte) (th, okm, psk, conf, ack []byte, ok bool) {
	if !preCheck(init, resp, ssR) {
		return nil, nil, nil, nil, nil, false
	}
	ctE := resp[hdrSize : hdrSize+ctSize]
	ctI := resp[hdrSize+ctSize : hdrSize+2*ctSize]
	ssE := esk.decaps(ctE)
	ssI := I.kem.decaps(ctI)
	th = transcript(I.wg[:], R.wg[:], I.kem.ek(), R.kem.ek(), init, ctE, ctI)
	okm, psk, confirm, conf, ack := derive(ssE, ssR, ssI, th)
	return th, okm, psk, conf, ack, hmac.Equal(confirm, resp[hdrSize+2*ctSize:hdrSize+2*ctSize+tagSize])
}

// ---------------------------------------------------------------- InitAuth and framing (06 §3.4, §6)

// initAuthKey = HKDF-SHA256(X25519(own WG private, peer WG public), salt =
// lower WG key ‖ higher WG key, info "subspace-pq-init-auth", 32).
func initAuthKey(priv wireguard.PrivateKey, self, peer wireguard.PublicKey) []byte {
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	must(err)
	pub, err := ecdh.X25519().NewPublicKey(peer[:])
	must(err)
	ss, err := k.ECDH(pub)
	must(err)
	a, b := self[:], peer[:]
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	key, err := hkdf.Key(sha256.New, ss, append(append([]byte{}, a...), b...), "subspace-pq-init-auth", 32)
	must(err)
	return key
}

// sealInit = 0x07 ‖ ts (u64be, Unix ns) ‖ HMAC-SHA256(key, sender WG ‖ ts ‖ Init)[:16] ‖ Init.
func sealInit(key []byte, sender wireguard.PublicKey, ts uint64, init []byte) []byte {
	tsb := binary.BigEndian.AppendUint64(nil, ts)
	m := hmac.New(sha256.New, key)
	m.Write(sender[:])
	m.Write(tsb)
	m.Write(init)
	out := append([]byte{typeInitAuth}, tsb...)
	out = append(out, m.Sum(nil)[:16]...)
	return append(out, init...)
}

// frames cuts msg into "SQ" frames: 'S' 'Q' 0x01 ‖ msg id (4) ‖ index ‖ count ‖ payload.
func frames(msg []byte, id []byte, size int) [][]byte {
	var out [][]byte
	count := (len(msg) + size - 1) / size
	for i := 0; i < count; i++ {
		part := msg[i*size : min((i+1)*size, len(msg))]
		f := append([]byte{'S', 'Q', 1}, id...)
		f = append(f, byte(i), byte(count))
		out = append(out, append(f, part...))
	}
	return out
}

func sendSQ(c *net.UDPConn, to netip.AddrPort, msg []byte, size int) {
	id := binary.BigEndian.AppendUint32(nil, uint32(time.Now().UnixNano()))
	for _, f := range frames(msg, id, size) {
		_, err := c.WriteToUDPAddrPort(f, to)
		must(err)
	}
}

func recvSQ(c *net.UDPConn, wait time.Duration) ([]byte, int) {
	msg, count, _ := recvSQFrom(c, wait)
	return msg, count
}

func recvSQFrom(c *net.UDPConn, wait time.Duration) ([]byte, int, netip.AddrPort) {
	c.SetReadDeadline(time.Now().Add(wait))
	parts := map[string][][]byte{}
	buf := make([]byte, 2048)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return nil, 0, netip.AddrPort{}
		}
		f := buf[:n]
		if n < 9 || f[0] != 'S' || f[1] != 'Q' || f[2] != 1 {
			continue
		}
		id, idx, cnt := string(f[3:7]), int(f[7]), int(f[8])
		if parts[id] == nil {
			parts[id] = make([][]byte, cnt)
		}
		parts[id][idx] = append([]byte(nil), f[9:]...)
		done := true
		for _, p := range parts[id] {
			done = done && p != nil
		}
		if done {
			return bytes.Join(parts[id], nil), cnt, from
		}
	}
}

// ---------------------------------------------------------------- live check

// liveCheck plays the initiator, with the independent code above, against a
// real client/pq Manager as responder.
func liveCheck(I, R *node) {
	realR, err := keyx.LoadStatic(R.wg, R.kem.raw)
	must(err)
	installed := make(chan wireguard.PresharedKey, 4)
	mgr, err := pq.New(realR, netip.MustParseAddrPort("127.0.0.1:0"), func(_ wireguard.PublicKey, psk wireguard.PresharedKey, _ bool) {
		installed <- psk
	}, nil)
	must(err)
	defer mgr.Close()
	must(mgr.SetIdentity(R.wgPriv))
	mgr.SetPeers([]pq.Peer{{WG: I.wg, SPK: I.kem.ek()}}) // no endpoints: R only answers
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), mgr.Port())
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
		must(err)
		return c
	}
	c1, c2 := listen(), listen()
	defer c1.Close()
	defer c2.Close()
	key := initAuthKey(I.wgPriv, I.wg, R.wg)
	silent := func(what string) {
		if m, _ := recvSQ(c1, 700*time.Millisecond); m != nil {
			panic("real responder answered " + what)
		}
		fmt.Println("live: no answer to", what)
	}
	exchange := func(t byte, size, wantFrags int, n byte) {
		esk := newKEM(append(fill(64, n), p521Scalar(n+1)...))
		sid := fill(8, n)
		init, ssR := buildInit(t, I, R, esk, sid, encRand{fill(32, n+2), p521Scalar(n + 3)})
		wantResp, wantLen := byte(typeResp), keyx.RespSize
		if t == typeInit2 {
			wantResp, wantLen = typeResp2, keyx.RespSize+tagSize
		}
		sealed := sealInit(key, I.wg, uint64(time.Now().UnixNano()), init)
		if size == 1100 && t == typeInit2 {
			sendSQ(c1, dst, init, size) // the bare Init2, unwrapped: never answered
			silent("a bare Init2 (0x15)")
		}
		if size == 1100 && t == typeInit {
			sendSQ(c1, dst, init, size) // the bare keyx Init, unwrapped: never answered
			silent("a bare Init (0x11)")
			bad := bytes.Clone(sealed)
			bad[9] ^= 1
			sendSQ(c1, dst, bad, size)
			silent("an InitAuth with a bad MAC")
			// v0.5.17: the first InitAuth of a run must be within an hour
			// of the responder's clock (06 §7.5, firstContactSkew).
			stale := sealInit(key, I.wg, uint64(time.Now().Add(-2*time.Hour).UnixNano()), init)
			sendSQ(c1, dst, stale, size)
			silent("an InitAuth 2 hours old (the first of a run must be within 1 h)")
		}
		sendSQ(c1, dst, sealed, size)
		resp, frags := recvSQ(c1, 5*time.Second)
		if resp == nil || resp[0] != wantResp || len(resp) != wantLen || frags != wantFrags {
			panic(fmt.Sprintf("real responder: response %v in %d fragments, want %d", resp != nil, frags, wantFrags))
		}
		_, _, psk, conf, ack, ok := finish(I, R, esk, init, resp, ssR)
		if !ok {
			panic("real responder's confirm tag")
		}
		if size == 1100 {
			sendSQ(c2, dst, sealed, size) // a copy on another path gets the same Resp
			if r2, _ := recvSQ(c2, 3*time.Second); !bytes.Equal(r2, resp) {
				panic("copy of the InitAuth on another path did not get the same Resp")
			}
			if t == typeInit2 {
				fmt.Println("live: a copy from a second source gets the same Resp2")
			} else {
				fmt.Println("live: a copy from a second source gets the same Resp")
			}
		}
		sendSQ(c1, dst, append(header(typeConf, sid), conf...), size)
		got, _ := recvSQ(c1, 3*time.Second)
		if !bytes.Equal(got, append(header(typeAck, sid), ack...)) {
			panic("no valid Ack")
		}
		select {
		case p := <-installed:
			if !bytes.Equal(p[:], psk) {
				panic("responder installed another PSK")
			}
		case <-time.After(3 * time.Second):
			panic("responder installed nothing")
		}
		if t == typeInit2 {
			fmt.Printf("live: InitAuth carrying an Init2 in %d-byte fragments: Resp2 (%d bytes, tag valid) in %d fragments, Conf, Ack, same PSK installed\n", size, len(resp), wantFrags)
			return
		}
		fmt.Printf("live: InitAuth in %d-byte fragments: Resp in %d fragments, Conf, Ack, same PSK installed\n", size, wantFrags)
	}
	exchange(typeInit, 1100, 4, 0x50)
	// v0.5.17 (06 §7.5): once an Init of the peer's is taken, a newer one is
	// taken however far its time is from the responder's clock. One dated 3
	// minutes ahead is answered (no Conf follows: nothing is installed) ...
	time.Sleep(1100 * time.Millisecond) // the responder takes one Init per peer per second
	{
		esk := newKEM(append(fill(64, 0x60), p521Scalar(0x61)...))
		init, _ := buildInit(typeInit, I, R, esk, fill(8, 0x60), encRand{fill(32, 0x62), p521Scalar(0x63)})
		ahead := sealInit(key, I.wg, uint64(time.Now().Add(3*time.Minute).UnixNano()), init)
		sendSQ(c1, dst, ahead, 1100)
		if resp, frags := recvSQ(c1, 5*time.Second); resp == nil || resp[0] != typeResp || len(resp) != keyx.RespSize || frags != 4 {
			panic("real responder did not answer an InitAuth 3 minutes ahead after one was taken")
		}
		fmt.Println("live: after one was taken, an InitAuth 3 minutes ahead is answered")
	}
	// ... and the next, dated now and so older than that one, is taken too:
	// the mark of a clock that was ahead is dropped once the clocks agree.
	time.Sleep(1100 * time.Millisecond)
	exchange(typeInit, 1200, 3, 0x70)
	// The tagged form, from a peer the responder's map does not list
	// pq-resp-tag for: an Init2 is answered in kind whatever the map says.
	time.Sleep(1100 * time.Millisecond)
	exchange(typeInit2, 1100, 4, 0x90)
	time.Sleep(1100 * time.Millisecond)
	exchange(typeInit2, 1200, 3, 0xb0)
}

// liveInitiator plays the responder, with the independent code above, against
// a real client/pq Manager as initiator. tagged: the manager's peer entry
// lists pq-resp-tag (pq.Peer.RespTag), so it must send an Init2 and take
// nothing but the Resp2 with the right tag; otherwise an Init and a Resp.
func liveInitiator(I, R *node, tagged bool) {
	realI, err := keyx.LoadStatic(I.wg, I.kem.raw)
	must(err)
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	must(err)
	defer c.Close()
	installed := make(chan wireguard.PresharedKey, 4)
	mgr, err := pq.New(realI, netip.MustParseAddrPort("127.0.0.1:0"), func(_ wireguard.PublicKey, psk wireguard.PresharedKey, _ bool) {
		installed <- psk
	}, nil)
	must(err)
	defer mgr.Close()
	must(mgr.SetIdentity(I.wgPriv))
	me := c.LocalAddr().(*net.UDPAddr).AddrPort()
	mgr.SetPeers([]pq.Peer{{WG: R.wg, SPK: R.kem.ek(), Endpoints: []netip.AddrPort{me}, RespTag: tagged}})

	sealed, frags, from := recvSQFrom(c, 5*time.Second)
	wantInit, name, answer := byte(typeInit), "Init (0x11)", "Resp"
	if tagged {
		wantInit, name, answer = typeInit2, "Init2 (0x15)", "Resp2"
	}
	if len(sealed) != keyx.InitSize+25 || sealed[0] != typeInitAuth || sealed[25] != wantInit || frags != 4 {
		panic("real initiator: not the InitAuth expected")
	}
	ts, mac, init := sealed[1:9], sealed[9:25], sealed[25:]
	m := hmac.New(sha256.New, initAuthKey(R.wgPriv, R.wg, I.wg))
	m.Write(I.wg[:])
	m.Write(ts)
	m.Write(init)
	if !hmac.Equal(m.Sum(nil)[:16], mac) {
		panic("real initiator: InitAuth MAC")
	}
	if d := time.Since(time.Unix(0, int64(binary.BigEndian.Uint64(ts)))); d < 0 || d > time.Minute {
		panic("real initiator: InitAuth timestamp")
	}
	spkOf := func(wg []byte) []byte {
		if !bytes.Equal(wg, I.wg[:]) {
			panic("unknown initiator")
		}
		return I.kem.ek()
	}
	resp, _, _, psk, conf, ack := respond(R, init, spkOf, encRand{fill(32, 0x61), p521Scalar(0x71)}, encRand{fill(32, 0x81), p521Scalar(0x91)})
	sid := init[3:hdrSize]
	silent := func(what string, msg []byte) {
		sendSQ(c, from, msg, 1100)
		if got, _ := recvSQ(c, 700*time.Millisecond); got != nil {
			panic("real initiator answered " + what)
		}
		fmt.Printf("live: an %s draws no Conf for %s\n", name, what)
	}
	if tagged {
		bad := bytes.Clone(resp)
		bad[len(bad)-1] ^= 1
		silent("a Resp2 with one bit of the tag flipped", bad)
		plain := bytes.Clone(resp[:len(resp)-tagSize])
		plain[0] = typeResp
		silent("the same response as a Resp (0x12, no tag)", plain)
	} else {
		// The same response in the other form: type 0x16 and a tag made as §3.5 says.
		other := bytes.Clone(resp)
		other[0] = typeResp2
		ssR := R.kem.decaps(init[hdrSize+ekSize : hdrSize+ekSize+ctSize])
		other = append(other, respTag(respKey(ssR, sid), other)...)
		silent("a Resp2 (0x16, with a tag)", other)
	}
	sendSQ(c, from, resp, 1100)
	got, _ := recvSQ(c, 3*time.Second)
	if !bytes.Equal(got, append(header(typeConf, sid), conf...)) {
		panic("real initiator: no valid Conf for the independent " + answer)
	}
	sendSQ(c, from, append(header(typeAck, sid), ack...), 1100)
	select {
	case p := <-installed:
		if !bytes.Equal(p[:], psk) {
			panic("initiator installed another PSK")
		}
	case <-time.After(3 * time.Second):
		panic("initiator installed nothing")
	}
	if tagged {
		fmt.Println("live: peer listed with pq-resp-tag: InitAuth carrying an Init2 (0x15) in 4 fragments; the independent Resp2 draws the Conf; Ack; same PSK installed")
	} else {
		fmt.Println("live: peer listed without pq-resp-tag: InitAuth carrying an Init (0x11) in 4 fragments; the independent Resp draws the Conf; Ack; same PSK installed")
	}
}

// ---------------------------------------------------------------- main

func main() {
	I, R := newNode(0x10, 0x40), newNode(0x30, 0x80)
	esk := newKEM(append(fill(64, 0xc0), p521Scalar(0xd0)...))
	sid := fill(8, 0xa0)
	rR := encRand{fill(32, 0x01), p521Scalar(0x11)}
	rE := encRand{fill(32, 0x21), p521Scalar(0x31)}
	rI := encRand{fill(32, 0x41), p521Scalar(0x51)}
	spkI, spkR := I.kem.ek(), R.kem.ek()
	spkOf := func(wg []byte) []byte {
		if !bytes.Equal(wg, I.wg[:]) {
			panic("unknown initiator")
		}
		return spkI
	}

	if keyx.InitSize != hdrSize+ekSize+ctSize+32+16 || keyx.RespSize != hdrSize+2*ctSize+tagSize || keyx.ConfSize != hdrSize+tagSize ||
		keyx.Resp2Size != keyx.RespSize+tagSize || keyx.TypeInit2 != typeInit2 || keyx.TypeResp2 != typeResp2 {
		panic("sizes or types differ from upstream")
	}
	fmt.Println("=== sizes")
	fmt.Println("init", keyx.InitSize, "resp", keyx.RespSize, "conf/ack", keyx.ConfSize, "initauth", keyx.InitSize+25)
	fmt.Println("rotate", keyx.Rotate, "max_age", keyx.MaxAge)

	// --- The deterministic exchange.
	init, ssR := buildInit(typeInit, I, R, esk, sid, rR)
	resp, who, okm, psk, conf, ack := respond(R, init, spkOf, rE, rI)
	if !bytes.Equal(who, I.wg[:]) {
		panic("identity")
	}
	th, okm2, psk2, conf2, ack2, ok := finish(I, R, esk, init, resp, ssR)
	if !ok || !bytes.Equal(okm, okm2) || !bytes.Equal(psk, psk2) || !bytes.Equal(conf, conf2) || !bytes.Equal(ack, ack2) {
		panic("own initiator and responder disagree")
	}
	ctE, ctI := resp[hdrSize:hdrSize+ctSize], resp[hdrSize+ctSize:hdrSize+2*ctSize]
	confMsg := append(header(typeConf, sid), conf...)
	ackMsg := append(header(typeAck, sid), ack...)

	fmt.Println("=== inputs")
	fmt.Println("wg_priv_I", hx(I.wgPriv[:]))
	fmt.Println("wg_pub_I", hx(I.wg[:]))
	fmt.Println("wg_priv_R", hx(R.wgPriv[:]))
	fmt.Println("wg_pub_R", hx(R.wg[:]))
	fmt.Println("static_dk_I", hx(I.kem.raw))
	fmt.Println("static_dk_R", hx(R.kem.raw))
	fmt.Println("ephemeral_dk", hx(esk.raw))
	fmt.Println("sid", hx(sid))
	fmt.Println("encaps_R  mlkem_m", hx(rR.m), "p521_eph", hx(rR.eph))
	fmt.Println("encaps_E  mlkem_m", hx(rE.m), "p521_eph", hx(rE.eph))
	fmt.Println("encaps_I  mlkem_m", hx(rI.m), "p521_eph", hx(rI.eph))
	fmt.Println("spk_I_sha256", sh(spkI))
	fmt.Println("spk_R_sha256", sh(spkR))
	fmt.Println("epk_sha256", sh(esk.ek()))

	fmt.Println("=== derivation")
	fmt.Println("ssR", hx(ssR))
	fmt.Println("idKey", hx(idKey(ssR, sid)))
	fmt.Println("init_id_ct", hx(init[len(init)-48:]))
	fmt.Println("ssE", hx(esk.decaps(ctE)))
	fmt.Println("ssI", hx(I.kem.decaps(ctI)))
	fmt.Println("th", hx(th))
	fmt.Println("okm", hx(okm))
	fmt.Println("psk", hx(psk))
	fmt.Println("confirm", hx(okm[32:64]))

	fmt.Println("=== messages")
	fmt.Println("init_len", len(init), "sha256", sh(init))
	fmt.Println("resp_len", len(resp), "sha256", sh(resp))
	fmt.Println("ctE_sha256", sh(ctE))
	fmt.Println("ctI_sha256", sh(ctI))
	fmt.Println("conf", hx(confMsg))
	fmt.Println("ack", hx(ackMsg))

	// InitAuth over the deterministic Init, at a fixed time.
	const ts = 1796774400000000000 // 2026-12-09T00:00:00Z in Unix ns
	authKey := initAuthKey(I.wgPriv, I.wg, R.wg)
	if !bytes.Equal(authKey, initAuthKey(R.wgPriv, R.wg, I.wg)) {
		panic("init auth key not symmetric")
	}
	sealed := sealInit(authKey, I.wg, ts, init)
	fmt.Println("=== initauth")
	fmt.Println("x25519_auth_key", hx(authKey))
	fmt.Println("ts", ts)
	fmt.Println("initauth_len", len(sealed), "head", hx(sealed[:25]), "sha256", sh(sealed))

	fmt.Println("=== frames (msg id deadbeef)")
	for _, m := range []struct {
		name string
		msg  []byte
	}{{"initauth", sealed}, {"resp", resp}, {"conf", confMsg}} {
		for _, size := range []int{1100, 1200} {
			for i, f := range frames(m.msg, []byte{0xde, 0xad, 0xbe, 0xef}, size) {
				fmt.Printf("%s/%d frame%d len %d head %s\n", m.name, size, i, len(f), hx(f[:min(12, len(f))]))
			}
		}
	}

	// --- The same exchange in the tagged form (06 §3.5): every input as
	// above; the Init's type byte is 0x15, and the response is a Resp2.
	init2, ssR2 := buildInit(typeInit2, I, R, esk, sid, rR)
	resp2, who2, okmT, pskT, confT, ackT := respond(R, init2, spkOf, rE, rI)
	if !bytes.Equal(who2, I.wg[:]) || !bytes.Equal(ssR2, ssR) {
		panic("identity (Init2)")
	}
	thT, okmT2, pskT2, confT2, ackT2, ok := finish(I, R, esk, init2, resp2, ssR)
	if !ok || !bytes.Equal(okmT, okmT2) || !bytes.Equal(pskT, pskT2) || !bytes.Equal(confT, confT2) || !bytes.Equal(ackT, ackT2) {
		panic("own initiator and responder disagree (Init2)")
	}
	body := resp2[:len(resp2)-tagSize]
	if !bytes.Equal(init2[1:hdrSize+ekSize+ctSize], init[1:hdrSize+ekSize+ctSize]) ||
		!bytes.Equal(body[1:hdrSize+2*ctSize], resp[1:hdrSize+2*ctSize]) || bytes.Equal(pskT, psk) {
		panic("the two forms: only the type bytes, id_ct and what is derived from the transcript may differ")
	}
	if preCheck(init2, resp, ssR) || preCheck(init, resp2, ssR) {
		panic("a response in the other form passed the check")
	}
	confMsgT := append(header(typeConf, sid), confT...)
	ackMsgT := append(header(typeAck, sid), ackT...)
	sealed2 := sealInit(authKey, I.wg, ts, init2)
	fmt.Println("=== tagged form: Init2 (0x15) and Resp2 (0x16), same inputs")
	fmt.Println("init2", len(init2), "resp2", len(resp2), "conf/ack", len(confMsgT), "initauth", len(sealed2))
	fmt.Println("ssR", hx(ssR2))
	fmt.Println("idKey", hx(idKey(ssR2, sid)))
	fmt.Println("init2_id_ct", hx(init2[len(init2)-48:]))
	fmt.Println("th", hx(thT))
	fmt.Println("okm", hx(okmT))
	fmt.Println("psk", hx(pskT))
	fmt.Println("confirm", hx(okmT[32:64]))
	fmt.Println("resp_key", hx(respKey(ssR, sid)))
	fmt.Println("resp_body_len", len(body), "sha256", sh(body))
	fmt.Println("resp_body_hash", hx(suiteHash("keyx resp tag", body)))
	fmt.Println("resp_tag", hx(resp2[len(body):]))
	fmt.Println("init2_len", len(init2), "sha256", sh(init2))
	fmt.Println("resp2_len", len(resp2), "sha256", sh(resp2))
	fmt.Println("conf", hx(confMsgT))
	fmt.Println("ack", hx(ackMsgT))
	fmt.Println("initauth2_len", len(sealed2), "head", hx(sealed2[:25]), "sha256", sh(sealed2))
	for _, m := range []struct {
		name string
		msg  []byte
	}{{"initauth2", sealed2}, {"resp2", resp2}} {
		for _, size := range []int{1100, 1200} {
			for i, f := range frames(m.msg, []byte{0xde, 0xad, 0xbe, 0xef}, size) {
				fmt.Printf("%s/%d frame%d len %d head %s\n", m.name, size, i, len(f), hx(f[:min(12, len(f))]))
			}
		}
	}

	// --- Upstream's known answers for the tagged form, computed independently
	// from the inputs of upstream TestKnownAnswers (pattern(a, n) = fill(n, a)).
	fmt.Println("=== upstream known answers (core/keyx/testdata/keyx_kat.txt), computed independently")
	fmt.Print(knownAnswers())
	fmt.Println("equal to upstream's file, line for line")

	// --- Cross-checks against upstream core/keyx.
	realI, err := keyx.LoadStatic(I.wg, I.kem.raw)
	must(err)
	realR, err := keyx.LoadStatic(R.wg, R.kem.raw)
	must(err)
	if !bytes.Equal(realI.Public(), spkI) || !bytes.Equal(realR.Public(), spkR) {
		panic("static public keys differ from upstream")
	}
	lookupR := func(k wireguard.PublicKey) ([]byte, bool) { return spkI, k == I.wg }
	// 1. Our deterministic Init against the real responder; we finish its Resp.
	rresp, rc, err := realR.Respond(init, lookupR)
	must(err)
	if rc.Peer != I.wg {
		panic("real responder identified another initiator")
	}
	_, _, p, c, a, ok := finish(I, R, esk, init, rresp, ssR)
	if !ok || !bytes.Equal(p, rc.PSK[:]) || !rc.CheckConf(append(header(typeConf, sid), c...)) ||
		!bytes.Equal(rc.Ack(), append(header(typeAck, sid), a...)) {
		panic("initiator reimplementation vs real responder")
	}
	// 2. The real initiator against our responder.
	rinit, pend, err := realI.Initiate(R.wg, spkR)
	must(err)
	myResp, _, _, mpsk, _, mack := respond(R, rinit, spkOf, rE, rI)
	rc2, err := realI.Finish(pend, myResp)
	must(err)
	if !bytes.Equal(rc2.PSK[:], mpsk) || !rc2.CheckAck(append(header(typeAck, rinit[3:hdrSize]), mack...)) {
		panic("responder reimplementation vs real initiator")
	}
	// 3. A forged Resp (bad confirm) is refused without ending the exchange.
	rinit, pend, err = realI.Initiate(R.wg, spkR)
	must(err)
	myResp, _, _, mpsk, _, _ = respond(R, rinit, spkOf, rE, rI)
	forged := bytes.Clone(myResp)
	forged[len(forged)-1] ^= 1
	if _, err := realI.Finish(pend, forged); err == nil {
		panic("forged Resp accepted")
	}
	if rc3, err := realI.Finish(pend, myResp); err != nil || !bytes.Equal(rc3.PSK[:], mpsk) {
		panic("exchange did not survive a forged Resp")
	}
	fmt.Println("=== upstream core/keyx")
	fmt.Println("own Init -> real Respond -> own finish: same PSK, Conf accepted, same Ack")
	fmt.Println("real Initiate -> own respond -> real Finish: same PSK, Ack accepted")
	fmt.Println("forged Resp refused; the genuine one still finishes")

	// 4. The tagged form. Our deterministic Init2 against the real responder:
	// a Resp2 whose tag our code accepts, and which we finish.
	rresp2, rcT, err := realR.Respond(init2, lookupR)
	must(err)
	if len(rresp2) != keyx.Resp2Size || rresp2[0] != typeResp2 || rcT.Peer != I.wg || !preCheck(init2, rresp2, ssR) {
		panic("real responder's Resp2")
	}
	_, _, p, c, a, ok = finish(I, R, esk, init2, rresp2, ssR)
	if !ok || !bytes.Equal(p, rcT.PSK[:]) || !rcT.CheckConf(append(header(typeConf, sid), c...)) ||
		!bytes.Equal(rcT.Ack(), append(header(typeAck, sid), a...)) {
		panic("initiator reimplementation vs real responder (Init2)")
	}
	// 5. The real initiator's Init2 against our responder: PreCheck and Finish
	// take our Resp2.
	rinit2, pend2, err := realI.Initiate2(R.wg, spkR)
	must(err)
	if len(rinit2) != keyx.InitSize || rinit2[0] != typeInit2 || !pend2.Tagged() {
		panic("real Initiate2")
	}
	myResp2, _, _, mpsk2, _, mack2 := respond(R, rinit2, spkOf, rE, rI)
	// 6. What is not this exchange's is refused by PreCheck, before any KEM
	// work, and by Finish, and leaves the exchange in flight: one bit of the
	// tag flipped; one bit of the body flipped; the same response without
	// its tag as a Resp; another session id.
	refused := func(what string, msg []byte) {
		if realI.PreCheck(pend2, msg) {
			panic("PreCheck took " + what)
		}
		if _, err := realI.Finish(pend2, msg); err == nil {
			panic("Finish took " + what)
		}
	}
	flip := func(at int) []byte {
		b := bytes.Clone(myResp2)
		b[at] ^= 1
		return b
	}
	refused("a Resp2 with a bit of the tag flipped", flip(len(myResp2)-1))
	refused("a Resp2 with a bit of ct_E flipped", flip(hdrSize))
	refused("a Resp2 with a bit of confirm flipped", flip(hdrSize+2*ctSize))
	refused("a Resp2 under another session id", flip(3))
	plain := bytes.Clone(myResp2[:len(myResp2)-tagSize])
	plain[0] = typeResp
	refused("a Resp in answer to an Init2", plain)
	if !realI.PreCheck(pend2, myResp2) {
		panic("PreCheck refused our Resp2")
	}
	rcT2, err := realI.Finish(pend2, myResp2)
	must(err)
	if !bytes.Equal(rcT2.PSK[:], mpsk2) || !rcT2.CheckAck(append(header(typeAck, rinit2[3:hdrSize]), mack2...)) {
		panic("responder reimplementation vs real initiator (Init2)")
	}
	// 7. An exchange begun with an Init takes no Resp2.
	rinit, pend, err = realI.Initiate(R.wg, spkR)
	must(err)
	myResp, _, _, mpsk, _, _ = respond(R, rinit, spkOf, rE, rI)
	asResp2 := bytes.Clone(myResp)
	asResp2[0] = typeResp2
	asResp2 = append(asResp2, respTag(respKey(R.kem.decaps(rinit[hdrSize+ekSize:hdrSize+ekSize+ctSize]), rinit[3:hdrSize]), asResp2)...)
	if realI.PreCheck(pend, asResp2) {
		panic("PreCheck took a Resp2 in answer to an Init")
	}
	if _, err := realI.Finish(pend, asResp2); err == nil {
		panic("Finish took a Resp2 in answer to an Init")
	}
	if rc4, err := realI.Finish(pend, myResp); err != nil || !bytes.Equal(rc4.PSK[:], mpsk) {
		panic("exchange did not survive a Resp2 in answer to an Init")
	}
	fmt.Println("own Init2 -> real Respond: Resp2, 3477 bytes, tag valid -> own finish: same PSK, Conf accepted, same Ack")
	fmt.Println("real Initiate2 -> own respond -> real PreCheck and Finish: same PSK, Ack accepted")
	fmt.Println("refused by real PreCheck and Finish, the exchange still finishing afterwards: a Resp2 with one bit flipped in the tag, in ct_E, in confirm or in the session id; a Resp (0x12, no tag) in answer to an Init2")
	fmt.Println("a Resp2 in answer to an Init refused by real PreCheck and Finish; the genuine Resp still finishes")

	fmt.Println("=== live client/pq responder")
	liveCheck(I, R)

	fmt.Println("=== live client/pq initiator")
	liveInitiator(I, R, true)
	liveInitiator(I, R, false)

	fmt.Println("=== full messages")
	fmt.Println("INIT_HEX", hx(init))
	fmt.Println("RESP_HEX", hx(resp))
	fmt.Println("INITAUTH_HEX", hx(sealed))
	fmt.Println("INIT2_HEX", hx(init2))
	fmt.Println("RESP2_HEX", hx(resp2))
}

// upstreamKAT is upstream core/keyx/testdata/keyx_kat.txt at v0.5.21 (unchanged since v0.5.16).
const upstreamKAT = `init2_sha256 27405d5fdd9ca3f89b0edc76f09911a14acfb11417457f1f6b9ff4067ff283f8
transcript 39eda66c0211b75701113080fbc09ad64f89413be2241a17142598e6350c4ad47dd1414d3c967c18844b37eb53c6e82d84b8fae10fe48f9caca6b903bd35f350
psk f04512e4d650ff9f82c1c5645617526a75832a1df118e8a4b162f56f000da8df
confirm e8ff0595318f0adc3b792de88917c97c58f14172297279941f207531ad48121c
conf 97db7e46e9e5d6ccb61427839395beddd6a297e6e8777adb2433222978758f38
ack e2300169c42e79420e693ca9b14d1c8993c0ea83406f6337fb849e46dfc11118
resp_key bdfddb55defcdf679a6adf848b059eb6a38674b6dceee504baf15fff1f4fd2dd
resp_body_hash bbc605b1959eb427ad38f95b3f8711ca54c17dc3b08be900de0bffea57c25a6f35e747a24b867da50b7ce689547066281dc76f4c991819c79c0b7915281716d1
resp_tag bc9201fdee31d0a672ce0c7fe612a678e5071d933c17b6ee0c0ced66812fb15b
resp2_sha256 2ae26fa225a3a2f0661f078fbcdd878342f133eb6b70d07d9fdd52931aa6efe8
conf_msg 130001a0a1a2a3a4a5a6a797db7e46e9e5d6ccb61427839395beddd6a297e6e8777adb2433222978758f38
ack_msg 140001a0a1a2a3a4a5a6a7e2300169c42e79420e693ca9b14d1c8993c0ea83406f6337fb849e46dfc11118
init1_psk fa4d071b29e57d33877f6262a05de06faa12ee8d490c9c863cd232a2464d45f1
init1_confirm bf9a158ae3a23953fd6e8da362de06cb6b3d9c50e2f2170a19cf217dd8e55fdd
`

// knownAnswers recomputes upstream's known answers for the tagged form from
// the inputs of upstream TestKnownAnswers, none of which is a real key:
// WG_I = fill(32, 0x01), WG_R = fill(32, 0x02), SPK_I = fill(1701, 0x10),
// SPK_R = fill(1701, 0x20), sid = fill(8, 0xa0), Init2 = header(0x15, sid) ‖
// fill(3450, 0x30), ct_E = fill(1701, 0x40), ct_I = fill(1701, 0x50),
// ss_E = fill(32, 0x60), ss_R = fill(32, 0x70), ss_I = fill(32, 0x80).
func knownAnswers() string {
	wgI, wgR := fill(32, 0x01), fill(32, 0x02)
	spkI, spkR := fill(ekSize, 0x10), fill(ekSize, 0x20)
	sid := fill(8, 0xa0)
	init2 := append(header(typeInit2, sid), fill(hdrSize+ekSize+ctSize+32+16-hdrSize, 0x30)...)
	ctE, ctI := fill(ctSize, 0x40), fill(ctSize, 0x50)
	ssE, ssR, ssI := fill(32, 0x60), fill(32, 0x70), fill(32, 0x80)
	th := transcript(wgI, wgR, spkI, spkR, init2, ctE, ctI)
	_, psk, confirm, conf, ack := derive(ssE, ssR, ssI, th)
	body := append(append(append(header(typeResp2, sid), ctE...), ctI...), confirm...)
	key := respKey(ssR, sid)
	tag := respTag(key, body)
	resp2 := append(bytes.Clone(body), tag...)
	init1 := bytes.Clone(init2)
	init1[0] = typeInit
	_, psk1, confirm1, _, _ := derive(ssE, ssR, ssI, transcript(wgI, wgR, spkI, spkR, init1, ctE, ctI))
	got := strings.Join([]string{
		"init2_sha256 " + sh(init2),
		"transcript " + hx(th),
		"psk " + hx(psk),
		"confirm " + hx(confirm),
		"conf " + hx(conf),
		"ack " + hx(ack),
		"resp_key " + hx(key),
		"resp_body_hash " + hx(suiteHash("keyx resp tag", body)),
		"resp_tag " + hx(tag),
		"resp2_sha256 " + sh(resp2),
		"conf_msg " + hx(append(header(typeConf, sid), conf...)),
		"ack_msg " + hx(append(header(typeAck, sid), ack...)),
		"init1_psk " + hx(psk1),
		"init1_confirm " + hx(confirm1),
	}, "\n") + "\n"
	if got != upstreamKAT {
		panic("known answers differ from upstream keyx_kat.txt")
	}
	return got
}
