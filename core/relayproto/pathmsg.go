// SPDX-License-Identifier: BSD-2-Clause

package relayproto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"

	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
)

// ---- path tests ----
//
// Two nodes that have more than one direct route to each other (a LAN and a
// cable) can measure each of them (subspace path test). What is said about a
// test, and the data that makes its load, goes between the nodes' WireGuard
// ports on the route under test, like a punch probe:
//
//	PathMsg:  magic | type | tag (8) | time (8) | nonce (12) | sealed(kind (1) | body) | tag (16)
//	PathData: magic | type | test (8) | seq (8) | sealed(token (8) | filler) | tag (16)
//
// A PathMsg names its sender by the tag of the pair's punch probes
// (PunchTag), and its time is checked like a Punch2's. It is sealed with
// PathKey, one key for each direction of a pair. PathData is sealed with a key
// of its test's own (PathTestKey, with a salt the data's sender chose) and
// numbered; the number is the nonce. It is as long as a full WireGuard
// datagram and costs both ends the same cipher, so the load is that of real
// traffic.
//
// The token in a PathData is random to everybody but its sender, and a report
// gives back that of the last datagram that arrived. So the sender knows that
// what it sends arrives where it sends it, whatever the other end says: a
// peer can't have it sent to somebody else, for the token is only there.
//
// A node before these frames drops both.

// Kinds of PathMsg.
const (
	PathPing   byte = 1 // ID: answered with a PathPong at once; Code PathArrives asks something besides
	PathPong   byte = 2 // ID of the ping; Code PathArrives if that is so
	PathAsk    byte = 3 // a test: ID, Down, Millis, and Token, the salt, unless Down; Code PathThrough asks for one through the tunnel
	PathAnswer byte = 4 // to an ask: ID, Code, and Token, the salt, if it was Down; Packets, a TCP port, if it is to go through the tunnel
	PathReport byte = 5 // what arrived of a test so far: ID, Packets, Seq, Token, Micros
	PathStop   byte = 6 // the test ID is over; Code PathCut if it was cut short
)

// Codes of a PathAnswer.
const (
	PathOK      byte = 0
	PathBusy    byte = 1 // another test is running there, or too many were
	PathRefused byte = 2 // the asker may not open connections to this node
	PathSpent   byte = 3 // this node has sent what it sends for others' tests in a day
)

// PathArrives, as the Code of a PathPing, asks whether WireGuard packets of the
// sender's have arrived lately from the address the ping comes from; as that of
// the PathPong it says that they have.
const PathArrives byte = 1

// PathPacks, as the Code of a PathPing that comes in a pack (PackAsk), asks
// whether the node takes packs from there; as that of the PathPong it says so,
// and that one of the full length arrived. Packets is 1 in a ping whose sender
// moves many datagrams with one system call and gains nothing by packs itself.
const PathPacks byte = 2

// PathCut, as the Code of a PathStop, says that the test ended before its time.
const PathCut byte = 1

// PathThrough, as the Code of a PathAsk, asks for a test through the tunnel: a
// TCP connection to the port of this node's mesh address that the answer has in
// Packets, on which the asker says the answer's Token first. A client from
// before it takes the ask for one of the other kind, and answers with port 0.
const PathThrough byte = 1

// PathDataLen is how long a PathData frame is: a full WireGuard datagram at
// the mesh's MTU of 1280.
const PathDataLen = 1280 + 32

const (
	pathNonceLen = chacha20poly1305.NonceSize
	pathHead     = header + PunchTagLen + 8
	pathBody     = 1 + 1 + 1 + 2 + 5*8
	pathMsgLen   = pathHead + pathNonceLen + pathBody + chacha20poly1305.Overhead
	pathDataHead = header + 8 + 8
	pathFiller   = PathDataLen - pathDataHead - chacha20poly1305.Overhead
)

// PathMsg is what one says about a test. Every kind has every field, so that
// all are of one length; those a kind doesn't use are zero.
type PathMsg struct {
	Kind    byte
	Code    byte   // PathAnswer; PathPing, PathPong: PathArrives, PathPacks or 0; PathAsk: PathThrough or 0
	Down    bool   // PathAsk: the asked node is to send, the asker to receive
	Millis  uint16 // PathAsk: for how long
	ID      uint64
	Packets uint64 // PathReport: how many arrived; PathAnswer: the port (PathThrough)
	Seq     uint64 // PathReport: the highest number that arrived
	Token   uint64 // PathReport: the token that came with Seq, or the salt while nothing came; PathAsk, PathAnswer: the salt
	Micros  uint64 // PathReport: from the first arrival to the last
}

// PathKey is the key for the PathMsgs that the node with WireGuard key from
// sends to the other node of the pair whose PunchKey is key.
func PathKey(key []byte, from [KeyLen]byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("subspace-path-msg"))
	m.Write(from[:])
	return m.Sum(nil)
}

// PathTestKey is the key for the data of the test id that is sent by the node
// whose PathKey is pathKey. salt is that node's, new for each test: the id is
// the asker's, who could give the same one twice and have the same nonces used
// with the same key again.
func PathTestKey(pathKey []byte, id, salt uint64) []byte {
	m := hmac.New(sha256.New, pathKey)
	m.Write([]byte("subspace-path-data"))
	m.Write(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, id), salt))
	return m.Sum(nil)
}

// SealPathMsg makes a PathMsg frame. tag is the sender's punch tag and ms its
// clock (unix milliseconds).
func SealPathMsg(pathKey []byte, tag [PunchTagLen]byte, ms uint64, m PathMsg) ([]byte, error) {
	aead, err := chacha20poly1305.New(pathKey)
	if err != nil {
		return nil, err
	}
	b := append(start(TypePathMsg, pathMsgLen-header), tag[:]...)
	b = binary.BigEndian.AppendUint64(b, ms)
	var nonce [pathNonceLen]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	pt := make([]byte, 0, pathBody)
	pt = append(pt, m.Kind, m.Code, 0)
	if m.Down {
		pt[2] = 1
	}
	pt = binary.BigEndian.AppendUint16(pt, m.Millis)
	for _, v := range [5]uint64{m.ID, m.Packets, m.Seq, m.Token, m.Micros} {
		pt = binary.BigEndian.AppendUint64(pt, v)
	}
	ad := b
	return aead.Seal(append(b, nonce[:]...), nonce[:], pt, ad), nil
}

// PathMsgFrom reads the parts of a PathMsg that are not sealed: who says it
// sent it, and when.
func PathMsgFrom(b []byte) (tag [PunchTagLen]byte, ms uint64, err error) {
	if !IsFrame(b) || Type(b) != TypePathMsg || len(b) != pathMsgLen {
		return tag, 0, ErrMalformed
	}
	copy(tag[:], b[header:])
	return tag, binary.BigEndian.Uint64(b[header+PunchTagLen:]), nil
}

// OpenPathMsg opens a PathMsg with its sender's PathKey.
func OpenPathMsg(b, pathKey []byte) (m PathMsg, err error) {
	if _, _, err = PathMsgFrom(b); err != nil {
		return m, err
	}
	aead, err := chacha20poly1305.New(pathKey)
	if err != nil {
		return m, err
	}
	pt, err := aead.Open(nil, b[pathHead:pathHead+pathNonceLen], b[pathHead+pathNonceLen:], b[:pathHead])
	if err != nil {
		return m, ErrBadMAC
	}
	m.Kind, m.Code, m.Down, m.Millis = pt[0], pt[1], pt[2] == 1, binary.BigEndian.Uint16(pt[3:])
	for i, v := range [5]*uint64{&m.ID, &m.Packets, &m.Seq, &m.Token, &m.Micros} {
		*v = binary.BigEndian.Uint64(pt[5+8*i:])
	}
	return m, nil
}

// PathData seals and opens the data of one test. It is for one goroutine.
type PathData struct {
	id   uint64
	aead interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
	}
	buf []byte
}

// NewPathData returns the sealer and opener of test id's data; testKey is its
// PathTestKey.
func NewPathData(testKey []byte, id uint64) (*PathData, error) {
	aead, err := chacha20poly1305.New(testKey)
	if err != nil {
		return nil, err
	}
	return &PathData{id: id, aead: aead, buf: make([]byte, pathFiller)}, nil
}

func pathDataNonce(seq uint64) (n [pathNonceLen]byte) {
	binary.BigEndian.PutUint64(n[pathNonceLen-8:], seq)
	return n
}

// Seal appends the frame with number seq to dst. No number may be used twice.
func (d *PathData) Seal(dst []byte, seq, token uint64) []byte {
	at := len(dst)
	dst = append(dst, Magic[0], Magic[1], Magic[2], TypePathData)
	dst = binary.BigEndian.AppendUint64(dst, d.id)
	dst = binary.BigEndian.AppendUint64(dst, seq)
	n := pathDataNonce(seq)
	clear(d.buf[:pathFiller])
	binary.BigEndian.PutUint64(d.buf[:pathFiller], token)
	return d.aead.Seal(dst, n[:], d.buf[:pathFiller], dst[at:at+pathDataHead])
}

// PathDataTest is the test a PathData frame says it belongs to.
func PathDataTest(b []byte) (id uint64, err error) {
	if !IsFrame(b) || Type(b) != TypePathData || len(b) != PathDataLen {
		return 0, ErrMalformed
	}
	return binary.BigEndian.Uint64(b[header:]), nil
}

// Open checks a frame of the test and returns its number and its token.
func (d *PathData) Open(b []byte) (seq, token uint64, err error) {
	id, err := PathDataTest(b)
	if err != nil {
		return 0, 0, err
	}
	if id != d.id {
		return 0, 0, ErrMalformed
	}
	seq = binary.BigEndian.Uint64(b[header+8:])
	n := pathDataNonce(seq)
	pt, err := d.aead.Open(d.buf[:0], n[:], b[pathDataHead:], b[:pathDataHead])
	if err != nil {
		return 0, 0, ErrBadMAC
	}
	return seq, binary.BigEndian.Uint64(pt), nil
}
