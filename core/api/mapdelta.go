// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/team-mirae/subspace/core/delta"
)

// A network map that takes the place of one the node holds is mostly that
// one again: a peer's address is another, or only the lease is. A client
// that lists SyncCapMapDelta names the map it has at hand by its hash
// (SyncRequest.MapHash), and a coordinator that still has that one sends
// what changed (ContentTypeMapDelta).
//
// This is a way of carrying a map and not another kind of map. What the
// client makes of it is the SignedNetMap the coordinator signed, byte for
// byte: it is verified, compared with the map held, completed, applied and
// stored like one that came whole, and nothing in it is believed before its
// signature is checked. A client that can't make it (it holds another map
// than the coordinator thinks, or something went wrong on the way) asks
// again without MapHash and gets the map whole.

// SyncCapMapDelta (SyncRequest.Caps): the client reads a map that comes as
// what changed in the one it names in SyncRequest.MapHash.
const SyncCapMapDelta = "map-delta"

// ContentTypeMapDelta is the media type of an answer to a sync that carries
// a map as what changed in the one the request named. A map that comes whole
// is JSON (SignedNetMap), as ever. The body is
//
//	32 bytes         SHA-256 of the payload the change is to (MapHash)
//	32 bytes         SHA-256 of the payload it makes
//	uvarint n        the length of the signature
//	n bytes          the signature over the payload it makes (SignedNetMap.Sig)
//	the rest         the change (core/delta), and after it a random number of
//	                 zero bytes (MapPad), which are steps that do nothing
const ContentTypeMapDelta = "application/vnd.subspace.map-delta"

// ErrMapDelta means that an answer of type ContentTypeMapDelta doesn't make
// a map of the one held. It says nothing of the map: ask for it whole.
var ErrMapDelta = errors.New("api: the network map's changes don't apply to the map held")

// MapHash is how a map's payload is named in SyncRequest.MapHash.
func MapHash(payload []byte) []byte {
	h := sha256.Sum256(payload)
	return h[:]
}

// Delta returns s as what changed in base, the payload of an earlier map:
// the body of an answer of type ContentTypeMapDelta.
func (s SignedNetMap) Delta(base []byte) []byte {
	change, pad := delta.Make(base, s.Payload), MapPad()
	out := make([]byte, 0, 2*sha256.Size+binary.MaxVarintLen32+len(s.Sig)+len(change)+pad)
	out = append(out, MapHash(base)...)
	out = append(out, MapHash(s.Payload)...)
	out = binary.AppendUvarint(out, uint64(len(s.Sig)))
	out = append(out, s.Sig...)
	out = append(out, change...)
	return append(out, make([]byte, pad)...)
}

// ApplyMapDelta makes the signed map that body, an answer of type
// ContentTypeMapDelta, describes from base, the payload of the map the
// request named. The payload it makes is at most max bytes. The signature is
// not checked here (SignedNetMap.Verify). Every error is an ErrMapDelta.
func ApplyMapDelta(base, body []byte, max int) (*SignedNetMap, error) {
	if len(body) < 2*sha256.Size {
		return nil, fmt.Errorf("%w: the answer is cut short", ErrMapDelta)
	}
	from, to, rest := body[:sha256.Size], body[sha256.Size:2*sha256.Size], body[2*sha256.Size:]
	if !bytes.Equal(from, MapHash(base)) {
		return nil, fmt.Errorf("%w: they are to another one", ErrMapDelta)
	}
	n, l := binary.Uvarint(rest)
	if l <= 0 || n > uint64(len(rest)-l) {
		return nil, fmt.Errorf("%w: the answer is cut short", ErrMapDelta)
	}
	sig, change := rest[l:l+int(n)], rest[l+int(n):]
	payload, err := delta.Apply(base, change, max)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMapDelta, err)
	}
	if !bytes.Equal(to, MapHash(payload)) {
		return nil, fmt.Errorf("%w: they make another map than they should", ErrMapDelta)
	}
	return &SignedNetMap{Payload: payload, Sig: bytes.Clone(sig)}, nil
}
