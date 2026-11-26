// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/store"
)

// ErrBoundMismatch means an assertion was offered for something other than
// what its ceremony was started for.
var ErrBoundMismatch = errors.New("this approval was made for another request; start it again")

// boundChallenge is the challenge of a bound ceremony: a hash of what is
// being approved and a fresh nonce. The key signs the challenge, so the
// signature commits to that one act and to nothing else.
func boundChallenge(purpose string, binding, nonce []byte) []byte {
	h := sha256.New()
	h.Write([]byte("subspace bound ceremony v1\x00"))
	for _, part := range [][]byte{[]byte(purpose), binding, nonce} {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(part))))
		h.Write(part)
	}
	return h.Sum(nil)
}

// BeginBound starts a key assertion that approves one named act and
// nothing else: purpose says what kind ("ssh-approve"), binding which one
// (the caller's encoding of everything that identifies it).
//
// A fresh session is not such an approval. It proves that the user touched
// their key in the last five minutes for some reason, and any request made
// in that window, by any page or anyone holding the cookie, rides on it
// (finding #51: a touch meant for a sign-in approved whatever SSH login
// was pending). Here the challenge commits to the act, the ceremony can be
// finished only for the same purpose and binding, and only once.
func (s *Service) BeginBound(sess model.Session, user model.User, purpose string, binding []byte) (string, RequestOptions, error) {
	if sess.UserID != user.ID {
		return "", RequestOptions{}, ErrNoSession
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	c := &ceremony{purpose: "bound:" + purpose, userID: user.ID, binding: append([]byte(nil), binding...),
		challenge: boundChallenge(purpose, binding, nonce)}
	o := s.requestOptions(c.challenge)
	s.Store.View(func(v *store.View) error {
		for _, k := range s.credentialsOf(v, user.ID) {
			o.AllowCredentials = append(o.AllowCredentials, CredDesc{"public-key", b64(k.CredentialID)})
		}
		return nil
	})
	id, err := s.addCeremony(c, Client{UserID: user.ID})
	return id, o, err
}

// FinishBound verifies the assertion for a ceremony started by BeginBound
// with this purpose and binding, by one of the session user's keys, and
// returns who approved (the user and the key that signed), for the audit
// record of what follows. The ceremony is spent whatever the outcome.
func (s *Service) FinishBound(sess model.Session, ceremonyID string, resp AssertionResponse, purpose string, binding []byte) (store.Actor, error) {
	c, err := s.takeCeremony(ceremonyID, "bound:"+purpose)
	if err != nil {
		return store.Actor{}, err
	}
	if c.userID != sess.UserID || !hmac.Equal(c.binding, binding) {
		return store.Actor{}, ErrBoundMismatch
	}
	// c.userID is set: verifyAssertion accepts only that user's keys.
	cred, user, err := s.verifyAssertion(c, resp, "auth."+purpose)
	if err != nil {
		return store.Actor{}, err
	}
	return store.Actor{UserID: user.ID, CredentialID: cred.ID, AuthClass: authClass(&cred)}, nil
}
