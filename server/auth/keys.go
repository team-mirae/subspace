// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"errors"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

// Errors from managing keys, shown to users.
var (
	ErrNoKey       = errors.New("no such security key")
	ErrBadNickname = errors.New("a key name is at most 64 characters and can't contain control characters")
	ErrLastKey     = errors.New("this is your only usable security key; add another key before removing it")
	ErrKeysChanged = errors.New("your list of keys changed; reload the page and try again")
)

// cleanNickname is model.CleanNickname with the user-facing error.
func cleanNickname(s string) (string, error) {
	n, err := model.CleanNickname(s)
	if err != nil {
		return "", ErrBadNickname
	}
	return n, nil
}

func sessionActor(sess model.Session) store.Actor {
	return store.Actor{UserID: sess.UserID, CredentialID: sess.CredentialID, AuthClass: sess.AuthClass}
}

// keysOf returns a user's keys that have not been removed, in their
// account-page order.
func keysOf(r store.Reader, userID string) []model.Credential {
	cs := store.Filter(r, db.Credentials, func(c *model.Credential) bool {
		return c.UserID == userID && c.Status != model.CredentialRemoved
	})
	model.SortCredentials(cs)
	return cs
}

// Keys returns a user's keys that have not been removed, in the order the
// user arranged them.
func Keys(r store.Reader, userID string) []model.Credential { return keysOf(r, userID) }

// nextPosition is the Position for a user's newest key: after all others.
func nextPosition(r store.Reader, userID string) int {
	p := 0
	for _, c := range store.Filter(r, db.Credentials, func(c *model.Credential) bool { return c.UserID == userID }) {
		p = max(p, c.Position)
	}
	return p + 1
}

// ownKey returns the session user's key id, refusing keys of other users
// and removed keys alike (ErrNoKey: don't reveal which ids exist).
func ownKey(r store.Reader, sess model.Session, id string) (model.Credential, error) {
	c, ok := store.Get(r, db.Credentials, id)
	if !ok || c.UserID != sess.UserID || c.Status == model.CredentialRemoved {
		return model.Credential{}, ErrNoKey
	}
	return c, nil
}

// usable reports whether a credential can sign in right now.
func (s *Service) usable(c *model.Credential) bool {
	return c.Status == model.CredentialActive && c.Flagged == "" && (c.PQ() || s.classicalAllowed())
}

// RenameKey sets the nickname of one of the session user's keys. An empty
// nickname clears it (the key is then labelled key-xxxxxx).
func (s *Service) RenameKey(sess model.Session, id, nickname string) (model.Credential, error) {
	nick, err := cleanNickname(nickname)
	if err != nil {
		return model.Credential{}, err
	}
	var out model.Credential
	err = s.Store.Update(sessionActor(sess), "credential.rename", func(tx *store.Tx) error {
		c, err := ownKey(tx, sess, id)
		if err != nil {
			return err
		}
		c.Nickname = nick
		out = c
		return store.Put(tx, db.Credentials, c)
	})
	return out, err
}

// ReorderKeys sets the order of the session user's keys. ids must list
// every key the user has (other than removed ones) exactly once; anything
// else means the page is out of date (ErrKeysChanged).
func (s *Service) ReorderKeys(sess model.Session, ids []string) error {
	return s.Store.Update(sessionActor(sess), "credential.reorder", func(tx *store.Tx) error {
		have := map[string]model.Credential{}
		for _, c := range keysOf(tx, sess.UserID) {
			have[c.ID] = c
		}
		if len(ids) != len(have) {
			return ErrKeysChanged
		}
		for i, id := range ids {
			c, ok := have[id]
			if !ok {
				return ErrKeysChanged
			}
			delete(have, id) // a repeated id is then missing
			if c.Position == i+1 {
				continue
			}
			c.Position = i + 1
			if err := store.Put(tx, db.Credentials, c); err != nil {
				return err
			}
		}
		return nil
	})
}

// RemoveKey removes one of the session user's keys: it can no longer sign
// in, and sessions it signed in end. The row stays, so audit records and
// nodes that name the key still resolve. It needs a fresh session, and
// refuses to remove the user's last usable key. signedOut reports whether
// the session making the request was one of those ended.
func (s *Service) RemoveKey(sess model.Session, id string) (signedOut bool, err error) {
	if !s.Fresh(sess) {
		return false, ErrNotFresh
	}
	err = s.Store.Update(sessionActor(sess), "credential.remove", func(tx *store.Tx) error {
		c, err := ownKey(tx, sess, id)
		if err != nil {
			return err
		}
		if s.usable(&c) {
			others := false
			for _, o := range keysOf(tx, sess.UserID) {
				if o.ID != c.ID && s.usable(&o) {
					others = true
					break
				}
			}
			if !others {
				return ErrLastKey
			}
		}
		c.Status = model.CredentialRemoved
		if err := store.Put(tx, db.Credentials, c); err != nil {
			return err
		}
		for _, x := range store.Filter(tx, db.Sessions, func(x *model.Session) bool { return x.CredentialID == c.ID }) {
			if err := store.Delete(tx, db.Sessions, x.ID); err != nil {
				return err
			}
		}
		signedOut = sess.CredentialID == c.ID
		return nil
	})
	return signedOut, err
}
