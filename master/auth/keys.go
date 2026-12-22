// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"errors"
	"fmt"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// A user holds at most MaxKeys keys at once and adds at most
// MaxKeysPerDay in any 24 hours. Without a cap a member could script
// additions (any software authenticator registers) until the credential
// table made sign-in a CPU sink and snapshots too large to write (finding
// #44). Removed keys keep their rows, so the daily cap also bounds how
// fast one member can grow the table by adding and removing.
const (
	MaxKeys       = 10
	MaxKeysPerDay = 5
)

// Errors from managing keys, shown to users.
var (
	ErrNoKey       = errors.New("no such security key")
	ErrBadNickname = errors.New("a key name is at most 64 characters and can't contain control characters")
	ErrLastKey     = errors.New("this is your only usable security key; add another key before removing it")
	ErrKeysChanged = errors.New("your list of keys changed; reload the page and try again")
	ErrTooManyKeys = fmt.Errorf("you already have %d security keys; remove one before adding another", MaxKeys)
	ErrKeysToday   = fmt.Errorf("you have added %d security keys in the last 24 hours; add the next one tomorrow", MaxKeysPerDay)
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

// Keys returns a user's keys that have not been removed, in the order the
// user arranged them (the account page's order).
func (s *Service) Keys(r store.Reader, userID string) []model.Credential {
	cs := s.credentialsOfUser(r, userID, func(c *model.Credential) bool { return c.Status != model.CredentialRemoved })
	model.SortCredentials(cs)
	return cs
}

// KeyLabel names one of userID's keys by Credential.ID for the account
// page: its label, marked "(removed)" if the key was removed, no longer
// exists or is someone else's; "" for no key.
func (s *Service) KeyLabel(r store.Reader, userID, id string) string {
	if id == "" {
		return ""
	}
	k, ok := s.credIndex(r).byID[id]
	switch {
	case !ok || k.UserID != userID:
		return model.CredentialLabel(id, "") + " (removed)"
	case k.Status == model.CredentialRemoved:
		return k.Label() + " (removed)"
	}
	return k.Label()
}

// mayAddKey applies the caps on self-service key additions.
func (s *Service) mayAddKey(r store.Reader, userID string) error {
	held, today := 0, 0
	dayAgo := r.Now().Add(-24 * time.Hour)
	for _, c := range s.credIndex(r).byUser[userID] {
		if c.Status != model.CredentialRemoved {
			held++
		}
		if c.CreatedAt.After(dayAgo) {
			today++
		}
	}
	switch {
	case held >= MaxKeys:
		return ErrTooManyKeys
	case today >= MaxKeysPerDay:
		return ErrKeysToday
	}
	return nil
}

// nextPosition is the Position for a user's newest key: after all others.
func (s *Service) nextPosition(r store.Reader, userID string) int {
	p := 0
	for _, c := range s.credIndex(r).byUser[userID] {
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
		for _, c := range s.Keys(tx, sess.UserID) {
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

// BeginRemoveKey starts the key assertion that approves removing key id
// (PurposeRemoveKey) and nothing else.
func (s *Service) BeginRemoveKey(sess model.Session, user model.User, id string) (string, RequestOptions, error) {
	return s.BeginBound(sess, user, PurposeRemoveKey, []byte(id))
}

// RemoveKey removes one of the session user's keys: it can no longer sign
// in, and sessions it signed in end. The row stays, so audit records and
// nodes that name the key still resolve. It needs ap, an assertion by one
// of the user's keys made for removing this key (BeginRemoveKey), and
// refuses to remove the user's last usable key. signedOut reports whether
// the session making the request was one of those ended.
func (s *Service) RemoveKey(sess model.Session, id string, ap Approval) (signedOut bool, err error) {
	approver, err := s.Approve(sess, ap, PurposeRemoveKey, []byte(id))
	if err != nil {
		return false, err
	}
	err = s.Store.Update(approver, "credential.remove", func(tx *store.Tx) error {
		if !s.Stands(tx, approver) {
			return ErrSignInFailed
		}
		c, err := ownKey(tx, sess, id)
		if err != nil {
			return err
		}
		// "Usable" is for this user as they are now: under the enforced
		// hardware-key rule a superadmin's passkey signs nobody in, so it
		// is no reason to let their last hardware key go, and it can
		// always be removed itself.
		u, ok := store.Get(tx, db.Users, sess.UserID)
		if !ok {
			return ErrNoSession
		}
		if s.usableBy(tx, u, &c) {
			others := false
			for _, o := range s.Keys(tx, sess.UserID) {
				if o.ID != c.ID && s.usableBy(tx, u, &o) {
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
