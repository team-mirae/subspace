// SPDX-License-Identifier: BSD-2-Clause

package auth

import (
	"slices"
	"sync"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// Every lookup of a user by name or of a credential by user or by id used
// to decode the whole table: sign-in begin, sign-in finish, the account
// page, the sunset status. A table inflated by one member (finding #44)
// then made each unauthenticated sign-in begin cost over 100 ms. The two
// tables are instead read once per version of them (store.TableVersion),
// each row decoded once for as long as it stands (store.Rows), and looked
// up in maps.

// tableCache holds what was built from one table at one version of it.
type tableCache[V any] struct {
	mu  sync.Mutex
	ok  bool
	ver uint64
	val V
}

// cached returns build's result for table t as r sees it, building it only
// when the table changed since the last call. A transaction that has
// written to the table sees rows no version describes: it gets its own,
// uncached.
func cached[Row, V any](c *tableCache[V], r store.Reader, t *store.Table[Row], build func([]*Row) V) V {
	ver, ok := store.TableVersion(r, t)
	if !ok {
		return build(store.Rows(r, t))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ok && c.ver == ver {
		return c.val
	}
	v := build(store.Rows(r, t))
	if !c.ok || ver > c.ver {
		c.ok, c.ver, c.val = true, ver, v
	}
	return v
}

// credIndex is the credential table by row id, by user and by WebAuthn
// credential id. Its rows are the store's shared ones and never modified:
// lookups return copies.
type credIndex struct {
	byID   map[string]*model.Credential
	byUser map[string][]*model.Credential // every status, in row id order
	byRaw  map[string]*model.Credential   // rawKey(rp id, credential id)
}

func rawKey(rpID string, credentialID []byte) string { return rpID + "\x00" + string(credentialID) }

func buildCredIndex(rows []*model.Credential) *credIndex {
	ix := &credIndex{byID: make(map[string]*model.Credential, len(rows)), byUser: map[string][]*model.Credential{}, byRaw: make(map[string]*model.Credential, len(rows))}
	for _, c := range rows {
		ix.byID[c.ID] = c
		ix.byUser[c.UserID] = append(ix.byUser[c.UserID], c)
		ix.byRaw[rawKey(c.RPID, c.CredentialID)] = c
	}
	return ix
}

func cloneCred(c *model.Credential) model.Credential {
	out := *c
	out.CredentialID, out.PublicKey, out.AAGUID = slices.Clone(c.CredentialID), slices.Clone(c.PublicKey), slices.Clone(c.AAGUID)
	return out
}

func (s *Service) credIndex(r store.Reader) *credIndex {
	return cached(&s.creds, r, db.Credentials, buildCredIndex)
}

// credentialsOfUser returns every key the user ever registered that keep
// accepts (nil: all), in row id order.
func (s *Service) credentialsOfUser(r store.Reader, userID string, keep func(*model.Credential) bool) []model.Credential {
	var out []model.Credential
	for _, c := range s.credIndex(r).byUser[userID] {
		if keep == nil || keep(c) {
			out = append(out, cloneCred(c))
		}
	}
	return out
}

// credentialByRawID finds the credential a browser's assertion names.
func (s *Service) credentialByRawID(r store.Reader, rpID string, rawID []byte) (model.Credential, bool) {
	c, ok := s.credIndex(r).byRaw[rawKey(rpID, rawID)]
	if !ok {
		return model.Credential{}, false
	}
	return cloneCred(c), true
}

// userIndex is the user table by username.
type userIndex struct {
	byName map[string]*model.User
	all    []*model.User // in row id order
}

func buildUserIndex(rows []*model.User) *userIndex {
	ix := &userIndex{byName: make(map[string]*model.User, len(rows)), all: rows}
	for _, u := range rows {
		ix.byName[u.Username] = u
	}
	return ix
}

func cloneUser(u *model.User) model.User {
	out := *u
	out.Roles, out.EnrollTranches = slices.Clone(u.Roles), slices.Clone(u.EnrollTranches)
	return out
}

func (s *Service) userIndex(r store.Reader) *userIndex {
	return cached(&s.users, r, db.Users, buildUserIndex)
}

// userNamed finds a user by username.
func (s *Service) userNamed(r store.Reader, name string) (model.User, bool) {
	u, ok := s.userIndex(r).byName[name]
	if !ok {
		return model.User{}, false
	}
	return cloneUser(u), true
}
