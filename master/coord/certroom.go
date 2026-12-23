// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"fmt"
	"slices"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// How many unexpired certificates may be on record, node and service
// certificates, the revoked ones counted. A revoked certificate is in every
// network map and every relay and gate configuration until it expires, and
// every certificate may be revoked at any time, so these numbers bound that
// list. They are read off the store: a restart of the coordinator gives
// nobody more.
//
// At the bound no further service certificate is issued. Nothing else is
// refused for it: a renewal never is (a node has at most maxNodeCerts node
// certificates on record), and what revokes certificates always revokes all
// of them.
//
//   - One node: it may hold maxServiceCerts service certificates, and a
//     rename revokes them all. This is room for that many, made again after
//     each of two renames within the lifetime of a certificate.
//   - All nodes of one owner together: with model.MaxNodesPerUser nodes,
//     room for eight services on each, made again after every node was
//     renamed; or for eighteen on each and no rename. What such an owner can
//     add to the list at the most is this and the node certificates issued
//     once it is reached, about 3,150 serials in all or 110 kB
//     (TestMostOneOwnerAddsToTheRevokedList).
//
// The certificates of a deleted node count for nobody: only an admin deletes
// nodes.
const (
	maxCertsPerNode  = 256
	maxCertsPerOwner = 2048
)

// certsFull refuses a service certificate because of the certificates on
// record. ends is when the first of those expires.
type certsFull struct {
	msg  string
	ends time.Time
}

func (e *certsFull) Error() string {
	return e.msg + "; the first of them expires at " + e.ends.UTC().Format(time.RFC3339)
}

// certsOnRecord counts the unexpired certificates on record for n, revoked
// or not, each once. ends is when the first of them expires.
func certsOnRecord(n *model.Node, now time.Time) (count int, ends time.Time) {
	certs := n.LiveCerts(now, now.Add(ca.LeafLifetime)) // (those revoked are in it too, if the node still has them on its other lists)
	seen := make(map[string]struct{}, len(certs)+len(n.RevokedCerts))
	for _, c := range slices.Concat(certs, n.RevokedCerts) {
		if _, dup := seen[c.Serial]; dup || !now.Before(c.NotAfter) {
			continue
		}
		seen[c.Serial] = struct{}{}
		if ends.IsZero() || c.NotAfter.Before(ends) {
			ends = c.NotAfter
		}
	}
	return len(seen), ends
}

// certsOfOwner is certsOnRecord for all nodes of a user together.
func certsOfOwner(r store.Reader, owner string, now time.Time) (count int, ends time.Time) {
	for _, n := range store.Rows(r, db.Nodes) {
		if n.OwnerUserID != owner {
			continue
		}
		c, e := certsOnRecord(n, now)
		if count += c; c > 0 && (ends.IsZero() || e.Before(ends)) {
			ends = e
		}
	}
	return count, ends
}

// roomForCert refuses (certsFull) one more service certificate for n when
// the certificates on record for it, or for its owner's nodes together, are
// at their bound.
func roomForCert(r store.Reader, n *model.Node, now time.Time) error {
	if count, ends := certsOnRecord(n, now); count >= maxCertsPerNode {
		return &certsFull{fmt.Sprintf("this node has %d unexpired certificates on record, revoked ones included, and gets no more until some expire", count), ends}
	}
	if count, ends := certsOfOwner(r, n.OwnerUserID, now); count >= maxCertsPerOwner {
		return &certsFull{fmt.Sprintf("the nodes of this node's owner together have %d unexpired certificates on record, revoked ones included, and get no more until some expire", count), ends}
	}
	return nil
}

// roomToRename refuses (ErrRenameTooOften) a rename by the owner of n that
// would leave the node without certificates it needs: the rename revokes
// them all, and there has to be room to issue them again. Without that room
// the node could not renew, or its services would have no certificate until
// others expire. An admin's rename is not held to this.
func roomToRename(r store.Reader, n *model.Node, now time.Time) error {
	valid := func(list []model.IssuedCert) (count int) {
		for _, c := range list {
			if now.Before(c.NotAfter) {
				count++
			}
		}
		return count
	}
	// The renewal into the new name, and the next one, which may be due
	// before any of these expires.
	if valid(n.NodeCerts)+2 > maxNodeCerts {
		return &renameError{kind: ErrRenameTooOften, msg: ErrRenameTooOften.Error()}
	}
	again := valid(n.ServiceCerts)
	if again == 0 {
		return nil
	}
	if count, _ := certsOnRecord(n, now); count+again > maxCertsPerNode {
		return &renameError{kind: ErrRenameTooOften, msg: fmt.Sprintf("a rename revokes this node's %d service certificates, and it was renamed too often lately to be issued as many again; try again later", again)}
	}
	if count, _ := certsOfOwner(r, n.OwnerUserID, now); count+again > maxCertsPerOwner {
		return &renameError{kind: ErrRenameTooOften, msg: fmt.Sprintf("a rename revokes this node's %d service certificates, and its owner's nodes together have too many certificates on record to be issued as many again; try again later", again)}
	}
	return nil
}
