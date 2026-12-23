// SPDX-License-Identifier: BSD-2-Clause

package coord

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// A node is renamed by an admin (master node rename), by the node itself
// (api.PathRename: its owner runs subspace rename on it), or by its owner
// on the account page, with a key touch made for that rename. RenameNode
// does the rename for all three, in the caller's transaction, under the
// audit action "node.rename".

// Why a rename was refused. The errors returned wrap one of these, and
// their text is worded for whoever asked.
var (
	// ErrNameInvalid: no node may have the name (validate.NodeName).
	ErrNameInvalid = db.ErrNodeNameInvalid
	// ErrNameTaken: another node, a tranche or a DNS record has the name.
	ErrNameTaken = db.ErrNodeNameTaken
	// ErrNoSuchNode: the node doesn't exist, or isn't the caller's.
	ErrNoSuchNode = errors.New("no such node")
	// ErrRenameRefused: the node is one its owner can't rename (a relay, a
	// midway host, or one that is not active).
	ErrRenameRefused = errors.New("this node can't be renamed by its owner")
	// ErrRenameTooOften: the node was renamed too often lately.
	ErrRenameTooOften = errors.New("this node was renamed too often lately; try again later")
	// ErrNameTries: the user asked for too many names in a short time.
	ErrNameTries = errors.New("you tried too many names in a short time; try again in a few minutes")
)

// renameError is a refused rename: its text for the caller, and the kind.
type renameError struct {
	kind error
	msg  string
	// wait, of ErrRenameTooOften, is how long until a rename may go
	// through (zero: not known).
	wait time.Duration
}

func (e *renameError) Error() string { return e.msg }
func (e *renameError) Unwrap() error { return e.kind }

// RenameNode gives node id the name name, in tx, and returns the node as
// it was. A node that has the name already is left alone. Otherwise its
// certificates are revoked at once: they name the old FQDN, which the next
// node of the same owner may take right away (finding #49); from other
// owners' nodes the old name is kept for NameHold, as the host may answer
// to it that long (db.NameHeld). The node renews into the new name
// on its next call (every call but a renewal is answered 409 until then).
// The name is checked as the store checks it at commit (db.CheckNodeName),
// so a refusal comes with its reason.
func RenameNode(tx *store.Tx, id, name string) (model.Node, error) {
	n, ok := store.Get(tx, db.Nodes, id)
	if !ok {
		return model.Node{}, ErrNoSuchNode
	}
	old := n
	if n.Name == name {
		return old, nil
	}
	if err := db.CheckNodeName(tx, &n, name); err != nil {
		return old, err
	}
	n.RetireCerts(tx.Now(), tx.Now().Add(ca.LeafLifetime))
	n.HoldName(name, tx.Now(), tx.Now().Add(NameHold))
	n.Name = name
	return old, store.Put(tx, db.Nodes, n)
}

// checkOwnRename checks that user userID may rename node id to name
// themselves (from the node, or on the account page): the node is theirs,
// active, and no relay or midway host, which only admins rename; the name is
// one it may take; and the certificates the rename revokes can be issued
// again (roomToRename). A name held by another user's node, by a
// tranche or by a DNS record gets one answer, as at enrollment: separate
// ones would let any member map every node and tranche name (finding #85).
func checkOwnRename(r store.Reader, id, userID, name string, now time.Time) (model.Node, model.Tranche, error) {
	n, t, ok := nodeAndTranche(r, id)
	if !ok || n.OwnerUserID != userID {
		return n, t, ErrNoSuchNode
	}
	switch {
	case t.Relay || t.Gate:
		return n, t, &renameError{kind: ErrRenameRefused, msg: "relays and midway hosts are renamed by an admin (master node rename)"}
	case !nodeActive(r, &n, now):
		return n, t, &renameError{kind: ErrRenameRefused, msg: "this node is not active (suspended, or its keys have expired); ask an admin"}
	case n.Name == name:
		return n, t, nil
	}
	if len(store.Filter(r, db.Nodes, func(o *model.Node) bool { return o.Name == name && o.OwnerUserID == userID })) > 0 {
		return n, t, &renameError{kind: ErrNameTaken, msg: fmt.Sprintf("you already have a node named %q", name)}
	}
	if err := db.CheckNodeName(r, &n, name); err != nil {
		if errors.Is(err, ErrNameTaken) {
			return n, t, &renameError{kind: ErrNameTaken, msg: fmt.Sprintf("the name %q is taken; pick another", name)}
		}
		return n, t, err
	}
	return n, t, roomToRename(r, &n, now)
}

// allowRename checks that user userID may rename node id to name now, and
// takes the rename from the limits on both, unless the node has the name
// already. What is refused for another reason costs nothing.
func (c *Coordinator) allowRename(id, userID, name string) error {
	var err error
	var same bool
	c.Store.View(func(v *store.View) error {
		var n model.Node
		n, _, err = checkOwnRename(v, id, userID, name, c.Now())
		same = n.Name == name
		return nil
	})
	if err != nil || same {
		return err
	}
	// The node's own limit first: a node that is over it takes nothing from
	// what its owner's other nodes have left.
	if ok, wait := c.take(limitRenamed, id); !ok {
		return &renameError{kind: ErrRenameTooOften, msg: ErrRenameTooOften.Error(), wait: wait}
	}
	if ok, wait := c.take(limitRenamedOwner, userID); !ok {
		return &renameError{kind: ErrRenameTooOften, msg: "the nodes of this owner were renamed too often lately; try again later", wait: wait}
	}
	return nil
}

// renameOwn renames node id for its owner userID, in tx (checkOwnRename,
// then RenameNode), and returns the node as it was and its tranche.
func renameOwn(tx *store.Tx, id, userID, name string) (model.Node, model.Tranche, error) {
	n, t, err := checkOwnRename(tx, id, userID, name, tx.Now())
	if err != nil {
		return n, t, err
	}
	old, err := RenameNode(tx, id, name)
	if errors.Is(err, ErrNameTaken) {
		// Checked above; this is a race with another commit.
		err = &renameError{kind: ErrNameTaken, msg: fmt.Sprintf("the name %q is taken; pick another", name)}
	}
	return old, t, err
}

// handleRename renames the calling node (api.PathRename). Which node is
// the client certificate's to say, never the request's.
func (c *Coordinator) handleRename(w http.ResponseWriter, r *http.Request) {
	an := callerNode(r)
	if !an.strict {
		apiErr(w, http.StatusConflict, errors.New("node identity changed; renew the node certificate"))
		return
	}
	var req api.RenameRequest
	if err := readJSON(w, r, &req); err != nil {
		apiErr(w, http.StatusBadRequest, errors.New("malformed request"))
		return
	}
	var old model.Node
	var t model.Tranche
	err := c.allowRename(an.id.NodeID, an.id.OwnerID, req.Name)
	if err == nil {
		err = c.Store.Update(nodeActor(an), "node.rename", func(tx *store.Tx) error {
			var err error
			old, t, err = renameOwn(tx, an.id.NodeID, an.id.OwnerID, req.Name)
			return err
		})
	}
	if err != nil {
		// Not 409, which tells a node to renew first, whatever the call
		// (client/daemon's session.call).
		code := http.StatusInternalServerError
		switch {
		case errors.Is(err, ErrRenameTooOften):
			var re *renameError
			wait := time.Hour
			if errors.As(err, &re) && re.wait > 0 {
				wait = re.wait
			}
			tooManyFor(w, wait, err)
			return
		case errors.Is(err, store.ErrBudget):
			tooManyFor(w, budgetWait, errNodesBudget)
			return
		case errors.Is(err, ErrNameInvalid):
			code = http.StatusBadRequest
		case errors.Is(err, ErrNameTaken), errors.Is(err, ErrRenameRefused), errors.Is(err, ErrNoSuchNode):
			code = http.StatusForbidden
		}
		if code == http.StatusInternalServerError {
			err = c.publicErr("rename", err)
		}
		apiErr(w, code, err)
		return
	}
	n := old
	n.Name = req.Name
	writeJSON(w, http.StatusOK, api.RenameResponse{OldName: old.Name, Name: n.Name, FQDN: c.FQDN(n, t)})
}

// renameBinding is what an approval of renaming node id to name is bound
// to: both, each with its length.
func renameBinding(id, name string) []byte {
	var b []byte
	for _, s := range []string{id, name} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	return b
}

// BeginRenameNode starts the key assertion that approves renaming node id
// to name (auth.PurposeRenameNode), and nothing else. What can be checked
// first is: a rename that would be refused asks for no touch.
func (c *Coordinator) BeginRenameNode(sess model.Session, user model.User, id, name string) (string, auth.RequestOptions, error) {
	if sess.UserID != user.ID {
		return "", auth.RequestOptions{}, auth.ErrNoSession
	}
	// What is refused here says that the name exists, whoever has it and
	// wherever it is, before any touch. So a user asks for a few names at a
	// time, free ones counted too: the page must not answer for a word
	// list, with the names of nodes, tranches and DNS records that the user
	// is shown nowhere (round 10).
	if ok, _ := c.take(limitNameAsk, user.ID); !ok {
		return "", auth.RequestOptions{}, ErrNameTries
	}
	var err error
	c.Store.View(func(v *store.View) error {
		_, _, err = checkOwnRename(v, id, user.ID, name, c.Now())
		return nil
	})
	if err != nil {
		return "", auth.RequestOptions{}, err
	}
	return c.Auth.BeginBound(sess, user, auth.PurposeRenameNode, renameBinding(id, name))
}

// RenameOwnNode renames node id, one of the session user's, to name on ap:
// an assertion by one of the user's keys made for this rename
// (BeginRenameNode). A session alone renames nothing, however fresh. It
// returns the node's old name. Renames of one node share a limit with the
// node's own (limitRenamed), so its owner can't rename it faster than it can
// renew.
func (c *Coordinator) RenameOwnNode(sess model.Session, user model.User, id, name string, ap auth.Approval) (string, error) {
	if sess.UserID != user.ID {
		return "", auth.ErrNoSession
	}
	actor, err := c.Auth.Approve(sess, ap, auth.PurposeRenameNode, renameBinding(id, name))
	if err != nil {
		return "", err
	}
	if testHookApproved != nil {
		testHookApproved()
	}
	if err := c.allowRename(id, user.ID, name); err != nil {
		return "", err
	}
	var old model.Node
	err = c.Store.Update(actor, "node.rename", func(tx *store.Tx) error {
		if !c.Auth.Stands(tx, actor) {
			return auth.ErrSignInFailed
		}
		var err error
		old, _, err = renameOwn(tx, id, user.ID, name)
		return err
	})
	return old.Name, err
}
