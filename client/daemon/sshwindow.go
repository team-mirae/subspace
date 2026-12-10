// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"strconv"
	"sync"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// A certificate approved by a touch comes with a window token: presented
// again, it gets the same login certified without a new touch until ten
// minutes after the touch (spec §7). The daemon keeps that token for the
// local user who asked, keyed by the caller's uid from the socket's peer
// credentials, and never hands it out: another local user of the CLI
// socket, asking for the same login, gets no token added and must have
// their own request approved.
type sshWindows struct {
	mu sync.Mutex
	m  map[string]sshWindowTok
	// pending: touch approval id -> the local user it was given to.
	pending map[string]sshPending
}

type sshWindowTok struct {
	tok   string
	until time.Time
}

// sshWindowLife is how long the daemon keeps a token: the coordinator's
// window is never longer.
const (
	sshWindowLife = 10 * time.Minute
	maxSSHWindows = 64
)

func sshWindowKey(uid int, req api.SSHCertRequest) string {
	return strconv.Itoa(uid) + "\x00" + req.Target + "\x00" + req.Principal
}

// get returns uid's token for this login, if it has one.
func (w *sshWindows) get(uid int, req api.SSHCertRequest, now time.Time) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	k := sshWindowKey(uid, req)
	t, ok := w.m[k]
	if !ok {
		return ""
	}
	if !now.Before(t.until) {
		delete(w.m, k)
		return ""
	}
	return t.tok
}

// put keeps uid's token for this login.
func (w *sshWindows) put(uid int, req api.SSHCertRequest, tok string, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.m == nil {
		w.m = map[string]sshWindowTok{}
	}
	var oldest string
	for k, t := range w.m {
		if !now.Before(t.until) {
			delete(w.m, k)
		} else if oldest == "" || t.until.Before(w.m[oldest].until) {
			oldest = k
		}
	}
	if len(w.m) >= maxSSHWindows {
		delete(w.m, oldest)
	}
	w.m[sshWindowKey(uid, req)] = sshWindowTok{tok: tok, until: now.Add(sshWindowLife)}
}

// drop forgets uid's token for this login (it no longer works).
func (w *sshWindows) drop(uid int, req api.SSHCertRequest) {
	w.mu.Lock()
	delete(w.m, sshWindowKey(uid, req))
	w.mu.Unlock()
}

// clear forgets every token and pending approval (logout).
func (w *sshWindows) clear() {
	w.mu.Lock()
	w.m, w.pending = nil, nil
	w.mu.Unlock()
}

// A pending touch approval's id is in the URL the CLI prints, so other
// local users can come to know it. The daemon therefore remembers which
// local user each id was given to and passes an id on to the coordinator
// only for that user: anyone else who presents it is
// treated as asking anew and gets an approval of their own. Each user's
// newest maxSSHPendingPerUID ids are kept, for sshPendingLife (the
// coordinator's approvals last three minutes), so one user's requests
// can't push another's ids out of this table either.
const (
	maxSSHPendingPerUID = 4
	sshPendingLife      = 5 * time.Minute
)

type sshPending struct {
	uid   int
	until time.Time
}

// notePending records that the approval id was given to uid.
func (w *sshWindows) notePending(uid int, id string, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pending == nil {
		w.pending = map[string]sshPending{}
	}
	if p, ok := w.pending[id]; ok && p.uid == uid {
		return // a poll: the id's time is the coordinator's, not ours to extend
	}
	var mine int
	var oldest string
	for k, p := range w.pending {
		if !now.Before(p.until) {
			delete(w.pending, k)
		} else if p.uid == uid {
			mine++
			if oldest == "" || p.until.Before(w.pending[oldest].until) {
				oldest = k
			}
		}
	}
	if mine >= maxSSHPendingPerUID {
		delete(w.pending, oldest)
	}
	w.pending[id] = sshPending{uid: uid, until: now.Add(sshPendingLife)}
}

// ownsPending reports whether the approval id was given to uid.
func (w *sshWindows) ownsPending(uid int, id string, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	p, ok := w.pending[id]
	return ok && p.uid == uid && now.Before(p.until)
}

// dropPending forgets an approval id (it was used).
func (w *sshWindows) dropPending(id string) {
	w.mu.Lock()
	delete(w.pending, id)
	w.mu.Unlock()
}

// SSHCertFor asks the coordinator for an SSH user certificate on behalf of
// the local user uid (-1: unknown, which gets no touch window). A window
// token in the request is ignored: only the daemon's own record of what
// this uid was given counts. The same goes for a pending approval's id,
// and the coordinator is told which local user asks.
func (d *Daemon) SSHCertFor(uid int, req api.SSHCertRequest) (*api.SSHCertResponse, error) {
	now := time.Now()
	req.WindowToken, req.Requester = "", ""
	if uid >= 0 {
		req.Requester = "uid:" + strconv.Itoa(uid)
	}
	if req.Approval != "" && !d.sshWin.ownsPending(uid, req.Approval, now) {
		req.Approval = "" // not this user's: they ask anew
	}
	if uid >= 0 && req.Approval == "" {
		req.WindowToken = d.sshWin.get(uid, req, now)
	}
	resp, err := d.SSHCert(req)
	if err != nil || resp == nil {
		return resp, err
	}
	switch {
	case resp.Certificate != "" && req.Approval != "":
		d.sshWin.dropPending(req.Approval)
	case resp.Certificate == "" && resp.Approval != "":
		d.sshWin.notePending(uid, resp.Approval, now)
	}
	switch {
	case resp.WindowToken != "" && uid >= 0:
		d.sshWin.put(uid, req, resp.WindowToken, time.Now())
	case req.WindowToken != "" && resp.Certificate == "":
		d.sshWin.drop(uid, req) // the window is over
	}
	out := *resp
	out.WindowToken = "" // it stays here
	return &out, nil
}
