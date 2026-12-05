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

// clear forgets every token (logout).
func (w *sshWindows) clear() {
	w.mu.Lock()
	w.m = nil
	w.mu.Unlock()
}

// SSHCertFor asks the coordinator for an SSH user certificate on behalf of
// the local user uid (-1: unknown, which gets no touch window). A window
// token in the request is ignored: only the daemon's own record of what
// this uid was given counts.
func (d *Daemon) SSHCertFor(uid int, req api.SSHCertRequest) (*api.SSHCertResponse, error) {
	req.WindowToken = ""
	if uid >= 0 && req.Approval == "" {
		req.WindowToken = d.sshWin.get(uid, req, time.Now())
	}
	resp, err := d.SSHCert(req)
	if err != nil || resp == nil {
		return resp, err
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
