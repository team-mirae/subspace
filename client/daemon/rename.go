// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/team-mirae/subspace/client/control"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/validate"
)

// renameCallWait is how long a rename may take on the socket: the call
// itself, then the renewal into the new name.
const renameCallWait = 90 * time.Second

// Rename asks the coordinator to rename this node, then renews the node
// certificate: the one it has names the old name and was revoked with the
// rename. renewed reports whether that worked; if not, the next call to the
// coordinator renews (it is answered 409 until then).
func (d *Daemon) Rename(name string) (res *api.RenameResponse, renewed bool, err error) {
	if err := validate.NodeName(name); err != nil {
		return nil, false, err
	}
	s, err := d.session()
	if err != nil {
		return nil, false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var used *control.Client
	err = s.call(ctx, func(c *control.Client) (err error) {
		used = c
		res, err = c.Rename(ctx, name)
		return err
	})
	if he, ok := errors.AsType[*control.HTTPError](err); ok && (he.Status == http.StatusNotFound || he.Status == http.StatusMethodNotAllowed) {
		return nil, false, errors.New("the coordinator can't rename nodes yet (it is older than this client); ask an admin (master node rename)")
	}
	if err != nil {
		return nil, false, err
	}
	if res.OldName == res.Name {
		return res, true, nil
	}
	d.mu.Lock()
	d.st.Name = res.Name // what it enrolls as, should it enroll again
	d.mu.Unlock()
	rctx, rcancel := context.WithTimeout(context.Background(), renameCallWait-30*time.Second)
	defer rcancel()
	if err := s.renew(rctx, used); err != nil {
		d.log.Warn("renaming: the node certificate could not be renewed yet; the next call renews", "err", err)
		return res, false, nil
	}
	return res, true, nil
}
