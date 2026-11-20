// SPDX-License-Identifier: BSD-2-Clause

// Package hostctl implements the host-shell commands of hyperspace (spec §5:
// init, user add, register-link, status) and the local control socket that
// carries them to a running server, since only one process may hold the
// store. The socket is mode 0600 in a 0700 directory, so only the service
// user and root can use it: the same trust level as editing the store or
// .env directly (spec §3d: host access is the root of trust).
package hostctl

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/server/auth"
	"github.com/team-mirae/subspace/server/db"
	"github.com/team-mirae/subspace/server/store"
)

// Request is one command.
type Request struct {
	Cmd      string        `json:"cmd"`
	Username string        `json:"username,omitempty"`
	Admin    bool          `json:"admin,omitempty"`
	Display  string        `json:"display,omitempty"`
	TTL      time.Duration `json:"ttl,omitempty"`
	Caller   string        `json:"caller"` // host user, for the audit actor
}

// Response is the result.
type Response struct {
	Error   string             `json:"error,omitempty"`
	Link    string             `json:"link,omitempty"`
	Expires time.Time          `json:"expires,omitzero"`
	Status  *auth.SunsetStatus `json:"status,omitempty"`
	Seq     uint64             `json:"seq,omitempty"`
	Users   []UserSummary      `json:"users,omitempty"`
}

// UserSummary is a line in status output.
type UserSummary struct {
	Username string   `json:"username"`
	Roles    []string `json:"roles"`
	Status   string   `json:"status"`
	Keys     int      `json:"keys"`
	PQKeys   int      `json:"pq_keys"`
}

// Execute runs a command against the sign-in service.
func Execute(a *auth.Service, req Request) Response {
	actor := store.Actor{Host: "host:" + req.Caller}
	switch req.Cmd {
	case "user.add":
		roles := []string{model.RoleMember}
		if req.Admin {
			roles = []string{model.RoleAdmin}
		}
		err := a.Store.Update(actor, "user.add", func(tx *store.Tx) error {
			return store.Insert(tx, db.Users, model.User{
				ID: db.NewID(), Username: req.Username, DisplayName: req.Display,
				Status: model.UserActive, Roles: roles, CreatedAt: tx.Now(),
			})
		})
		if err != nil {
			return Response{Error: err.Error()}
		}
		fallthrough
	case "user.register-link":
		link, exp, err := a.NewRegistrationLink(actor, req.Username, req.TTL)
		if err != nil {
			return Response{Error: err.Error()}
		}
		return Response{Link: link, Expires: exp}
	case "status":
		st := a.SunsetStatus()
		r := Response{Status: &st, Seq: a.Store.Seq()}
		a.Store.View(func(v *store.View) error {
			for _, u := range store.List(v, db.Users) {
				us := UserSummary{Username: u.Username, Roles: u.Roles, Status: u.Status}
				for _, c := range store.Filter(v, db.Credentials, func(c *model.Credential) bool {
					return c.UserID == u.ID && c.Status == model.CredentialActive
				}) {
					us.Keys++
					if c.PQ() {
						us.PQKeys++
					}
				}
				r.Users = append(r.Users, us)
			}
			return nil
		})
		return r
	}
	return Response{Error: fmt.Sprintf("unknown command %q", req.Cmd)}
}

// Serve listens on the control socket at path and executes requests until
// the listener is closed.
func Serve(path string, a *auth.Service) (net.Listener, error) {
	os.Remove(path) // a stale socket from an unclean exit
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(30 * time.Second))
				var req Request
				if err := json.NewDecoder(bufio.NewReader(c)).Decode(&req); err != nil {
					json.NewEncoder(c).Encode(Response{Error: "bad request"})
					return
				}
				json.NewEncoder(c).Encode(Execute(a, req))
			}()
		}
	}()
	return l, nil
}

// ErrNoServer means no server is listening on the control socket.
var ErrNoServer = errors.New("hostctl: no running server")

// Call sends a request to a running server.
func Call(path string, req Request) (Response, error) {
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return Response{}, ErrNoServer
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return Response{}, err
	}
	var resp Response
	if err := json.NewDecoder(c).Decode(&resp); err != nil {
		return Response{}, err
	}
	return resp, nil
}
