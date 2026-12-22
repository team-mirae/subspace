// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"testing"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
)

// Only a route whose access mode is public lets a stranger's request reach
// the service behind it: no other mode does, one this gate has never heard
// of included, whatever the request claims about who sent it.
func TestOnlyPublicRoutesLetStrangersIn(t *testing.T) {
	const host = "app.midway.test"
	claims := map[string]map[string]string{
		"nothing":              nil,
		"a navigation":         {"Accept": "text/html", "Sec-Fetch-Mode": "navigate"},
		"a made-up session":    {"Cookie": sessionCookie + "=eyJzdWIiOiJ1MSJ9.AAAA"},
		"an empty session":     {"Cookie": sessionCookie + "="},
		"the gate's own names": {"Midway-User": "alice", "Midway-Client-Ip": "127.0.0.1", "X-Forwarded-For": "127.0.0.1", "Forwarded": "for=127.0.0.1"},
	}
	for _, mode := range []string{model.AccessPublic, model.AccessUser, model.AccessMesh, "", "Public", "public ", "none"} {
		for claim, hdr := range claims {
			for _, method := range []string{"GET", "POST"} {
				w := newWorld(t, api.GateRoute{Host: host, Access: mode, Paths: []string{"/"}, Methods: []string{"GET", "POST"}})
				code := w.do(method, host, "/", hdr, "").Code
				if reached := w.hits.Load() != 0; reached != (mode == model.AccessPublic) {
					t.Errorf("access %q, %s with %s: %d, reached the service: %v", mode, method, claim, code, reached)
				}
			}
		}
	}
}
