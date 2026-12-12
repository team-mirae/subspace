// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// A rename is asked with the node's own certificate, and the certificate is
// renewed into the new name at once: the old one names the old name and
// was revoked by the rename.
func TestRenameRenewsIntoNewName(t *testing.T) {
	tc := newTestCoord(t)
	d, _, serial := coordSession(t, tc, time.Now().Add(6*24*time.Hour))
	res, renewed, err := d.Rename("desk-1")
	if err != nil {
		t.Fatal(err)
	}
	if res.OldName != "laptop" || res.Name != "desk-1" || !renewed {
		t.Fatalf("rename: %+v renewed=%v", res, renewed)
	}
	if got := stateSerial(t, d); got == serial {
		t.Fatal("the certificate was not renewed")
	}
	d.mu.Lock()
	name, fqdn := d.st.Name, d.st.FQDN
	d.mu.Unlock()
	if name != "desk-1" || fqdn != "desk-1.core."+meshDomain {
		t.Fatalf("state after the rename: name %q fqdn %q", name, fqdn)
	}
}

// A name the coordinator would refuse anyway isn't sent.
func TestRenameChecksTheNameFirst(t *testing.T) {
	tc := newTestCoord(t)
	d, _, _ := coordSession(t, tc, time.Now().Add(6*24*time.Hour))
	for _, name := range []string{"", "Studio", "wpad", "a.b"} {
		if _, _, err := d.Rename(name); err == nil {
			t.Errorf("rename %q accepted", name)
		}
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.renamedTo != "" {
		t.Fatalf("a refused name reached the coordinator: %q", tc.renamedTo)
	}
}

// A coordinator older than the rename call says so plainly.
func TestRenameOldCoordinator(t *testing.T) {
	tc := newTestCoord(t)
	d, _, _ := coordSession(t, tc, time.Now().Add(6*24*time.Hour))
	tc.srv.Config.Handler = http.NotFoundHandler()
	_, _, err := d.Rename("desk-1")
	if err == nil || !strings.Contains(err.Error(), "can't rename") {
		t.Fatalf("rename at an old coordinator: %v", err)
	}
}
