// SPDX-License-Identifier: BSD-2-Clause

package web_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/webauthn/webauthntest"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// The account page's rename answers for a name before the touch: for 20
// names, and then with 429 for every name.
func TestRenameAnswersForAFewNames(t *testing.T) {
	h, c := newCoordHarness(t)
	h.signUp(webauthntest.New("127.0.0.1", h.origin, false), "")
	var mine model.Node
	if err := c.Store.Update(store.Actor{Host: "test"}, "node.add", func(tx *store.Tx) error {
		tr := store.List(tx, db.Tranches)[0]
		for _, t := range store.List(tx, db.Tranches) {
			if t.Name == "core" {
				tr = t
			}
		}
		ip, err := coord.AllocIP4(tx, tr)
		if err != nil {
			return err
		}
		mine = model.Node{ID: db.NewID(), OwnerUserID: store.List(tx, db.Users)[0].ID, TrancheID: tr.ID, Name: "mac", MeshIP4: ip,
			WGPublicKey: append(make([]byte, 31), 1), MLKEMStatic: make([]byte, model.KEMPublicKeySize),
			KeyExpiresAt: tx.Now().Add(90 * 24 * time.Hour), Status: model.NodeActive, CreatedAt: tx.Now()}
		return store.Insert(tx, db.Nodes, mine)
	}); err != nil {
		t.Fatal(err)
	}
	begin := func(name string) int {
		resp, _ := h.post("/api/nodes/rename/begin", map[string]string{"id": mine.ID, "name": name}, nil)
		return resp.StatusCode
	}
	if code := begin("desk-1"); code != http.StatusOK {
		t.Fatalf("a free name: %d", code)
	}
	codes := map[int]int{}
	for range 25 {
		codes[begin("core")]++ // the tranche's name
	}
	if codes[http.StatusConflict] != 19 || codes[http.StatusTooManyRequests] != 6 {
		t.Fatalf("25 times a taken name: %v, want 19 told and 6 refused as too many", codes)
	}
	if code := begin("desk-1"); code != http.StatusTooManyRequests {
		t.Fatalf("a free name after that: %d, want 429", code)
	}
}

// The home page says how long others have to wait for a renamed device's old
// name.
func TestHomeSaysHowLongANameIsKept(t *testing.T) {
	h, _ := newCoordHarness(t)
	h.signUp(webauthntest.New("127.0.0.1", h.origin, false), "")
	want := fmt.Sprintf("free for your other devices at once, and for those of others after %.0f hours", coord.NameHold.Hours())
	if resp, page := h.get("/home"); resp.StatusCode != http.StatusOK || !strings.Contains(page, want) {
		t.Fatalf("the home page (%d) doesn't say %q", resp.StatusCode, want)
	}
}
