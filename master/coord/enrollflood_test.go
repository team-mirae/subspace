// SPDX-License-Identifier: BSD-2-Clause

package coord_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/store"
)

// signedStart is an enrollment request signed by a new identity key.
func signedStart(name string) (api.EnrollStart, *ecdsa.PrivateKey) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pkix, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	wg := make([]byte, 32)
	rand.Read(wg)
	req := api.EnrollStart{Name: name, Tranche: "core", OS: "linux", Arch: "arm64", WGPublicKey: wg,
		MLKEMStatic: newKEMKey(), IdentityKey: pkix}
	return signed(k, req), k
}

// startFrom posts an enrollment start as a client at addr would.
func startFrom(w *world, req api.EnrollStart, addr string) (int, api.EnrollStartResponse) {
	b, _ := json.Marshal(req)
	r, _ := http.NewRequest("POST", w.srv.URL+api.PathEnrollStart, bytes.NewReader(b))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Test-Remote-Addr", addr)
	resp, err := w.srv.Client().Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out api.EnrollStartResponse
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// One signed request, replayed from every /64 of one /48, can't push a
// user's request out of the table: a copy of a waiting request is refused,
// and a /48 gets only a few starts.
func TestEnrollFloodFromOneSlash48(t *testing.T) {
	w := setup(t)
	legitReq, _ := signedStart("laptop")
	code, legit := startFrom(w, legitReq, "198.51.100.7:4000")
	if code != 200 {
		t.Fatalf("legitimate start: %d", code)
	}
	if code, _ := startFrom(w, legitReq, "198.51.100.7:4001"); code != http.StatusConflict {
		t.Fatalf("the same signed request again: %d, want 409", code)
	}
	junk, _ := signedStart("junk") // one signature, replayed
	codes := map[int]int{}
	for i := range 1100 {
		code, _ := startFrom(w, junk, fmt.Sprintf("[2001:db8:77:%x::1]:5000", i))
		codes[code]++
	}
	if codes[http.StatusOK] > 1 {
		t.Fatalf("one signed request accepted %d times from one /48: %v", codes[http.StatusOK], codes)
	}
	// Fresh signatures from that /48: a few, then the /48 is limited.
	ok := 0
	for i := range 200 {
		req, _ := signedStart(fmt.Sprintf("junk%d", i))
		if code, _ := startFrom(w, req, fmt.Sprintf("[2001:db8:77:%x::1]:5000", 0x1000+i)); code == 200 {
			ok++
		}
	}
	if ok > 12 {
		t.Fatalf("%d fresh starts accepted from one /48", ok)
	}
	t.Logf("starts from one /48: one body replayed %v; 200 fresh ones: %d accepted", codes, ok)
	// The user's request is still there to be approved.
	if info, still := w.c.LookupEnrollment(legit.UserCode); !still || info.Name != "laptop" {
		t.Fatal("the legitimate request was pushed out")
	}
}

// Requests from many /64s of one /48 count against that /48: without the
// rate limit (it is per address and per network too), the table still
// holds only maxPendingPerNet of them, and a fresh request elsewhere fits.
func TestEnrollPendingCapPerNetwork(t *testing.T) {
	w := setup(t)
	accepted := 0
	for i := range 100 {
		req, _ := signedStart(fmt.Sprintf("n%d", i))
		if _, err := w.c.StartEnrollment(req, fmt.Sprintf("2001:db8:77:%x::1", i)); err == nil {
			accepted++
		} else if !errors.Is(err, coord.ErrEnrollBusy) {
			t.Fatal(err)
		}
	}
	if accepted != 40 {
		t.Fatalf("%d requests from one /48 wait, want 40", accepted)
	}
	// Two addresses of one /64 are one client.
	for i := range 12 {
		req, _ := signedStart(fmt.Sprintf("h%d", i))
		_, err := w.c.StartEnrollment(req, fmt.Sprintf("2001:db8:99::%x", i+1))
		if i < 10 && err != nil || i >= 10 && !errors.Is(err, coord.ErrEnrollBusy) {
			t.Fatalf("request %d from one /64: %v", i, err)
		}
	}
	req, _ := signedStart("laptop")
	if _, err := w.c.StartEnrollment(req, "198.51.100.7"); err != nil {
		t.Fatalf("a request from elsewhere: %v", err)
	}
}

// A device that starts over (a new signature with its key) replaces its
// waiting request; a copy of the request (its signature in either form)
// is refused.
func TestEnrollReplayAndRestart(t *testing.T) {
	w := setup(t)
	req, k := signedStart("laptop")
	first, err := w.c.StartEnrollment(req, "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.c.StartEnrollment(req, "203.0.113.9"); !errors.Is(err, coord.ErrEnrollReplay) {
		t.Fatalf("the same request again: %v", err)
	}
	// The other encoding of the same signature (s and n-s both verify).
	alt := req
	alt.Sig = otherS(t, req.Sig)
	h := sha256.Sum256(alt.SigningBytes())
	if !ecdsa.VerifyASN1(&k.PublicKey, h[:], alt.Sig) {
		t.Fatal("test: the other encoding does not verify")
	}
	if _, err := w.c.StartEnrollment(alt, "203.0.113.9"); !errors.Is(err, coord.ErrEnrollReplay) {
		t.Fatalf("the same signature in its other form: %v", err)
	}
	again := signed(k, req)
	second, err := w.c.StartEnrollment(again, "198.51.100.7")
	if err != nil {
		t.Fatalf("the device signing anew: %v", err)
	}
	if _, err := w.c.PollEnrollment(first.DeviceCode); !errors.Is(err, coord.ErrUnknownCode) {
		t.Fatalf("the device's old request: %v, want replaced", err)
	}
	if _, err := w.c.PollEnrollment(second.DeviceCode); !errors.Is(err, coord.ErrEnrollPending) {
		t.Fatal(err)
	}
}

// otherS returns the signature (r, n-s) for an ASN.1 signature (r, s).
func otherS(t *testing.T, sig []byte) []byte {
	t.Helper()
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sig, &rs); err != nil {
		t.Fatal(err)
	}
	rs.S = new(big.Int).Sub(elliptic.P256().Params().N, rs.S)
	b, err := asn1.Marshal(rs)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An approval holds its request: a flood that fills the table while the
// node is committed can't push it out, the device gets its certificate,
// and the approval sent again is answered with the same node.
func TestApprovalSurvivesFlood(t *testing.T) {
	w := setup(t)
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	w.setNow(func() time.Time { return time.Unix(0, clock.Load()) })
	req, k := signedStart("laptop")
	start, err := w.c.StartEnrollment(req, "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	sess, u := w.session() // (signing in commits: before the store is held)
	// Hold the store's writer while the approval is under way.
	inTx, release := make(chan struct{}), make(chan struct{})
	go w.c.Store.Update(host, "test.hold", func(*store.Tx) error {
		close(inTx)
		<-release
		return nil
	})
	<-inTx
	type result struct {
		n   model.Node
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := w.approve(sess, u, start.UserCode)
		done <- result{n, err}
	}()
	// Wait until the approval holds the request (it no longer shows on the
	// approval page), then fill the table from many networks, late enough
	// that every request may be dropped for room.
	for deadline := time.Now().Add(5 * time.Second); ; {
		if _, ok := w.c.LookupEnrollment(start.UserCode); !ok {
			break
		}
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("the approval never took the request")
		}
		time.Sleep(time.Millisecond)
	}
	clock.Add(int64(15 * time.Minute)) // past the request's own expiry, too
	for i := range 1100 {
		r, _ := signedStart(fmt.Sprintf("f%d", i))
		w.c.StartEnrollment(r, fmt.Sprintf("2001:db8:%x::1", i))
	}
	if _, err := w.c.PollEnrollment(start.DeviceCode); !errors.Is(err, coord.ErrEnrollPending) {
		t.Fatalf("poll while the approval commits: %v, want pending", err)
	}
	close(release)
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	res, err := w.c.PollEnrollment(start.DeviceCode)
	if err != nil {
		t.Fatalf("the device's poll after the approval: %v", err)
	}
	if res.NodeID != r.n.ID {
		t.Fatalf("result for %s, node %s", res.NodeID, r.n.ID)
	}
	leaf, _ := x509.ParseCertificate(res.CertChain[0])
	if !k.PublicKey.Equal(leaf.PublicKey) {
		t.Fatal("certificate for another key")
	}
	// The approval again (its answer was lost): the same node.
	n, err := w.approve(sess, u, start.UserCode)
	if err != nil || n.ID != r.n.ID {
		t.Fatalf("approval sent again: %v %v, want the same node", n.ID, err)
	}
	if _, err := w.c.PollEnrollment(start.DeviceCode); !errors.Is(err, coord.ErrUnknownCode) {
		t.Fatalf("result delivered twice: %v", err)
	}
}

// Enrollment keys: an ML-KEM key must parse as an ML-KEM-768 encapsulation
// key, and no node's keys may be another's.
func TestEnrollKeysChecked(t *testing.T) {
	w := setup(t)
	mac := w.enroll("mac", "core")
	req, k := signedStart("box1")
	bad := req
	bad.MLKEMStatic = bytes.Repeat([]byte{0xff}, model.KEMPublicKeySize) // ML-KEM coefficients >= q, not a P-521 point
	bad = signed(k, bad)
	if _, err := w.c.StartEnrollment(bad, "198.51.100.7"); err == nil || !strings.Contains(err.Error(), "static KEM") {
		t.Fatalf("a key that doesn't parse: %v", err)
	}
	var macNode model.Node
	w.c.Store.View(func(v *store.View) error {
		macNode, _ = store.Get(v, db.Nodes, mac.result.NodeID)
		return nil
	})
	for what, f := range map[string]func(*api.EnrollStart){
		"ML-KEM": func(r *api.EnrollStart) { r.MLKEMStatic = macNode.MLKEMStatic },
		"WG":     func(r *api.EnrollStart) { r.WGPublicKey = macNode.WGPublicKey },
	} {
		r, k := signedStart("box-" + strings.ToLower(what))
		f(&r)
		r = signed(k, r)
		start, err := w.c.StartEnrollment(r, "198.51.100.7")
		if err != nil {
			t.Fatal(err)
		}
		sess, u := w.session()
		_, err = w.approve(sess, u, start.UserCode)
		if err == nil || !strings.Contains(err.Error(), "key is another node's") || strings.Contains(err.Error(), mac.result.NodeID) {
			t.Fatalf("%s key of another node: %v", what, err)
		}
	}
}

// Node names that resolvers look up by themselves, or that are a tranche's
// name, can't be taken.
func TestReservedNodeNames(t *testing.T) {
	w := setup(t)
	for _, name := range []string{"wpad", "isatap", "localhost"} {
		r, _ := signedStart(name)
		if _, err := w.c.StartEnrollment(r, "198.51.100.7"); err == nil {
			t.Fatalf("%q accepted as a node name", name)
		}
	}
	r, _ := signedStart("edge") // a tranche's name
	start, err := w.c.StartEnrollment(r, "198.51.100.7")
	if err != nil {
		t.Fatal(err) // unauthenticated: tranche names aren't told
	}
	sess, u := w.session()
	if _, err := w.approve(sess, u, start.UserCode); err == nil || !strings.Contains(err.Error(), "can't be approved") {
		t.Fatalf("a node named like a tranche: %v", err)
	}
	// A top-level domain's name is refused at the start, with a name to
	// take instead; names that only contain one are fine.
	for _, name := range []string{"com", "dev", "web"} {
		r, _ := signedStart(name)
		_, err := w.c.StartEnrollment(r, "198.51.100.7")
		if err == nil || !strings.Contains(err.Error(), "top-level domain") || !strings.Contains(err.Error(), name+"-1") {
			t.Fatalf("%q as a node name: %v", name, err)
		}
	}
	r, _ = signedStart("dev-1")
	if _, err := w.c.StartEnrollment(r, "198.51.100.7"); err != nil {
		t.Fatalf("dev-1 refused: %v", err)
	}
	// A relay has no name in the mesh's DNS, so it may be named like one.
	w.enrollRelay("aws")
	// Nor can a tranche take a node's name.
	w.enroll("lab", "core")
	if _, err := w.c.AddTranche(host, coord.TrancheSpec{Name: "lab", Level: 1}); err == nil {
		t.Fatal("a tranche took a node's name")
	}
}
