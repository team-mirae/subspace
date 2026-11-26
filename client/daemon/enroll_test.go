// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/client/state"
	"github.com/team-mirae/subspace/core/api"
)

// fakeCoord is the coordinator's enrollment API as a node sees it: it
// certifies the identity key each request carries, once approved.
type fakeCoord struct {
	t        *testing.T
	srv      *httptest.Server
	caFile   string
	rootDER  []byte
	root     *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	coordKey ed25519.PublicKey

	mu       sync.Mutex
	reqs     []api.EnrollStart // by device number
	approved map[int]bool
	wrongKey bool // certify a key other than the request's
}

func newFakeCoord(t *testing.T) *fakeCoord {
	t.Helper()
	fc := &fakeCoord{t: t, approved: map[int]bool{}}
	fc.rootKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test mesh root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	var err error
	if fc.rootDER, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &fc.rootKey.PublicKey, fc.rootKey); err != nil {
		t.Fatal(err)
	}
	fc.root, _ = x509.ParseCertificate(fc.rootDER)
	fc.coordKey, _, _ = ed25519.GenerateKey(rand.Reader)

	mux := http.NewServeMux()
	mux.HandleFunc("POST "+api.PathEnrollStart, fc.start)
	mux.HandleFunc("POST "+api.PathEnrollPoll, fc.poll)
	fc.srv = httptest.NewTLSServer(mux)
	t.Cleanup(fc.srv.Close)
	fc.caFile = filepath.Join(t.TempDir(), "ca.pem")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fc.srv.Certificate().Raw})
	if err := os.WriteFile(fc.caFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	return fc
}

func (fc *fakeCoord) start(w http.ResponseWriter, r *http.Request) {
	var req api.EnrollStart
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	fc.mu.Lock()
	n := len(fc.reqs)
	fc.reqs = append(fc.reqs, req)
	fc.mu.Unlock()
	json.NewEncoder(w).Encode(api.EnrollStartResponse{DeviceCode: fmt.Sprintf("device-%d", n), UserCode: fmt.Sprintf("CODE-%04d", n),
		VerificationURL: fc.srv.URL + "/device", ExpiresAt: time.Now().Add(10 * time.Minute), Interval: 1,
		Fingerprint: api.CoordinatorFingerprint(fc.rootDER, fc.coordKey)})
}

func (fc *fakeCoord) poll(w http.ResponseWriter, r *http.Request) {
	var req api.EnrollPoll
	json.NewDecoder(r.Body).Decode(&req)
	var n int
	if _, err := fmt.Sscanf(req.DeviceCode, "device-%d", &n); err != nil {
		http.Error(w, "{}", http.StatusGone)
		return
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if n >= len(fc.reqs) || !fc.approved[n] {
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, `{"error":"waiting for approval"}`)
		return
	}
	pub, err := x509.ParsePKIXPublicKey(fc.reqs[n].IdentityKey)
	if err != nil {
		http.Error(w, "{}", http.StatusBadRequest)
		return
	}
	if fc.wrongKey {
		other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		pub = &other.PublicKey
	}
	fqdn := fc.reqs[n].Name + ".core.mesh.test"
	leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(100 + n)), Subject: pkix.Name{CommonName: fqdn}, DNSNames: []string{fqdn},
		NotBefore: time.Now().Add(-5 * time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, fc.root, pub, fc.rootKey)
	if err != nil {
		http.Error(w, "{}", http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(api.EnrollResult{NodeID: fmt.Sprintf("node%d", n), FQDN: fqdn, CertChain: [][]byte{der},
		RootCA: fc.rootDER, CoordinatorKey: fc.coordKey})
}

// approve approves the n-th enrollment request, as the user typing its code
// on the approval page does.
func (fc *fakeCoord) approve(n int) {
	fc.mu.Lock()
	fc.approved[n] = true
	fc.mu.Unlock()
}

func (fc *fakeCoord) requests() int {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return len(fc.reqs)
}

// testDaemon is a daemon with fresh state that never opens a datapath.
func testDaemon(t *testing.T) *Daemon {
	t.Helper()
	d, err := New(Config{StateDir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	d.openSession = func() (*session, error) { return nil, errors.New("no datapath in tests") }
	return d
}

func spki(t *testing.T, pub any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(der))[:16]
}

// certAndKey returns the SPKI hashes of the saved certificate and of the
// node's identity key.
func certAndKey(t *testing.T, d *Daemon) (cert, key string) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	leaf, err := d.st.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	id, err := d.st.Identity()
	if err != nil {
		t.Fatal(err)
	}
	return spki(t, leaf.PublicKey), spki(t, &id.PublicKey)
}

func waitEnrolled(d *Daemon, within time.Duration) bool {
	for end := time.Now().Add(within); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if d.Status().Enrolled {
			return true
		}
	}
	return false
}

// The lockout of macbook-neo on 2026-11-26: an enrollment was waiting for
// approval when the node was logged out (which makes new keys), and the next
// "subspace up" showed that same request again. Approving it stored a
// certificate for the old identity key next to the new one, so every mTLS
// call failed ("tls: error decrypting message"), and the coordinator's node
// record held the old WireGuard and ML-KEM keys too.
func TestLogoutEndsPendingEnrollment(t *testing.T) {
	fc := newFakeCoord(t)
	d := testDaemon(t)
	st, err := d.Up(fc.srv.URL, fc.caFile, "core", "macbook-neo", "")
	if err != nil || st.Enroll == nil {
		t.Fatalf("up: %v (pending %v)", err, st.Enroll)
	}
	first := st.Enroll.UserCode

	d.Logout() // the keys the first request was made with are gone
	if st := d.Status(); st.Enroll != nil {
		t.Errorf("logout left the enrollment %s pending", st.Enroll.UserCode)
	}
	st, err = d.Up(fc.srv.URL, fc.caFile, "core", "macbook-neo", "")
	if err != nil || st.Enroll == nil {
		t.Fatalf("up after logout: %v (pending %v)", err, st.Enroll)
	}
	if st.Enroll.UserCode == first {
		t.Errorf("up after logout shows the request made before it (%s), which carries the old keys", first)
	}

	// The request made before the logout is approved anyway (its code was
	// on the screen): nothing may come of it on this node.
	fc.approve(0)
	if waitEnrolled(d, 2500*time.Millisecond) {
		cert, key := certAndKey(t, d)
		t.Fatalf("enrolled from the request made before logout: certificate for key %s, node's identity key is %s", cert, key)
	}

	if fc.requests() != 2 {
		t.Fatalf("%d enrollment requests reached the coordinator, want 2 (one per up)", fc.requests())
	}
	fc.approve(1)
	if !waitEnrolled(d, 5*time.Second) {
		t.Fatalf("not enrolled after approving the current request: %q", d.Status().Error)
	}
	if cert, key := certAndKey(t, d); cert != key {
		t.Fatalf("enrolled with a certificate for key %s, node's identity key is %s", cert, key)
	}
}

// A certificate for any key but this node's is refused and not saved,
// whatever made the coordinator send it.
func TestEnrollRefusesCertificateForAnotherKey(t *testing.T) {
	fc := newFakeCoord(t)
	fc.wrongKey = true
	d := testDaemon(t)
	if _, err := d.Up(fc.srv.URL, fc.caFile, "core", "laptop", ""); err != nil {
		t.Fatal(err)
	}
	fc.approve(0)
	var st Status
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if st = d.Status(); st.Enroll == nil {
			break
		}
	}
	if st.Enrolled || st.Enroll != nil {
		t.Fatalf("enrolled=%v pending=%v after a certificate for another key", st.Enrolled, st.Enroll)
	}
	if !strings.Contains(st.Error, "not for this node's key") {
		t.Fatalf("error %q doesn't say what is wrong", st.Error)
	}
	// Nothing of it reached the disk.
	if saved, err := state.Load(d.cfg.StateDir); err != nil || saved.Enrolled || len(saved.CertChain) != 0 {
		t.Fatalf("state on disk after a refused enrollment: enrolled=%v chain=%d err=%v", saved.Enrolled, len(saved.CertChain), err)
	}
}

// A state file that already holds a certificate for another key (written
// by a client from before this check) says so, instead of failing every
// TLS handshake with the coordinator.
func TestStartRefusesCertificateForAnotherKey(t *testing.T) {
	fc := newFakeCoord(t)
	d := testDaemon(t)
	opened := false
	d.openSession = func() (*session, error) { opened = true; return nil, errors.New("no datapath in tests") }
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "n.core.mesh.test"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, fc.root, &other.PublicKey, fc.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.st.Enrolled, d.st.Up, d.st.Name, d.st.CertChain = true, true, "n", [][]byte{der}
	d.startLocked()
	d.mu.Unlock()
	if opened {
		t.Fatal("the tunnel was started with a certificate for another key")
	}
	if st := d.Status(); !strings.Contains(st.Error, "not for this node's key") || !strings.Contains(st.Error, "subspace logout") {
		t.Fatalf("error %q doesn't say what is wrong and what to do", st.Error)
	}
}
