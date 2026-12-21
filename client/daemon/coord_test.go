// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// What a test coordinator makes of a node certificate, by its serial.
const (
	certRefused   = iota // 401 on every call: not on record (the zero value)
	certGood             // every call
	certRenewOnly        // 409 on every call but renew
)

// testCoord is the coordinator's node API as an enrolled node sees it:
// served under a certificate of the mesh root for the coordinator's mesh
// name, asking each caller for its node certificate. It long-polls syncs
// against the map it was given, renews certificates, and records what it
// was asked.
type testCoord struct {
	t   *testing.T
	pki *meshPKI
	srv *httptest.Server

	mu sync.Mutex
	// certs is the standing of each certificate serial (see certGood).
	certs map[string]int
	// strict: as a coordinator before v0.5.8, a renewal retires the
	// certificate it was asked with at once. Otherwise that one stays good.
	strict bool
	// caps: list the sync capabilities with every answer to a sync, as a
	// coordinator from v0.5.8 does, and send a map as what changed in the
	// one a sync names, if it was sent before.
	caps bool
	// hold is how long a sync with nothing new is held before its 204.
	hold time.Duration
	// current is the map nodes are sent when theirs is another version;
	// changed is closed when it is replaced.
	current *api.NetMap
	changed chan struct{}
	// onSync and onRenew, if set, may answer a call instead (nil: go on).
	onSync  func(n int, call syncCall) *answer
	onRenew func(n int, serial string) *answer
	// sent is how each map goes out (nil: signed as it is).
	sent func(call syncCall, m *api.NetMap) *api.NetMap

	syncs  []syncCall
	renews []string // the serial each renewal was asked with
	// reports are the reports held, by their hash; kemSent the nodes whose
	// ML-KEM key was sent in full.
	reports map[string]api.SyncRequest
	kemSent map[string]bool
	// signed are the maps sent, by their hash; changes, if set, may replace
	// what is sent for one of them.
	signed  map[string]*api.SignedNetMap
	changes func(delta []byte) []byte
	gates   []api.GateConfigRequest
	// gate answers gate calls (nil: 403).
	gate func(n int, req api.GateConfigRequest, r *http.Request) *answer
	// renamedTo is the node's name after a rename (empty: none yet);
	// renewals then issue the certificate for it.
	renamedTo string
}

// syncCall is one sync as the coordinator got it.
type syncCall struct {
	req    api.SyncRequest
	report api.SyncRequest // the report it stands for: req, or the one its hash names
	byHash bool            // the report came as its hash
	base   uint64          // the version of the map it names (0: none that was sent)
	serial string          // of the certificate it came with
	at     time.Time
}

// withKEM is m as it goes to the caller: as a coordinator from v0.5.8, with
// the ML-KEM keys this node was sent before named by their hash, if the
// caller reads hashes and didn't ask for the keys.
func (tc *testCoord) withKEM(call syncCall, m *api.NetMap) *api.NetMap {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	out := *m
	out.Peers = append([]api.Peer(nil), m.Peers...)
	byHash := tc.caps && api.HasCap(call.req.Caps, api.SyncCapKEMHash) && !call.req.NeedKEM
	if tc.kemSent == nil {
		tc.kemSent = map[string]bool{}
	}
	for i := range out.Peers {
		p := &out.Peers[i]
		if byHash && tc.kemSent[p.NodeID] {
			p.MLKEMHash, p.MLKEMStatic = api.KEMHash(p.MLKEMStatic), nil
		}
		tc.kemSent[p.NodeID] = true
	}
	return &out
}

// answer is an HTTP answer: a status, and a JSON body unless it is nil,
// with a Retry-After header if retryAfter is set. Status 0 is no answer:
// the request is aborted (dropAnswer).
type answer struct {
	status     int
	body       any
	retryAfter string
}

// dropAnswer is a request aborted without an answer: to the client, a
// transport error.
var dropAnswer = &answer{}

func (a *answer) write(w http.ResponseWriter) {
	if a.status == 0 {
		panic(http.ErrAbortHandler)
	}
	if a.retryAfter != "" {
		w.Header().Set("Retry-After", a.retryAfter)
	}
	if a.body == nil {
		w.WriteHeader(a.status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(a.status)
	json.NewEncoder(w).Encode(a.body)
}

func apiError(status int, msg string) *answer {
	return &answer{status: status, body: api.Error{Error: msg}}
}

func newTestCoord(t *testing.T) *testCoord {
	t.Helper()
	tc := &testCoord{t: t, pki: newMeshPKI(t), certs: map[string]int{}, caps: true, hold: 30 * time.Second, changed: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+api.PathSync, tc.handleSync)
	mux.HandleFunc("POST "+api.PathRenew, tc.handleRenew)
	mux.HandleFunc("POST "+api.PathGateConfig, tc.handleGate)
	mux.HandleFunc("POST "+api.PathRename, tc.handleRename)
	tc.srv = httptest.NewUnstartedServer(mux)
	tc.srv.EnableHTTP2 = true
	tc.srv.TLS = &tls.Config{Certificates: []tls.Certificate{tc.pki.serverCert()}, ClientAuth: tls.RequestClientCert}
	tc.srv.StartTLS()
	t.Cleanup(func() {
		tc.srv.CloseClientConnections() // long-polls don't end by themselves
		tc.srv.Close()
	})
	return tc
}

// enroll makes d a node of this coordinator's mesh, with a certificate the
// coordinator takes, and returns that certificate's serial.
func (tc *testCoord) enroll(d *Daemon, name string, notAfter time.Time) string {
	tc.t.Helper()
	serial := tc.pki.enroll(d, tc.srv.URL, name, notAfter)
	tc.mu.Lock()
	tc.certs[serial] = certGood
	tc.mu.Unlock()
	return serial
}

// leaf is the certificate a request came with (nil: none).
func leaf(r *http.Request) *x509.Certificate {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	return r.TLS.PeerCertificates[0]
}

func serialOf(r *http.Request) string {
	if c := leaf(r); c != nil {
		return c.SerialNumber.Text(16)
	}
	return ""
}

// standing answers for a certificate that may not make the call (nil: it
// may).
func (tc *testCoord) standing(serial string, renewing bool) *answer {
	tc.mu.Lock()
	st := tc.certs[serial]
	tc.mu.Unlock()
	switch {
	case st == certRefused:
		return apiError(http.StatusUnauthorized, "node certificate revoked or node deleted")
	case st == certRenewOnly && !renewing:
		return apiError(http.StatusConflict, "this node certificate is expired or superseded; renew the node certificate")
	}
	return nil
}

// setMap makes m the map nodes get, and wakes the syncs that wait.
func (tc *testCoord) setMap(m *api.NetMap) {
	tc.mu.Lock()
	tc.current = m
	close(tc.changed)
	tc.changed = make(chan struct{})
	tc.mu.Unlock()
}

func (tc *testCoord) setCert(serial string, standing int) {
	tc.mu.Lock()
	tc.certs[serial] = standing
	tc.mu.Unlock()
}

func (tc *testCoord) handleSync(w http.ResponseWriter, r *http.Request) {
	var req api.SyncRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiError(http.StatusBadRequest, "malformed request").write(w)
		return
	}
	call := syncCall{req: req, report: req, serial: serialOf(r), at: time.Now()}
	tc.mu.Lock()
	// The report: in full, or by the hash of one this coordinator holds
	// (one from before v0.5.8 doesn't read the hash at all).
	needed := false
	if tc.caps && len(req.ReportHash) != 0 {
		call.report, call.byHash = tc.reports[string(req.ReportHash)]
		needed = !call.byHash
	} else if tc.caps {
		if tc.reports == nil {
			tc.reports = map[string]api.SyncRequest{}
		}
		tc.reports[string(api.ReportDigest(req))] = req
	}
	base := tc.signed[string(req.MapHash)]
	if base != nil {
		var m api.NetMap
		json.Unmarshal(base.Payload, &m)
		call.base = m.Version
	}
	tc.syncs = append(tc.syncs, call)
	n, hook, caps, hold := len(tc.syncs), tc.onSync, tc.caps, tc.hold
	tc.mu.Unlock()
	if a := tc.standing(call.serial, false); a != nil {
		a.write(w)
		return
	}
	if caps {
		w.Header().Set(api.HeaderSyncCaps, api.SyncCapKEMHash+", "+api.SyncCapReportHash+", "+api.SyncCapMapDelta)
	}
	if needed {
		apiError(api.SyncReportNeeded, "no report on record under this hash; send the report in full").write(w)
		return
	}
	if hook != nil {
		if a := hook(n, call); a != nil {
			a.write(w)
			return
		}
	}
	deadline := time.NewTimer(hold)
	defer deadline.Stop()
	for {
		tc.mu.Lock()
		m, changed, sent := tc.current, tc.changed, tc.sent
		tc.mu.Unlock()
		if m != nil && (m.Version != req.KnownVersion || req.NeedKEM) {
			m = tc.withKEM(call, m)
			if sent != nil {
				m = sent(call, m)
			}
			tc.writeMap(w, call, tc.pki.sign(m), base)
			return
		}
		select {
		case <-changed:
		case <-deadline.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-r.Context().Done():
			return
		}
	}
}

// writeMap answers a sync with sm: as what changed in base, the map the
// call names, if there is one and the caller reads that.
func (tc *testCoord) writeMap(w http.ResponseWriter, call syncCall, sm, base *api.SignedNetMap) {
	tc.mu.Lock()
	if tc.signed == nil {
		tc.signed = map[string]*api.SignedNetMap{}
	}
	tc.signed[string(api.MapHash(sm.Payload))] = sm
	caps, changes := tc.caps, tc.changes
	tc.mu.Unlock()
	if !caps || base == nil || !api.HasCap(call.req.Caps, api.SyncCapMapDelta) {
		(&answer{status: http.StatusOK, body: sm}).write(w)
		return
	}
	body := sm.Delta(base.Payload)
	if changes != nil {
		body = changes(body)
	}
	w.Header().Set("Content-Type", api.ContentTypeMapDelta)
	w.Write(body)
}

func (tc *testCoord) handleRenew(w http.ResponseWriter, r *http.Request) {
	old := leaf(r)
	serial := serialOf(r)
	tc.mu.Lock()
	tc.renews = append(tc.renews, serial)
	n, hook := len(tc.renews), tc.onRenew
	tc.mu.Unlock()
	if a := tc.standing(serial, true); a != nil {
		a.write(w)
		return
	}
	if hook != nil {
		if a := hook(n, serial); a != nil {
			a.write(w)
			return
		}
	}
	name := old.Subject.CommonName
	if len(old.DNSNames) > 0 {
		name = old.DNSNames[0]
	}
	tc.mu.Lock()
	if tc.renamedTo != "" {
		name = tc.renamedTo
	}
	tc.mu.Unlock()
	notAfter := time.Now().Add(7 * 24 * time.Hour)
	der, next := tc.pki.issue(name, old.PublicKey, notAfter)
	tc.mu.Lock()
	tc.certs[next] = certGood
	if tc.strict {
		delete(tc.certs, serial)
	}
	tc.mu.Unlock()
	(&answer{status: http.StatusOK, body: api.CertResponse{CertChain: [][]byte{der}, NotAfter: notAfter}}).write(w)
}

// handleRename renames the node as the coordinator does: the certificate it
// asked with is good for renewing only from then on.
func (tc *testCoord) handleRename(w http.ResponseWriter, r *http.Request) {
	serial := serialOf(r)
	if a := tc.standing(serial, false); a != nil {
		a.write(w)
		return
	}
	var req api.RenameRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apiError(http.StatusBadRequest, "malformed request").write(w)
		return
	}
	oldName, _, _ := strings.Cut(leaf(r).Subject.CommonName, ".")
	fqdn := req.Name + ".core." + meshDomain
	tc.mu.Lock()
	tc.renamedTo = fqdn
	tc.certs[serial] = certRenewOnly
	tc.mu.Unlock()
	(&answer{status: http.StatusOK, body: api.RenameResponse{OldName: oldName, Name: req.Name, FQDN: fqdn}}).write(w)
}

func (tc *testCoord) handleGate(w http.ResponseWriter, r *http.Request) {
	var req api.GateConfigRequest
	json.NewDecoder(r.Body).Decode(&req)
	tc.mu.Lock()
	tc.gates = append(tc.gates, req)
	n, gate := len(tc.gates), tc.gate
	tc.mu.Unlock()
	if a := tc.standing(serialOf(r), false); a != nil {
		a.write(w)
		return
	}
	if gate == nil {
		apiError(http.StatusForbidden, "only active nodes in a gate tranche get route configuration").write(w)
		return
	}
	if a := gate(n, req, r); a != nil {
		a.write(w)
	}
}

// calls returns the syncs and renewals so far.
func (tc *testCoord) calls() ([]syncCall, []string) {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return append([]syncCall(nil), tc.syncs...), append([]string(nil), tc.renews...)
}

func (tc *testCoord) syncCount() int {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return len(tc.syncs)
}

// coordSession is a test session of a daemon enrolled with tc as "laptop",
// with a control client for it and short waits.
func coordSession(t *testing.T, tc *testCoord, notAfter time.Time) (*Daemon, *testSession, string) {
	t.Helper()
	d := testDaemon(t)
	serial := tc.enroll(d, "laptop", notAfter)
	ts := newTestSession(t, d)
	ts.syncTimes = syncTimes{retryMin: 20 * time.Millisecond, retryMax: 80 * time.Millisecond, rejectMin: 50 * time.Millisecond, rejectMax: 200 * time.Millisecond,
		quick: 100 * time.Millisecond, gap: time.Millisecond}
	if err := ts.newClient(); err != nil {
		t.Fatal(err)
	}
	ts.open(d)
	d.mu.Lock()
	d.startLocked()
	d.mu.Unlock()
	return d, ts, serial
}

// stateSerial is the serial of the node certificate in d's state.
func stateSerial(t *testing.T, d *Daemon) string {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	c, err := d.st.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	return c.SerialNumber.Text(16)
}
