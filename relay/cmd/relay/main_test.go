// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/relay/coordclient"
	"github.com/team-mirae/subspace/relay/state"
)

func mint(t *testing.T, tmpl, parent *x509.Certificate, pub, signer any) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// End to end through runServe: cached state, coordinator sync over mTLS,
// a node registering, the status and usage files, clean shutdown.
func TestServeSmoke(t *testing.T) {
	now := time.Now()
	rk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ik, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := func(n int64, cn string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: cn}, IsCA: true,
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	}
	rootT := caT(1, "root")
	rootT.PermittedDNSDomains = []string{"mesh"} // as a subspace root: its mesh domain
	root := mint(t, rootT, rootT, &rk.PublicKey, rk)
	inter := mint(t, caT(2, "inter"), root, &ik.PublicKey, rk)
	leaf := func(id string) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		c := mint(t, &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:  api.NodeIdentity{NodeID: id, OwnerID: "svc-relay", TrancheID: "relay"}.Subject(id + ".relay.mesh"),
			DNSNames: []string{id + ".relay.mesh"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}},
			inter, &k.PublicKey, ik)
		return c, k
	}
	relayCert, relayKey := leaf("relay1")
	nodeCert, nodeKey := leaf("node1")
	tpub, tpriv, _ := ed25519.GenerateKey(rand.Reader)

	var syncs atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != api.PathRelaySync || len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].Subject.SerialNumber != "relay1" {
			w.WriteHeader(401)
			return
		}
		syncs.Add(1)
		json.NewEncoder(w).Encode(api.RelaySyncResponse{TicketKey: tpub, Enabled: true})
	}))
	// The coordinator's mesh certificate, issued by the root for
	// master.<mesh>: the only thing the enrolled relay accepts.
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	coordCert := mint(t, &x509.Certificate{SerialNumber: big.NewInt(9), DNSNames: []string{api.CoordinatorServerName("mesh")},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, root, &ck.PublicKey, rk)
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert,
		Certificates: []tls.Certificate{{Certificate: [][]byte{coordCert.Raw}, PrivateKey: ck}}}
	srv.StartTLS()
	defer srv.Close()

	dir := t.TempDir()
	caFile := filepath.Join(dir, "coordinator-ca.pem")
	os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600)
	pk, _ := x509.MarshalPKCS8PrivateKey(relayKey)
	if err := state.Save(dir, state.IdentityFile, state.Identity{Server: srv.URL, CAFile: caFile, Name: "relay1",
		NodeID: "relay1", FQDN: "relay1.relay.mesh", IdentityKey: pk, CertChain: [][]byte{relayCert.Raw, inter.Raw},
		RootCA: root.Raw}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RELAY_DAILY_CAP", "1MB")
	t.Setenv("RELAY_DAY_UTC_OFFSET", "+09:00")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runServe(ctx, []string{"--state", dir, "--udp", "127.0.0.1:0", "--tls", "127.0.0.1:0"})
	}()

	var st state.Status
	deadline := time.Now().Add(5 * time.Second)
	for state.Load(dir, state.StatusFile, &st) != nil || syncs.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("serve did not start or sync")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// A node registers once the ticket key has arrived.
	var wgKey [32]byte
	rand.Read(wgKey[:])
	bundle := func(relay string) []byte {
		payload, _ := json.Marshal(api.Tickets{SrcNode: "node1", SrcKey: wgKey[:], Relay: relay, Expires: now.Add(time.Hour)})
		reg, _ := json.Marshal(api.RelayRegister{Tickets: api.SignedTickets{Payload: payload, Sig: ed25519.Sign(tpriv, payload)},
			Caps: []string{api.RelayCapBindCheck}})
		return reg
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	register := func(reg []byte) (resp api.RelayRegistered) {
		c, err := tls.Dial("tcp", st.TLS, &tls.Config{RootCAs: pool, ServerName: "relay1.relay.mesh",
			Certificates: []tls.Certificate{{Certificate: [][]byte{nodeCert.Raw, inter.Raw}, PrivateKey: nodeKey}}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		msg, _ := relayproto.AppendStream(nil, reg)
		c.Write(msg)
		var l [2]byte
		io.ReadFull(c, l[:])
		b := make([]byte, binary.BigEndian.Uint16(l[:]))
		io.ReadFull(c, b)
		json.Unmarshal(b, &resp)
		return resp
	}
	var resp api.RelayRegistered
	for {
		if resp = register(bundle("relay1")); resp.Error == "" || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if resp.Error != "" || len(resp.Session) != 16 {
		t.Fatalf("registration: %+v", resp)
	}
	// With nothing set, a relay refuses the bundle that names no relay.
	if resp = register(bundle("")); !strings.Contains(resp.Error, "name no relay") || len(resp.Session) != 0 {
		t.Fatalf("registration with a bundle for any relay, no settings: %+v", resp)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
	st = state.Status{}
	if err := state.Load(dir, state.StatusFile, &st); err != nil {
		t.Fatal(err)
	}
	if st.CapBytes != 1e6 || !st.Enabled || !st.TicketKeyKnown || len(st.Registrations) != 1 || st.LastSyncOK.IsZero() {
		t.Fatalf("final status %+v", st)
	}
	var cfg state.Config
	if err := state.Load(dir, state.ConfigFile, &cfg); err != nil || string(cfg.TicketKey) != string(tpub) {
		t.Fatalf("cached config %+v %v", cfg, err)
	}
	var u state.Usage
	if err := state.Load(dir, state.UsageFile, &u); err != nil || u.Day == "" {
		t.Fatalf("usage file %+v %v", u, err)
	}

	// relay status reads the file.
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	err := status([]string{"--state", dir})
	w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)
	if err != nil || !strings.Contains(string(out), "relay_egress_cap_bytes 1000000") || !strings.Contains(string(out), "node1") {
		t.Fatalf("status: %v\n%s", err, out)
	}
}

// A relay with nothing in its environment confirms UDP bindings and takes
// only bundles made for it; serving older clients on their terms has to be
// asked for, and a value that isn't a boolean stops the relay.
func TestCompatSettingsDefaultOn(t *testing.T) {
	const bind, any = "RELAY_REQUIRE_BIND_CHECK", "RELAY_REFUSE_ANY_RELAY_TICKETS"
	for _, c := range []struct {
		bind, any         string
		wantBind, wantAny bool
		wantErr           bool
	}{
		{"", "", true, true, false},
		{"true", "1", true, true, false},
		{"false", "", false, true, false},
		{"", "false", true, false, false},
		{"0", "f", false, false, false},
		{"no", "", false, false, true},
		{"", "off", false, false, true},
	} {
		t.Setenv(bind, c.bind)
		t.Setenv(any, c.any)
		gotBind, gotAny, err := compatSettings()
		if (err != nil) != c.wantErr || gotBind != c.wantBind || gotAny != c.wantAny {
			t.Errorf("%s=%q %s=%q: %v, %v, %v", bind, c.bind, any, c.any, gotBind, gotAny, err)
		}
	}
}

// A failed sync is logged once until one works; a configuration too large to
// read is logged as an error of its own, also when another failure came
// before it, and again every hour.
func TestSyncFailuresInTheLog(t *testing.T) {
	var out bytes.Buffer
	f := syncFailures{log: slog.New(slog.NewTextHandler(&out, nil))}
	now := time.Now()
	large := fmt.Errorf("sync: %w", coordclient.ErrTooLarge)
	for i, c := range []struct {
		first bool
		err   error
		after time.Duration
		want  string // in the line logged; "" for none
	}{
		{true, errors.New("connection refused"), 0, "level=WARN"},
		{false, errors.New("connection refused"), time.Minute, ""},
		{false, large, time.Minute, "level=ERROR"},
		{false, large, time.Minute, ""},
		{true, large, 30 * time.Minute, ""},
		{false, large, time.Hour, "larger than this relay reads"},
		{true, errors.New("connection refused"), time.Minute, "level=WARN"},
	} {
		out.Reset()
		now = now.Add(c.after)
		f.note(c.first, c.err, now)
		if got := out.String(); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("failure %d (%v) logged %q, want %q", i, c.err, got, c.want)
		}
	}
}

func TestParseShare(t *testing.T) {
	for s, want := range map[string]float64{"25%": 0.25, "100%": 1, "0.5": 0.5, " 10% ": 0.1} {
		if got, err := parseShare(s); err != nil || got != want {
			t.Errorf("parseShare(%q) = %v, %v", s, got, err)
		}
	}
	for _, s := range []string{"", "0", "0%", "150%", "-1", "x", "NaN", "nan%", "Inf", "+Inf%", "-Inf"} {
		if _, err := parseShare(s); err == nil {
			t.Errorf("parseShare(%q) accepted", s)
		}
	}
}

// The unit starts after the clock is synchronized: a cap day persisted from
// a clock that was ahead outlived the correction (the relay also distrusts
// a day too far ahead, see engine.TestCapDayFarAheadDistrusted).
func TestUnitWaitsForTimeSync(t *testing.T) {
	u := unitFile("/usr/local/bin/relay", "/var/lib/relay")
	for _, want := range []string{"\nAfter=network-online.target time-sync.target\n", "\nWants=network-online.target time-sync.target\n"} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q", strings.TrimSpace(want))
		}
	}
}
