// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/model"
	"github.com/team-mirae/subspace/core/validate"
	"github.com/team-mirae/subspace/core/webauthn"
	"github.com/team-mirae/subspace/master/auth"
	"github.com/team-mirae/subspace/master/ca"
	"github.com/team-mirae/subspace/master/coord"
	"github.com/team-mirae/subspace/master/db"
	"github.com/team-mirae/subspace/master/hostenv"
	"github.com/team-mirae/subspace/master/store"
)

// A master that is told to stop answers the long poll every node has waiting
// and is gone in moments: it doesn't take the ten seconds that requests in
// progress are given, in which nobody else is served either.
func TestStopDoesNotWaitForPolls(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir, err := os.MkdirTemp("", "stop") // not t.TempDir: a socket's path has to be short
	must(err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	in := func(name string) string { return filepath.Join(dir, name) }

	// A store with one enrolled node, and the host's files.
	actor := store.Actor{Host: "host:test"}
	s, _, err := store.Open(in("data"), db.Schema, store.Options{})
	must(err)
	d := validate.Deployment{ControlHost: "master.example.com", RPID: "master.example.com", MeshDomain: "subspace.example.com",
		GateDomain: "midway.example.com", MeshCIDR: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	admin, err := db.Init(s, actor, d, "admin", db.HardwareKeysWarn)
	must(err)
	must(ca.GenerateKEKFile(in("kek")))
	must(os.WriteFile(in("env"), []byte("MASTER_KEK_FILE="+in("kek")+"\n"), 0o600))
	kek, err := ca.LoadKEK(in("kek"))
	must(err)
	must(coord.InitPKI(s, actor, kek, d, time.Now()))
	authority, err := coord.LoadAuthority(s, kek)
	must(err)
	he, _ := hostenv.FromVars(nil)
	origin := "https://" + d.ControlHost
	a := auth.New(s, &webauthn.Config{RPID: d.RPID, Origin: origin, RequireUV: true}, he, origin)
	c := coord.New(s, a, authority, kek, d, origin, slog.New(slog.NewTextHandler(io.Discard, nil)))
	tr, err := c.AddTranche(actor, coord.TrancheSpec{Name: "core"})
	must(err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	n := model.Node{ID: db.NewID(), OwnerUserID: admin.ID, TrancheID: tr.ID, Name: "laptop", OS: "linux", Arch: "arm64", Datapath: "userspace",
		WGPublicKey: make([]byte, 32), MLKEMStatic: make([]byte, model.KEMPublicKeySize), KeyExpiresAt: time.Now().Add(24 * time.Hour),
		Status: model.NodeActive, CreatedAt: time.Now()}
	rand.Read(n.WGPublicKey)
	rand.Read(n.MLKEMStatic)
	chain, leaf, err := authority.IssueNode(api.NodeIdentity{NodeID: n.ID, OwnerID: n.OwnerUserID, TrancheID: n.TrancheID}, "laptop.core."+d.MeshDomain, &key.PublicKey, time.Now())
	must(err)
	n.CertSerial, n.CertNotAfter = leaf.SerialNumber.Text(16), leaf.NotAfter
	must(s.Update(actor, "test.node", func(tx *store.Tx) error {
		u, _ := store.Get(tx, db.Users, admin.ID)
		u.EnrollTranches = []string{tr.ID}
		if err := store.Put(tx, db.Users, u); err != nil {
			return err
		}
		if n.MeshIP4, err = coord.AllocIP4(tx, tr); err != nil {
			return err
		}
		return store.Insert(tx, db.Nodes, n)
	}))
	must(s.Close())
	_, hostKey, hostCert := testCert(t, d.ControlHost, false, nil, nil)
	der, err := x509.MarshalPKCS8PrivateKey(hostKey)
	must(err)
	must(os.WriteFile(in("tls.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: hostCert.Certificate[0]}), 0o600))
	must(os.WriteFile(in("tls.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))

	l, err := net.Listen("tcp", "127.0.0.1:0") // a port that is free
	must(err)
	addr := l.Addr().String()
	l.Close()
	stopped := make(chan error, 1)
	go func() {
		stopped <- cmdServe([]string{"-data", in("data"), "-env", in("env"), "-listen", addr, "-http-listen", "", "-tls-cert", in("tls.crt"), "-tls-key", in("tls.key")})
	}()

	node := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: authority.RootPool(),
		ServerName: c.MeshServerName(), Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}}}}}
	defer node.CloseIdleConnections()
	sync := func(known uint64) (m api.NetMap, code int, err error) {
		b, _ := json.Marshal(api.SyncRequest{KnownVersion: known, WGPort: 41820, OS: "linux", Arch: "arm64", Datapath: "userspace"})
		resp, err := node.Post("https://"+addr+api.PathSync, "application/json", bytes.NewReader(b))
		if err != nil {
			return m, 0, err
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var sm api.SignedNetMap
			if err = json.NewDecoder(resp.Body).Decode(&sm); err == nil {
				err = json.Unmarshal(sm.Payload, &m)
			}
		}
		return m, resp.StatusCode, err
	}
	var m api.NetMap
	for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
		var code int
		if m, code, err = sync(0); err == nil && code == http.StatusOK {
			break
		}
		select {
		case err := <-stopped:
			t.Fatalf("serve ended: %v", err)
		default:
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("no map: %d %v", code, err)
		}
	}
	waiting := make(chan int, 1)
	go func() {
		_, code, _ := sync(m.Version)
		waiting <- code
	}()
	select {
	case code := <-waiting:
		t.Fatalf("a sync that knows the current map was answered (%d) and didn't wait", code)
	case <-time.After(500 * time.Millisecond):
	}

	// Somebody connects and says nothing.
	quiet, err := net.Dial("tcp", addr)
	must(err)
	defer quiet.Close()
	time.Sleep(200 * time.Millisecond)

	start := time.Now()
	must(syscall.Kill(os.Getpid(), syscall.SIGTERM)) // as systemd does
	if err := <-stopped; err != nil || time.Since(start) > 4*time.Second {
		t.Fatalf("serve ended %v after the signal: %v", time.Since(start).Round(time.Millisecond), err)
	}
	if code := <-waiting; code != http.StatusServiceUnavailable {
		t.Fatalf("the waiting sync was answered %d, want 503", code)
	}
}
