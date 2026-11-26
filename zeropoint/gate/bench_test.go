// SPDX-License-Identifier: BSD-2-Clause

package gate

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// discard is a ResponseWriter that throws the response away, so the
// benchmarks measure the gate and not a recorder.
type discard struct {
	h    http.Header
	code int
}

func (d *discard) Header() http.Header         { return d.h }
func (d *discard) Write(b []byte) (int, error) { return len(b), nil }
func (d *discard) WriteHeader(code int)        { d.code = code }

// benchWorld is a gate with one public route to an upstream that answers
// size bytes; an https upstream presents a mesh service certificate.
func benchWorld(b *testing.B, size int, https bool) (*Gate, *target) {
	b.Helper()
	body := make([]byte, size)
	cfg := &api.GateConfig{Version: 1, LeaseExpires: time.Now().Add(time.Hour), GateDomain: "zeropoint.test"}
	var tg *target
	scheme := "http"
	if https {
		scheme = "https"
		ca := newMeshCA(b)
		cert := ca.leaf(b, 2, time.Now().Add(time.Hour), fqdn)
		cfg.MeshRoot = ca.der
		tg = newTarget(b, &cert)
	} else {
		tg = newTarget(b, nil)
	}
	tg.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) })
	ap := netip.MustParseAddrPort(tg.srv.Listener.Addr().String())
	cfg.Routes = []api.GateRoute{{ID: "r", Host: "a.zeropoint.test", TargetFQDN: fqdn, TargetIP: ap.Addr(), TargetPort: ap.Port(),
		UpstreamScheme: scheme, Access: "public", Paths: []string{"/ok"}, Rate: "100000000/s"}}
	g := New(func(context.Context, uint64) (*api.GateConfig, error) { return cfg, nil }, nil)
	if err := g.Refresh(context.Background()); err != nil {
		b.Fatal(err)
	}
	return g, tg
}

func benchGet(b *testing.B, g *Gate) {
	r := httptest.NewRequest("GET", "https://a.zeropoint.test/ok", nil)
	r.RemoteAddr = "198.51.100.7:1234"
	r.Header.Set("Cookie", "sid=abcdef0123456789")
	w := &discard{h: http.Header{}}
	g.ServeHTTP(w, r)
	if w.code != 0 && w.code != http.StatusOK {
		b.Fatalf("status %d", w.code)
	}
}

func benchProxy(b *testing.B, size int) {
	g, _ := benchWorld(b, size, false)
	benchGet(b, g)
	b.ReportAllocs()
	b.SetBytes(int64(size))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchGet(b, g)
	}
}

// One proxied request on a kept upstream connection: what the gate itself
// costs per request, in time and in allocated bytes (finding P8: the copy
// buffer was 71% of them).
func BenchmarkProxy200B(b *testing.B) { benchProxy(b, 200) }
func BenchmarkProxy64K(b *testing.B)  { benchProxy(b, 64<<10) }

// What a config refresh costs the next request on a route: nothing when the
// route's transport is kept, a new connection (and for https a handshake
// over the mesh) when it is rebuilt (finding P8). Run it with a fixed
// iteration count (-benchtime=2000x): a gate that dials for every iteration
// runs the machine out of ephemeral ports otherwise.
func BenchmarkRefreshThenRequest(b *testing.B) {
	for _, scheme := range []string{"http", "https"} {
		g, tg := benchWorld(b, 2, scheme == "https")
		benchGet(b, g)
		b.Run(scheme+"/kept-connection", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				benchGet(b, g)
			}
		})
		b.Run(scheme+"/after-refresh", func(b *testing.B) {
			start := tg.conns.Load()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				g.Refresh(context.Background())
				b.StartTimer()
				benchGet(b, g)
			}
			b.ReportMetric(float64(tg.conns.Load()-start)/float64(b.N), "dials/op")
		})
	}
}

// A new connection to an https upstream: a full handshake, and one that
// resumes the TLS session.
func BenchmarkUpstreamHandshake(b *testing.B) {
	g, _ := benchWorld(b, 2, true)
	benchGet(b, g)
	g.mu.RLock()
	up := g.routes["a.zeropoint.test"].up
	g.mu.RUnlock()
	b.Run("resumed", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			up.tr.CloseIdleConnections()
			b.StartTimer()
			benchGet(b, g)
		}
	})
	b.Run("full", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			b.StopTimer()
			up.tr.CloseIdleConnections()
			up.tr.TLSClientConfig.ClientSessionCache.Put("127.0.0.1", nil)
			b.StartTimer()
			benchGet(b, g)
		}
	})
}
