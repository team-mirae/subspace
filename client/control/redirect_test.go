// SPDX-License-Identifier: BSD-2-Clause

package control

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/api"
)

// A client asks the host it was told to ask and no other: a redirect is an
// error, for calls, downloads and the question for the time, whatever
// certificate the host it points to has, and the only date that counts is
// that of the redirect itself.
func TestRedirectsAreNotFollowed(t *testing.T) {
	p := newPKI(t)
	ctx := context.Background()
	serve := func(cert tls.Certificate, h http.HandlerFunc) *httptest.Server {
		srv := httptest.NewUnstartedServer(h)
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}
	pinned := func(url string) (*Client, error) { return NewPinned(url, p.meshRoot.Raw, nil) }
	first := func(url string) (*Client, error) { return New(url, p.publicCA, nil) }
	for _, k := range []struct {
		name string
		cert tls.Certificate
		dial func(string) (*Client, error)
	}{{"enrolled", p.meshCert, pinned}, {"first contact", p.publicCert, first}} {
		for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			var there atomic.Int32
			other := serve(k.cert, func(w http.ResponseWriter, r *http.Request) {
				there.Add(1)
				w.Header().Set("Date", "Fri, 01 Jan 2100 00:00:00 GMT")
				io.WriteString(w, "{}")
			})
			c, err := k.dial(serve(k.cert, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, other.URL+r.URL.Path, code)
			}).URL)
			if err != nil {
				t.Fatal(err)
			}
			dates := 0
			c.Dated = func(sent, got, date time.Time) {
				dates++
				if date.Year() == 2100 {
					t.Errorf("%s, %d: the date of the host redirected to was taken", k.name, code)
				}
			}
			refused := func(what string, err error) {
				t.Helper()
				if he := (*HTTPError)(nil); !errors.As(err, &he) || he.Status != code {
					t.Errorf("%s, %d, %s: %v", k.name, code, what, err)
				}
			}
			_, err = c.StartEnroll(ctx, api.EnrollStart{})
			refused("a call", err)
			_, err = c.SSHCert(ctx, api.SSHCertRequest{})
			refused("a certificate", err)
			_, err = c.DownloadRelease(ctx, "v1.2.3", "linux-arm64", "subspace", "", io.Discard, 1<<20)
			refused("a download", err)
			if err := c.AskTime(ctx); err != nil {
				t.Errorf("%s, %d: asking the time: %v", k.name, code, err)
			}
			if n := there.Load(); n != 0 {
				t.Errorf("%s, %d: the host redirected to got %d requests", k.name, code, n)
			}
			if dates != 3 {
				t.Errorf("%s, %d: told of %d dates by two calls and a question", k.name, code, dates)
			}
		}
	}
}

// An address given with a slash at its end is the one without: the
// coordinator's mux redirects a path that starts with two.
func TestServerWithASlashAtItsEnd(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+api.PathEnrollStart, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "{}") })
	srv, _, p := meshServer(t, mux)
	for _, end := range []string{"", "/", "//"} {
		c, err := NewPinned(srv.URL+end, p.meshRoot.Raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.StartEnroll(context.Background(), api.EnrollStart{}); err != nil {
			t.Errorf("%s: %v", srv.URL+end, err)
		}
	}
}
