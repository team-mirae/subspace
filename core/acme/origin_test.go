// SPDX-License-Identifier: BSD-2-Clause

package acme

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Every URL the server hands out (directory entries, Location headers,
// redirects) must be on the directory's origin: the client never sends a
// request anywhere else (round-8 #89).
func TestServerURLsStayOnTheDirectoryOrigin(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Add(1)
		w.Header().Set("Replay-Nonce", "x")
	}))
	defer other.Close()

	for _, tc := range []struct {
		name string
		dir  func(self string) map[string]string
		// redirect, if set, is where /nonce redirects to.
		redirect func(self string) string
	}{
		{"newNonce on another host", func(self string) map[string]string {
			return map[string]string{"newNonce": other.URL + "/nonce", "newAccount": self + "/acct", "newOrder": self + "/order"}
		}, nil},
		{"newAccount with another scheme", func(self string) map[string]string {
			return map[string]string{"newNonce": self + "/nonce", "newAccount": strings.Replace(self, "http://", "https://", 1) + "/acct", "newOrder": self + "/order"}
		}, nil},
		{"newAccount with credentials in the URL", func(self string) map[string]string {
			return map[string]string{"newNonce": self + "/nonce", "newAccount": strings.Replace(self, "http://", "http://u:p@", 1) + "/acct", "newOrder": self + "/order"}
		}, nil},
		{"a redirect to another host", func(self string) map[string]string {
			return map[string]string{"newNonce": self + "/nonce", "newAccount": self + "/acct", "newOrder": self + "/order"}
		}, func(string) string { return other.URL + "/nonce" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var srv *httptest.Server
			mux := http.NewServeMux()
			mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(tc.dir(srv.URL)) })
			mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
				if tc.redirect != nil {
					http.Redirect(w, r, tc.redirect(srv.URL), http.StatusFound)
					return
				}
				w.Header().Set("Replay-Nonce", "n")
			})
			srv = httptest.NewServer(mux)
			defer srv.Close()
			c := &Client{DirectoryURL: srv.URL + "/dir", Key: mustKey(t)}
			if _, err := c.Register(context.Background()); err == nil || !strings.Contains(err.Error(), "outside") {
				t.Fatalf("registered: %v", err)
			}
		})
	}
	if n := elsewhere.Load(); n != 0 {
		t.Fatalf("%d requests went to a host other than the directory's", n)
	}
}

// The client talks to an ACME server over https only, unless the server is
// on this host: with another directory URL no request is sent at all.
func TestDirectoryURLIsHTTPS(t *testing.T) {
	for dir, ok := range map[string]bool{
		"https://acme.example.org/dir":          true,
		"HTTPS://acme.example.org/dir":          true,
		"http://127.0.0.1:14000/dir":            true,
		"http://[::1]:14000/dir":                true,
		"http://localhost:14000/dir":            true,
		"http://acme.example.org/dir":           false,
		"http://192.0.2.1/dir":                  false,
		"http://[2001:db8::1]/dir":              false,
		"http://localhost.example.org/dir":      false,
		"http://127.0.0.1.example.org/dir":      false,
		"http://127.0.0.1@acme.example.org/dir": false,
		"ftp://acme.example.org/dir":            false,
	} {
		var sent atomic.Int32
		c := &Client{DirectoryURL: dir, Key: mustKey(t), HTTPClient: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
			sent.Add(1)
			return nil, errors.New("sent")
		})}}
		_, err := c.Discover(context.Background())
		if err == nil || (sent.Load() == 1) != ok || !ok && !strings.Contains(err.Error(), "must be https") {
			t.Errorf("%s: %d requests sent, %v", dir, sent.Load(), err)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
