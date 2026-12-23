// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Failed handshakes are one log line for a client and minute, with their
// number, however many there are; what else the server reports is logged as
// it comes.
func TestFailedHandshakesInTheLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const minute = failuresEvery + time.Second/2 // so that nothing here falls on the end of one
		out := &syncBuf{}
		srv := publicServer(http.NotFoundHandler(), nil, defaultMaxHeader, slog.New(slog.NewTextHandler(out, nil)))
		fail := func(from, why string) { srv.ErrorLog.Printf("http: TLS handshake error from %s: %v", from, why) }
		record := regexp.MustCompile(`msg="TLS handshakes failed" client=(\S+) count=(\d+) err=(.*)`)
		// lines returns what was logged since it was called last.
		read := 0
		lines := func() (got []string) {
			synctest.Wait()
			all := out.String()
			for l := range strings.Lines(all[read:]) {
				l = strings.TrimSuffix(l, "\n")
				if m := record.FindStringSubmatch(l); m != nil {
					l = strings.Join(m[1:], " ")
				} else {
					_, l, _ = strings.Cut(l, "level=")
				}
				got = append(got, l)
			}
			read = len(all)
			slices.Sort(got)
			return got
		}
		want := func(what string, want ...string) {
			t.Helper()
			if got := lines(); !slices.Equal(got, want) {
				t.Fatalf("%s:\n%s\nwant:\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		}

		for i := range 3000 {
			fail(fmt.Sprintf("192.0.2.1:%d", 1024+i), "EOF")
			fail(fmt.Sprintf("[2001:db8:1:2::%x]:443", i), "EOF")
			time.Sleep(time.Millisecond)
		}
		fail("192.0.2.1:9", "client sent an HTTP request to an HTTPS server")
		fail("198.51.100.1:9", "EOF")
		srv.ErrorLog.Printf("http2: something about %s", "192.0.2.1:9")
		want("at once", "192.0.2.1 1 EOF", "198.51.100.1 1 EOF", "2001:db8:1:2::/64 1 EOF", `INFO msg="http2: something about 192.0.2.1:9"`)
		time.Sleep(minute)
		want("after a minute", `192.0.2.1 3000 "client sent an HTTP request to an HTTPS server"`, "2001:db8:1:2::/64 2999 EOF")

		// One who goes on has a line a minute; one who comes back after a
		// quiet minute is somebody new.
		for range 180 {
			time.Sleep(time.Second)
			fail("192.0.2.1:9", "EOF")
		}
		fail("198.51.100.1:9", "EOF")
		want("three minutes of one a second", "192.0.2.1 56 EOF", "192.0.2.1 60 EOF", "192.0.2.1 60 EOF", "198.51.100.1 1 EOF")
		time.Sleep(10 * time.Minute)
		want("the last of them", "192.0.2.1 4 EOF")

		// Very many clients: those there is no room for share a line.
		for i := range failuresClients + 100 {
			fail(fmt.Sprintf("198.18.%d.%d:9", i/250, i%250), "EOF")
		}
		if got := lines(); len(got) != failuresClients+1 || got[len(got)-1] != "others 1 EOF" {
			t.Fatalf("%d lines for %d clients, the last %q", len(got), failuresClients+100, got[len(got)-1])
		}
		time.Sleep(minute)
		want("the rest of the others", "others 99 EOF")
		time.Sleep(minute)
		synctest.Wait()
		e := srv.ErrorLog.Writer().(*serverErrors)
		e.mu.Lock()
		defer e.mu.Unlock()
		if len(e.failed) != 0 {
			t.Fatalf("%d clients are still remembered", len(e.failed))
		}
	})
}
