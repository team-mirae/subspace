// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"strings"
	"testing"
)

// A mesh range that isn't routed to the tunnel shows in the status.
func TestWriteStatusRouteErrors(t *testing.T) {
	st := prettyStatus()
	st.DNSAll = false
	st.RouteErrors = []string{"10.96.0.0/12 is not routed to utun0: file exists", "fd7a:5ab::/48 is not routed to utun0: no such process"}
	got := render(func(b *bytes.Buffer) { writeStatus(b, st, plainLook, prettyNow) })
	want := `  routes   ✗ 10.96.0.0/12 is not routed to utun0: file exists
           ✗ fd7a:5ab::/48 is not routed to utun0: no such process
`
	if !strings.HasSuffix(got, want) {
		t.Errorf("got:\n%s\nwant it to end with:\n%s", got, want)
	}
}
