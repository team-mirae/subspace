// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"strings"
	"testing"
	"time"
)

// pendingCode is the code of the enrollment that waits for approval ("" if
// none does).
func pendingCode(st Status) string {
	if st.Enroll == nil {
		return ""
	}
	return st.Enroll.UserCode
}

// An up repeated while an enrollment waits is compared with it (finding
// #109): the same arguments, or none, show the request that waits; another
// name, tranche or server ends it and makes a new one, and approving the
// old code then does nothing here.
func TestUpComparesWithPendingEnrollment(t *testing.T) {
	fc := newFakeCoord(t)
	d := testDaemon(t)
	up := func(tranche, name string) string {
		t.Helper()
		st, err := d.Up(fc.srv.URL, fc.caFile, tranche, name, "")
		if err != nil {
			t.Fatalf("up %s %s: %v", tranche, name, err)
		}
		return pendingCode(st)
	}
	first := up("core", "laptop")
	if first == "" {
		t.Fatal("no enrollment pending after the first up")
	}
	if again := up("core", "laptop"); again != first {
		t.Errorf("the same up again shows %s, want the request that waits (%s)", again, first)
	}
	if st, err := d.Up("", "", "", "", ""); err != nil || pendingCode(st) != first {
		t.Errorf("up without arguments: %v, shows %q, want the request that waits (%s)", err, pendingCode(st), first)
	}
	if fc.requests() != 1 {
		t.Fatalf("%d requests reached the coordinator for one enrollment, want 1", fc.requests())
	}

	second := up("core", "desktop")
	if second == first || fc.requests() != 2 {
		t.Fatalf("up with another name shows %s after %s (%d requests): the request that waited swallowed it", second, first, fc.requests())
	}
	third := up("edge", "desktop")
	if third == second || fc.requests() != 3 {
		t.Fatalf("up with another tranche shows %s after %s (%d requests)", third, second, fc.requests())
	}
	if _, err := d.Up(fc.srv.URL+"/", fc.caFile, "edge", "desktop", ""); err != nil || fc.requests() != 4 {
		t.Fatalf("up with another server: %v, %d requests, want a fourth", err, fc.requests())
	}

	// The codes that were replaced are approved anyway (each was on the
	// screen): nothing may come of them.
	for n := range 3 {
		fc.approve(n)
	}
	if waitEnrolled(d, 2500*time.Millisecond) {
		t.Fatalf("enrolled as %s from a request a later up had replaced", d.Status().FQDN)
	}
	fc.approve(3)
	if !waitEnrolled(d, 5*time.Second) {
		t.Fatalf("not enrolled after approving the request that waits: %q", d.Status().Error)
	}
	if got := d.Status().FQDN; !strings.HasPrefix(got, "desktop.") {
		t.Fatalf("enrolled as %s, want the name of the last up", got)
	}
}

// A fingerprint given while an enrollment waits is checked against the one
// that enrollment was shown. One that differs ends it: its code is for a
// coordinator the operator doesn't mean.
func TestUpChecksFingerprintOfPendingEnrollment(t *testing.T) {
	fc := newFakeCoord(t)
	d := testDaemon(t)
	st, err := d.Up(fc.srv.URL, fc.caFile, "core", "laptop", "")
	if err != nil || st.Enroll == nil {
		t.Fatalf("up: %v (pending %v)", err, st.Enroll)
	}
	shown, code := st.Enroll.Fingerprint, st.Enroll.UserCode

	// The right one, however it is typed: the request goes on waiting.
	for _, fp := range []string{shown, strings.ToLower(strings.ReplaceAll(shown, "-", " "))} {
		if st, err := d.Up(fc.srv.URL, fc.caFile, "core", "laptop", fp); err != nil || pendingCode(st) != code {
			t.Fatalf("up with the fingerprint that was shown (%q): %v, pending %q, want %s", fp, err, pendingCode(st), code)
		}
	}
	if fc.requests() != 1 {
		t.Fatalf("%d requests, want 1", fc.requests())
	}

	other := "0123-4567-89AB-CDEF-0123-4567-89AB-CDEF"
	for _, bare := range []bool{false, true} {
		if d.Status().Enroll == nil { // the second round needs one waiting again
			if _, err := d.Up(fc.srv.URL, fc.caFile, "core", "laptop", ""); err != nil {
				t.Fatal(err)
			}
		}
		server, ca, tranche, name := fc.srv.URL, fc.caFile, "core", "laptop"
		if bare {
			server, ca, tranche, name = "", "", "", ""
		}
		n := fc.requests()
		st, err := d.Up(server, ca, tranche, name, other)
		if err == nil || !strings.Contains(err.Error(), other) {
			t.Fatalf("up (bare=%v) with another fingerprint than the pending enrollment's: error %v, want a refusal naming it", bare, err)
		}
		if st.Enroll != nil || d.Status().Enroll != nil {
			t.Fatalf("up (bare=%v): the enrollment shown fingerprint %s still waits after the operator named %s", bare, shown, other)
		}
		if fc.requests() != n {
			t.Fatalf("up (bare=%v) with a fingerprint that doesn't match started a new request", bare)
		}
		// Its code may still be typed in: nothing comes of it.
		fc.approve(n - 1)
		if waitEnrolled(d, 1500*time.Millisecond) {
			t.Fatalf("enrolled from a request whose fingerprint the operator refused")
		}
	}
}

// An up that can't enroll (no server or tranche) replaces nothing.
func TestUpWithoutServerLeavesPendingEnrollment(t *testing.T) {
	fc := newFakeCoord(t)
	d := testDaemon(t)
	st, err := d.Up(fc.srv.URL, fc.caFile, "core", "laptop", "")
	if err != nil || st.Enroll == nil {
		t.Fatalf("up: %v (pending %v)", err, st.Enroll)
	}
	code := st.Enroll.UserCode
	for _, a := range [][2]string{{"", "edge"}, {fc.srv.URL, ""}} {
		if _, err := d.Up(a[0], "", a[1], "other", ""); err == nil {
			t.Errorf("up --server %q --tranche %q: no error", a[0], a[1])
		}
	}
	if got := pendingCode(d.Status()); got != code {
		t.Fatalf("pending enrollment is %q after ups that couldn't enroll, want %s", got, code)
	}
}

// On an enrolled node a fingerprint can only be the pinned coordinator's.
func TestUpChecksFingerprintOfEnrolledNode(t *testing.T) {
	fc := newFakeCoord(t)
	d := testDaemon(t)
	if _, err := d.Up(fc.srv.URL, fc.caFile, "core", "laptop", ""); err != nil {
		t.Fatal(err)
	}
	fc.approve(0)
	if !waitEnrolled(d, 5*time.Second) {
		t.Fatalf("not enrolled: %q", d.Status().Error)
	}
	pinned := d.Status().Fingerprint
	if pinned == "" {
		t.Fatal("no coordinator fingerprint in the status of an enrolled node")
	}
	if _, err := d.Up("", "", "", "", pinned); err != nil {
		t.Errorf("up with the pinned coordinator's fingerprint: %v", err)
	}
	if _, err := d.Up("", "", "", "", "0123-4567-89AB-CDEF-0123-4567-89AB-CDEF"); err == nil || !strings.Contains(err.Error(), "logout") {
		t.Errorf("up with another coordinator's fingerprint on an enrolled node: error %v, want a refusal that says to log out first", err)
	}
}

// A fingerprint given empty is an error, not "none given".
func TestFingerprintGivenEmpty(t *testing.T) {
	s := func(v string) *string { return &v }
	if got, err := Fingerprint(nil); got != "" || err != nil {
		t.Errorf("no fingerprint: %q, %v", got, err)
	}
	for _, v := range []string{"", "  ", "----", "zz!"} {
		if got, err := Fingerprint(s(v)); err == nil {
			t.Errorf("fingerprint %q: taken as %q, want an error", v, got)
		}
	}
	if got, err := Fingerprint(s("ab12-cd34")); got != "ab12-cd34" || err != nil {
		t.Errorf("fingerprint ab12-cd34: %q, %v", got, err)
	}
	// What arrives on the socket is checked the same way, before anything
	// is asked of a coordinator.
	d := testDaemon(t)
	r := askAs(t, d, 0, nil, false, Request{Cmd: "up", Server: "https://hyperspace.example", Tranche: "core", Fingerprint: s("")})
	if !strings.Contains(r.Error, "fingerprint") {
		t.Errorf("up with an empty fingerprint over the socket: error %q", r.Error)
	}
}
