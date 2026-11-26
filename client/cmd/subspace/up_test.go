// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"strings"
	"testing"
)

// --fingerprint given with nothing in it is an error: it used to enroll as
// if no fingerprint had been asked for (finding #109).
func TestUpFingerprintFlag(t *testing.T) {
	_, req, err := upRequest([]string{"--server", "hyperspace.example", "--tranche", "core"})
	if err != nil || req.Fingerprint != nil {
		t.Fatalf("no --fingerprint: error %v, fingerprint %v, want none", err, req.Fingerprint)
	}
	if req.Server != "https://hyperspace.example" || req.Tranche != "core" || req.Cmd != "up" {
		t.Fatalf("request %+v", req)
	}
	_, req, err = upRequest([]string{"--server", "hyperspace.example", "--tranche", "core", "--fingerprint", "0123-4567-89AB-CDEF-0123-4567-89AB-CDEF"})
	if err != nil || req.Fingerprint == nil || *req.Fingerprint != "0123-4567-89AB-CDEF-0123-4567-89AB-CDEF" {
		t.Fatalf("--fingerprint F: error %v, fingerprint %v", err, req.Fingerprint)
	}
	for _, empty := range []string{"", " ", "--"} {
		_, _, err := upRequest([]string{"--server", "hyperspace.example", "--tranche", "core", "--fingerprint=" + empty})
		if err == nil || !strings.Contains(err.Error(), "fingerprint") {
			t.Errorf("--fingerprint=%q: error %v, want a refusal", empty, err)
		}
	}
}
