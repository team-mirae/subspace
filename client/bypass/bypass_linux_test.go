// SPDX-License-Identifier: BSD-2-Clause

package bypass

import "testing"

func TestParseProcRoute(t *testing.T) {
	b := []byte("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"subspace0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n" +
		"lo\t00000000\t0100A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
		"lo\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")
	ifc, err := parseProcRoute(b, "subspace0")
	if err != nil || ifc.Name != "lo" {
		t.Fatalf("got %+v, %v", ifc, err)
	}
	if _, err := parseProcRoute(b[:100], "subspace0"); err == nil {
		t.Error("found a default route in a table without one")
	}
}
