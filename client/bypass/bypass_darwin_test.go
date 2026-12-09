// SPDX-License-Identifier: BSD-2-Clause

package bypass

import (
	"net"
	"testing"
)

func TestParseNetstat(t *testing.T) {
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skip(err)
	}
	_ = lo
	ifs, _ := net.Interfaces()
	var phys string
	for _, i := range ifs {
		if i.Name != "lo0" && i.Flags&net.FlagUp != 0 && len(i.Name) > 2 && i.Name[:2] == "en" {
			phys = i.Name
			break
		}
	}
	if phys == "" {
		t.Skip("no en* interface")
	}
	out := []byte("Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n" +
		"0/1                utun4              USc                 utun4\n" +
		"default            link#21            UCSIg               utun4\n" +
		"default            192.0.2.1          UGScg               " + phys + "\n" +
		"128.0/1            utun4              USc                 utun4\n")
	ifc, err := parseNetstat(out, "utun4")
	if err != nil || ifc.Name != phys || ifc.Index == 0 {
		t.Fatalf("got %+v, %v; want %s", ifc, err, phys)
	}
	if _, err := parseNetstat([]byte("Destination Gateway Flags Netif Expire\n0/1 utun4 USc utun4\n"), "utun4"); err == nil {
		t.Error("found a default route in a table without one")
	}
}
