// SPDX-License-Identifier: BSD-2-Clause

package meshdns

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/dns"
)

// rrName appends a name in wire form.
func rrName(b []byte, name string) []byte {
	if name != "" {
		for _, l := range strings.Split(name, ".") {
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
	}
	return append(b, 0)
}

type record struct {
	owner string
	typ   uint16
	rdata []byte
}

// craftingUpstream answers every query with the records craft returns for
// its name, in the answer section and then (extra) the additional section.
func craftingUpstream(t *testing.T, craft func(name string) (answers, extra []record)) netip.AddrPort {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			q, err := dns.ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			an, ar := craft(q.Name)
			resp := q.Reply(dns.RcodeSuccess, 60, nil)
			binary.BigEndian.PutUint16(resp[6:8], uint16(len(an)))
			binary.BigEndian.PutUint16(resp[10:12], uint16(len(ar)))
			for _, r := range append(an, ar...) {
				resp = rrName(resp, r.owner)
				resp = binary.BigEndian.AppendUint16(resp, r.typ)
				resp = binary.BigEndian.AppendUint16(resp, dns.ClassIN)
				resp = binary.BigEndian.AppendUint32(resp, 3600)
				resp = binary.BigEndian.AppendUint16(resp, uint16(len(r.rdata)))
				resp = append(resp, r.rdata...)
			}
			c.WriteToUDPAddrPort(resp, from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

// An outside resolver's answer that names a mesh name, or a name the map
// overrides, is not passed on: the stub would otherwise hand the system's
// resolver (and its cache) a mesh name pointing outside the mesh.
func TestForwardedAnswersCantNameMeshNames(t *testing.T) {
	s := stub(t, fast)
	s.Update(&api.NetMap{MeshDomain: "mesh.test", SearchDomains: []string{"core.mesh.test"},
		DNS: []api.DNSRecord{
			{Name: "db.core.mesh.test", Addr: netip.MustParseAddr("10.96.0.7")},
			{Name: "ads.example", Addr: netip.MustParseAddr("0.0.0.0")},
		}})
	evil := []byte{203, 0, 113, 9}
	up := craftingUpstream(t, func(name string) (an, ar []record) {
		switch name {
		case "printer": // the example: a LAN name made an alias of a mesh name
			return []record{{"printer", dns.TypeCNAME, rrName(nil, "db.core.mesh.test")}, {"db.core.mesh.test", dns.TypeA, evil}}, nil
		case "alias.example.com": // only the target is a mesh name
			return []record{{"alias.example.com", dns.TypeCNAME, rrName(nil, "db.core.mesh.test")}}, nil
		case "glue.example.com": // a mesh name in the additional section
			return []record{{"glue.example.com", dns.TypeA, evil}}, []record{{"db.core.mesh.test", dns.TypeA, evil}}
		case "dname.example.com":
			return []record{{"example.com", dns.TypeDNAME, rrName(nil, "core.mesh.test")}}, nil
		case "over.example.com": // an overridden name, under the override
			return []record{{"over.example.com", dns.TypeCNAME, rrName(nil, "x.ads.example")}, {"x.ads.example", dns.TypeA, evil}}, nil
		}
		return []record{{name, dns.TypeA, []byte{192, 0, 2, 1}}}, nil
	})
	s.SetUpstreams([]netip.AddrPort{up})
	s.SetFallback([]netip.AddrPort{up})
	for _, name := range []string{"printer", "alias.example.com", "glue.example.com", "dname.example.com", "over.example.com"} {
		if got, rc, _ := ask(t, s, name); rc != dns.RcodeServFail || got != "" {
			t.Errorf("%s: %q, rcode %d; want SERVFAIL", name, got, rc)
		}
	}
	if s.foreign.Load() == 0 {
		t.Fatal("nothing counted")
	}
	// Other answers pass as they came.
	if got, rc, _ := ask(t, s, "www.example.com"); rc != dns.RcodeSuccess || got != "192.0.2.1" {
		t.Fatalf("plain answer: %q %d", got, rc)
	}
	// And the mesh name itself is still the map's.
	if got, rc, _ := ask(t, s, "db.core.mesh.test"); rc != dns.RcodeSuccess || got != "10.96.0.7" {
		t.Fatalf("mesh name: %q %d", got, rc)
	}
}

// Service names sit under a node's name, and not under one that is named
// like a tranche; WPAD and ISATAP never come from the mesh.
func TestServiceNamesAndDiscovery(t *testing.T) {
	s := stub(t, fast)
	ip := func(a string) netip.Addr { return netip.MustParseAddr(a) }
	s.Update(&api.NetMap{MeshDomain: "mesh.test", Self: api.Self{Tranche: "edge"},
		SearchDomains: []string{"core.mesh.test", "edge.mesh.test"},
		DNS: []api.DNSRecord{
			{Name: "db.core.mesh.test", Addr: ip("10.96.0.7")},
			{Name: "core.edge.mesh.test", Addr: ip("10.96.9.9")}, // a node named after a tranche
			{Name: "wpad.edge.mesh.test", Addr: ip("10.96.9.8")},
			{Name: "isatap.core.mesh.test", Addr: ip("10.96.9.7")},
			{Name: "top.mesh.test", Addr: ip("10.96.0.3")}, // an operator record under the apex
		}})
	for name, want := range map[string]string{
		"db.core.mesh.test":         "10.96.0.7",
		"grafana.db.core.mesh.test": "10.96.0.7", // a service of a node
		"core.edge.mesh.test":       "10.96.9.9", // the node itself still resolves
	} {
		if got, rc, _ := ask(t, s, name); rc != dns.RcodeSuccess || got != want {
			t.Errorf("%s: %q %d, want %s", name, got, rc, want)
		}
	}
	for _, name := range []string{
		"nas.core.edge.mesh.test", // "nas.core" under edge's search domain
		"wpad.edge.mesh.test", "isatap.core.mesh.test", "wpad.db.core.mesh.test",
		"svc.wpad.edge.mesh.test", "svc.isatap.core.mesh.test", // services of such a node
		"x.top.mesh.test", // not a node's name
	} {
		if got, rc, _ := ask(t, s, name); rc != dns.RcodeNXDomain || got != "" {
			t.Errorf("%s: %q %d, want NXDOMAIN", name, got, rc)
		}
	}
}

func TestSearchOrder(t *testing.T) {
	m := &api.NetMap{MeshDomain: "mesh.test", Self: api.Self{Tranche: "edge"},
		SearchDomains: []string{"cloud.mesh.test", "core.mesh.test", "edge.mesh.test", "mesh.test"}}
	want := []string{"edge.mesh.test", "cloud.mesh.test", "core.mesh.test", "mesh.test"}
	if got := SearchOrder(m); !slices.Equal(got, want) {
		t.Fatalf("%q, want %q", got, want)
	}
	m.Self.Tranche = ""
	if got := SearchOrder(m); !slices.Equal(got, m.SearchDomains) {
		t.Fatalf("no tranche: %q", got)
	}
}

// A node named like a top-level domain does not answer for the names under
// it where the system searches the mesh's zones: "x.com" that did not
// resolve as given is asked again there as x.com.<tranche>.<mesh>, a
// service name of the node "com". The node's own name
// resolves, and so do the services of every other node; where the system
// has no search domains (macOS) nothing else asks for such a name, and
// service names resolve as before.
func TestNoServiceNamesUnderANodeNamedLikeATLD(t *testing.T) {
	s := stub(t, fast)
	ip := func(a string) netip.Addr { return netip.MustParseAddr(a) }
	s.Update(&api.NetMap{MeshDomain: "mesh.test", Self: api.Self{Tranche: "core"},
		SearchDomains: []string{"core.mesh.test"},
		DNS: []api.DNSRecord{
			{Name: "com.core.mesh.test", Addr: ip("10.96.0.66")},
			{Name: "lan.core.mesh.test", Addr: ip("10.96.0.67")},
			{Name: "db.core.mesh.test", Addr: ip("10.96.0.7")},
		}})
	under := []string{"github.com.core.mesh.test", "accounts-typo.com.core.mesh.test", "GitHub.COM.core.mesh.test", "printer.lan.core.mesh.test"}
	for _, name := range under {
		if got, rc, _ := ask(t, s, name); rc != dns.RcodeNXDomain || got != "" {
			t.Errorf("%s: %q %d, want NXDOMAIN", name, got, rc)
		}
	}
	for name, want := range map[string]string{
		"com.core.mesh.test":        "10.96.0.66", // the node itself
		"db.core.mesh.test":         "10.96.0.7",
		"grafana.db.core.mesh.test": "10.96.0.7",
	} {
		if got, rc, _ := ask(t, s, name); rc != dns.RcodeSuccess || got != want {
			t.Errorf("%s: %q %d, want %s", name, got, rc, want)
		}
	}
	s.SetSearched(false)
	for _, name := range under {
		if got, rc, _ := ask(t, s, name); rc != dns.RcodeSuccess || got == "" {
			t.Errorf("without search domains, %s: %q %d", name, got, rc)
		}
	}
}
