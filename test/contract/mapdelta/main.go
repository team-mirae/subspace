// SPDX-License-Identifier: BSD-2-Clause

// Command mapdelta prints a network map that travels as what changed in the
// one before it (03 §5.8): two small maps, their hashes, a body written by
// hand with every kind of step, one made by upstream, padding, and bodies
// that must be refused. The changes are applied by an independent
// implementation of the text and by upstream core/api at commit 70205de (tag
// v0.5.21). The values are those of the v0.5.19 contract.
//
//	go run .              print the vectors (compare with expected-output.txt)
//	go run . -fixtures    sign the new map again (map2.sig.hex; signatures are randomized)
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/crypto/suite"
	"github.com/team-mirae/subspace/core/delta"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func check(ok bool, what string) {
	if !ok {
		panic(what)
	}
}

func hx(b []byte) string     { return hex.EncodeToString(b) }
func sha(b []byte) []byte    { h := sha256.Sum256(b); return h[:] }
func uv(x uint64) []byte     { return binary.AppendUvarint(nil, x) }
func cat(p ...[]byte) []byte { return bytes.Join(p, nil) }

// The map held, and the one that takes its place: a later version, issue and
// lease, another address of the first peer, and a third peer. The maps are
// what a coordinator could sign (04 §8); keys are filler.
const (
	peer1a  = `{"node_id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","name":"alpha","fqdn":"alpha.core.mesh.example","tranche":"core","wg_pubkey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","mlkem_static_sha256":"ERERERERERERERERERERERERERERERERERERERERERE=","mesh_ip4":"10.20.0.3","endpoints":["198.51.100.7:41820"],"pq_port":41821,"client_version":"v0.5.19","may_open":true,"caps":["punch2","pq-large-fragments","pq-resp-tag","pq-sealed-frames","pq-wg-port"]}`
	peer2   = `{"node_id":"bbbbbbbbbbbbbbbbbbbbbbbbbb","name":"","fqdn":"","tranche":"","wg_pubkey":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=","mlkem_static_sha256":"IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=","mesh_ip4":"10.20.0.4","pq_port":0,"may_open":false}`
	peer3   = `{"node_id":"cccccccccccccccccccccccccc","name":"","fqdn":"","tranche":"","wg_pubkey":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=","mlkem_static_sha256":"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM=","mesh_ip4":"10.20.0.5","pq_port":0,"may_open":false}`
	selfAnd = `"mesh_domain":"mesh.example","self":{"node_id":"n-vector","name":"vector","fqdn":"vector.core.mesh.example","tranche":"core","tranche_level":0,"exposed":false,"owner":"alice","mesh_ip4":"10.20.0.2","prefix4":"10.20.0.0/24","key_expires_at":"2027-03-22T00:00:00Z"},"peers":[`
	tail    = `],"inbound":[],"dns":[],"search_domains":[],"mesh_ranges":["10.20.0.0/16"]}`
)

// apply is the loop of 03 §5.8.2.
func apply(old, change []byte, max int) ([]byte, error) {
	var out []byte
	rest := change
	uvarint := func() (int, error) {
		v, shift := uint64(0), uint(0)
		for i, b := range rest {
			if i == 10 || i == 9 && b > 1 {
				return 0, errors.New("malformed: number too long")
			}
			v |= uint64(b&0x7f) << shift
			if b < 0x80 {
				rest = rest[i+1:]
				if v > 1<<31-1 {
					return 0, errors.New("malformed: number too large")
				}
				return int(v), nil
			}
			shift += 7
		}
		return 0, errors.New("malformed: number cut short")
	}
	for len(rest) > 0 {
		n, err := uvarint()
		if err != nil {
			return nil, err
		}
		if n > len(rest) {
			return nil, errors.New("malformed: new bytes cut short")
		}
		if len(out)+n > max {
			return nil, errors.New("too long")
		}
		out, rest = append(out, rest[:n]...), rest[n:]
		if len(rest) == 0 {
			break
		}
		m, err := uvarint()
		if err != nil {
			return nil, err
		}
		if m == 0 {
			continue
		}
		offset, err := uvarint()
		if err != nil {
			return nil, err
		}
		if offset > len(old) || m > len(old)-offset {
			return nil, errors.New("malformed: copy outside the old payload")
		}
		if len(out)+m > max {
			return nil, errors.New("too long")
		}
		out = append(out, old[offset:offset+m]...)
	}
	return out, nil
}

// open is steps 2 to 5 of 03 §5.8.3.
func open(held, body []byte, max int) (payload, sig []byte, err error) {
	if len(body) < 64 {
		return nil, nil, errors.New("shorter than 64 bytes")
	}
	if !bytes.Equal(body[:32], sha(held)) {
		return nil, nil, errors.New("to another map")
	}
	rest := body[64:]
	n, l := binary.Uvarint(rest)
	if l <= 0 || n > uint64(len(rest)-l) {
		return nil, nil, errors.New("signature cut short")
	}
	sig, change := rest[l:l+int(n)], rest[l+int(n):]
	payload, err = apply(held, change, max)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(body[32:64], sha(payload)) {
		return nil, nil, errors.New("makes another map")
	}
	return payload, sig, nil
}

const max = 64 << 20

func main() {
	fixtures := flag.Bool("fixtures", false, "write a new map2.sig.hex")
	flag.Parse()

	peer1b := strings.Replace(peer1a, "198.51.100.7:41820", "203.0.113.64:29277", 1)
	old := []byte(`{"version":7,"issued":"2026-12-22T00:00:00Z","lease_expires":"2026-12-23T00:00:00Z",` + selfAnd + peer1a + "," + peer2 + tail)
	new := []byte(`{"version":9,"issued":"2026-12-22T06:30:00Z","lease_expires":"2026-12-23T06:30:00Z",` + selfAnd + peer1b + "," + peer2 + "," + peer3 + tail)
	for _, p := range [][]byte{old, new} { // they are what upstream would write
		var m api.NetMap
		must(json.Unmarshal(p, &m))
		b, err := json.Marshal(m)
		must(err)
		check(bytes.Equal(b, p), "payload is not in upstream's form:\n"+string(b)+"\n"+string(p))
	}

	// The coordinator identity key: the one of vectors/suite (seed bytes 07).
	sx1, err := suite.Lookup(suite.SX1)
	must(err)
	seed := bytes.Repeat([]byte{7}, 66+32)
	seed[0] = 0
	sk, err := sx1.Signature().NewPrivateKey(seed)
	must(err)
	if *fixtures {
		s, err := sk.Sign("subspace netmap", new)
		must(err)
		must(os.WriteFile("map2.sig.hex", []byte(hx(s)+"\n"), 0o644))
	}
	b, err := os.ReadFile("map2.sig.hex")
	must(err)
	sig, err := hex.DecodeString(strings.TrimSpace(string(b)))
	must(err)
	pinned := cat([]byte{0, 1}, sk.Public().Bytes())
	_, err = api.SignedNetMap{Payload: new, Sig: sig}.Verify(pinned)
	must(err)

	fmt.Println("=== the map held")
	fmt.Println("payload:", string(old))
	fmt.Println("length", len(old))
	fmt.Println("payload_hex", hx(old))
	fmt.Println("map_hash = SHA-256(payload)", hx(sha(old)))
	fmt.Println("in the request: \"map_hash\":\"" + base64.StdEncoding.EncodeToString(sha(old)) + "\"")
	check(bytes.Equal(api.MapHash(old), sha(old)), "MapHash")
	fmt.Println("=== the new map")
	fmt.Println("payload:", string(new))
	fmt.Println("length", len(new))
	fmt.Println("SHA-256", hx(sha(new)))
	fmt.Println("signature: context \"subspace netmap\", by the key of vectors/suite (\"priv\" there); tagged public key SHA-256", hx(sha(pinned)))
	fmt.Println("sig_len", len(sig), "sig_sha256", hx(sha(sig)))
	fmt.Println("sig_hex", hx(sig))

	good := func(name string, body []byte) {
		p, s, err := open(old, body, max)
		must(err)
		check(bytes.Equal(p, new) && bytes.Equal(s, sig), name)
		sm, err := api.ApplyMapDelta(old, body, max)
		must(err)
		check(bytes.Equal(sm.Payload, new) && bytes.Equal(sm.Sig, sig), name+": upstream")
		_, err = sm.Verify(pinned)
		must(err)
	}

	// ---- a change written by hand
	fmt.Println("=== a change written by hand (03 §5.8.2), step by step")
	at := func(s string) int { i := bytes.Index(old, []byte(s)); check(i >= 0, s); return i }
	type step struct {
		lit    string
		n, off int
		why    string
	}
	leaseEnd := at("T00:00:00Z\",\"mesh_domain")
	addr := at("198.51.100.7:41820")
	p2 := at(peer2)
	steps := []step{
		{"", 11, 0, "no new bytes, then a copy from the start"},
		{"9", 23, 12, "one new byte in place of one"},
		{"6:30", leaseEnd + 2 - 39, 39, ""},
		{"", 0, 0, "a step that does nothing (padding may be anywhere)"},
		{"6:30", addr - leaseEnd - 6, leaseEnd + 6, ""},
		{"203.0.113.64:29277", p2 + len(peer2) - addr - 18, addr + 18, ""},
		{",", 12, p2, "a copy from before the last one's end"},
		{"cccccccccccccccccccccccccc", at("wg_pubkey\":\"AgI") + 12 - (p2 + 38), p2 + 38, ""},
		{"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=", len("\",\"mlkem_static_sha256\":\""), at("wg_pubkey\":\"AgI") + 12 + 44, ""},
		{"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM=", len("\",\"mesh_ip4\":\"10.20.0."), at("IiIi") + 44, ""},
		{"5", len(peer2) - (at("10.20.0.4") + 9 - p2), at("10.20.0.4") + 9, ""},
		{"", len(tail), len(old) - len(tail), "to the end"},
	}
	var change []byte
	for i, s := range steps {
		b := cat(uv(uint64(len(s.lit))), []byte(s.lit), uv(uint64(s.n)))
		if s.n > 0 {
			b = append(b, uv(uint64(s.off))...)
		}
		why := ""
		if s.why != "" {
			why = "   # " + s.why
		}
		fmt.Printf("step %-2d new %-48q copy %-4d from %-4d %s%s\n", i+1, s.lit, s.n, s.off, hx(b), why)
		change = append(change, b...)
	}
	head := cat(sha(old), sha(new), uv(uint64(len(sig))), sig)
	byHand := cat(head, change)
	good("by hand", byHand)
	fmt.Println("uvarint of the signature length", len(sig), "=", hx(uv(uint64(len(sig)))))
	fmt.Println("change", len(change), "bytes", hx(change))
	fmt.Println("body = from | to | uvarint n | sig | change")
	fmt.Println("body_len", len(byHand), "body_sha256", hx(sha(byHand)))
	fmt.Println("applied: the new payload byte for byte; signature valid")
	for _, pad := range []int{1, 2, 255} {
		b := cat(byHand, make([]byte, pad))
		good("padded", b)
		fmt.Printf("with %d zero bytes of padding: body_len %d body_sha256 %s: the same map\n", pad, len(b), hx(sha(b)))
	}

	{ // numbers longer than needed; and an end without a copy
		b := cat(head, []byte{0x80, 0}, change[1:])
		good("overlong", b)
		fmt.Printf("with the first number written as 8000 (longer than needed) in place of 00: body_len %d body_sha256 %s: the same map\n", len(b), hx(sha(b)))
		lastStep := cat(uv(0), uv(uint64(len(tail))), uv(uint64(len(old)-len(tail))))
		check(bytes.HasSuffix(change, lastStep), "last step")
		end := cat(uv(0), uv(uint64(len(tail)-2)), uv(uint64(len(old)-len(tail))), uv(2), []byte("]}"))
		b = cat(head, change[:len(change)-len(lastStep)], end)
		good("ends with new bytes", b)
		fmt.Printf("with the last step replaced by %s, which ends with new bytes and no copy: body_len %d body_sha256 %s: the same map\n", hx(end), len(b), hx(sha(b)))
		b = cat(b, make([]byte, 3))
		good("ends with new bytes, padded", b)
		fmt.Printf("  and 3 zero bytes of padding: body_len %d body_sha256 %s: the same map\n", len(b), hx(sha(b)))
	}

	// ---- one made by upstream
	fmt.Println("=== the change upstream makes of the same two maps (any other that makes the new map is as good)")
	made := delta.Make(old, new)
	upBody := cat(head, made)
	good("upstream's", upBody)
	real := api.SignedNetMap{Payload: new, Sig: sig}.Delta(old)
	check(bytes.HasPrefix(real, upBody) && len(real) <= len(upBody)+255 && len(bytes.Trim(real[len(upBody):], "\x00")) == 0, "SignedNetMap.Delta")
	fmt.Println("change", len(made), "bytes", hx(made))
	fmt.Println("body_len", len(upBody), "body_sha256", hx(sha(upBody)))

	// ---- broken ones
	fmt.Println("=== refused; the body is \"from | to | n | sig | change\" with the change given, unless said")
	bad := func(name string, body []byte, max int, show string) {
		_, _, err := open(old, body, max)
		_, uerr := api.ApplyMapDelta(old, body, max)
		check(err != nil && errors.Is(uerr, api.ErrMapDelta), name)
		fmt.Printf("%-66s %-40s %s\n", name, err, show)
	}
	with := func(name string, c []byte) { bad(name, cat(head, c), max, "change "+hx(c)) }
	bad("the first 63 bytes of the body by hand", byHand[:63], max, "")
	other := cat(sha(new), byHand[32:])
	bad("from is the hash of another map", other, max, "from "+hx(other[:32]))
	other = cat(byHand[:32], sha(old), byHand[64:])
	bad("to is not the hash of what the change makes", other, max, "to "+hx(other[32:64]))
	other = cat(byHand[:64], uv(uint64(len(byHand))), byHand[66:])
	bad("n is larger than what follows", other, max, "n "+hx(uv(uint64(len(byHand)))))
	bad("the first 64 bytes of it (nothing after to)", byHand[:64], max, "")
	with("no change at all (makes the empty string)", nil)
	with("a copy of the old map (a valid change, to another map)", cat(uv(0), uv(uint64(len(old))), uv(0)))
	with("new bytes cut short", cat(uv(5), []byte("abc")))
	with("a copy without its offset", cat(uv(0), uv(5)))
	with("a copy from past the end", cat(uv(0), uv(1), uv(uint64(len(old)))))
	with("a copy that runs over the end", cat(uv(0), uv(2), uv(uint64(len(old)-1))))
	with("a number cut short", []byte{0x80})
	with("a number of 11 bytes", cat(bytes.Repeat([]byte{0x80}, 10), []byte{1}))
	with("a number of 2^31", cat(uv(0), uv(1<<31), uv(0)))
	with("padding that is not zero", cat(change, []byte{0, 0, 1}))
	bad("the change by hand, with max one byte less than the new map", byHand, len(new)-1, "max "+fmt.Sprint(len(new)-1))
	cut := byHand[:len(byHand)-1]
	bad("the change by hand, its last byte missing", cut, max, "")

	// ---- the report's hash doesn't have map_hash in it
	fmt.Println("=== map_hash is no part of the report (03 §5.1.2)")
	req := api.SyncRequest{WGPort: 41820, PQPort: 41821, ClientVersion: "v0.5.19", Datapath: "userspace", OS: "linux", Arch: "arm64",
		Caps: []string{"kem-hash", "pq-resp-tag", "pq-sealed-frames", "pq-wg-port", "report-hash", "map-delta"}, Instance: "5f0c2a9be41d7730"}
	report, err := json.Marshal(req)
	must(err)
	fmt.Println("report", string(report))
	fmt.Println("report_hash", hx(sha(report)))
	req.KnownVersion, req.MapHash = 7, sha(old)
	full, err := json.Marshal(req)
	must(err)
	fmt.Println("full request", string(full))
	check(bytes.Equal(api.ReportDigest(req), sha(report)), "report digest")
	short, err := json.Marshal(api.SyncRequest{KnownVersion: 7, Caps: req.Caps, ReportHash: sha(report), MapHash: sha(old)})
	must(err)
	fmt.Println("the same by hash", string(short))
	fmt.Println("ALL CROSS-CHECKS PASSED")
}
