// SPDX-License-Identifier: BSD-2-Clause

// Command wgpeer runs the interop test peer against a kernel WireGuard
// interface (see interop/kernel.sh). Test tooling only.
package main

import (
	"flag"
	"log"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
	"github.com/team-mirae/subspace/core/xref/wgpeer"
)

func main() {
	mode := flag.String("mode", "", "initiate | respond | pubkey")
	priv := flag.String("private", "", "our private key (base64)")
	peer := flag.String("peer", "", "peer public key (base64)")
	psk := flag.String("psk", "", "pre-shared key (base64, optional)")
	listen := flag.String("listen", "127.0.0.1:51821", "local UDP address")
	endpoint := flag.String("endpoint", "", "peer UDP address (initiate mode)")
	localIP := flag.String("local-ip", "10.77.0.2", "our tunnel address")
	peerIP := flag.String("peer-ip", "10.77.0.1", "peer tunnel address")
	count := flag.Int("count", 3, "echo messages to exchange")
	timeout := flag.Duration("timeout", 20*time.Second, "overall timeout")
	flag.Parse()
	log.SetFlags(log.Lmicroseconds)
	log.SetPrefix("wgpeer[" + *mode + "] ")

	k, err := wireguard.ParsePrivateKey(*priv)
	if err != nil {
		log.Fatal(err)
	}
	if *mode == "pubkey" {
		os.Stdout.WriteString(k.Public().String() + "\n")
		return
	}
	cfg := wgpeer.Config{
		Private: k,
		LocalIP: netip.MustParseAddr(*localIP),
		PeerIP:  netip.MustParseAddr(*peerIP),
		Logf:    log.Printf,
	}
	if cfg.Peer, err = wireguard.ParsePublicKey(*peer); err != nil {
		log.Fatal(err)
	}
	if *psk != "" {
		if cfg.PSK, err = wireguard.ParsePresharedKey(*psk); err != nil {
			log.Fatal(err)
		}
	}
	laddr, err := net.ResolveUDPAddr("udp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	if cfg.Conn, err = net.ListenUDP("udp", laddr); err != nil {
		log.Fatal(err)
	}
	switch *mode {
	case "initiate":
		if cfg.Endpoint, err = net.ResolveUDPAddr("udp", *endpoint); err != nil {
			log.Fatal(err)
		}
		err = wgpeer.Initiate(cfg, *count, *timeout)
	case "respond":
		err = wgpeer.Respond(cfg, *count, *timeout)
	default:
		log.Fatalf("unknown -mode %q", *mode)
	}
	if err != nil {
		log.Fatal("FAIL: ", err)
	}
	log.Printf("PASS: %d echo messages", *count)
}
