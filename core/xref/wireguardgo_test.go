// SPDX-License-Identifier: BSD-2-Clause

package xref

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/team-mirae/subspace/core/wireguard"
	"github.com/team-mirae/subspace/core/xref/wgpeer"
)

var (
	refIP = netip.MustParseAddr("10.77.0.1") // wireguard-go side
	ourIP = netip.MustParseAddr("10.77.0.2") // core/wireguard side
)

// startWireguardGo brings up a wireguard-go device on a gVisor netstack,
// peered with ours at ourAddr, and returns its UDP port and netstack.
func startWireguardGo(t *testing.T, refKey wireguard.PrivateKey, ourPub wireguard.PublicKey, psk wireguard.PresharedKey, ourAddr *net.UDPAddr) (int, *netstack.Net) {
	t.Helper()
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{refIP}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tdev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "wireguard-go: "))
	t.Cleanup(dev.Close)
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nendpoint=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(refKey[:]), hex.EncodeToString(ourPub[:]), ourAddr, ourIP)
	if !psk.IsZero() {
		cfg += "preshared_key=" + hex.EncodeToString(psk[:]) + "\n"
	}
	if err := dev.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	state, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(state, "\n") {
		if p, ok := strings.CutPrefix(line, "listen_port="); ok {
			var port int
			fmt.Sscan(p, &port)
			return port, tnet
		}
	}
	t.Fatal("wireguard-go reported no listen port")
	return 0, nil
}

func setup(t *testing.T, withPSK bool) (wgpeer.Config, int, *netstack.Net) {
	refKey, _ := wireguard.GeneratePrivateKey(nil)
	ourKey, _ := wireguard.GeneratePrivateKey(nil)
	var psk wireguard.PresharedKey
	if withPSK {
		psk = wireguard.PresharedKey{0x50, 0x51, 0x4b}
	}
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { uc.Close() })
	port, tnet := startWireguardGo(t, refKey, ourKey.Public(), psk, uc.LocalAddr().(*net.UDPAddr))
	return wgpeer.Config{
		Private: ourKey, Peer: refKey.Public(), PSK: psk, Conn: uc,
		Endpoint: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port},
		LocalIP:  ourIP, PeerIP: refIP, Logf: t.Logf,
	}, port, tnet
}

// We initiate; wireguard-go responds and its netstack answers our pings.
func TestWireguardGoWeInitiate(t *testing.T) {
	for _, psk := range []bool{false, true} {
		t.Run(fmt.Sprintf("psk=%v", psk), func(t *testing.T) {
			cfg, _, _ := setup(t, psk)
			if err := wgpeer.Initiate(cfg, 5, 15*time.Second); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// wireguard-go initiates (triggered by a ping from its netstack); we answer.
func TestWireguardGoTheyInitiate(t *testing.T) {
	for _, psk := range []bool{false, true} {
		t.Run(fmt.Sprintf("psk=%v", psk), func(t *testing.T) {
			cfg, _, tnet := setup(t, psk)
			const n = 3
			done := make(chan error, 1)
			go func() { done <- wgpeer.Respond(cfg, n, 15*time.Second) }()

			pc, err := tnet.Dial("ping4", ourIP.String())
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			for seq := 1; seq <= n; seq++ {
				req := make([]byte, 8+16)
				req[0] = 8 // echo request
				binary.BigEndian.PutUint16(req[6:], uint16(seq))
				copy(req[8:], fmt.Sprintf("from wireguard-go %d", seq))
				// gVisor's ping socket fills in the ID and checksum.
				pc.SetDeadline(time.Now().Add(10 * time.Second))
				if _, err := pc.Write(req); err != nil {
					t.Fatal(err)
				}
				reply := make([]byte, 1500)
				m, err := pc.Read(reply)
				if err != nil {
					t.Fatalf("echo %d: %v", seq, err)
				}
				if reply[0] != 0 || binary.BigEndian.Uint16(reply[6:]) != uint16(seq) || string(reply[8:m]) != string(req[8:]) {
					t.Fatalf("echo %d: bad reply % x", seq, reply[:m])
				}
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Negative control: mismatched PSKs must not complete a handshake.
func TestWireguardGoPSKMismatch(t *testing.T) {
	cfg, _, _ := setup(t, true)
	cfg.PSK = wireguard.PresharedKey{0xde, 0xad}
	if err := wgpeer.Initiate(cfg, 1, 7*time.Second); err == nil {
		t.Fatal("handshake succeeded with mismatched PSK")
	}
}

// A node under load may answer a handshake response with a cookie reply
// instead of working on it. wireguard-go keeps the cookie from such a reply,
// and its response to our next initiation carries a mac2 made from it.
func TestWireguardGoTakesACookieForItsResponse(t *testing.T) {
	cfg, _, _ := setup(t, true)
	local, err := wireguard.NewLocal(cfg.Private)
	if err != nil {
		t.Fatal(err)
	}
	hp := local.NewPeer(cfg.Peer)
	hp.SetPresharedKey(cfg.PSK)
	// What the cookie is bound to: any bytes will do here, as long as the
	// same ones are used to check the mac2.
	src := []byte("where the response came from")
	response := func(idx uint32) []byte {
		t.Helper()
		init, err := hp.CreateInitiation(idx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cfg.Conn.WriteToUDP(init, cfg.Endpoint); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		for {
			cfg.Conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			n, _, err := cfg.Conn.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("no response from wireguard-go: %v", err)
			}
			if n == wireguard.MessageResponseSize && buf[0] == wireguard.MessageResponseType {
				return append([]byte(nil), buf[:n]...)
			}
		}
	}
	resp := response(1)
	if !local.CheckMAC1(resp) || local.CheckMAC2(resp, src) {
		t.Fatal("the first response should carry a valid mac1 and no mac2")
	}
	reply, err := local.CreateCookieReply(resp, src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Conn.WriteToUDP(reply, cfg.Endpoint); err != nil {
		t.Fatal(err)
	}
	// wireguard-go takes an initiation from one peer every 50 ms at most.
	time.Sleep(200 * time.Millisecond)
	resp = response(2)
	if !local.CheckMAC2(resp, src) {
		t.Fatal("wireguard-go's response after a cookie reply carries no valid mac2")
	}
	if _, err := hp.ConsumeResponse(resp); err != nil {
		t.Fatalf("the response with the mac2 does not complete the handshake: %v", err)
	}
}
