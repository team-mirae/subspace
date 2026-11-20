// SPDX-License-Identifier: BSD-2-Clause

// Package wgpeer is a minimal WireGuard peer built on core/wireguard, used
// only to test interoperability with reference implementations (the Linux
// kernel module and wireguard-go). It speaks just enough IP to exchange ICMP
// echo messages through the tunnel.
package wgpeer

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// Config describes one side of a test tunnel.
type Config struct {
	Private wireguard.PrivateKey
	Peer    wireguard.PublicKey
	PSK     wireguard.PresharedKey
	Conn    *net.UDPConn
	// Endpoint is the peer's UDP address. Required for Initiate; for
	// Respond it is learned from the initiation.
	Endpoint *net.UDPAddr
	LocalIP  netip.Addr // our tunnel address
	PeerIP   netip.Addr // the peer's tunnel address
	Logf     func(format string, args ...any)
}

type peer struct {
	cfg   Config
	local *wireguard.Local
	hs    *wireguard.Peer
	kp    *wireguard.Keypair
	buf   []byte
}

func newPeer(cfg Config) (*peer, error) {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	l, err := wireguard.NewLocal(cfg.Private)
	if err != nil {
		return nil, err
	}
	hs := l.NewPeer(cfg.Peer)
	hs.SetPresharedKey(cfg.PSK)
	return &peer{cfg: cfg, local: l, hs: hs, buf: make([]byte, 65536)}, nil
}

const (
	ourIndex   = 0x5ab5_7ace
	echoID     = 0x5b5b
	echoPrefix = "subspace interop "
)

// Initiate performs a handshake towards cfg.Endpoint, then sends count echo
// requests through the tunnel and waits for every reply.
func Initiate(cfg Config, count int, timeout time.Duration) error {
	p, err := newPeer(cfg)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	if err := p.initiate(deadline); err != nil {
		return err
	}
	for seq := 1; seq <= count; seq++ {
		payload := fmt.Appendf(nil, "%s%d", echoPrefix, seq)
		pkt := buildICMP(cfg.LocalIP, cfg.PeerIP, icmpEchoRequest, echoID, uint16(seq), payload)
		if err := p.send(pkt); err != nil {
			return err
		}
		if err := p.awaitEcho(deadline, func(e echo) bool {
			return e.typ == icmpEchoReply && e.seq == uint16(seq) && e.id == echoID && bytes.Equal(e.payload, payload) &&
				e.src == cfg.PeerIP && e.dst == cfg.LocalIP
		}); err != nil {
			return fmt.Errorf("echo %d: %w", seq, err)
		}
		cfg.Logf("echo reply %d ok", seq)
	}
	return nil
}

// Respond waits for the peer to initiate, completes the handshake, and
// answers count echo requests sent through the tunnel.
func Respond(cfg Config, count int, timeout time.Duration) error {
	p, err := newPeer(cfg)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	answered := 0
	for answered < count {
		msg, from, err := p.read(deadline)
		if err != nil {
			return fmt.Errorf("after %d echo replies: %w", answered, err)
		}
		switch msg[0] {
		case wireguard.MessageInitiationType:
			if _, err := p.local.ConsumeInitiation(msg, func(k wireguard.PublicKey) *wireguard.Peer {
				if k.Equal(cfg.Peer) {
					return p.hs
				}
				return nil
			}); err != nil {
				cfg.Logf("initiation rejected: %v", err)
				continue
			}
			resp, kp, err := p.hs.CreateResponse(ourIndex)
			if err != nil {
				return err
			}
			p.cfg.Endpoint = from
			if _, err := cfg.Conn.WriteToUDP(resp, from); err != nil {
				return err
			}
			p.kp = kp
			cfg.Logf("handshake complete (responder) with %v", from)
		case wireguard.MessageTransportType:
			pt, err := p.open(msg)
			if err != nil {
				cfg.Logf("transport dropped: %v", err)
				continue
			}
			e, err := parseICMP(pt)
			if err != nil || e.typ != icmpEchoRequest || e.dst != cfg.LocalIP {
				continue // keepalive or unrelated traffic
			}
			reply := buildICMP(cfg.LocalIP, e.src, icmpEchoReply, e.id, e.seq, e.payload)
			if err := p.send(reply); err != nil {
				return err
			}
			answered++
			cfg.Logf("answered echo request %d", e.seq)
		}
	}
	return nil
}

func (p *peer) initiate(deadline time.Time) error {
	for time.Now().Before(deadline) {
		init, err := p.hs.CreateInitiation(ourIndex)
		if err != nil {
			return err
		}
		if _, err := p.cfg.Conn.WriteToUDP(init, p.cfg.Endpoint); err != nil {
			return err
		}
		retry := time.Now().Add(wireguard.RekeyTimeout)
		if retry.After(deadline) {
			retry = deadline
		}
		for {
			msg, _, err := p.read(retry)
			if errors.Is(err, errTimeout) {
				break // resend the initiation
			}
			if err != nil {
				return err
			}
			switch msg[0] {
			case wireguard.MessageResponseType:
				kp, err := p.hs.ConsumeResponse(msg)
				if err != nil {
					p.cfg.Logf("response rejected: %v", err)
					continue
				}
				p.kp = kp
				p.cfg.Logf("handshake complete (initiator)")
				return nil
			case wireguard.MessageCookieReplyType:
				if err := p.hs.ConsumeCookieReply(msg); err != nil {
					p.cfg.Logf("cookie reply rejected: %v", err)
				}
			}
		}
	}
	return errors.New("handshake timed out")
}

func (p *peer) send(pkt []byte) error {
	if p.kp == nil {
		return errors.New("no session")
	}
	msg, err := p.kp.Seal(nil, pkt)
	if err != nil {
		return err
	}
	_, err = p.cfg.Conn.WriteToUDP(msg, p.cfg.Endpoint)
	return err
}

func (p *peer) open(msg []byte) ([]byte, error) {
	if p.kp == nil {
		return nil, errors.New("no session")
	}
	return p.kp.Open(nil, msg)
}

func (p *peer) awaitEcho(deadline time.Time, match func(echo) bool) error {
	for {
		msg, _, err := p.read(deadline)
		if err != nil {
			return err
		}
		if msg[0] != wireguard.MessageTransportType {
			continue
		}
		pt, err := p.open(msg)
		if err != nil {
			p.cfg.Logf("transport dropped: %v", err)
			continue
		}
		if e, err := parseICMP(pt); err == nil && match(e) {
			return nil
		}
	}
}

var errTimeout = errors.New("timed out")

func (p *peer) read(deadline time.Time) ([]byte, *net.UDPAddr, error) {
	p.cfg.Conn.SetReadDeadline(deadline)
	for {
		n, from, err := p.cfg.Conn.ReadFromUDP(p.buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, nil, errTimeout
			}
			return nil, nil, err
		}
		if n > 0 {
			return bytes.Clone(p.buf[:n]), from, nil
		}
	}
}
