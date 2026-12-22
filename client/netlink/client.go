// SPDX-License-Identifier: BSD-2-Clause

package netlink

import (
	"errors"
	"fmt"
	"io"
	"sync"
)

// Client holds the netlink sockets (rtnetlink, generic netlink, netfilter)
// of one network namespace: the one the calling thread was in when each
// socket was first used. Sockets are opened lazily. A Client is safe for
// concurrent use; calls are serialised.
type Client struct {
	mu       sync.Mutex
	closed   bool
	route    *conn
	genl     *conn
	nft      *conn
	wgFamily uint16
	events   []io.Closer // the sockets of RulesetChanges and LinkChanges
}

// Open returns a Client. It opens the rtnetlink socket immediately so
// that an unsupported platform or missing privileges are reported early;
// the other sockets are opened on first use.
func Open() (*Client, error) {
	c := &Client{}
	r, err := openConn(protoRoute)
	if err != nil {
		return nil, err
	}
	c.route = r
	return c, nil
}

// Close closes every socket. The Client must not be used afterwards.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	var errs []error
	for _, s := range []*conn{c.route, c.genl, c.nft} {
		if s != nil {
			errs = append(errs, s.close())
		}
	}
	for _, e := range c.events {
		errs = append(errs, e.Close())
	}
	return errors.Join(errs...)
}

var errClosed = errors.New("netlink: client closed")

// sock returns the socket for proto, opening it if needed. c.mu is held.
func (c *Client) sock(proto int) (*conn, error) {
	if c.closed {
		return nil, errClosed
	}
	var p **conn
	switch proto {
	case protoRoute:
		p = &c.route
	case protoGeneric:
		p = &c.genl
	case protoNetfilter:
		p = &c.nft
	default:
		return nil, fmt.Errorf("netlink: unknown protocol %d", proto)
	}
	if *p == nil {
		s, err := openConn(proto)
		if err != nil {
			return nil, err
		}
		*p = s
	}
	return *p, nil
}

// Generic netlink controller (linux/genetlink.h).
const (
	genlIDCtrl          = 0x10
	ctrlCmdGetFamily    = 3
	ctrlAttrFamilyID    = 1
	ctrlAttrFamilyName  = 2
	genlHdrLen          = 4
	genlCtrlVersion     = 2
	wgGenlName          = "wireguard"
	wgGenlVersion       = 1
	nfgenHdrLen         = 4
	nfnetlinkV0         = 0
	nfnlSubsysNFTables  = 10
	nfnlMsgBatchBegin   = 0x10
	nfnlMsgBatchEnd     = 0x11
	nftMsgGetGen        = 16
	familyUnspec        = 0
	familyInet4         = 2  // AF_INET
	familyInet6         = 10 // AF_INET6 (Linux)
	nfprotoInet         = 1
	nfprotoIPv4         = 2
	nfprotoIPv6         = 10
	maxInterfaceNameLen = 15
)

func genlHeader(cmd, version uint8) []byte { return []byte{cmd, version, 0, 0} }

// getFamilyRequest builds CTRL_CMD_GETFAMILY for name.
func getFamilyRequest(name string) request {
	e := encoder{b: genlHeader(ctrlCmdGetFamily, genlCtrlVersion)}
	e.str(ctrlAttrFamilyName, name)
	return request{typ: genlIDCtrl, data: e.b, op: "resolve generic netlink family " + name}
}

func parseFamilyID(ms []message) (uint16, error) {
	for _, m := range ms {
		if len(m.data) < genlHdrLen {
			continue
		}
		am, err := attrMap(m.data[genlHdrLen:])
		if err != nil {
			return 0, err
		}
		if id := getU16(am, ctrlAttrFamilyID); id != 0 {
			return id, nil
		}
	}
	return 0, errors.New("netlink: family reply without an id")
}

// wireguard returns the generic netlink socket and the wireguard family
// id, resolving it on first use. c.mu is held.
func (c *Client) wireguard() (*conn, uint16, error) {
	s, err := c.sock(protoGeneric)
	if err != nil {
		return nil, 0, err
	}
	if c.wgFamily == 0 {
		ms, err := s.do(getFamilyRequest(wgGenlName))
		if err != nil {
			return nil, 0, err
		}
		id, err := parseFamilyID(ms)
		if err != nil {
			return nil, 0, err
		}
		c.wgFamily = id
	}
	return s, c.wgFamily, nil
}

// Support reports which kernel datapath features are usable.
type Support struct {
	WireGuard    bool  // the "wireguard" generic netlink family resolved
	WireGuardErr error // why not, if !WireGuard
	NFTables     bool  // nf_tables answered a generation query
	NFTablesErr  error // why not, if !NFTables
}

// OK reports whether the kernel datapath (kernel WireGuard + nftables) can
// be used; otherwise the daemon uses the TUN fallback.
func (s Support) OK() bool { return s.WireGuard && s.NFTables }

// Supported probes the kernel for the wireguard generic netlink family
// and for nf_tables in the current network namespace. Both probes may
// make the kernel load the module. It needs CAP_NET_ADMIN to be
// meaningful: without it the errors are EPERM.
func Supported() Support {
	var s Support
	c, err := Open()
	if err != nil {
		s.WireGuardErr, s.NFTablesErr = err, err
		return s
	}
	defer c.Close()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, _, err := c.wireguard(); err != nil {
		s.WireGuardErr = err
	} else {
		s.WireGuard = true
	}
	if n, err := c.sock(protoNetfilter); err != nil {
		s.NFTablesErr = err
	} else if _, err := n.do(getGenRequest()); err != nil {
		s.NFTablesErr = err
	} else {
		s.NFTables = true
	}
	return s
}

func getGenRequest() request {
	return request{
		typ:  nfnlSubsysNFTables<<8 | nftMsgGetGen,
		data: nfgenHeader(familyUnspec, 0),
		op:   "query nf_tables generation",
	}
}

// nfgenHeader is struct nfgenmsg; resID is written big endian.
func nfgenHeader(family uint8, resID uint16) []byte {
	return []byte{family, nfnetlinkV0, byte(resID >> 8), byte(resID)}
}
