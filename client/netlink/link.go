// SPDX-License-Identifier: BSD-2-Clause

package netlink

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"
)

// rtnetlink constants (linux/rtnetlink.h, linux/if_link.h, linux/if_addr.h).
const (
	rtmNewLink  = 16
	rtmDelLink  = 17
	rtmGetLink  = 18
	rtmNewAddr  = 20
	rtmDelAddr  = 21
	rtmGetAddr  = 22
	rtmNewRoute = 24
	rtmDelRoute = 25
	rtmGetRoute = 26

	ifinfomsgLen = 16
	ifaddrmsgLen = 8
	rtmsgLen     = 12

	iflaIfname   = 3
	iflaMTU      = 4
	iflaMaster   = 10
	iflaLinkInfo = 18
	iflaInfoKind = 1

	iffUp = 0x1

	ifaAddress = 1
	ifaLocal   = 2

	rtaDst      = 1
	rtaOif      = 4
	rtaPriority = 6
	rtaTable    = 15

	rtTableUnspec = 0
	rtTableCompat = 252
	rtTableMain   = 254
	rtprotStatic  = 4
	rtScopeUniv   = 0
	rtScopeLink   = 253
	rtScopeNowh   = 255
	rtnUnicast    = 1
	rtnUnreach    = 7
)

// Link is a network interface.
type Link struct {
	Index int
	Name  string
	Kind  string // IFLA_INFO_KIND, e.g. "wireguard"; empty for plain devices
	MTU   int
	Up    bool // administratively up (IFF_UP)
	Flags uint32
	// Master is the index of the interface this one is a port of (a
	// bridge, a bond, a VRF); 0 for none.
	Master int
}

// Route is a route through a device.
type Route struct {
	Dst    netip.Prefix
	Table  uint32 // 0 means the main table (254); Routes reports main as 0
	Metric uint32 // RTA_PRIORITY; 0 means the kernel default
}

func validIfname(name string) error {
	if name == "" || len(name) > maxInterfaceNameLen {
		return fmt.Errorf("netlink: invalid interface name %q", name)
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; c == '/' || c == 0 || c == ' ' || c == ':' {
			return fmt.Errorf("netlink: invalid interface name %q", name)
		}
	}
	return nil
}

func ifinfomsg(family uint8, index int32, flags, change uint32) []byte {
	b := make([]byte, 0, ifinfomsgLen)
	b = append(b, family, 0)
	b = ne.AppendUint16(b, 0) // type
	b = ne.AppendUint32(b, uint32(index))
	b = ne.AppendUint32(b, flags)
	b = ne.AppendUint32(b, change)
	return b
}

func newLinkRequest(name, kind string) request {
	e := encoder{b: ifinfomsg(familyUnspec, 0, 0, 0)}
	e.str(iflaIfname, name)
	li := e.nest(iflaLinkInfo)
	e.str(iflaInfoKind, kind)
	e.end(li)
	return request{typ: rtmNewLink, flags: flagCreate | flagExcl, data: e.b, op: "create " + kind + " link " + name}
}

// setLinkRequest modifies the link called name (found by the kernel).
func setLinkRequest(name string, flags, change uint32, mtu int) request {
	e := encoder{b: ifinfomsg(familyUnspec, 0, flags, change)}
	e.str(iflaIfname, name)
	if mtu > 0 {
		e.u32(iflaMTU, uint32(mtu))
	}
	return request{typ: rtmNewLink, data: e.b, op: "set link " + name}
}

func delLinkRequest(name string) request {
	e := encoder{b: ifinfomsg(familyUnspec, 0, 0, 0)}
	e.str(iflaIfname, name)
	return request{typ: rtmDelLink, data: e.b, op: "delete link " + name}
}

func getLinkRequest(name string) request {
	e := encoder{b: ifinfomsg(familyUnspec, 0, 0, 0)}
	e.str(iflaIfname, name)
	return request{typ: rtmGetLink, data: e.b, op: "get link " + name}
}

func parseLink(m message) (Link, error) {
	if m.typ != rtmNewLink || len(m.data) < ifinfomsgLen {
		return Link{}, errors.New("netlink: unexpected link message")
	}
	l := Link{
		Index: int(int32(ne.Uint32(m.data[4:]))),
		Flags: ne.Uint32(m.data[8:]),
	}
	l.Up = l.Flags&iffUp != 0
	am, err := attrMap(m.data[ifinfomsgLen:])
	if err != nil {
		return Link{}, err
	}
	l.Name = getStr(am, iflaIfname)
	l.MTU = int(getU32(am, iflaMTU))
	l.Master = int(getU32(am, iflaMaster))
	if li, ok := am[iflaLinkInfo]; ok {
		if im, err := attrMap(li); err == nil {
			l.Kind = getStr(im, iflaInfoKind)
		}
	}
	return l, nil
}

// CreateWireGuard creates a WireGuard interface (link kind "wireguard").
// It fails with an error wrapping syscall.EEXIST if name exists.
func (c *Client) CreateWireGuard(name string) error {
	return c.linkOp(name, newLinkRequest(name, "wireguard"))
}

// DeleteLink deletes the interface called name.
func (c *Client) DeleteLink(name string) error { return c.linkOp(name, delLinkRequest(name)) }

// SetLinkUp sets the interface administratively up or down.
func (c *Client) SetLinkUp(name string, up bool) error {
	var f uint32
	if up {
		f = iffUp
	}
	return c.linkOp(name, setLinkRequest(name, f, iffUp, 0))
}

// SetLinkMTU sets the interface MTU.
func (c *Client) SetLinkMTU(name string, mtu int) error {
	if mtu < 68 || mtu > 65535 {
		return fmt.Errorf("netlink: invalid MTU %d", mtu)
	}
	return c.linkOp(name, setLinkRequest(name, 0, 0, mtu))
}

func (c *Client) linkOp(name string, r request) error {
	if err := validIfname(name); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.sock(protoRoute)
	if err != nil {
		return err
	}
	_, err = s.do(r)
	return err
}

// LinkByName returns the interface called name. A missing interface is an
// error wrapping syscall.ENODEV.
func (c *Client) LinkByName(name string) (Link, error) {
	if err := validIfname(name); err != nil {
		return Link{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.linkByName(name)
}

func (c *Client) linkByName(name string) (Link, error) {
	s, err := c.sock(protoRoute)
	if err != nil {
		return Link{}, err
	}
	ms, err := s.do(getLinkRequest(name))
	if err != nil {
		return Link{}, err
	}
	for _, m := range ms {
		if m.typ == rtmNewLink {
			return parseLink(m)
		}
	}
	return Link{}, &Error{Op: "get link " + name, Errno: syscall.ENODEV}
}

// Links lists every interface.
func (c *Client) Links() ([]Link, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.sock(protoRoute)
	if err != nil {
		return nil, err
	}
	ms, err := s.dump(request{typ: rtmGetLink, data: ifinfomsg(familyUnspec, 0, 0, 0), op: "list links"})
	if err != nil {
		return nil, err
	}
	var out []Link
	for _, m := range ms {
		if m.typ != rtmNewLink {
			continue
		}
		l, err := parseLink(m)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

func addrFamily(a netip.Addr) uint8 {
	if a.Is4() {
		return familyInet4
	}
	return familyInet6
}

func addrRequest(typ uint16, flags uint16, index int, p netip.Prefix) request {
	a := p.Addr()
	b := []byte{addrFamily(a), uint8(p.Bits()), 0, rtScopeUniv}
	b = ne.AppendUint32(b, uint32(index))
	e := encoder{b: b}
	e.attr(ifaLocal, a.AsSlice())
	e.attr(ifaAddress, a.AsSlice())
	op := "add address "
	if typ == rtmDelAddr {
		op = "delete address "
	}
	return request{typ: typ, flags: flags, data: e.b, op: op + p.String()}
}

func validPrefix(p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() || p.Addr().Zone() != "" {
		return p, fmt.Errorf("netlink: invalid prefix %v", p)
	}
	if p.Addr().Is4In6() {
		return p, fmt.Errorf("netlink: IPv4-mapped prefix %v not allowed", p)
	}
	return p, nil
}

// AddAddress assigns p (address and prefix length, e.g. 10.96.0.5/16) to
// the interface. Assigning an address that is already present succeeds.
func (c *Client) AddAddress(name string, p netip.Prefix) error {
	return c.addrOp(name, rtmNewAddr, flagCreate|flagReplace, p)
}

// DeleteAddress removes p from the interface.
func (c *Client) DeleteAddress(name string, p netip.Prefix) error {
	return c.addrOp(name, rtmDelAddr, 0, p)
}

func (c *Client) addrOp(name string, typ, flags uint16, p netip.Prefix) error {
	if err := validIfname(name); err != nil {
		return err
	}
	if _, err := validPrefix(p); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	l, err := c.linkByName(name)
	if err != nil {
		return err
	}
	s, _ := c.sock(protoRoute)
	_, err = s.do(addrRequest(typ, flags, l.Index, p))
	return err
}

// Addresses lists the addresses assigned to the interface.
func (c *Client) Addresses(name string) ([]netip.Prefix, error) {
	if err := validIfname(name); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	l, err := c.linkByName(name)
	if err != nil {
		return nil, err
	}
	s, _ := c.sock(protoRoute)
	ms, err := s.dump(request{typ: rtmGetAddr, data: make([]byte, ifaddrmsgLen), op: "list addresses"})
	if err != nil {
		return nil, err
	}
	return parseAddrs(ms, l.Index)
}

func parseAddrs(ms []message, index int) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, m := range ms {
		if m.typ != rtmNewAddr || len(m.data) < ifaddrmsgLen {
			continue
		}
		if int(ne.Uint32(m.data[4:])) != index {
			continue
		}
		bits := int(m.data[1])
		am, err := attrMap(m.data[ifaddrmsgLen:])
		if err != nil {
			return nil, err
		}
		raw, ok := am[ifaLocal]
		if !ok {
			raw = am[ifaAddress]
		}
		a, ok := netip.AddrFromSlice(raw)
		if !ok {
			continue
		}
		out = append(out, netip.PrefixFrom(a, bits))
	}
	return out, nil
}

func routeRequest(typ uint16, flags uint16, index int, r Route) request {
	p := r.Dst.Masked()
	a := p.Addr()
	table := r.Table
	if table == 0 {
		table = rtTableMain
	}
	hdrTable := uint8(rtTableCompat)
	if table < 256 {
		hdrTable = uint8(table)
	}
	proto, scope := uint8(rtprotStatic), uint8(rtScopeUniv)
	if a.Is4() {
		scope = rtScopeLink
	}
	op := "add route "
	if typ == rtmDelRoute {
		// Match any protocol and scope, like ip(8).
		proto, scope = 0, rtScopeNowh
		op = "delete route "
	}
	b := []byte{addrFamily(a), uint8(p.Bits()), 0, 0, hdrTable, proto, scope, rtnUnicast}
	b = ne.AppendUint32(b, 0)
	e := encoder{b: b}
	if p.Bits() > 0 {
		e.attr(rtaDst, a.AsSlice())
	}
	e.u32(rtaOif, uint32(index))
	if r.Metric != 0 {
		e.u32(rtaPriority, r.Metric)
	}
	e.u32(rtaTable, table)
	return request{typ: typ, flags: flags, data: e.b, op: op + p.String()}
}

// unreachableRequest is an RTM_NEWROUTE (or DELROUTE) for a route of type
// unreachable: through no interface, so it stays when interfaces go.
func unreachableRequest(typ uint16, flags uint16, r Route) request {
	p := r.Dst.Masked()
	a := p.Addr()
	table := r.Table
	if table == 0 {
		table = rtTableMain
	}
	hdrTable := uint8(rtTableCompat)
	if table < 256 {
		hdrTable = uint8(table)
	}
	op := "add unreachable route "
	proto := uint8(rtprotStatic)
	if typ == rtmDelRoute {
		op, proto = "delete unreachable route ", 0
	}
	b := []byte{addrFamily(a), uint8(p.Bits()), 0, 0, hdrTable, proto, rtScopeUniv, rtnUnreach}
	b = ne.AppendUint32(b, 0)
	e := encoder{b: b}
	if p.Bits() > 0 {
		e.attr(rtaDst, a.AsSlice())
	}
	if r.Metric != 0 {
		e.u32(rtaPriority, r.Metric)
	}
	e.u32(rtaTable, table)
	return request{typ: typ, flags: flags, data: e.b, op: op + p.String()}
}

// AddUnreachableRoute adds a route of type unreachable to r.Dst (packets
// to it are refused with "network unreachable"), or replaces one with the
// same destination, table and metric. It belongs to no interface, so it
// outlives every interface: with a metric above a device route's to the
// same prefix, it takes over when that device and its routes go.
func (c *Client) AddUnreachableRoute(r Route) error {
	if _, err := validPrefix(r.Dst); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.sock(protoRoute)
	if err != nil {
		return err
	}
	_, err = s.do(unreachableRequest(rtmNewRoute, flagCreate|flagReplace, r))
	return err
}

// DeleteUnreachableRoute removes a route AddUnreachableRoute added.
func (c *Client) DeleteUnreachableRoute(r Route) error {
	if _, err := validPrefix(r.Dst); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.sock(protoRoute)
	if err != nil {
		return err
	}
	_, err = s.do(unreachableRequest(rtmDelRoute, 0, r))
	return err
}

// AddRoute routes r.Dst through the interface. Adding a route that already
// exists (same destination, table and metric) replaces it.
func (c *Client) AddRoute(name string, r Route) error {
	return c.routeOp(name, rtmNewRoute, flagCreate|flagReplace, r)
}

// DeleteRoute removes the route to r.Dst through the interface.
func (c *Client) DeleteRoute(name string, r Route) error {
	return c.routeOp(name, rtmDelRoute, 0, r)
}

func (c *Client) routeOp(name string, typ, flags uint16, r Route) error {
	if err := validIfname(name); err != nil {
		return err
	}
	if _, err := validPrefix(r.Dst); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	l, err := c.linkByName(name)
	if err != nil {
		return err
	}
	s, _ := c.sock(protoRoute)
	_, err = s.do(routeRequest(typ, flags, l.Index, r))
	return err
}

// Routes lists the unicast routes through the interface, in every table.
func (c *Client) Routes(name string) ([]Route, error) {
	if err := validIfname(name); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	l, err := c.linkByName(name)
	if err != nil {
		return nil, err
	}
	s, _ := c.sock(protoRoute)
	ms, err := s.dump(request{typ: rtmGetRoute, data: make([]byte, rtmsgLen), op: "list routes"})
	if err != nil {
		return nil, err
	}
	return parseRoutes(ms, l.Index)
}

// UnreachableRoutes lists the routes of type unreachable (those
// AddUnreachableRoute adds, among others), in every table and of both
// address families.
func (c *Client) UnreachableRoutes() ([]Route, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.sock(protoRoute)
	if err != nil {
		return nil, err
	}
	ms, err := s.dump(request{typ: rtmGetRoute, data: make([]byte, rtmsgLen), op: "list routes"})
	if err != nil {
		return nil, err
	}
	return parseRoutesOf(ms, rtnUnreach, -1)
}

func parseRoutes(ms []message, index int) ([]Route, error) {
	return parseRoutesOf(ms, rtnUnicast, index)
}

// parseRoutesOf picks the routes of type kind out of a route dump: those
// through the interface with that index, or (index < 0) all of them. An
// unreachable route belongs to no interface (the kernel reports IPv6 ones
// on the loopback device).
func parseRoutesOf(ms []message, kind uint8, index int) ([]Route, error) {
	var out []Route
	for _, m := range ms {
		if m.typ != rtmNewRoute || len(m.data) < rtmsgLen {
			continue
		}
		family, dstLen, table, typ := m.data[0], int(m.data[1]), uint32(m.data[4]), m.data[7]
		if typ != kind {
			continue
		}
		am, err := attrMap(m.data[rtmsgLen:])
		if err != nil {
			return nil, err
		}
		if index >= 0 && int(getU32(am, rtaOif)) != index {
			continue
		}
		if t, ok := am[rtaTable]; ok && len(t) == 4 {
			table = ne.Uint32(t)
		}
		if table == rtTableMain {
			table = 0
		}
		var dst netip.Addr
		if raw, ok := am[rtaDst]; ok {
			dst, _ = netip.AddrFromSlice(raw)
		} else if family == familyInet4 {
			dst = netip.IPv4Unspecified()
		} else {
			dst = netip.IPv6Unspecified()
		}
		if !dst.IsValid() {
			continue
		}
		out = append(out, Route{Dst: netip.PrefixFrom(dst, dstLen), Table: table, Metric: getU32(am, rtaPriority)})
	}
	return out, nil
}
