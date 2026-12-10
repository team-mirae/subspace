// SPDX-License-Identifier: BSD-2-Clause

package bypass

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/team-mirae/subspace/core/dns"
)

// The names the daemon itself looks up (the coordinator's, the relays') are
// its own traffic like the connections they are for. While bypass is on,
// the machine's resolver may lead into the tunnel, or be the mesh DNS stub
// that asks only resolvers behind the exit node; and when the exit node is
// not there, the connection that would bring it back needs a name first.
// So these lookups then go over pinned sockets to the resolvers SetResolvers
// names, and only if none of them answers to the machine's resolver.

var resolvers func() []netip.AddrPort

// SetResolvers says which resolvers the daemon's own lookups ask while
// bypass is on (nil: only the machine's resolver, as when bypass is off).
func SetResolvers(f func() []netip.AddrPort) {
	mu.Lock()
	defer mu.Unlock()
	resolvers = f
}

// lookupWait is how long one resolver is given to answer.
const lookupWait = 3 * time.Second

// maxResolvers bounds how many resolvers one lookup asks.
const maxResolvers = 8

// Lookup resolves host for one of the daemon's own connections.
func Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	mu.Lock()
	active, src := on, resolvers
	mu.Unlock()
	if active && src != nil {
		ups := src()
		if len(ups) > maxResolvers {
			ups = ups[:maxResolvers]
		}
		for _, u := range ups {
			if addrs := ask(ctx, host, u); len(addrs) > 0 {
				return addrs, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// ask asks one resolver for host's addresses over pinned sockets: IPv4
// first, as the daemon's connections try them in that order.
func ask(ctx context.Context, host string, u netip.AddrPort) []netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, lookupWait)
	defer cancel()
	type answer struct {
		qtype uint16
		addrs []netip.Addr
	}
	types := []uint16{dns.TypeA, dns.TypeAAAA}
	got := make(chan answer, len(types))
	for _, qt := range types {
		go func() { got <- answer{qt, exchange(ctx, host, qt, u)} }()
	}
	var v4, v6 []netip.Addr
	for range types {
		if a := <-got; a.qtype == dns.TypeA {
			v4 = a.addrs
		} else {
			v6 = a.addrs
		}
	}
	return slices.Concat(v4, v6)
}

// exchange sends one question to u and returns the addresses of its answer
// (none: no answer, or an answer without any).
func exchange(ctx context.Context, host string, qtype uint16, u netip.AddrPort) []netip.Addr {
	// A connected socket: only this resolver's datagrams arrive on it. A
	// resolver on this machine is reached as ever (no interface leads to
	// it), and what it asks in turn is its own to route.
	d := &net.Dialer{Control: Control}
	if u.Addr().IsLoopback() {
		d.Control = nil
	}
	c, err := d.DialContext(ctx, "udp", u.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	if t, ok := ctx.Deadline(); ok {
		c.SetDeadline(t)
	}
	defer context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })()
	q := dns.BuildQuery(uint16(rand.Uint32()), host, qtype)
	if _, err := c.Write(q); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil
		}
		if !dns.AnswersQuery(buf[:n], q) {
			continue // not the answer to this question: wait for it
		}
		rcode, addrs, err := dns.ParseAnswers(buf[:n])
		if err != nil || rcode != dns.RcodeSuccess {
			return nil
		}
		want := 4
		if qtype == dns.TypeAAAA {
			want = 16
		}
		return slices.DeleteFunc(addrs, func(a netip.Addr) bool { return a.BitLen() != want*8 })
	}
}

// DialContext is d.DialContext for the daemon's own connections: while
// bypass is on, the host is resolved with Lookup, so that the connection
// does not wait on a resolver the tunnel holds back. d's Control should be
// Control.
func DialContext(d *net.Dialer) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if _, active := Active(); !active {
			return d.DialContext(ctx, network, address)
		}
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return d.DialContext(ctx, network, address)
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return d.DialContext(ctx, network, address)
		}
		addrs, err := Lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		var errs []error
		for _, a := range addrs {
			c, err := d.DialContext(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
			if err == nil {
				return c, nil
			}
			errs = append(errs, err)
			if ctx.Err() != nil {
				break
			}
		}
		if len(errs) == 0 {
			return nil, &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
		}
		return nil, errors.Join(errs...)
	}
}
