// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"encoding/binary"
	"syscall"
	"testing"
)

// routeMessage is a routing message of the given type with the given route
// flags, as far as routeMessageMatters reads one.
func routeMessage(kind byte, flags uint32) []byte {
	m := make([]byte, syscall.SizeofRtMsghdr)
	binary.NativeEndian.PutUint16(m, uint16(len(m)))
	m[2], m[3] = syscall.RTM_VERSION, kind
	binary.NativeEndian.PutUint32(m[8:], flags)
	return m
}

// Of what the kernel announces on the routing socket, addresses, interfaces
// and routes to networks may mean another network; the neighbours that come
// and go on the link, and the answers to other programs' questions, don't.
func TestRouteMessageMatters(t *testing.T) {
	for _, c := range []struct {
		what string
		msg  []byte
		want bool
	}{
		{"an address added", routeMessage(syscall.RTM_NEWADDR, 0), true},
		{"an address removed", routeMessage(syscall.RTM_DELADDR, 0), true},
		{"an interface changed", routeMessage(syscall.RTM_IFINFO, 0), true},
		{"a default route added", routeMessage(syscall.RTM_ADD, syscall.RTF_UP|syscall.RTF_GATEWAY|syscall.RTF_STATIC), true},
		{"a default route removed", routeMessage(syscall.RTM_DELETE, syscall.RTF_UP|syscall.RTF_GATEWAY), true},
		{"a route changed", routeMessage(syscall.RTM_CHANGE, syscall.RTF_UP|syscall.RTF_GATEWAY), true},
		{"a neighbour learned", routeMessage(syscall.RTM_ADD, syscall.RTF_UP|syscall.RTF_HOST|syscall.RTF_LLINFO), false},
		{"a neighbour expired", routeMessage(syscall.RTM_DELETE, syscall.RTF_UP|syscall.RTF_HOST|syscall.RTF_LLINFO), false},
		{"a host route changed", routeMessage(syscall.RTM_CHANGE, syscall.RTF_UP|syscall.RTF_HOST), false},
		{"an answer to a lookup", routeMessage(syscall.RTM_GET, syscall.RTF_UP|syscall.RTF_GATEWAY), false},
		{"a lookup that found nothing", routeMessage(syscall.RTM_MISS, 0), false},
		{"a multicast group joined", routeMessage(syscall.RTM_NEWMADDR, 0), false},
		{"a route message cut short", routeMessage(syscall.RTM_ADD, syscall.RTF_GATEWAY)[:8], false},
		{"three bytes", []byte{4, 0, syscall.RTM_VERSION}, false},
		{"nothing", nil, false},
	} {
		if got := routeMessageMatters(c.msg); got != c.want {
			t.Errorf("%s: matters = %v, want %v", c.what, got, c.want)
		}
	}
}
