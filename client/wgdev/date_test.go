// SPDX-License-Identifier: BSD-2-Clause

package wgdev

import (
	"net"
	"testing"
	"time"

	"github.com/team-mirae/subspace/core/wireguard"
)

// idleTUN is a TUN nothing is read from until it is closed.
type idleTUN struct{ closed chan struct{} }

func (i idleTUN) Read([]byte) (int, error)    { <-i.closed; return 0, net.ErrClosed }
func (i idleTUN) Write(b []byte) (int, error) { return len(b), nil }
func (i idleTUN) Close() error                { close(i.closed); return nil }

// Options.Date dates the device's handshakes and nothing else: ages stay on
// the system's clock.
func TestOptionsDate(t *testing.T) {
	at := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, date := range []func() time.Time{nil, func() time.Time { return at }} {
		k, _ := wireguard.GeneratePrivateKey(nil)
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		d, err := NewWithOptions(k, c, idleTUN{make(chan struct{})}, Options{Date: date})
		if err != nil {
			t.Fatal(err)
		}
		if (d.local.Date == nil) != (date == nil) || (date != nil && !d.local.Date().Equal(at)) {
			t.Error("the handshakes don't go by the clock given")
		}
		if time.Since(d.local.Now()).Abs() > time.Minute || time.Since(d.now()).Abs() > time.Minute {
			t.Error("ages are not counted on the system's clock")
		}
		d.Close()
	}
}
