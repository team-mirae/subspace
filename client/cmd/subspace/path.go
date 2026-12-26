// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/team-mirae/subspace/client/daemon"
)

const pathUsage = "usage: subspace path [--json] [NODE]\n" +
	"       subspace path test [--time 3s] NODE [ROUTE...]\n" +
	"       subspace path order NODE ROUTE...|auto\n" +
	"ROUTE is a number from subspace path NODE, or an address"

// cmdPath lists the routes to peers, tests them and puts them in order.
func cmdPath(args []string) error {
	fs := flag.NewFlagSet("path", flag.ExitOnError)
	socket := fs.String("socket", daemon.DefaultSocket, "CLI socket")
	asJSON := fs.Bool("json", false, "JSON output")
	dur := fs.Duration("time", 3*time.Second, "test: how long to load a route, each way (0: latency only, at most 5s)")
	// Flags may stand before and after the words.
	var words []string
	for rest := args; ; {
		fs.Parse(rest)
		if rest = fs.Args(); len(rest) == 0 {
			break
		}
		words, rest = append(words, rest[0]), rest[1:]
	}
	verb := "list"
	if len(words) > 0 && (words[0] == "test" || words[0] == "order") {
		verb, words = words[0], words[1:]
	}
	if verb == "list" && len(words) > 1 || verb != "list" && len(words) == 0 || verb == "order" && len(words) < 2 {
		return errors.New(pathUsage)
	}
	show := func(ps []daemon.PeerRoutes) error {
		if *asJSON {
			b, _ := json.MarshalIndent(ps, "", "  ")
			os.Stdout.Write(append(jsonSafe(b), '\n'))
			return nil
		}
		l, _ := terminalLook(os.Stdout, os.Getenv)
		writePaths(os.Stdout, ps, l, len(words) > 0, time.Now())
		return nil
	}
	if len(words) == 0 {
		ps, err := callPath(*socket, daemon.PathRequest{})
		if err != nil {
			return err
		}
		return show(ps)
	}
	st, err := call(*socket, daemon.Request{Cmd: "status"})
	if err != nil {
		return err
	}
	if !st.Running {
		return errors.New("the tunnel is down (subspace up)")
	}
	peer, err := findPeer(st.Peers, words[0])
	if err != nil {
		return err
	}
	ps, err := callPath(*socket, daemon.PathRequest{Peer: peer.MeshIP})
	if err != nil {
		return err
	}
	if len(ps) != 1 {
		return fmt.Errorf("%s is not a peer of this node", words[0])
	}
	switch verb {
	case "order":
		req := daemon.PathRequest{Peer: peer.MeshIP, SetOrder: true}
		if len(words) != 2 || words[1] != "auto" {
			if req.Order, err = orderFrom(ps[0], words[1:]); err != nil {
				return err
			}
		}
		if ps, err = callPath(*socket, req); err != nil {
			return err
		}
	case "test":
		routes, err := routesFrom(ps[0], words[1:])
		if err != nil {
			return err
		}
		failed := 0
		for _, r := range routes {
			if !*asJSON {
				fmt.Fprintf(os.Stderr, "testing %s ...\n", r)
			}
			got, err := callPath(*socket, daemon.PathRequest{Peer: peer.MeshIP, Test: r, Millis: int(*dur / time.Millisecond)})
			if err != nil {
				failed++
				fmt.Fprintln(os.Stderr, "subspace:", clean(err.Error()))
				continue
			}
			ps = got
		}
		if failed == len(routes) {
			return errors.New("no route could be tested")
		}
	}
	return show(ps)
}

func callPath(socket string, req daemon.PathRequest) ([]daemon.PeerRoutes, error) {
	resp, err := daemon.CallTimeout(socket, daemon.Request{Cmd: "path", Path: &req}, 40*time.Second)
	if err != nil {
		return nil, err
	}
	if resp.Error == "unknown command" {
		return nil, errors.New("the running daemon is older than this command: restart the subspace service")
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	return resp.Paths, nil
}

// routesFrom are the routes that words name (none: all that answer).
func routesFrom(p daemon.PeerRoutes, words []string) ([]string, error) {
	var out []string
	if len(words) == 0 {
		for _, silent := range []bool{false, true} { // those that don't answer only if none does
			for _, r := range p.Routes {
				if len(out) == 0 || !silent {
					if !silent && !r.Answers {
						continue
					}
					out = append(out, r.Addr)
				}
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("%s has no direct route to test", p.Name)
		}
		return out, nil
	}
	for _, w := range words {
		found := ""
		if n, err := strconv.Atoi(w); err == nil {
			if n == len(p.Routes)+1 && p.Relay != "" {
				return nil, errors.New("the relay is always the last way to a peer; it can't be tested or put in an order")
			}
			if n < 1 || n > len(p.Routes) {
				return nil, fmt.Errorf("there is no route %d to %s (subspace path %s lists them)", n, p.Name, p.Name)
			}
			found = p.Routes[n-1].Addr
		}
		for _, r := range p.Routes {
			if ap, err := netip.ParseAddrPort(r.Addr); err == nil && (r.Addr == w || ap.Addr().String() == w) {
				found = r.Addr
				break
			}
		}
		if found == "" {
			return nil, fmt.Errorf("%s is not a route to %s (subspace path %s lists them)", w, p.Name, p.Name)
		}
		out = append(out, found)
	}
	return out, nil
}

// orderFrom is the order that words name, as addresses: a route's port may
// change, and stands for nothing the user would choose by.
func orderFrom(p daemon.PeerRoutes, words []string) ([]string, error) {
	routes, err := routesFrom(p, words)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range routes {
		ap, err := netip.ParseAddrPort(r)
		if err != nil {
			return nil, err
		}
		out = append(out, ap.Addr().String())
	}
	return out, nil
}

// writePaths prints the routes to each peer, in the order they are preferred.
func writePaths(w io.Writer, ps []daemon.PeerRoutes, l look, one bool, now time.Time) {
	if len(ps) == 0 {
		fmt.Fprintln(w, "no peers")
		return
	}
	idle := 0
	for i, p := range ps {
		if len(p.Routes) == 0 && !p.RelayInUse && !one {
			idle++
			continue
		}
		if i > idle {
			fmt.Fprintln(w)
		}
		order := "automatic: the first route that works"
		if len(p.Order) > 0 {
			order = "your order"
		}
		fmt.Fprintf(w, "%s  %s  %s\n", l.paint(roleAccent, clean(p.Name)), clean(p.MeshIP), l.dim(order))
		rows := [][]cell{{l.cell(roleDim, "#"), l.cell(roleDim, "ROUTE"), l.cell(roleDim, "VIA"), l.cell(roleDim, "STATE"), l.cell(roleDim, "LATENCY"), l.cell(roleDim, "UP"), l.cell(roleDim, "DOWN"), l.cell(roleDim, "TESTED")}}
		for n, r := range p.Routes {
			state := l.cell(roleDim, "not asked yet")
			switch {
			case r.InUse && (r.Answers || !r.Asked):
				state = l.cell(roleOK, "in use")
			case r.InUse:
				state = l.cell(roleWarn, "in use, no answer to probes")
			case r.Answers:
				state = l.cell(roleInfo, "ready")
			case r.Asked:
				state = l.cell(roleBad, "no answer")
			}
			rtt, up, down, tested := "-", "-", "-", "never"
			if r.Answers && r.RTT > 0 {
				rtt = latency(r.RTT)
			}
			if t := r.Test; t != nil && t.Up+t.Down > 0 {
				up, down, tested = speed(t.Up), speed(t.Down), shortAgo(t.At, now)+" ago"
			}
			via := clean(r.Via)
			if via == "" {
				via = "-"
			}
			rows = append(rows, []cell{l.cell(rolePlain, strconv.Itoa(n+1)), l.cell(rolePlain, clean(r.Addr)), l.cell(rolePlain, via), state, l.cell(rolePlain, rtt), l.cell(rolePlain, up), l.cell(rolePlain, down), l.cell(rolePlain, tested)})
		}
		if p.Relay != "" {
			state, rtt := l.cell(rolePlain, "if none works"), "-"
			if p.RelayInUse {
				state = l.cell(roleWarn, "in use")
			}
			if p.RelayRTT > 0 {
				rtt = latency(p.RelayRTT) + " to it"
			}
			rows = append(rows, []cell{l.cell(rolePlain, strconv.Itoa(len(p.Routes)+1)), l.cell(rolePlain, "relay "+clean(p.Relay)), l.cell(rolePlain, "-"), state, l.cell(rolePlain, rtt), l.cell(rolePlain, "-"), l.cell(rolePlain, "-"), l.cell(rolePlain, "-")})
		}
		width := make([]int, len(rows[0]))
		for _, r := range rows {
			for i, c := range r {
				width[i] = max(width[i], len([]rune(c.plain)))
			}
		}
		for _, r := range rows {
			var b strings.Builder
			for i, c := range r {
				if i == len(r)-1 {
					b.WriteString(c.painted)
				} else {
					b.WriteString(c.pad(width[i], false) + "  ")
				}
			}
			fmt.Fprintln(w, b.String())
		}
		for _, r := range p.Routes {
			if t := r.Test; t != nil && t.Up+t.Down > 0 && !t.Through {
				fmt.Fprintf(w, "%s\n", l.dim("speeds are of the route alone: "+clean(p.Name)+"'s client is too old to test through the tunnel, which is slower"))
				break
			}
		}
		for _, o := range p.Order {
			listed := false
			for _, r := range p.Routes {
				ap, err := netip.ParseAddrPort(r.Addr)
				listed = listed || err == nil && ap.Addr().String() == o
			}
			if !listed {
				fmt.Fprintf(w, "%s is in your order, and the peer doesn't report it now\n", clean(o))
			}
		}
	}
	if idle > 0 {
		if idle < len(ps) {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "%d more without a direct route\n", idle)
	}
}

// latency is a round trip in milliseconds.
func latency(d time.Duration) string {
	ms := float64(d) / float64(time.Millisecond)
	if ms < 10 {
		return fmt.Sprintf("%.2f ms", ms)
	}
	return fmt.Sprintf("%.0f ms", ms)
}

// speed is a rate in the units links are sold in.
func speed(bps float64) string {
	switch {
	case bps <= 0:
		return "-"
	case bps < 999.5e3:
		return fmt.Sprintf("%.0f kbit/s", bps/1e3)
	case bps < 999.5e6:
		return fmt.Sprintf("%.0f Mbit/s", bps/1e6)
	}
	return fmt.Sprintf("%.2f Gbit/s", bps/1e9)
}
