// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/team-mirae/subspace/client/daemon"
)

// subspace ping [--socket PATH] [ping options] node
//
// Resolves node (name, FQDN or mesh address) against the network map, shows
// the path the tunnel uses to it, and runs the system ping on its mesh
// address. Other options go to ping(8), e.g. -c 3.
func cmdPing(args []string) error {
	socket := daemon.DefaultSocket
	var target string
	var opts []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case (a == "--socket" || a == "-socket") && i+1 < len(args):
			socket, i = args[i+1], i+1
		case strings.HasPrefix(a, "-") && len(a) > 1:
			opts = append(opts, a)
			// ping's options that take a value, as a separate argument.
			if len(a) == 2 && strings.ContainsRune("cisStWwIlmpQ", rune(a[1])) && i+1 < len(args) {
				opts, i = append(opts, args[i+1]), i+1
			}
		case target == "":
			target = a
		default:
			return errors.New("usage: subspace ping [ping options] node")
		}
	}
	if target == "" {
		return errors.New("usage: subspace ping [ping options] node")
	}
	st, err := call(socket, daemon.Request{Cmd: "status"})
	if err != nil {
		return err
	}
	if !st.Running {
		return errors.New("the tunnel is down (subspace up)")
	}
	p, err := findPeer(st.Peers, target)
	if err != nil {
		return err
	}
	path := p.Path
	if p.Relay != "" && path == "relay" {
		path = "relay:" + p.Relay
	}
	if p.Endpoint != "" {
		path += " " + p.Endpoint
	}
	who := p.FQDN
	if who == "" {
		who = p.Name // a peer the map gives no name for: its mesh address
	}
	fmt.Fprintf(os.Stderr, "%s (%s) via %s, handshake %s\n", who, p.MeshIP, path, ago(p.LastHandshake))
	if !p.MayOpen {
		// The filter passes echo requests only from sources with an inbound rule.
		fmt.Fprintf(os.Stderr, "note: %s accepts no connections from this node, so it drops echo requests; the tunnel may still be fine\n", p.Name)
	}
	bin := "ping"
	if a, err := netip.ParseAddr(p.MeshIP); err == nil && a.Is6() {
		if _, err := exec.LookPath("ping6"); err == nil {
			bin = "ping6"
		}
	}
	pingPath, err := exec.LookPath(bin)
	if err != nil {
		return errors.New("ping not found")
	}
	cmd := exec.Command(pingPath, append(opts, p.MeshIP)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Exited() {
			os.Exit(ws.ExitStatus())
		}
		os.Exit(1)
	}
	return err
}

// findPeer looks a peer up by name, FQDN (with or without a trailing dot,
// or any leading part of it, e.g. node.tranche) or mesh address.
func findPeer(peers []daemon.PeerInfo, target string) (daemon.PeerInfo, error) {
	t := strings.ToLower(strings.TrimSuffix(target, "."))
	var match []daemon.PeerInfo
	for _, p := range peers {
		fq := strings.ToLower(p.FQDN)
		if p.MeshIP == t || fq == t {
			return p, nil
		}
		if strings.EqualFold(p.Name, t) || strings.HasPrefix(fq, t+".") {
			match = append(match, p)
		}
	}
	switch len(match) {
	case 1:
		return match[0], nil
	case 0:
		return daemon.PeerInfo{}, fmt.Errorf("%s is not a peer of this node (subspace peers lists them)", target)
	}
	var names []string
	for _, p := range match {
		names = append(names, p.FQDN)
	}
	return daemon.PeerInfo{}, fmt.Errorf("%s is ambiguous: %s", target, strings.Join(names, ", "))
}
