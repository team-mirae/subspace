// SPDX-License-Identifier: BSD-2-Clause

package main

// Terminal rendering of status and peers. Only a terminal gets it: piped
// output keeps the plain format in main.go, which scripts may be parsing.
//
// Color is six of the 16 ANSI slots, so the terminal's own theme supplies the
// hues and nothing about its background has to be detected. No state is told
// by color alone: each also has a glyph or a word.

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/team-mirae/subspace/client/daemon"
	"github.com/team-mirae/subspace/client/relaynet"
	"github.com/team-mirae/subspace/client/sshd"
)

// role is what a piece of text means, as SGR parameters.
type role string

const (
	rolePlain  role = ""
	roleAccent role = "1;36" // this node's name
	roleOK     role = "32"   // live session, direct path, registered relay
	roleInfo   role = "34"   // punched path, a command to run next
	roleWarn   role = "33"   // relayed path, tunnel down, relay at its cap
	roleBad    role = "31"   // failed closed, errors
	roleAlarm  role = "1;31" // quarantined
	roleDim    role = "90"   // labels, units, separators, idle peers
)

// liveWithin is how recent a handshake must be for a session to count as live.
const liveWithin = 3 * time.Minute

// look is how much the terminal can show.
type look struct {
	color bool // SGR sequences
	utf8  bool // glyphs beyond ASCII
}

// terminalLook reports whether f is a terminal, and if so what it can show.
// NO_COLOR (no-color.org) and TERM=dumb turn color off; a locale that isn't
// UTF-8 turns the glyphs into ASCII.
func terminalLook(f *os.File, getenv func(string) string) (look, bool) {
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return look{}, false
	}
	l := look{color: getenv("NO_COLOR") == "" && getenv("TERM") != "dumb"}
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := strings.ToUpper(getenv(k)); v != "" {
			l.utf8 = strings.Contains(v, "UTF-8") || strings.Contains(v, "UTF8")
			break
		}
	}
	return l, true
}

func (l look) paint(r role, s string) string {
	if !l.color || r == rolePlain || s == "" {
		return s
	}
	return "\x1b[" + string(r) + "m" + s + "\x1b[0m"
}

// glyph picks the UTF-8 form or its ASCII stand-in.
func (l look) glyph(u, ascii string) string {
	if l.utf8 {
		return u
	}
	return ascii
}

func (l look) live() string        { return l.glyph("●", "*") }
func (l look) idle() string        { return l.glyph("○", "-") }
func (l look) cross() string       { return l.glyph("✗", "x") }
func (l look) sep() string         { return l.paint(roleDim, l.glyph(" · ", ", ")) }
func (l look) dim(s string) string { return l.paint(roleDim, s) }

// cell is one table cell: its text for measuring, and the same text painted.
type cell struct{ plain, painted string }

func (l look) cell(r role, s string) cell { return cell{s, l.paint(r, s)} }

// pad pads a cell to w columns, the padding outside the color.
func (c cell) pad(w int, right bool) string {
	sp := strings.Repeat(" ", max(0, w-utf8.RuneCountInString(c.plain)))
	if right {
		return sp + c.painted
	}
	return c.painted + sp
}

// shortDur is a duration in one unit: 46s, 9m, 28h, 176d.
func shortDur(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", max(0, int(d/time.Second)))
	}
	if m := d.Round(time.Minute); m < time.Hour {
		return fmt.Sprintf("%dm", int(m/time.Minute))
	}
	h := d.Round(time.Hour)
	if h < 48*time.Hour {
		return fmt.Sprintf("%dh", int(h/time.Hour))
	}
	return fmt.Sprintf("%dd", int(h/(24*time.Hour)))
}

// shortAgo is how long ago t was, or "never".
func shortAgo(t, now time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return shortDur(now.Sub(t))
}

// humanBytes is a byte count in binary units: 0, 512B, 43K, 15.9M.
func humanBytes(n uint64) string {
	if n == 0 {
		return "0"
	}
	if n < 1024 {
		return fmt.Sprintf("%dB", n)
	}
	f := float64(n) / 1024
	if f < 999.5 {
		return fmt.Sprintf("%.0fK", f)
	}
	for _, u := range []string{"M", "G"} {
		if f /= 1024; f < 999.95 {
			return fmt.Sprintf("%.1f%s", f, u)
		}
	}
	return fmt.Sprintf("%.1fT", f/1024)
}

// until is "<label>until <time> (<left> left)", or how long ago it expired in
// the given role.
func (l look) until(label string, t, now time.Time, layout string, expired role) string {
	if t.IsZero() {
		return l.dim(label + "expiry unknown")
	}
	s := l.dim(label+"until ") + t.Local().Format(layout)
	if d := t.Sub(now); d > 0 {
		return s + l.dim(" ("+shortDur(d)+" left)")
	} else {
		return s + l.paint(expired, " (expired "+shortDur(-d)+" ago)")
	}
}

func isLive(p daemon.PeerInfo, now time.Time) bool {
	return !p.LastHandshake.IsZero() && now.Sub(p.LastHandshake) < liveWithin
}

// pathLabel is a peer's path for the peers table: the relay by name, and
// "idle" for a peer nothing is being sent to, whose path nobody is judging
// ("none" is for one that was tried and didn't answer).
func pathLabel(p daemon.PeerInfo) string {
	switch {
	case p.Path == "relay" && p.Relay != "":
		return "relay:" + p.Relay
	case p.Path == "none" && p.PathWhy == "idle":
		return "idle"
	}
	return p.Path
}

// writeStatus is subspace status on a terminal: one fact per row behind a
// label column.
func writeStatus(w io.Writer, st daemon.Status, l look, now time.Time) {
	sep := l.sep()
	row := func(label, body string) {
		fmt.Fprintf(w, "  %s%s\n", l.cell(roleDim, label).pad(9, false), body)
	}
	switch {
	case !st.Enrolled:
		fmt.Fprintf(w, "%s %s\n", l.dim(l.idle()), l.paint(roleWarn, "not enrolled"))
		fmt.Fprintf(w, "  %s%s\n", l.dim("enroll with "), l.paint(roleInfo, "subspace up --server URL --tranche NAME"))
	case !st.Running:
		fmt.Fprintf(w, "%s %s  %s\n", l.dim(l.idle()), l.paint(roleAccent, st.FQDN), l.paint(roleWarn, "tunnel down"))
		fmt.Fprintf(w, "  %s%s\n", l.dim("start it with "), l.paint(roleInfo, "subspace up"))
	default:
		if st.Quarantined {
			fmt.Fprintf(w, "%s %s  %s  %s\n", l.paint(roleBad, l.cross()), l.paint(roleAccent, st.FQDN), st.MeshIP, l.paint(roleAlarm, "QUARANTINED"))
			fmt.Fprintln(w, "  only the coordinator is reachable")
		} else {
			fmt.Fprintf(w, "%s %s  %s\n", l.paint(roleOK, l.live()), l.paint(roleAccent, st.FQDN), st.MeshIP)
		}
		fmt.Fprintln(w)
		row("tranche", st.Tranche+sep+l.dim("owner ")+st.Owner)
		row("tunnel", l.paint(roleOK, "up")+sep+st.Datapath+" on "+st.Interface+sep+l.dim("port ")+fmt.Sprint(st.Port))
		// Where others see this node, and who says so (public.go).
		for i, body := range l.public(st) {
			label := ""
			if i == 0 {
				label = "public"
			}
			row(label, body)
		}
		// The time alone is enough only when the lease ends today.
		lease := "2006-01-02 15:04"
		if ly, lm, ld := st.MapLease.Local().Date(); st.MapLease.After(now) {
			if ny, nm, nd := now.Local().Date(); ly == ny && lm == nm && ld == nd {
				lease = "15:04"
			}
		}
		row("map", fmt.Sprintf("v%d", st.MapVersion)+sep+l.until("lease ", st.MapLease, now, lease, roleWarn))
		row("cert", l.until("", st.CertExpires, now, time.DateOnly, roleBad))
		row("keys", l.until("", st.KeyExpires, now, time.DateOnly, roleBad))
		// Their end takes the node out of the mesh: said in words once it
		// is near, with what to do about it.
		if st.KeyWarning != "" {
			r := roleWarn
			if !st.KeyExpires.After(now.Add(7 * 24 * time.Hour)) {
				r = roleBad
			}
			row("", l.paint(r, st.KeyWarning))
		}
		up := 0
		for _, p := range st.Peers {
			if isLive(p, now) {
				up++
			}
		}
		switch {
		case len(st.Peers) == 0:
			row("peers", l.dim("none"))
		case up == 0:
			row("peers", fmt.Sprintf("0 of %d live", len(st.Peers)))
		default:
			row("peers", l.paint(roleOK, fmt.Sprint(up))+fmt.Sprintf(" of %d live", len(st.Peers)))
		}
		row("ssh", l.sshServer(st.SSHServer, now))
		if st.DNSAll {
			port53 := func(a []string) string {
				out := make([]string, len(a))
				for i, s := range a {
					out[i] = strings.TrimSuffix(s, ":53")
				}
				return strings.Join(out, ", ")
			}
			row("dns", "mesh stub for all queries")
			if len(st.DNSFallback) > 0 {
				row("", l.dim("then ")+port53(st.DNSFallback))
			}
			if len(st.DNSOwn) > 0 {
				row("", l.dim("then this system's own: ")+port53(st.DNSOwn))
			} else {
				row("", l.dim("then this system's own: none found"))
			}
		}
		// Mesh addresses that don't go into the tunnel go wherever the
		// system's other routes send them.
		for i, e := range st.RouteErrors {
			label := ""
			if i == 0 {
				label = "routes"
			}
			row(label, l.paint(roleBad, l.cross()+" "+e))
		}
		// So is a mesh address that the machine's other networks reach,
		// past the mesh's policy.
		if st.GuardError != "" {
			row("guard", l.paint(roleBad, l.cross()+" "+st.GuardError))
		}
		// Said in the words of the piped form, which docs/operations.md
		// tells operators to look for.
		if len(st.KeyChanges) > 0 {
			row("warning", l.paint(roleBad, l.cross()+" LEFT OUT (keys changed): "+strings.Join(st.KeyChanges, ", ")))
			row("", "The coordinator never changes a node's keys, so these peers are not configured;")
			row("", "if nobody re-enrolled them under a new name, the coordinator may be compromised.")
		}
		if line, bad := exitLine(st); line != "" {
			if bad {
				row("exit", l.paint(roleWarn, line))
			} else {
				row("exit", line)
			}
		}
	}
	if st.Error != "" {
		fmt.Fprintf(w, "%s %s\n", l.paint(roleBad, l.cross()+" error"), st.Error)
	}
}

// sshServer is the status row for the mesh ssh server.
func (l look) sshServer(in sshd.Info, now time.Time) string {
	switch in.State {
	case "running":
		return in.Binary + l.sep() + l.dim("port ") + fmt.Sprint(in.Port) + l.sep() + l.until("host cert ", in.CertUntil, now, time.DateOnly, roleWarn)
	case "off":
		return l.dim("off, turn it on with ") + l.paint(roleInfo, "subspace ssh server on")
	}
	r := roleBad
	if in.State == "starting" {
		r = roleWarn
	}
	if in.Error != "" {
		return l.paint(r, in.State) + ": " + in.Error
	}
	return l.paint(r, in.State)
}

// writePeers is subspace peers on a terminal: live peers first, the most
// recent handshake on top, idle ones dimmed.
func writePeers(w io.Writer, st daemon.Status, l look, now time.Time) {
	peers := slices.Clone(st.Peers)
	slices.SortStableFunc(peers, func(a, b daemon.PeerInfo) int {
		if la, lb := isLive(a, now), isLive(b, now); la != lb {
			if la {
				return -1
			}
			return 1
		}
		if c := b.LastHandshake.Compare(a.LastHandshake); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	access := func(p daemon.PeerInfo) string {
		if p.MayOpen {
			return p.Ports
		}
		return "replies only"
	}
	// The access column is only worth its width when peers differ.
	sameAccess := true
	for _, p := range peers {
		sameAccess = sameAccess && access(p) == access(peers[0])
	}

	head := []string{"PEER", "ADDRESS"}
	if !sameAccess {
		head = append(head, "YOU MAY OPEN")
	}
	head = append(head, "PATH", "ENDPOINT", "SEEN", "PQ PSK", "RX", "TX")
	right := func(i int) bool { return i >= len(head)-2 }
	var marks []string
	var rows [][]cell
	for _, p := range peers {
		base, mark := rolePlain, l.paint(roleOK, l.live())
		if !isLive(p, now) {
			base, mark = roleDim, l.dim(l.idle())
		}
		// A peer this node may not open connections to has no name or
		// tranche in the map: the daemon names it by its mesh address.
		name := l.cell(base, p.Name)
		if p.Tranche != "" {
			name = cell{p.Name + "." + p.Tranche, l.paint(base, p.Name) + l.dim("."+p.Tranche)}
		}
		r := []cell{name, l.cell(base, p.MeshIP)}
		if !sameAccess {
			r = append(r, l.cell(base, access(p)))
		}
		path, pathRole := pathLabel(p), roleDim
		switch p.Path {
		case "direct":
			pathRole = roleOK
		case "punched":
			pathRole = roleInfo
		case "relay":
			pathRole = roleWarn
		}
		endpoint := l.cell(base, p.Endpoint)
		if p.Endpoint == "" {
			endpoint = l.cell(roleDim, "-")
		}
		pq := l.cell(base, shortAgo(p.PQEstablished, now))
		if p.PQFailed {
			pq = l.cell(roleBad, "failed closed")
		}
		r = append(r, l.cell(pathRole, path), endpoint, l.cell(base, shortAgo(p.LastHandshake, now)), pq,
			l.cell(base, humanBytes(p.RxBytes)), l.cell(base, humanBytes(p.TxBytes)))
		marks, rows = append(marks, mark), append(rows, r)
	}

	if len(peers) == 0 {
		fmt.Fprintln(w, l.dim("no peers"))
	} else {
		width := make([]int, len(head))
		for i, h := range head {
			width[i] = len(h)
			for _, r := range rows {
				width[i] = max(width[i], utf8.RuneCountInString(r[i].plain))
			}
		}
		line := func(mark string, r []cell) {
			var b strings.Builder
			b.WriteString(mark + " ")
			for i, c := range r {
				if i > 0 {
					b.WriteString("  ")
				}
				b.WriteString(c.pad(width[i], right(i)))
			}
			fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
		}
		hr := make([]cell, len(head))
		for i, h := range head {
			hr[i] = l.cell(roleDim, h)
		}
		line(" ", hr)
		for i, r := range rows {
			line(marks[i], r)
		}
	}

	foot := func(label, body string) { fmt.Fprintf(w, "%s%s\n", l.cell(roleDim, label).pad(8, false), body) }
	if len(st.Relays) > 0 || st.NAT != "" || len(peers) > 0 || st.Running {
		fmt.Fprintln(w)
	}
	// This node has no row in the table: where others see it is said
	// here, next to its relays and its NAT.
	if st.Running {
		for i, body := range l.public(st) {
			label := ""
			if i == 0 {
				label = "public"
			}
			foot(label, body)
		}
	}
	nameW := 0
	for _, r := range st.Relays {
		nameW = max(nameW, utf8.RuneCountInString(r.Name))
	}
	for i, r := range st.Relays {
		label := ""
		if i == 0 {
			label = "relays"
		}
		foot(label, l.relay(r, nameW))
	}
	if st.NAT != "" {
		nat := st.NAT
		if len(st.Mapped) > 0 {
			nat += l.sep() + l.dim("mapped ") + strings.Join(st.Mapped, ", ")
		}
		foot("nat", nat)
	}
	if len(peers) > 0 && sameAccess {
		if peers[0].MayOpen {
			foot("access", "you may open "+peers[0].Ports+" on every peer")
		} else {
			foot("access", "replies only on every peer")
		}
	}
}

// relay is one relay's line under the peers table.
func (l look) relay(r relaynet.RelayState, nameW int) string {
	mark, note := l.paint(roleOK, l.live()), ""
	switch {
	case !r.Registered:
		mark, note = l.paint(roleBad, l.cross()), l.paint(roleBad, "not registered")
		if r.Error != "" {
			note += ": " + r.Error
		}
	case !r.ExhaustedUntil.IsZero():
		mark = l.paint(roleWarn, l.idle())
		note = l.paint(roleWarn, "daily cap reached, resumes "+r.ExhaustedUntil.Local().Format(time.DateTime))
	case !r.UDP:
		mark, note = l.paint(roleWarn, l.live()), l.paint(roleWarn, "TLS only")
	}
	var parts []string
	if note != "" {
		parts = append(parts, note)
	}
	if r.RTT > 0 {
		parts = append(parts, r.RTT.Round(time.Millisecond).String())
	}
	parts = append(parts, l.dim(fmt.Sprintf("priority %d", r.Priority)))
	return mark + " " + cell{r.Name, r.Name}.pad(nameW, false) + "  " + strings.Join(parts, l.sep())
}
