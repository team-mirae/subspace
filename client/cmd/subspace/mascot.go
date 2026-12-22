// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	_ "embed"
	"fmt"
	"os"
	"strings"
)

// subArt is the mascot's pictures. They are not under the license of the
// code (TRADEMARKS.md), which is why they are in a file of their own.
//
//go:embed art/sub.txt
var subArt string

const (
	roleEye     role = "36" // the mascot's eyes
	roleEyeBack role = "46" // the same as the background of a half cell
)

// subPicture returns the lines of one picture in art, nil if it isn't there.
func subPicture(art, name string) []string {
	var out []string
	in := false
	for line := range strings.Lines(art) {
		line = strings.TrimRight(line, "\r\n")
		switch {
		case strings.HasPrefix(line, ";"):
		case strings.HasPrefix(line, "["):
			in = line == "["+name+"]"
		case in:
			out = append(out, line)
		}
	}
	return out
}

// mascot draws a picture of art for a terminal, two pixels to a cell, each
// line indented by two. Without color the eyes are holes.
func (l look) mascot(art, name string) string {
	var b strings.Builder
	if !l.utf8 {
		for _, line := range subPicture(art, name+" ascii") {
			b.WriteString("  " + line + "\n")
		}
		return b.String()
	}
	rows := subPicture(art, name)
	at := func(y, x int) byte {
		if y >= len(rows) || x >= len(rows[y]) || (rows[y][x] == 'e' && !l.color) {
			return '.'
		}
		return rows[y][x]
	}
	for y := 0; y < len(rows); y += 2 {
		line, blank := "  ", ""
		for x := range rows[y] {
			cell := " "
			switch string([]byte{at(y, x), at(y+1, x)}) {
			case "##":
				cell = "█"
			case "#.":
				cell = "▀"
			case ".#":
				cell = "▄"
			case "ee":
				cell = l.paint(roleEye, "█")
			case "e.":
				cell = l.paint(roleEye, "▀")
			case ".e":
				cell = l.paint(roleEye, "▄")
			case "e#":
				cell = l.paint(roleEyeBack, "▄")
			case "#e":
				cell = l.paint(roleEyeBack, "▀")
			}
			// Spaces wait for something to their right.
			if cell == " " {
				blank += cell
				continue
			}
			line, blank = line+blank+cell, ""
		}
		b.WriteString(strings.TrimRight(line, " ") + "\n")
	}
	return b.String()
}

// greet shows the mascot on f if f is a terminal: on a first enrollment,
// without a command, with the version and when the tunnel goes down. What a
// script reads, and what status shows, never has it.
func greet(f *os.File, name string) {
	if l, ok := terminalLook(f, os.Getenv); ok {
		if s := l.mascot(subArt, name); s != "" {
			fmt.Fprintf(f, "\n%s\n", s)
		}
	}
}
