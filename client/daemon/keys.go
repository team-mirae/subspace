// SPDX-License-Identifier: BSD-2-Clause

package daemon

import (
	"fmt"
	"time"
)

// keyExpiry says how close the node's keys are to their end, for status and
// the log. A node's keys are good for 90 or 180 days from its enrollment;
// when they end the coordinator takes the node out of the mesh until
// someone extends them there (hyperspace node reauthorize). Until v0.5.8
// the only sign of that day coming was a date in status (finding #94).
//
// level is 0 while the end is more than 30 days away (text is empty), 1
// within 30 days, 2 within 7, 3 within one, and 4 once it has passed. name
// is the node's, for the command to run.
func keyExpiry(name string, expires, now time.Time) (level int, text string) {
	if expires.IsZero() {
		return 0, ""
	}
	const day = 24 * time.Hour
	left := expires.Sub(now)
	extend := "hyperspace node reauthorize " + name
	on := expires.Local().Format(time.DateOnly)
	switch {
	case left <= 0:
		return 4, fmt.Sprintf("this node's keys expired on %s: it is out of the mesh until they are extended on the coordinator (%s)", on, extend)
	case left <= day:
		n := int(left / time.Hour)
		return 3, fmt.Sprintf("this node's keys expire in %s, on %s at %s, and the node is out of the mesh from then on: extend them on the coordinator now (%s)",
			plural(n, "hour"), on, expires.Local().Format("15:04"), extend)
	case left <= 7*day:
		return 2, fmt.Sprintf("this node's keys expire in %s, on %s, and the node is out of the mesh from then on: extend them on the coordinator (%s)",
			plural(int(left/day), "day"), on, extend)
	case left <= 30*day:
		return 1, fmt.Sprintf("this node's keys expire in %s, on %s: extend them on the coordinator before then (%s)", plural(int(left/day), "day"), on, extend)
	}
	return 0, ""
}

// plural is "1 day", "12 days", and "less than 1 day" for none.
func plural(n int, unit string) string {
	switch n {
	case 0:
		return "less than 1 " + unit
	case 1:
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}
