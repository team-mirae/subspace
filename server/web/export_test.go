// SPDX-License-Identifier: BSD-2-Clause

package web

import "time"

// SetHealthWithin shortens /healthz's deadline for a test and returns a
// function that puts it back.
func SetHealthWithin(d time.Duration) (restore func()) {
	old := healthWithin
	healthWithin = d
	return func() { healthWithin = old }
}

// SetBodyWithin shortens the deadline for an API request body.
func SetBodyWithin(d time.Duration) (restore func()) {
	old := bodyWithin
	bodyWithin = d
	return func() { bodyWithin = old }
}
