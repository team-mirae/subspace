// SPDX-License-Identifier: BSD-2-Clause

package coord

import "time"

// Hooks for the package's external tests.

// SetBodyReadTimeout changes how long a request body may take to arrive and
// returns a function that puts the old value back.
func SetBodyReadTimeout(d time.Duration) (restore func()) {
	old := bodyReadTimeout
	bodyReadTimeout = d
	return func() { bodyReadTimeout = old }
}
