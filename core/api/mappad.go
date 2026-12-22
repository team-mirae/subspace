// SPDX-License-Identifier: BSD-2-Clause

package api

import "crypto/rand"

// MapPad is a random number of bytes, 0 to 255, by which an answer that
// carries a network map is made longer, so that its length says little of
// what is in the map.
func MapPad() int {
	var b [1]byte
	rand.Read(b[:])
	return int(b[0])
}
