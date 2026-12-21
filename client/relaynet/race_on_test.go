// SPDX-License-Identifier: BSD-2-Clause

//go:build race

package relaynet

// raceDetector tells whether the test runs under the race detector, where
// sync.Pool drops some of what it is given on purpose and allocations can't
// be counted.
const raceDetector = true
