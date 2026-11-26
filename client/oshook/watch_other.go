// SPDX-License-Identifier: BSD-2-Clause

//go:build !darwin && !linux

package oshook

import "errors"

// osEvents: nothing to ask on this platform; the watcher compares
// signatures on a timer.
func osEvents([]string, <-chan struct{}) (<-chan struct{}, error) {
	return nil, errors.New("no file change notification on this platform")
}
