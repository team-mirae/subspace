// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux

package datapath

import "errors"

// systemClockChanges: only Linux has tables with a lease.
func systemClockChanges(<-chan struct{}) (<-chan struct{}, error) { return nil, errors.ErrUnsupported }
