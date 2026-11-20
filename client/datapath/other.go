// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux && !darwin

package datapath

import "errors"

// Open is not supported on this platform.
func Open(Options) (Datapath, error) { return nil, errors.New("datapath: unsupported platform") }
