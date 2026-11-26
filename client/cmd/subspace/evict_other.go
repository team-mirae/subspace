// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux && !darwin

package main

import "errors"

func sshdSockets() ([]sockInfo, error) {
	return nil, errors.New("evict-ssh is not supported on this platform")
}

func parentPID(int) (int, error) { return 0, errors.New("unsupported") }

func procIdentity(int) (string, error) { return "", errors.New("unsupported") }
