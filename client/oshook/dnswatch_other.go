// SPDX-License-Identifier: BSD-2-Clause

//go:build !unix

package oshook

import (
	"errors"
	"io"
	"time"
)

// DNSWatchdogCmd is the hidden subcommand that runs the watchdog.
const DNSWatchdogCmd = "dns-watchdog"

// DNSWatchdog: none on this platform.
type DNSWatchdog struct{}

// ErrWatchdogLate is never returned here.
var ErrWatchdogLate = errors.New("the DNS watchdog is waiting for an earlier one to finish")

// StartDNSWatchdog: not supported on this platform.
func StartDNSWatchdog(string, string, time.Duration) (*DNSWatchdog, error) {
	return nil, errors.New("no DNS watchdog on this platform")
}

// Close does nothing.
func (*DNSWatchdog) Close() error { return nil }

// RunDNSWatchdog: not supported on this platform.
func RunDNSWatchdog(string, io.Reader, io.Writer) error {
	return errors.New("no DNS watchdog on this platform")
}
