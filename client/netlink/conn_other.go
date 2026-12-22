// SPDX-License-Identifier: BSD-2-Clause

//go:build !linux

package netlink

import "io"

// Netlink protocol numbers, kept so the shared code compiles everywhere.
const (
	protoRoute     = 0
	protoGeneric   = 16
	protoNetfilter = 12
)

// conn is a placeholder: netlink sockets exist only on Linux.
type conn struct{}

func openConn(int) (*conn, error) { return nil, ErrNotSupported }

func openRulesetEvents() (io.ReadCloser, error) { return nil, ErrNotSupported }
func openLinkEvents() (io.ReadCloser, error)    { return nil, ErrNotSupported }

func (*conn) close() error                            { return ErrNotSupported }
func (*conn) do(request) ([]message, error)           { return nil, ErrNotSupported }
func (*conn) dump(request) ([]message, error)         { return nil, ErrNotSupported }
func (*conn) batch(request, request, []request) error { return ErrNotSupported }
