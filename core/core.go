// SPDX-License-Identifier: BSD-2-Clause

// Package core holds logic shared by every subspace binary: crypto
// primitives, the WireGuard handshake and transport, the PQ PSK exchange,
// control-plane wire types, policy evaluation and validation.
//
// core must never import client, server or zeropoint (docs/spec.md §0a).
package core

// Version is the build version, overridden at link time with
// -ldflags "-X github.com/team-mirae/subspace/core.Version=...".
var Version = "dev"
