// SPDX-License-Identifier: BSD-2-Clause

// Package midway is the inbound reverse proxy and exit node of the new design.
// It replaces the old gate, zeropoint.
//
// midway imports only core/ (scripts/check.sh), and names no public-key
// algorithm: keys and signatures go through core/crypto/suite.
package midway
