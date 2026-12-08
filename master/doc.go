// SPDX-License-Identifier: BSD-2-Clause

// Package master is the control plane of the new design (the "next" design):
// identity, policy, PKI, and release signing and hosting. It replaces server/.
//
// master imports only core/ (scripts/check.sh), and names no public-key
// algorithm: keys and signatures go through core/crypto/suite.
package master
