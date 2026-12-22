// SPDX-License-Identifier: BSD-2-Clause

// Package crypto groups the primitives subspace implements itself because the
// Go standard library does not export them (docs/spec.md §1):
//
//   - chacha20: the ChaCha20 stream cipher and HChaCha20 (RFC 8439)
//   - poly1305: the Poly1305 one-time authenticator (RFC 8439)
//   - chacha20poly1305: the ChaCha20-Poly1305 and XChaCha20-Poly1305 AEADs
//   - blake2s: the BLAKE2s hash, keyed and unkeyed (RFC 7693)
//
// Each package is checked against official test vectors (testdata/) and
// fuzzed against golang.org/x/crypto in the CI-only module core/xref. The
// two ciphers are also compared with plain implementations of the RFC
// (internal/reference, for tests only). chacha20 has assembly for arm64 and
// amd64, the only assembly in any binary; the build tag purego leaves it
// out. A test looks at the registers and the stack after it returned
// (internal/registers, for tests only) and finds no key there.
package crypto
