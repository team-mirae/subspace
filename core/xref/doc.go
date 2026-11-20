// SPDX-License-Identifier: BSD-2-Clause

// Package xref holds differential tests and fuzz targets that compare the
// self-written primitives in core/crypto against reference implementations
// (golang.org/x/crypto). It is a separate module, used only in CI, and must
// never be imported by the root module.
package xref
