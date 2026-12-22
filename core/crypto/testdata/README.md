# Test vectors

Data files only; none of this is code. Each file is used unmodified except `rfc8439.json`, which is extracted from the RFC text.

| File | Source | License |
|---|---|---|
| `rfc8439.json` | RFC 8439 Appendix A (A.1–A.5), extracted from https://www.rfc-editor.org/rfc/rfc8439.txt | IETF Trust (code components under Revised BSD) |
| `blake2s-kat.txt` | https://github.com/BLAKE2/BLAKE2/blob/master/testvectors/blake2s-kat.txt (keyed BLAKE2s-256, 256 vectors) | CC0 1.0 |
| `wycheproof_chacha20_poly1305.json` | https://github.com/C2SP/wycheproof `testvectors_v1/chacha20_poly1305_test.json` | Apache 2.0 |
| `wycheproof_xchacha20_poly1305.json` | https://github.com/C2SP/wycheproof `testvectors_v1/xchacha20_poly1305_test.json` | Apache 2.0 |

Fetched 2026-11-20.

The Wycheproof files are the C2SP Wycheproof project's, under the Apache License 2.0
([`LICENSE-APACHE-2.0`](LICENSE-APACHE-2.0)). The rest of the repository is under the BSD 2-Clause license.
