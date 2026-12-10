# Vendored: slhdsa-c

- Upstream: https://github.com/pq-code-package/slhdsa-c (PQCA / Linux Foundation)
- Revision: `dbfe42e6b0268ba31d568166550ee5bffa3be67d` (2026-11-29)
- License: ISC (also available under Apache-2.0 / MIT), see `LICENSE`
- Standard: FIPS 205 (SLH-DSA). Upstream passes the NIST ACVP vectors.

Only the library sources are copied, with no modifications. The prehash (`slh_prehash.*`), test,
proof, nix, and scripts directories are omitted.

Upstream notes that the library is "work in progress" and not yet recommended for production.
This vendoring is for the PQ lifeboat proof-of-concept only.
