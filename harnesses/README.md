# SMACK Verification Harnesses

This directory contains entry-point harnesses for [SMACK](https://smackers.github.io/)
verification of BearSSL. Each `.c` file defines a wrapper function that SMACK uses as
its analysis entry point.

## Harness Files

| File | Entry Point | What It Verifies |
|------|-------------|------------------|
| `bearssl_test_harness.c` | `br_sslio_write_all_wrapper` | Full TLS I/O write path |
| `pms_ecdh_harness.c` | `pms_ecdh_wrapper` | ECDH pre-master secret generation (`make_pms_ecdh`) |
| `verify_ske_harness.c` | `verify_ske_wrapper` | Server Key Exchange verification |
| `xm_append_harness.c` | `xm_append_wrapper` | X.509 minimal trust anchor append |
| `pkcs_sign_i15.c` | `sign_wrapper` | RSA PKCS#1 signing (i15 big-integer representation) |
| `pkcs_sign_i31.c` | `sign_wrapper` | RSA PKCS#1 signing (i31 big-integer representation) |

## Supporting Files

| File | Purpose |
|------|---------|
| `cert_data.h` | Test trust anchor certificate data (used by `xm_append_harness.c`) |

## Build

Harnesses are built via `CMakeLists.txt` in the repo root using `add_smack_target()`.
Native debug executables are also defined for each harness (e.g.,
`bearssl_test_pms_ecdh_native`) for local testing without SMACK.

## Loop Invariants

Several source files contain `__SMACK_code("assume {:loop_invariant} ...")` annotations
using Boogie intrinsics (`$sge.i32`, `$sle.i32`, `$uge.i64`, `$ule.i64`, etc.) to help
SMACK's bounded model checker verify loop termination and memory safety. These
annotations live in:

- `src/ssl/ssl_hs_client.c` — T0 VM main loop, mask loop, ALPN loop, hash loop, chain loop; get/set addr bounds
- `src/int/i31_encode.c` — encoding loop invariant
- `harnesses/bearssl_test_harness.c` — trust anchor copy loops
