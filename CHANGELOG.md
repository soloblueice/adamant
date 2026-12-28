# Changelog

All notable changes to **Adamant** are documented in this file.

## [1.0.0] - 2026-12-28

### Added
- **NIST PQC Standards (Pure C11, Zero Dependencies)**
  - `ML-KEM-512 / 768 / 1024` (FIPS 203): KeyGen, Encaps, Decaps, FO implicit rejection, KAT, white-box trace.
  - `ML-DSA-44 / 65 / 87` (FIPS 204): KeyGen, Sign (hedged & deterministic), Verify, pure context `ctx`.
  - `FN-DSA-512 / 1024` (FIPS 206): Wire encoding, `HashToPoint`, Golomb-Rice codec, exact L2 verification.
- **Stateful Hash-Based Signatures (RFC 8554 / RFC 9858 / RFC 8391 / NIST SP 800-208)**
  - `LMS / HSS` (`H` up to `20`, override `25`; HSS `L = 2..8`; `M24` / `M32`).
  - `XMSS / XMSS^MT` (`H` up to `20` single / `60` multi, `d = 2..12`; all 7 hash variants).
  - Generic **O(h) BDS** tree-traversal acceleration across all HBS schemes.
  - Write-ahead **NVSRAM persistence hook** with 32-byte SHA-256 integrity tag (fails closed on error).
  - Optional independent **FRNG subtree reseeding** (`PQC_HBS_RESEED_FRESH`).
  - Verified against **13 offline official NIST `ACVP-Server` LMS vectors** (`5/5` keyGen, `8/8` sigVer).
- **Experimental / Educational Lattice KEM Prototypes**
  - `Aigis-Enc-512 / 768 / 1024` (PKC 2020 reference).
  - `LAC-128 / 256` (`q = 251`, ternary secrets).
  - `SCloud+-128 / 192` (compact educational demo, non-spec sizes).
- **Engineering & Open-Source Infrastructure**
  - Modular per-algorithm headers (`pqc_*.h`) + umbrella `adamant.h` and backward-compatible `pqccore.h`.
  - Compile-time resource profiles (`FULL`, `MIN_CODE`, `MIN_SRAM`, `SPEED`) validated by `pqc_check_config.h`.
  - 28 categorized `PQC_ERR_*` status codes with `pqc_strerror()`.
  - 8 standalone test suites and 3 example demos.
  - Dual build system (`Makefile` and `CMakeLists.txt`).
  - GitHub Actions CI workflow (Ubuntu GCC/Clang & macOS, Make + CMake).
  - MIT `LICENSE`, `README.md` (with live lab link to [crypto.zxlab.bond](https://crypto.zxlab.bond)), `SECURITY.md`, and `CONTRIBUTING.md`.
