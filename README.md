# Adamant — Zero-Dependency Pure C11 Post-Quantum Cryptography Core

**Adamant** (built as `libadamant.a`) is a clean, standalone ISO C11 implementation of NIST Post-Quantum Cryptography standards with zero third-party cryptographic dependencies.

## Features

- **Common Primitives (`src/common/`)**
  - Compiler-barrier memory zeroization (`pqc_zeroize`) and OS CSPRNG (`pqc_randombytes`)
  - FIPS 180-4: `SHA-256`, `SHA-512` (streaming & one-shot)
  - FIPS 202: `SHA3-256`, `SHA3-512`, `SHAKE128`, `SHAKE256`
- **FIPS 203 ML-KEM (`src/mlkem/`)**
  - `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`
  - Randomized production APIs, deterministic KAT APIs, modulus check (`PQC_ERR_INVALID_KEY`), constant-time Fujisaki-Okamoto implicit rejection, and white-box pedagogical trace
- **Stateful Hash-Based Signatures + BDS (`src/hbs/`)**
  - `LMS` & `HSS` (RFC 8554 / RFC 9858 / NIST SP 800-208)
  - `XMSS` & `XMSS^MT` (RFC 8391 / NIST SP 800-208, all 7 hash families, total height up to `H = 60`)
  - Generic O(h) Buchmann-Dahmen-Schneider (BDS) tree-traversal acceleration
  - Write-ahead NVSRAM/Flash persistence hook (`pqc_hbs_set_persist_hook`) with fail-closed zeroization on write failure
  - Portable big-endian v2 binary private-key + full BDS serialization with trailing 32-byte SHA-256 integrity tag
  - Optional independent per-subtree FRNG/TRNG reseeding (`PQC_HBS_RESEED_FRESH`) via `pqc_hbs_init_with_opts()` and `pqc_hbs_set_reseed_policy()`
- **Granular Error Reporting**
  - 25 categorized `PQC_ERR_*` status codes and `pqc_strerror(int err)`

## Directory Structure

```text
adamant/
├── include/
│   ├── adamant.h                   # Primary umbrella header
│   ├── pqc_config.h                # Resource profiles & feature toggles
│   ├── pqc_check_config.h          # Compile-time checks & RFC/SP 800-208 spec bounds
│   ├── pqc_common.h                # Error codes, pqc_strerror, zeroize, CSPRNG, hashes
│   ├── pqc_mlkem.h                 # FIPS 203 ML-KEM-512 / 768 / 1024 API
│   ├── pqc_hbs.h                   # Stateful HBS (LMS/HSS/XMSS/XMSS^MT), BDS, persist & FRNG
│   └── pqccore.h                   # Backward-compatible forwarding header
├── src/
│   ├── common/                     # Zeroize, CSPRNG, SHA-256, SHA-512, FIPS 202
│   ├── mlkem/                      # FIPS 203 ML-KEM (512/768/1024)
│   └── hbs/                        # LMS, HSS, XMSS, XMSS^MT, BDS, persistence
├── tests/
│   ├── test_pqccore.c              # Core KAT, BDS, power-loss, FRNG & error tests
│   ├── test_hbs_matrix.c           # Streaming hash, ML-KEM KAT, M24/M32 & 7-hash matrix tests
│   ├── test_acvp_lms.c             # Official NIST ACVP-Server LMS verification (13 vectors)
│   └── acvp_lms_vectors.h          # Offline ACVP-Server LMS-keyGen-1.0 & sigVer-SP800-208
├── examples/
│   ├── demo_mlkem.c                # ML-KEM key exchange, FO rejection & KAT demo
│   ├── demo_hbs_bds.c              # LMS BDS speedup & XMSS^MT H=60 rollover demo
│   └── demo_hbs_nvsram_frng.c      # Embedded HSM A/B NVSRAM + FRNG reseed demo
├── Makefile
├── CMakeLists.txt
├── LICENSE
└── README.md
```

## Resource-Optimization Profiles (`pqc_config.h`)

Select a profile via `-DPQC_PROFILE=<id>` or override individual macros (`PQC_ENABLE_MLKEM`, `PQC_ENABLE_SHA512`, `PQC_ENABLE_FIPS202`, `PQC_ENABLE_HBS_PERSIST`, `PQC_ENABLE_HBS_TRACE`, `PQC_HBS_N`, `PQC_HBS_MAX_H`, `PQC_HBS_MAX_LAYERS`, `PQC_HBS_MAX_K`):

| Profile | Value | `libadamant.a` | `pqc_hbs_ctx_t` | `pqc_hbs_sig_t` | `pqc_bds_state_t` | Purpose |
|---|---:|---:|---:|---:|---:|---|
| `PQC_PROFILE_FULL` | `0` | 108,756 B | 185,664 B | 124,264 B | 5,736 B | Default: all 7 hashes, H≤60, traces |
| `PQC_PROFILE_MIN_CODE` | `1` | **86,786 B** | 70,752 B | 35,688 B | 3,048 B | Minimum Flash/ROM (drops SHA-512 & traces) |
| `PQC_PROFILE_MIN_SRAM` | `2` | **86,690 B** | **19,392 B** | **12,776 B** | **2,160 B** | Minimum SRAM for MCUs (~9.6× smaller) |
| `PQC_PROFILE_SPEED` | `3` | 108,756 B | 185,664 B | 124,264 B | 5,736 B | Full features + BDS retain cache `k=4` |

```bash
# Example: compile for a resource-constrained Cortex-M MCU
make CFLAGS="-std=c11 -O2 -Wall -Wextra -Werror -DPQC_PROFILE=2 -Iinclude"
```

## Build, Test & Run Demos

### Using Make

```bash
# Build static library libadamant.a
make

# Build and run all unit & integration tests
make test

# Build and run all standalone example demos
make run-examples

# Run everything (tests + demos)
make check
```

### Using CMake

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

### Linking in Your Own Project

- **Linux / macOS**: `cc -std=c11 app.c -Iinclude libadamant.a -o app`
- **Windows MinGW**: `gcc -std=c11 app.c -Iinclude libadamant.a -ladvapi32 -o app.exe`

## Security & Integration Notes

1. **Heap-allocate HBS structs**: `pqc_hbs_ctx_t`, `pqc_hbs_sig_t`, and `pqc_bds_step_trace_t` are ~100–250 KB each due to 12-layer hyper-tree and 64-byte hash support. Always allocate them with `calloc()`.
2. **Never reuse HBS state**: Register an atomic non-volatile persistence hook before signing so `q` and full BDS state are committed strictly before releasing each OTS signature (NIST SP 800-208 Section 6.2).
3. **Zeroize secrets**: Call `pqc_zeroize()` on secret keys, seeds, and `pqc_hbs_ctx_t` before freeing.
4. **Educational / reference scope**: While cross-verified against NIST vectors and Go's standard `crypto/mlkem`, audit and harden side-channel countermeasures (fault injection, EM/power analysis, hardware TRNG) before deploying in high-assurance production HSMs.

## License

MIT License — see [LICENSE](LICENSE).
