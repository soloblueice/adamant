# Adamant

**Zero-Dependency Pure C11 Post-Quantum Cryptography Library**

[![Standard](https://img.shields.io/badge/C-ISO%20C11-blue.svg)](#build-test--run-demos)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)](#features)
[![CI](https://github.com/soloblueice/adamant/actions/workflows/ci.yml/badge.svg)](https://github.com/soloblueice/adamant/actions/workflows/ci.yml)
[![Interactive Lab](https://img.shields.io/badge/Live%20Lab-crypto.zxlab.bond-blueviolet.svg)](https://crypto.zxlab.bond)

**Adamant** (`libadamant.a`) is a standalone, modular ISO C11 implementation of NIST Post-Quantum Cryptography (PQC) standards, stateful Hash-Based Signatures (HBS), and experimental lattice KEM prototypes, built with **zero third-party cryptographic dependencies**. It targets both server/desktop integration and resource-constrained embedded / HSM environments.

> **Try it live in your browser:** Explore interactive Merkle/BDS visualizations, classical & PQC KAT test-vector generators (C11 `.h` byte-array, NIST `.rsp`, JSON), and side-channel/nonce-reuse labs at **[ZX Crypto Lab (crypto.zxlab.bond)](https://crypto.zxlab.bond)** (7 languages: EN / 中文 / 日本語 / 한국어 / FR / DE / ES).

---

## Supported Algorithms & Standards

| Family | Standard | Parameter Sets | Status | Header |
|---|---|---|---|---|
| **ML-KEM** | NIST FIPS 203 | `ML-KEM-512`, `768`, `1024` | KeyGen / Encaps / Decaps + FO implicit rejection + KAT + trace | [`pqc_mlkem.h`](include/pqc_mlkem.h) |
| **ML-DSA** | NIST FIPS 204 | `ML-DSA-44`, `65`, `87` | KeyGen / Sign (hedged & det.) / Verify + pure context `ctx` | [`pqc_mldsa.h`](include/pqc_mldsa.h) |
| **SLH-DSA** | NIST FIPS 205 | All 12 sets (`SHAKE` / `SHA2` × `128/192/256` × `s/f`) | Full KeyGen / Sign (hedged & det.) / Verify + pure context `ctx` | [`pqc_slhdsa.h`](include/pqc_slhdsa.h) |
| **FN-DSA** | NIST FIPS 206 (Falcon) | `FN-DSA-512`, `1024` | Wire encoding, `HashToPoint`, Golomb-Rice codec, **exact L2 verify** *(KeyGen/Sign roadmap)* | [`pqc_fndsa.h`](include/pqc_fndsa.h) |
| **LMS / HSS** | RFC 8554 / RFC 9858 / SP 800-208 | `H` up to `20` (override `25`), HSS `L = 2..8`, 4 hashes (`M24`/`M32`) | Full KeyGen / Sign / Verify + BDS + NVSRAM hook + FRNG reseed | [`pqc_hbs.h`](include/pqc_hbs.h) |
| **XMSS / XMSS^MT** | RFC 8391 / NIST SP 800-208 | `H` up to `20` (single) / `60` (multi, `d = 2..12`), all 7 hashes | Full KeyGen / Sign / Verify + BDS + NVSRAM hook + FRNG reseed | [`pqc_hbs.h`](include/pqc_hbs.h) |
| **Aigis-Enc** | PKC 2020 (Experimental) | `Aigis-Enc-512`, `768`, `1024` | Educational reference KeyGen / Encaps / Decaps + FO implicit rejection | [`pqc_aigis.h`](include/pqc_aigis.h) |
| **LAC** | PKC 2020 (Experimental) | `LAC-128`, `256` (`q = 251`, ternary secrets) | Educational reference KeyGen / Encaps / Decaps + FO implicit rejection | [`pqc_lac.h`](include/pqc_lac.h) |
| **SCloud+** | NGCC 2025 (Compact Demo) | `SCloud+-128`, `192` (`q = 4096`) | Educational compact prototype KeyGen / Encaps / Decaps *(non-spec sizes)* | [`pqc_scloudplus.h`](include/pqc_scloudplus.h) |
| **Hashes / XOF** | FIPS 180-4 / FIPS 202 | `SHA-256`, `SHA-512`, `SHA3-256/512`, `SHAKE128/256` | Streaming & one-shot APIs | [`pqc_common.h`](include/pqc_common.h) |

> **Experimental disclaimer:** `Aigis-Enc`, `LAC`, and `SCloud+` are educational/experimental reference implementations intended for algorithm exploration and prototyping. They are **not** finalized NGCC standards and are not wire-compatible with full specification parameter sets (e.g., full SCloud+ spec sizes are `L1 pk=6096B/ct=6160B`, `L3 11456B/12645B`, `L5 16296B/17925B`).

---

## Features

- **Pure C11, Zero External Crypto Dependencies** — compiles cleanly under `-std=c11 -O2 -Wall -Wextra -Werror` on Linux, macOS, and Windows (MinGW).
- **Modular Header Design** — include only what you need (`pqc_mlkem.h`, `pqc_mldsa.h`, `pqc_fndsa.h`, `pqc_hbs.h`, `pqc_common.h`), or use the umbrella [`adamant.h`](include/adamant.h) (backward-compatible [`pqccore.h`](include/pqccore.h) also included).
- **Compile-Time Resource Profiles** — switch between `FULL`, `MIN_CODE`, `MIN_SRAM`, and `SPEED` presets in [`pqc_config.h`](include/pqc_config.h), automatically validated by [`pqc_check_config.h`](include/pqc_check_config.h).
- **Production-Oriented Stateful HBS Engineering**:
  - Generic **O(h) BDS** tree-traversal acceleration across LMS, HSS, XMSS, and XMSS^MT (100% bit-exact with naive Merkle reconstruction).
  - **Decoupled `(hash_base, n_bytes)` selection** (`M24`, `M32`, `M64`) via `pqc_hbs_resolve_hash()`, `pqc_hbs_init_by_hash_m()`, and `pqc_hbs_init_opts_t`.
  - **Write-ahead NVSRAM/Flash persistence hook** (NIST SP 800-208 Section 6.2): serializes updated `q`, per-layer seeds, and full multi-layer BDS state with a trailing 32-byte SHA-256 integrity tag *strictly before* releasing each OTS signature; fails closed and zeroizes `sig` on write error.
  - **Optional independent FRNG/TRNG subtree reseeding** (`PQC_HBS_RESEED_FRESH`): rotates to a fresh independent seed (and tree ID `I` for HSS) on every subtree rollover while staying 100% compatible with standard RFC 8554 / RFC 8391 verification.
- **Granular Error Reporting** — 28 categorized `PQC_ERR_*` status codes with `pqc_strerror(int err)`.
- **Verified Against Official NIST `ACVP-Server` (`2,786 / 2,786` vectors, `0` failures)**:
  - `ML-KEM-keyGen-FIPS203`: **75 / 75** · `ML-KEM-encapDecap-FIPS203`: **135 / 135** (encap/decap/ekCheck)
  - `ML-DSA-keyGen-FIPS204`: **75 / 75** · `sigGen` (ext/pure): **90 / 90** · `sigVer` (ext/pure): **45 / 45**
  - `SLH-DSA-keyGen-FIPS205` (all 12 sets): **66 / 66** · `sigVer` (ext/pure, all 12 sets): **168 / 168** · `sigGen` (sampled): **36 / 36**
  - `SHA2-256`: **512 / 512** · `SHA2-512`: **1,024 / 1,024** · `SHA3-256`: **151 / 151** · `SHA3-512`: **86 / 86** · `SHAKE-128`: **269 / 269** · `SHAKE-256`: **41 / 41** (byte-aligned AFT/VOT)
  - `LMS-keyGen-1.0` + `LMS-sigVer-SP800-208` (offline C test): **13 / 13**

---

## Directory Structure

```text
adamant/
├── include/
│   ├── adamant.h                   # Primary umbrella header
│   ├── pqc_config.h                # Resource profiles & feature toggles
│   ├── pqc_check_config.h          # Compile-time checks & RFC / SP 800-208 spec limits
│   ├── pqc_common.h                # Error codes, pqc_strerror, zeroize, CSPRNG, hashes
│   ├── pqc_mlkem.h                 # FIPS 203 ML-KEM-512 / 768 / 1024 API
│   ├── pqc_mldsa.h                 # FIPS 204 ML-DSA-44 / 65 / 87 API
│   ├── pqc_slhdsa.h                # FIPS 205 SLH-DSA (all 12 SHAKE/SHA2 sets) API
│   ├── pqc_fndsa.h                 # FIPS 206 FN-DSA-512 / 1024 API
│   ├── pqc_aigis.h                 # Experimental Aigis-Enc-512 / 768 / 1024 API
│   ├── pqc_lac.h                   # Experimental LAC-128 / 256 API
│   ├── pqc_scloudplus.h            # Experimental SCloud+-128 / 192 compact API
│   ├── pqc_hbs.h                   # LMS / HSS / XMSS / XMSS^MT + BDS + persist + FRNG
│   └── pqccore.h                   # Backward-compatible forwarding header
├── src/
│   ├── common/                     # zeroize, randombytes, sha256, sha512, fips202
│   ├── mlkem/                      # FIPS 203 ML-KEM
│   ├── mldsa/                      # FIPS 204 ML-DSA
│   ├── slhdsa/                     # FIPS 205 SLH-DSA (all 12 SHAKE/SHA2 sets)
│   ├── fndsa/                      # FIPS 206 FN-DSA
│   ├── aigis/                      # Experimental Aigis-Enc
│   ├── lac/                        # Experimental LAC
│   ├── scloudplus/                 # Experimental SCloud+ compact demo
│   └── hbs/                        # BDS, LM-OTS/LMS, XMSS/XMSS^MT, API, v2 persistence
├── tests/
│   ├── test_pqccore.c              # Core hashes, ML-KEM, HBS, power-loss, FRNG & errors
│   ├── test_hbs_matrix.c           # Streaming hashes, KATs, M24/M32, spec bounds, 7-hash matrix
│   ├── test_acvp_lms.c             # Official NIST ACVP-Server LMS verification (13 vectors)
│   ├── acvp_lms_vectors.h          # Offline ACVP-Server LMS-keyGen-1.0 & sigVer-SP800-208
│   ├── test_mldsa.c                # Standalone FIPS 204 ML-DSA-44 / 65 / 87 tests
│   ├── test_slhdsa.c               # Standalone FIPS 205 SLH-DSA tests
│   ├── test_fndsa.c                # Standalone FIPS 206 FN-DSA-512 / 1024 tests
│   ├── test_aigis.c                # Standalone Aigis-Enc-512 / 768 / 1024 tests
│   ├── test_lac.c                  # Standalone LAC-128 / 256 tests
│   └── test_scloudplus.c           # Standalone SCloud+-128 / 192 tests
├── examples/
│   ├── demo_mlkem.c                # ML-KEM key exchange, FO implicit rejection & KAT demo
│   ├── demo_hbs_bds.c              # LMS BDS speedup & XMSS^MT H=60 rollover demo
│   └── demo_hbs_nvsram_frng.c      # Embedded HSM A/B NVSRAM + FRNG reseed demo
├── Makefile
├── CMakeLists.txt
├── LICENSE
└── README.md
```

---

## Resource-Optimization Profiles (`pqc_config.h`)

Select a profile via `-DPQC_PROFILE=<id>` or override individual toggles (`PQC_ENABLE_MLKEM`, `PQC_ENABLE_MLDSA`, `PQC_ENABLE_FNDSA`, `PQC_ENABLE_HBS`, `PQC_ENABLE_HBS_PERSIST`, `PQC_ENABLE_HBS_TRACE`, `PQC_ENABLE_SHA512`, `PQC_ENABLE_FIPS202`, `PQC_HBS_N`, `PQC_HBS_MAX_H`, `PQC_HBS_MAX_LAYERS`, `PQC_HBS_MAX_K`):

| Profile | Value | `libadamant.a` (core) | `pqc_hbs_ctx_t` | `pqc_hbs_sig_t` | Target Use Case |
|---|---:|---:|---:|---:|---|
| `PQC_PROFILE_FULL` | `0` | ~109 KB | ~186 KB | ~124 KB | Default: all features, 7 hashes, H≤60 |
| `PQC_PROFILE_MIN_CODE` | `1` | **~87 KB** | ~71 KB | ~36 KB | Minimum Flash/ROM (drops SHA-512 & traces) |
| `PQC_PROFILE_MIN_SRAM` | `2` | **~87 KB** | **~19 KB** | **~13 KB** | Constrained MCUs (`N=32, h≤10, d≤4, k≤2`) |
| `PQC_PROFILE_SPEED` | `3` | ~109 KB | ~186 KB | ~124 KB | Full features + max BDS retain cache (`k=4`) |

*(Core sizes measured on `common + mlkem + hbs` with `-std=c11 -O2`; disable unused modules to reduce further.)*

---

## Build, Test & Run Demos

### Using Make

```bash
# Build static library libadamant.a
make

# Build and run all 9 test suites (core, matrix, ACVP LMS, ML-DSA, SLH-DSA, FN-DSA, Aigis, LAC, SCloud+)
make test

# Build and run all 3 standalone demos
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

---

## Quick Start

### 1. ML-KEM-768 Key Exchange (FIPS 203)

```c
#include "pqc_mlkem.h"

uint8_t pk[PQC_MLKEM768_PK_BYTES], sk[PQC_MLKEM768_SK_BYTES];
uint8_t ct[PQC_MLKEM768_CT_BYTES], ss_enc[32], ss_dec[32];

if (pqc_mlkem_keygen(PQC_MLKEM_768, pk, sk) == PQC_OK &&
    pqc_mlkem_encaps(PQC_MLKEM_768, ct, ss_enc, pk) == PQC_OK &&
    pqc_mlkem_decaps(PQC_MLKEM_768, ss_dec, ct, sk) == PQC_OK) {
    /* ss_enc == ss_dec (tampered ct returns PQC_OK with implicit-rejection key) */
}
pqc_zeroize(sk, sizeof(sk));
```

### 2. ML-DSA-65 Pure Signature (FIPS 204)

```c
#include "pqc_mldsa.h"

uint8_t pk[PQC_MLDSA65_PK_BYTES], sk[PQC_MLDSA65_SK_BYTES], sig[PQC_MLDSA65_SIG_BYTES];
size_t sig_len = 0;

if (pqc_mldsa_keygen(PQC_MLDSA_65, pk, sk) == PQC_OK &&
    pqc_mldsa_sign(PQC_MLDSA_65, sig, &sig_len, msg, msg_len, NULL, 0, sk) == PQC_OK) {
    int ok = (pqc_mldsa_verify(PQC_MLDSA_65, sig, sig_len, msg, msg_len, NULL, 0, pk) == PQC_OK);
}
pqc_zeroize(sk, sizeof(sk));
```

### 3. XMSS^MT 20/4 with FRNG Reseeding & NVSRAM Persistence

```c
#include "pqc_hbs.h"

pqc_hbs_ctx_t *ctx = calloc(1, sizeof(*ctx));
pqc_hbs_sig_t *sig = calloc(1, sizeof(*sig));
pqc_hbs_init_opts_t opts = {
    .scheme           = PQC_HBS_XMSSMT,
    .hash_base        = PQC_HBS_BASE_SHA256,
    .n_bytes          = 32, /* 24 for M24, 32 for M32 */
    .h = 5, .levels = 4, .bds_k = 1,
    .reseed_mode      = PQC_HBS_RESEED_FRESH,
    .rng_hook         = my_hw_frng,   .rng_user_ctx     = &frng_dev,
    .persist_hook     = my_nvsram_wr, .persist_user_ctx = &nvsram_dev
};
if (pqc_hbs_init_with_opts(ctx, &opts) == PQC_OK &&
    pqc_hbs_sign(ctx, msg, msg_len, 0, sig, NULL) == PQC_OK) {
    int ok = (pqc_hbs_verify(ctx->root, ctx->pub_seed, msg, msg_len, sig, NULL) == PQC_OK);
}
pqc_zeroize(ctx, sizeof(*ctx));
free(sig);
free(ctx);
```

---

## Security & Integration Notes

1. **Heap-allocate HBS structs** — always use `calloc()` for `pqc_hbs_ctx_t`, `pqc_hbs_sig_t`, and `pqc_bds_step_trace_t` to avoid stack overflow on constrained threads.
2. **Never reuse HBS state** — register an atomic non-volatile persistence hook (`pqc_hbs_set_persist_hook` / `pqc_hbs_init_with_opts`) before signing so `q` and full BDS state are committed prior to releasing each OTS signature.
3. **Zeroize secret material** — call `pqc_zeroize()` on secret keys, seeds, and `pqc_hbs_ctx_t` before freeing.
4. **Scope & hardening** — Adamant is a clean reference / educational implementation with standard verification tests. Before deploying in high-assurance production HSMs, complete independent cryptographic audit, constant-time/SCA hardening (power/EM/fault injection), and platform TRNG certification.

## Roadmap

- Full FIPS 206 `FN-DSA` NTRU KeyGen and FFT Gaussian sampler (`Sign`).
- Additional official ACVP KAT suites for `ML-KEM`, `ML-DSA`, and `XMSS`.
- Expand CI matrix to Windows MinGW and ARM64 cross-compilation.
- Wire-compatible full-size `SCloud+` once NGCC standardization parameters finalize.

## Related Links

- **Live Interactive Lab & Vector Generator**: [https://crypto.zxlab.bond](https://crypto.zxlab.bond)
- **中文实验室**: [https://crypto.zxlab.bond/zh/](https://crypto.zxlab.bond/zh/)

## License

MIT License — see [LICENSE](LICENSE).
