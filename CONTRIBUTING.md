# Contributing to Adamant

Thank you for your interest in contributing to **Adamant**!

## Design Principles

1. **Zero third-party cryptographic dependencies** — pure ISO C11 only.
2. **Strict compiler hygiene** — all code must compile cleanly with:
   ```text
   -std=c11 -O2 -Wall -Wextra -Werror
   ```
3. **Modular headers** — keep public APIs separated by algorithm family (`include/pqc_*.h`) and respect compile-time toggles in `include/pqc_config.h` and `include/pqc_check_config.h`.
4. **Honest labeling** — experimental or non-finalized schemes must be clearly marked as such in headers, docs, and test output.

## Local Setup & Verification

### Using Make (Linux / macOS / MinGW)

```bash
make clean check
```

This builds `libadamant.a`, runs all 8 unit/integration test suites (including the 13 offline NIST `ACVP-Server` LMS vectors), and executes all 3 standalone demos.

### Using CMake

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

## Pull Request Checklist

- [ ] Compiles with zero warnings under both `gcc` and `clang` (`-Wall -Wextra -Werror`).
- [ ] All tests and demos pass (`make clean check` and/or `ctest`).
- [ ] Any new algorithm includes a standalone test file under `tests/` and updates `Makefile`, `CMakeLists.txt`, and `.gitignore`.
- [ ] Public functions use clear English doc comments and return granular `PQC_ERR_*` codes.
- [ ] Sensitive buffers are cleared with `pqc_zeroize()` before returning/freeing.
- [ ] No hardcoded secrets, local paths, or external network calls in tests.

## Bug Reports & Standards Compliance

If a test fails against an official NIST/IETF vector (e.g., ACVP, FIPS 203/204/206, RFC 8554, RFC 8391, SP 800-208), please open an issue with the exact parameter set, seed/inputs, expected output, and compiler/platform version. For **security vulnerabilities**, see [SECURITY.md](SECURITY.md).
