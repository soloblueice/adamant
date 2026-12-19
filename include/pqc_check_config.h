/**
 * @file pqc_check_config.h
 * @brief Compile-time configuration validation and RFC / NIST SP 800-208 spec bounds.
 *
 * Automatically included at the end of `pqc_config.h`. Rejects inconsistent or
 * out-of-spec build configurations with clear `#error` diagnostics, and exports
 * canonical per-scheme height/layer limit constants shared by runtime validators.
 */

#ifndef PQC_CHECK_CONFIG_H
#define PQC_CHECK_CONFIG_H

/* ============================================================================
 * 1. Canonical RFC 8554 / RFC 8391 / NIST SP 800-208 Parameter Limits
 * ============================================================================ */

/* LMS (RFC 8554 Section 5.1 / NIST SP 800-208 Table 2):
 * Official heights H in {5, 10, 15, 20, 25}. Minimum 3 is permitted for teaching/tests. */
#define PQC_HBS_MIN_H_TEACHING      3u
#define PQC_LMS_MAX_H_SPEC          25u

/* HSS (RFC 8554 Section 6 / NIST SP 800-208):
 * Multi-tree hierarchy supports 2 <= L <= 8 layers (1 layer is plain LMS). */
#define PQC_HSS_MIN_LAYERS_SPEC     2u
#define PQC_HSS_MAX_LAYERS_SPEC     8u
#define PQC_HSS_MAX_TOTAL_H_SPEC    60u

/* XMSS (RFC 8391 Section 5.3 / NIST SP 800-208):
 * Official single-tree heights H in {10, 16, 20}. */
#define PQC_XMSS_MAX_H_SPEC         20u

/* XMSS^MT (RFC 8391 Section 5.4 / NIST SP 800-208):
 * Official multi-tree configs: 20/2, 20/4, 40/2, 40/4, 40/8, 60/3, 60/6, 60/12. */
#define PQC_XMSSMT_MIN_LAYERS_SPEC  2u
#define PQC_XMSSMT_MAX_LAYERS_SPEC  12u
#define PQC_XMSSMT_MAX_TOTAL_H_SPEC 60u

/* ============================================================================
 * 2. Compile-Time Consistency & Dependency Checks
 * ============================================================================ */

#if (PQC_PROFILE != PQC_PROFILE_FULL) && \
    (PQC_PROFILE != PQC_PROFILE_MIN_CODE) && \
    (PQC_PROFILE != PQC_PROFILE_MIN_SRAM) && \
    (PQC_PROFILE != PQC_PROFILE_SPEED)
#error "Invalid PQC_PROFILE: expected FULL(0), MIN_CODE(1), MIN_SRAM(2), or SPEED(3)."
#endif

#if PQC_ENABLE_MLKEM && !PQC_ENABLE_FIPS202
#error "PQC_ENABLE_MLKEM=1 requires PQC_ENABLE_FIPS202=1 (FIPS 203 uses SHA-3 and SHAKE)."
#endif

#if PQC_ENABLE_MLDSA && !PQC_ENABLE_FIPS202
#error "PQC_ENABLE_MLDSA=1 requires PQC_ENABLE_FIPS202=1 (FIPS 204 uses SHAKE128 and SHAKE256)."
#endif

#if PQC_ENABLE_FNDSA && !PQC_ENABLE_FIPS202
#error "PQC_ENABLE_FNDSA=1 requires PQC_ENABLE_FIPS202=1 (FIPS 206 uses SHAKE256)."
#endif

#if (PQC_HBS_N != 32) && (PQC_HBS_N != 64)
#error "PQC_HBS_N must be 32 (256-bit max) or 64 (512-bit max)."
#endif

#if (PQC_HBS_MAX_H < 3) || (PQC_HBS_MAX_H > 25)
#error "PQC_HBS_MAX_H must be in range 3..25 (LMS spec max is 25; XMSS spec max is 20)."
#endif

#if (PQC_HBS_MAX_LAYERS < 1) || (PQC_HBS_MAX_LAYERS > 12)
#error "PQC_HBS_MAX_LAYERS must be in range 1..12 (HSS spec max is 8; XMSS^MT spec max is 12)."
#endif

#if (PQC_HBS_MAX_K < 0) || (PQC_HBS_MAX_K > 4)
#error "PQC_HBS_MAX_K must be in range 0..4."
#endif

#if (PQC_HBS_MAX_NODES != 32) && (PQC_HBS_MAX_NODES != 64)
#error "PQC_HBS_MAX_NODES must be 32 (snapshots h<=4) or 64 (snapshots h<=5)."
#endif

#if PQC_ENABLE_HBS_TRACE && (PQC_HBS_MAX_H < 3)
#error "PQC_ENABLE_HBS_TRACE=1 requires PQC_HBS_MAX_H >= 3."
#endif

#endif /* PQC_CHECK_CONFIG_H */
