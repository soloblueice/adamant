/**
 * @file pqc_config.h
 * @brief Compile-time feature toggles and resource-optimization profiles for pqccore.
 *
 * Users can override any macro via compiler flags (e.g., `-DPQC_PROFILE=PQC_PROFILE_MIN_SRAM`
 * or `-DPQC_ENABLE_MLKEM=0 -DPQC_ENABLE_SHA512=0 -DPQC_HBS_MAX_H=10`) to trade off Flash
 * code size, SRAM footprint, and signing throughput for their target platform.
 *
 * Available profile presets:
 *   - `PQC_PROFILE_FULL`     (0, default): All algorithms, hashes, traces, H up to 60.
 *   - `PQC_PROFILE_MIN_CODE` (1)         : Strips pedagogical traces/snapshots & SHA-512.
 *   - `PQC_PROFILE_MIN_SRAM` (2)         : Shrinks HBS structs dramatically for MCUs (~10x smaller SRAM).
 *   - `PQC_PROFILE_SPEED`    (3)         : Full features with maximum BDS retain cache (k=4).
 */

#ifndef PQC_CONFIG_H
#define PQC_CONFIG_H

/* ============================================================================
 * 1. Resource-Optimization Profile Presets
 * ============================================================================ */

#define PQC_PROFILE_FULL      0 /**< Full feature set: ML-KEM + HBS (all 7 hashes, H<=60) + traces. */
#define PQC_PROFILE_MIN_CODE  1 /**< Minimum Flash/ROM code size (no traces, no SHA-512, no snapshots). */
#define PQC_PROFILE_MIN_SRAM  2 /**< Minimum SRAM footprint (n<=32B, h<=10, d<=4, k<=2, no traces). */
#define PQC_PROFILE_SPEED     3 /**< Maximum signing efficiency (full features, BDS retain k up to 4). */

#ifndef PQC_PROFILE
#define PQC_PROFILE PQC_PROFILE_FULL
#endif

/* ============================================================================
 * 2. Module & Algorithm Feature Toggles (1 = enabled, 0 = compiled out)
 * ============================================================================ */

#ifndef PQC_ENABLE_MLKEM
#define PQC_ENABLE_MLKEM 1
#endif

#ifndef PQC_ENABLE_MLKEM_TRACE
#if (PQC_PROFILE == PQC_PROFILE_MIN_CODE) || (PQC_PROFILE == PQC_PROFILE_MIN_SRAM)
#define PQC_ENABLE_MLKEM_TRACE 0
#else
#define PQC_ENABLE_MLKEM_TRACE 1
#endif
#endif

#ifndef PQC_ENABLE_MLDSA
#define PQC_ENABLE_MLDSA 1      /**< FIPS 204 ML-DSA-44 / 65 / 87 (requires PQC_ENABLE_FIPS202=1). */
#endif

#ifndef PQC_ENABLE_FNDSA
#define PQC_ENABLE_FNDSA 1      /**< FIPS 206 FN-DSA-512 / 1024 (requires PQC_ENABLE_FIPS202=1). */
#endif

#ifndef PQC_ENABLE_SLHDSA
#define PQC_ENABLE_SLHDSA 1     /**< FIPS 205 SLH-DSA (all 12 SHAKE/SHA2 parameter sets). */
#endif

#ifndef PQC_ENABLE_AIGIS
#define PQC_ENABLE_AIGIS 1      /**< Aigis-Enc (experimental Module-LWE KEM). */
#endif

#ifndef PQC_ENABLE_LAC
#define PQC_ENABLE_LAC 1        /**< LAC-128 / 256 (experimental Ring-LWE KEM, q=251). */
#endif

#ifndef PQC_ENABLE_SCLOUDPLUS
#define PQC_ENABLE_SCLOUDPLUS 1 /**< SCloud+ (experimental unstructured LWE KEM, q=4096). */
#endif

#ifndef PQC_ENABLE_HBS
#define PQC_ENABLE_HBS 1
#endif

#ifndef PQC_ENABLE_HBS_LMS
#define PQC_ENABLE_HBS_LMS 1
#endif

#ifndef PQC_ENABLE_HBS_XMSS
#define PQC_ENABLE_HBS_XMSS 1
#endif

#ifndef PQC_ENABLE_HBS_PERSIST
#define PQC_ENABLE_HBS_PERSIST 1
#endif

#ifndef PQC_ENABLE_HBS_TRACE
#if (PQC_PROFILE == PQC_PROFILE_MIN_CODE) || (PQC_PROFILE == PQC_PROFILE_MIN_SRAM)
#define PQC_ENABLE_HBS_TRACE 0
#else
#define PQC_ENABLE_HBS_TRACE 1
#endif
#endif

/* Hash primitive toggles */
#ifndef PQC_ENABLE_SHA512
#if (PQC_PROFILE == PQC_PROFILE_MIN_CODE) || (PQC_PROFILE == PQC_PROFILE_MIN_SRAM)
#define PQC_ENABLE_SHA512 0
#else
#define PQC_ENABLE_SHA512 1
#endif
#endif

#ifndef PQC_ENABLE_FIPS202
#define PQC_ENABLE_FIPS202 1
#endif

/* ============================================================================
 * 3. HBS SRAM Sizing Knobs (directly control sizeof(pqc_hbs_ctx_t) & sig_t)
 * ============================================================================ */

#ifndef PQC_HBS_N
#if (PQC_PROFILE == PQC_PROFILE_MIN_SRAM) || (PQC_ENABLE_SHA512 == 0)
#define PQC_HBS_N 32            /**< Digest slot width: 32B saves 50% SRAM vs 64B (disables 512-bit hashes). */
#else
#define PQC_HBS_N 64            /**< Full 64B slot width (supports SHA-512 & SHAKE256/512). */
#endif
#endif

#ifndef PQC_HBS_MAX_H
#if (PQC_PROFILE == PQC_PROFILE_MIN_SRAM)
#define PQC_HBS_MAX_H 10        /**< Constrained subtree height (H<=10 per layer). */
#else
#define PQC_HBS_MAX_H 20        /**< Full default subtree height (covers LMS H=20 & XMSS H=20; override up to 25 for LMS H=25). */
#endif
#endif

#ifndef PQC_HBS_MAX_LAYERS
#if (PQC_PROFILE == PQC_PROFILE_MIN_SRAM)
#define PQC_HBS_MAX_LAYERS 4    /**< Constrained hyper-tree layers (e.g., XMSS^MT 20/4, 40/4, HSS L=2..3). */
#else
#define PQC_HBS_MAX_LAYERS 12   /**< Full hyper-tree layers (e.g., XMSS^MT 60/12 -> total H=60). */
#endif
#endif

#ifndef PQC_HBS_MAX_K
#if (PQC_PROFILE == PQC_PROFILE_MIN_SRAM)
#define PQC_HBS_MAX_K 2         /**< Smaller BDS retain cache (saves SRAM). */
#else
#define PQC_HBS_MAX_K 4         /**< Larger BDS retain cache (fewer TreeHash ops, faster signing). */
#endif
#endif

#ifndef PQC_HBS_MAX_OTS_LEN
#define PQC_HBS_MAX_OTS_LEN ((2u * PQC_HBS_N) + 3u) /**< 67 for N=32; 131 for N=64. */
#endif

#ifndef PQC_HBS_MAX_NODES
#if (PQC_PROFILE == PQC_PROFILE_MIN_SRAM)
#define PQC_HBS_MAX_NODES 32    /**< Max full-tree snapshot nodes (h <= 4). */
#else
#define PQC_HBS_MAX_NODES 64    /**< Max full-tree snapshot nodes (h <= 5 -> 63 nodes). */
#endif
#endif

/* Run centralized compile-time validation & expose canonical RFC/SP 800-208 spec limits */
#include "pqc_check_config.h"

#endif /* PQC_CONFIG_H */
