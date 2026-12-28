/**
 * @file pqc_scloudplus.h
 * @brief SCloud+ (Unstructured LWE KEM over Z_{2^12} with ternary secrets & FO transform).
 *
 * @note Clean, zero-dependency, educational/experimental pure C11 reference implementation
 *       using compact interactive dimensions (n=m=128 / 192, nbar=mbar=8, q=4096) so browser
 *       KEM demos execute in milliseconds. Full NGCC published parameter sizes are:
 *       SCloud+-128 (pk=6096B, ct=6160B), SCloud+-192 (pk=11456B, ct=12645B), SCloud+-256 (pk=16296B, ct=17925B).
 */

#ifndef PQC_SCLOUDPLUS_H
#define PQC_SCLOUDPLUS_H

#include "pqc_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PQC_SCLOUD_128 = 128, /**< Compact demo: m=n=128, mbar=nbar=8, q=4096 (4-bit/elem -> 32B msg) */
    PQC_SCLOUD_192 = 192  /**< Compact demo: m=n=192, mbar=nbar=8, q=4096 (4-bit/elem -> 32B msg) */
} pqc_scloud_variant_t;

#define PQC_SCLOUD_Q          4096
#define PQC_SCLOUD_NBAR       8
#define PQC_SCLOUD_MBAR       8
#define PQC_SCLOUD_SS_BYTES   32
#define PQC_SCLOUD_MAX_N      192

/* 12-bit packed: (m * nbar) * 3 / 2 bytes + 32B seed_A */
#define PQC_SCLOUD128_PK_BYTES  (128 * 8 * 3 / 2 + 32)   /* 1568 B */
#define PQC_SCLOUD192_PK_BYTES  (192 * 8 * 3 / 2 + 32)   /* 2336 B */
#define PQC_SCLOUD_MAX_PK_BYTES PQC_SCLOUD192_PK_BYTES

/* Secret key: S (n*nbar bytes) + pk_len + 32 (H(pk)) + 32 (z) */
#define PQC_SCLOUD128_SK_BYTES  (128 * 8 + PQC_SCLOUD128_PK_BYTES + 64)
#define PQC_SCLOUD192_SK_BYTES  (192 * 8 + PQC_SCLOUD192_PK_BYTES + 64)
#define PQC_SCLOUD_MAX_SK_BYTES PQC_SCLOUD192_SK_BYTES

/* Ciphertext: C1 (mbar*n*3/2) + C2 (mbar*nbar*3/2 = 96B) */
#define PQC_SCLOUD128_CT_BYTES  (8 * 128 * 3 / 2 + 96)   /* 1632 B */
#define PQC_SCLOUD192_CT_BYTES  (8 * 192 * 3 / 2 + 96)   /* 2400 B */
#define PQC_SCLOUD_MAX_CT_BYTES PQC_SCLOUD192_CT_BYTES

int pqc_scloud_sizes(pqc_scloud_variant_t variant, size_t *pk_bytes, size_t *sk_bytes, size_t *ct_bytes);

int pqc_scloud_keygen_derand(pqc_scloud_variant_t variant, const uint8_t d[32], const uint8_t z[32],
                             uint8_t *pk, uint8_t *sk);
int pqc_scloud_keygen(pqc_scloud_variant_t variant, uint8_t *pk, uint8_t *sk);

int pqc_scloud_encaps_derand(pqc_scloud_variant_t variant, const uint8_t m[32],
                             uint8_t *ct, uint8_t ss[32], const uint8_t *pk);
int pqc_scloud_encaps(pqc_scloud_variant_t variant, uint8_t *ct, uint8_t ss[32], const uint8_t *pk);

int pqc_scloud_decaps(pqc_scloud_variant_t variant, uint8_t ss[32], const uint8_t *ct, const uint8_t *sk);

#ifdef __cplusplus
}
#endif

#endif /* PQC_SCLOUDPLUS_H */
