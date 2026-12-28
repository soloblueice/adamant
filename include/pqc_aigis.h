/**
 * @file pqc_aigis.h
 * @brief Aigis-Enc (Asymmetric Module-LWE KEM, Chinese National Crypto Competition 1st Prize).
 *
 * @note This is a clean, zero-dependency, educational/experimental pure C11 reference
 *       implementation over R_q = Z_3329[X]/(X^256+1) with asymmetric noise (eta_s != eta_e)
 *       and Fujisaki-Okamoto implicit rejection. It is NOT wire-compatible with finalized
 *       NGCC standards (which are still under evaluation).
 */

#ifndef PQC_AIGIS_H
#define PQC_AIGIS_H

#include "pqc_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PQC_AIGIS_512  = 512,  /**< k=2, eta_s=2, eta_e=3 (NIST Level 1 target) */
    PQC_AIGIS_768  = 768,  /**< k=3, eta_s=2, eta_e=2 (NIST Level 3 target) */
    PQC_AIGIS_1024 = 1024  /**< k=4, eta_s=2, eta_e=2 (NIST Level 5 target) */
} pqc_aigis_variant_t;

#define PQC_AIGIS_N          256
#define PQC_AIGIS_Q          3329
#define PQC_AIGIS_SS_BYTES   32
#define PQC_AIGIS_MAX_K      4
#define PQC_AIGIS_POLY_BYTES 384 /**< 256 coeffs * 12 bits / 8 */

/* Public key: k*384 + 32 (seed_A) */
#define PQC_AIGIS512_PK_BYTES  (2 * PQC_AIGIS_POLY_BYTES + 32)
#define PQC_AIGIS768_PK_BYTES  (3 * PQC_AIGIS_POLY_BYTES + 32)
#define PQC_AIGIS1024_PK_BYTES (4 * PQC_AIGIS_POLY_BYTES + 32)
#define PQC_AIGIS_MAX_PK_BYTES PQC_AIGIS1024_PK_BYTES

/* Secret key: k*384 (s) + pk_len + 32 (H(pk)) + 32 (z) */
#define PQC_AIGIS512_SK_BYTES  (2 * PQC_AIGIS_POLY_BYTES + PQC_AIGIS512_PK_BYTES + 64)
#define PQC_AIGIS768_SK_BYTES  (3 * PQC_AIGIS_POLY_BYTES + PQC_AIGIS768_PK_BYTES + 64)
#define PQC_AIGIS1024_SK_BYTES (4 * PQC_AIGIS_POLY_BYTES + PQC_AIGIS1024_PK_BYTES + 64)
#define PQC_AIGIS_MAX_SK_BYTES PQC_AIGIS1024_SK_BYTES

/* Ciphertext: k*384 (u) + 384 (v) */
#define PQC_AIGIS512_CT_BYTES  (3 * PQC_AIGIS_POLY_BYTES)
#define PQC_AIGIS768_CT_BYTES  (4 * PQC_AIGIS_POLY_BYTES)
#define PQC_AIGIS1024_CT_BYTES (5 * PQC_AIGIS_POLY_BYTES)
#define PQC_AIGIS_MAX_CT_BYTES PQC_AIGIS1024_CT_BYTES

int pqc_aigis_sizes(pqc_aigis_variant_t variant, size_t *pk_bytes, size_t *sk_bytes, size_t *ct_bytes);

int pqc_aigis_keygen_derand(pqc_aigis_variant_t variant, const uint8_t d[32], const uint8_t z[32],
                            uint8_t *pk, uint8_t *sk);
int pqc_aigis_keygen(pqc_aigis_variant_t variant, uint8_t *pk, uint8_t *sk);

int pqc_aigis_encaps_derand(pqc_aigis_variant_t variant, const uint8_t m[32],
                            uint8_t *ct, uint8_t ss[32], const uint8_t *pk);
int pqc_aigis_encaps(pqc_aigis_variant_t variant, uint8_t *ct, uint8_t ss[32], const uint8_t *pk);

int pqc_aigis_decaps(pqc_aigis_variant_t variant, uint8_t ss[32], const uint8_t *ct, const uint8_t *sk);

#ifdef __cplusplus
}
#endif

#endif /* PQC_AIGIS_H */
