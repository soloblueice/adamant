/**
 * @file pqc_lac.h
 * @brief LAC (Ring-LWE KEM over Z_251[X]/(X^n+1), NIST PQC Round 2 & China Competition 1st Prize).
 *
 * @note Clean, zero-dependency, educational/experimental pure C11 reference implementation
 *       preserving LAC's authentic byte-sized prime modulus q=251, ternary secrets/errors,
 *       error-correcting repetition coding, and Fujisaki-Okamoto implicit rejection.
 */

#ifndef PQC_LAC_H
#define PQC_LAC_H

#include "pqc_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PQC_LAC_128 = 128, /**< n=512, q=251, 16-byte message with 4x repetition coding */
    PQC_LAC_256 = 256  /**< n=1024, q=251, 32-byte message with 4x repetition coding */
} pqc_lac_variant_t;

#define PQC_LAC_Q          251
#define PQC_LAC_SS_BYTES   32
#define PQC_LAC_MAX_N      1024

/* Public key: n bytes (b in Z_251^n) + 32 bytes (seed_a) */
#define PQC_LAC128_PK_BYTES  (512 + 32)
#define PQC_LAC256_PK_BYTES  (1024 + 32)
#define PQC_LAC_MAX_PK_BYTES PQC_LAC256_PK_BYTES

/* Secret key: n bytes (s encoded mod 251) + pk_len + 32 (H(pk)) + 32 (z) */
#define PQC_LAC128_SK_BYTES  (512 + PQC_LAC128_PK_BYTES + 64)
#define PQC_LAC256_SK_BYTES  (1024 + PQC_LAC256_PK_BYTES + 64)
#define PQC_LAC_MAX_SK_BYTES PQC_LAC256_SK_BYTES

/* Ciphertext: n bytes (c1) + n bytes (c2) */
#define PQC_LAC128_CT_BYTES  (512 * 2)
#define PQC_LAC256_CT_BYTES  (1024 * 2)
#define PQC_LAC_MAX_CT_BYTES PQC_LAC256_CT_BYTES

int pqc_lac_sizes(pqc_lac_variant_t variant, size_t *pk_bytes, size_t *sk_bytes, size_t *ct_bytes);

int pqc_lac_keygen_derand(pqc_lac_variant_t variant, const uint8_t d[32], const uint8_t z[32],
                          uint8_t *pk, uint8_t *sk);
int pqc_lac_keygen(pqc_lac_variant_t variant, uint8_t *pk, uint8_t *sk);

int pqc_lac_encaps_derand(pqc_lac_variant_t variant, const uint8_t m[32],
                          uint8_t *ct, uint8_t ss[32], const uint8_t *pk);
int pqc_lac_encaps(pqc_lac_variant_t variant, uint8_t *ct, uint8_t ss[32], const uint8_t *pk);

int pqc_lac_decaps(pqc_lac_variant_t variant, uint8_t ss[32], const uint8_t *ct, const uint8_t *sk);

#ifdef __cplusplus
}
#endif

#endif /* PQC_LAC_H */
