/**
 * @file pqc_slhdsa.h
 * @brief FIPS 205 SLH-DSA (Stateless Hash-Based Digital Signature Algorithm) public API.
 *
 * Zero-dependency pure C11 implementation covering ALL 12 official NIST FIPS 205
 * parameter sets (both SHAKE256 and SHA2 instantiations, 128/192/256, small `s` and fast `f`).
 * Supports pure external signing/verification with optional context string (`0 <= ctxlen <= 255`),
 * deterministic KeyGen (`SK.seed || SK.prf || PK.seed`), and deterministic or hedged signing.
 */

#ifndef PQC_SLHDSA_H
#define PQC_SLHDSA_H

#include "pqc_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#if PQC_ENABLE_SLHDSA

/** @brief FIPS 205 SLH-DSA parameter set selector (all 12 standardized sets). */
typedef enum {
    PQC_SLHDSA_SHAKE_128S = 1,
    PQC_SLHDSA_SHAKE_128F = 2,
    PQC_SLHDSA_SHAKE_192S = 3,
    PQC_SLHDSA_SHAKE_192F = 4,
    PQC_SLHDSA_SHAKE_256S = 5,
    PQC_SLHDSA_SHAKE_256F = 6,
    PQC_SLHDSA_SHA2_128S  = 7,
    PQC_SLHDSA_SHA2_128F  = 8,
    PQC_SLHDSA_SHA2_192S  = 9,
    PQC_SLHDSA_SHA2_192F  = 10,
    PQC_SLHDSA_SHA2_256S  = 11,
    PQC_SLHDSA_SHA2_256F  = 12
} pqc_slhdsa_variant_t;

#define PQC_SLHDSA_MAX_N         32    /**< Maximum hash output parameter n (bytes). */
#define PQC_SLHDSA_MAX_PK_BYTES  64    /**< SLH-DSA-256 public key length (2*n). */
#define PQC_SLHDSA_MAX_SK_BYTES  128   /**< SLH-DSA-256 secret key length (4*n). */
#define PQC_SLHDSA_MAX_SIG_BYTES 49856 /**< SLH-DSA-256f signature length in bytes. */
#define PQC_SLHDSA_MAX_CTX_BYTES 255   /**< Maximum FIPS 205 context length in bytes. */

/**
 * @brief Query exact buffer sizes (`n`, `pk`, `sk`, `sig`) for a FIPS 205 parameter set.
 * @retval PQC_OK              Query succeeded.
 * @retval PQC_ERR_UNSUPPORTED Unknown `variant`.
 */
int pqc_slhdsa_sizes(pqc_slhdsa_variant_t variant,
                     size_t *n_len, size_t *pk_len, size_t *sk_len, size_t *sig_len);

/**
 * @brief Deterministic SLH-DSA key generation (FIPS 205 Algorithm 18: `slh_keygen_internal`).
 * @param[in]  variant Parameter set.
 * @param[out] pk      Public key buffer (`2*n` bytes: `PK.seed || PK.root`).
 * @param[out] sk      Secret key buffer (`4*n` bytes: `SK.seed || SK.prf || PK.seed || PK.root`).
 * @param[in]  sk_seed `n`-byte secret seed `SK.seed`.
 * @param[in]  sk_prf  `n`-byte PRF key `SK.prf`.
 * @param[in]  pk_seed `n`-byte public seed `PK.seed`.
 * @retval PQC_OK              Key pair generated.
 * @retval PQC_ERR_NULL_PTR    NULL pointer argument.
 * @retval PQC_ERR_UNSUPPORTED Unknown `variant`.
 */
int pqc_slhdsa_keygen_derand(pqc_slhdsa_variant_t variant,
                             uint8_t *pk, uint8_t *sk,
                             const uint8_t *sk_seed,
                             const uint8_t *sk_prf,
                             const uint8_t *pk_seed);

/**
 * @brief Standard randomized SLH-DSA key generation (FIPS 205 Algorithm 21).
 */
int pqc_slhdsa_keygen(pqc_slhdsa_variant_t variant, uint8_t *pk, uint8_t *sk);

/**
 * @brief Pure external SLH-DSA signing with explicit `addrnd` (FIPS 205 Algorithm 22).
 * @param[in] addrnd Optional `n`-byte randomness; pass `NULL` for deterministic mode (`PK.seed`).
 */
int pqc_slhdsa_sign_derand(pqc_slhdsa_variant_t variant,
                           uint8_t *sig, size_t *sig_len,
                           const uint8_t *msg, size_t msglen,
                           const uint8_t *ctx, size_t ctxlen,
                           const uint8_t *addrnd,
                           const uint8_t *sk);

/**
 * @brief Standard hedged pure external SLH-DSA signing (draws `n`-byte `addrnd` from OS CSPRNG).
 */
int pqc_slhdsa_sign(pqc_slhdsa_variant_t variant,
                    uint8_t *sig, size_t *sig_len,
                    const uint8_t *msg, size_t msglen,
                    const uint8_t *ctx, size_t ctxlen,
                    const uint8_t *sk);

/**
 * @brief Pure external SLH-DSA signature verification (FIPS 205 Algorithm 24).
 * @retval PQC_OK                Signature is valid.
 * @retval PQC_ERR_VERIFY_FAILED Signature is invalid or malformed.
 */
int pqc_slhdsa_verify(pqc_slhdsa_variant_t variant,
                      const uint8_t *sig, size_t siglen,
                      const uint8_t *msg, size_t msglen,
                      const uint8_t *ctx, size_t ctxlen,
                      const uint8_t *pk);

#endif /* PQC_ENABLE_SLHDSA */

#ifdef __cplusplus
}
#endif

#endif /* PQC_SLHDSA_H */
