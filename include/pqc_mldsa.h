/**
 * @file pqc_mldsa.h
 * @brief FIPS 204 ML-DSA (Module-Lattice-Based Digital Signature Algorithm) public API.
 *
 * Pure C11 zero-dependency implementation of ML-DSA-44, ML-DSA-65, and ML-DSA-87
 * (formerly CRYSTALS-Dilithium) using SHAKE128/SHAKE256 from `pqc_common.h`.
 * Supports pure ML-DSA with optional context string (`0 <= ctxlen <= 255`),
 * hedged (randomized) signing, and deterministic signing (`rnd = 0`).
 */

#ifndef PQC_MLDSA_H
#define PQC_MLDSA_H

#include "pqc_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#if PQC_ENABLE_MLDSA

/** @brief FIPS 204 ML-DSA parameter set selector. */
typedef enum {
    PQC_MLDSA_44 = 44, /**< NIST Security Category 2 (k=4, l=4, eta=2, tau=39, omega=80). */
    PQC_MLDSA_65 = 65, /**< NIST Security Category 3 (k=6, l=5, eta=4, tau=49, omega=55). */
    PQC_MLDSA_87 = 87  /**< NIST Security Category 5 (k=8, l=7, eta=2, tau=60, omega=75). */
} pqc_mldsa_variant_t;

#define PQC_MLDSA_SEED_BYTES     32   /**< KeyGen deterministic seed `xi` length in bytes. */
#define PQC_MLDSA_RND_BYTES      32   /**< Signing hedging randomness `rnd` length in bytes. */
#define PQC_MLDSA_MAX_CTX_BYTES  255  /**< Maximum FIPS 204 context string length in bytes. */

#define PQC_MLDSA44_PK_BYTES     1312 /**< ML-DSA-44 public key length in bytes. */
#define PQC_MLDSA44_SK_BYTES     2560 /**< ML-DSA-44 secret key length in bytes. */
#define PQC_MLDSA44_SIG_BYTES    2420 /**< ML-DSA-44 signature length in bytes. */

#define PQC_MLDSA65_PK_BYTES     1952 /**< ML-DSA-65 public key length in bytes. */
#define PQC_MLDSA65_SK_BYTES     4032 /**< ML-DSA-65 secret key length in bytes. */
#define PQC_MLDSA65_SIG_BYTES    3309 /**< ML-DSA-65 signature length in bytes. */

#define PQC_MLDSA87_PK_BYTES     2592 /**< ML-DSA-87 public key length in bytes. */
#define PQC_MLDSA87_SK_BYTES     4896 /**< ML-DSA-87 secret key length in bytes. */
#define PQC_MLDSA87_SIG_BYTES    4627 /**< ML-DSA-87 signature length in bytes. */

#define PQC_MLDSA_MAX_PK_BYTES   2592 /**< Upper bound on public key length across variants. */
#define PQC_MLDSA_MAX_SK_BYTES   4896 /**< Upper bound on secret key length across variants. */
#define PQC_MLDSA_MAX_SIG_BYTES  4627 /**< Upper bound on signature length across variants. */

/**
 * @brief Query exact buffer sizes required for a given ML-DSA variant.
 * @retval PQC_OK              Query succeeded.
 * @retval PQC_ERR_UNSUPPORTED `variant` is not 44, 65, or 87.
 */
int pqc_mldsa_sizes(pqc_mldsa_variant_t variant, size_t *pk_len, size_t *sk_len, size_t *sig_len);

/**
 * @brief Deterministic ML-DSA key generation (FIPS 204 Algorithm 6: `ML-DSA.KeyGen_internal`).
 * @param[in]  variant ML-DSA parameter set (44, 65, or 87).
 * @param[out] pk      Output public key buffer (`>= pk_len` bytes).
 * @param[out] sk      Output secret key buffer (`>= sk_len` bytes).
 * @param[in]  xi      32-byte deterministic seed.
 * @retval PQC_OK              Key pair generated successfully.
 * @retval PQC_ERR_NULL_PTR    `pk`, `sk`, or `xi` is NULL.
 * @retval PQC_ERR_UNSUPPORTED Unknown `variant`.
 */
int pqc_mldsa_keygen_derand(pqc_mldsa_variant_t variant,
                            uint8_t *pk, uint8_t *sk,
                            const uint8_t xi[32]);

/**
 * @brief Standard randomized ML-DSA key generation (FIPS 204 Algorithm 1: `ML-DSA.KeyGen`).
 * @retval PQC_OK              Key pair generated successfully.
 * @retval PQC_ERR_NULL_PTR    `pk` or `sk` is NULL.
 * @retval PQC_ERR_UNSUPPORTED Unknown `variant`.
 * @retval PQC_ERR_RNG_FAILED  OS CSPRNG failed.
 */
int pqc_mldsa_keygen(pqc_mldsa_variant_t variant, uint8_t *pk, uint8_t *sk);

/**
 * @brief Deterministic / explicitly-randomized pure ML-DSA signing (FIPS 204 Algorithm 2 & 7).
 * @param[in]  variant ML-DSA parameter set.
 * @param[out] sig     Output signature buffer (`>= sig_len` bytes).
 * @param[out] sig_len Receives the exact signature length written (may be NULL).
 * @param[in]  msg     Message bytes (may be NULL if `msglen == 0`).
 * @param[in]  msglen  Message length in bytes.
 * @param[in]  ctx     Optional context string (may be NULL if `ctxlen == 0`).
 * @param[in]  ctxlen  Context string length in bytes (`0..255`).
 * @param[in]  rnd     32-byte hedging randomness (pass all-zeros for deterministic mode).
 * @param[in]  sk      Signer's secret key (`sk_len` bytes).
 * @retval PQC_OK                  Signature generated successfully.
 * @retval PQC_ERR_NULL_PTR        Required pointer (`sig`, `rnd`, `sk`) is NULL.
 * @retval PQC_ERR_UNSUPPORTED     Unknown `variant`.
 * @retval PQC_ERR_MLDSA_BAD_CTX   `ctxlen > 255`.
 * @retval PQC_ERR_MLDSA_SIGN_FAIL Rejection-sampling loop exceeded attempt limit.
 */
int pqc_mldsa_sign_derand(pqc_mldsa_variant_t variant,
                          uint8_t *sig, size_t *sig_len,
                          const uint8_t *msg, size_t msglen,
                          const uint8_t *ctx, size_t ctxlen,
                          const uint8_t rnd[32],
                          const uint8_t *sk);

/**
 * @brief Standard hedged pure ML-DSA signing (draws fresh 32-byte `rnd` from OS CSPRNG).
 * @retval PQC_OK                  Signature generated successfully.
 * @retval PQC_ERR_NULL_PTR        `sig` or `sk` is NULL.
 * @retval PQC_ERR_UNSUPPORTED     Unknown `variant`.
 * @retval PQC_ERR_RNG_FAILED      OS CSPRNG failed.
 * @retval PQC_ERR_MLDSA_BAD_CTX   `ctxlen > 255`.
 * @retval PQC_ERR_MLDSA_SIGN_FAIL Rejection-sampling loop exceeded attempt limit.
 */
int pqc_mldsa_sign(pqc_mldsa_variant_t variant,
                   uint8_t *sig, size_t *sig_len,
                   const uint8_t *msg, size_t msglen,
                   const uint8_t *ctx, size_t ctxlen,
                   const uint8_t *sk);

/**
 * @brief Pure ML-DSA signature verification (FIPS 204 Algorithm 3 & 8).
 * @param[in] variant ML-DSA parameter set.
 * @param[in] sig     Signature bytes to verify.
 * @param[in] siglen  Signature length in bytes (must equal `sig_len` for `variant`).
 * @param[in] msg     Message bytes (may be NULL if `msglen == 0`).
 * @param[in] msglen  Message length in bytes.
 * @param[in] ctx     Optional context string (may be NULL if `ctxlen == 0`).
 * @param[in] ctxlen  Context string length in bytes (`0..255`).
 * @param[in] pk      Signer's public key (`pk_len` bytes).
 * @retval PQC_OK                Signature is valid.
 * @retval PQC_ERR_VERIFY_FAILED Signature is invalid or malformed.
 * @retval PQC_ERR_NULL_PTR      `sig` or `pk` is NULL.
 * @retval PQC_ERR_UNSUPPORTED   Unknown `variant`.
 * @retval PQC_ERR_MLDSA_BAD_CTX `ctxlen > 255`.
 */
int pqc_mldsa_verify(pqc_mldsa_variant_t variant,
                     const uint8_t *sig, size_t siglen,
                     const uint8_t *msg, size_t msglen,
                     const uint8_t *ctx, size_t ctxlen,
                     const uint8_t *pk);

#endif /* PQC_ENABLE_MLDSA */

#ifdef __cplusplus
}
#endif

#endif /* PQC_MLDSA_H */
