/**
 * @file pqc_mlkem.h
 * @brief FIPS 203 ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism) public API.
 *
 * Implements ML-KEM-512, ML-KEM-768, and ML-KEM-1024 with NTT arithmetic, constant-time
 * Barrett reduction, modulus validation, and Fujisaki-Okamoto implicit rejection.
 * Cross-verified bit-for-bit against Go 1.27 standard library `crypto/mlkem`.
 */

#ifndef PQC_MLKEM_H
#define PQC_MLKEM_H

#include "pqc_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#if PQC_ENABLE_MLKEM

/** @brief FIPS 203 ML-KEM parameter set selector. */
typedef enum {
    PQC_MLKEM_512  = 512,  /**< NIST Security Category 1 (module rank k = 2). */
    PQC_MLKEM_768  = 768,  /**< NIST Security Category 3 (module rank k = 3; recommended default). */
    PQC_MLKEM_1024 = 1024  /**< NIST Security Category 5 (module rank k = 4). */
} pqc_mlkem_variant_t;

#define PQC_MLKEM_SS_BYTES       32   /**< Shared secret length in bytes (fixed across all variants). */
#define PQC_MLKEM_SEED_BYTES     64   /**< Deterministic KeyGen seed length: d (32B) || z (32B). */
#define PQC_MLKEM_MSG_BYTES      32   /**< Deterministic Encaps randomness length: m (32B). */

#define PQC_MLKEM512_PK_BYTES    800  /**< ML-KEM-512 encapsulation key (ek) length in bytes. */
#define PQC_MLKEM512_SK_BYTES    1632 /**< ML-KEM-512 decapsulation key (dk) length in bytes. */
#define PQC_MLKEM512_CT_BYTES    768  /**< ML-KEM-512 ciphertext (ct) length in bytes. */

#define PQC_MLKEM768_PK_BYTES    1184 /**< ML-KEM-768 encapsulation key (ek) length in bytes. */
#define PQC_MLKEM768_SK_BYTES    2400 /**< ML-KEM-768 decapsulation key (dk) length in bytes. */
#define PQC_MLKEM768_CT_BYTES    1088 /**< ML-KEM-768 ciphertext (ct) length in bytes. */

#define PQC_MLKEM1024_PK_BYTES   1568 /**< ML-KEM-1024 encapsulation key (ek) length in bytes. */
#define PQC_MLKEM1024_SK_BYTES   3168 /**< ML-KEM-1024 decapsulation key (dk) length in bytes. */
#define PQC_MLKEM1024_CT_BYTES   1568 /**< ML-KEM-1024 ciphertext (ct) length in bytes. */

#define PQC_MLKEM_MAX_PK_BYTES   1568 /**< Upper bound on encapsulation key length across variants. */
#define PQC_MLKEM_MAX_SK_BYTES   3168 /**< Upper bound on decapsulation key length across variants. */
#define PQC_MLKEM_MAX_CT_BYTES   1568 /**< Upper bound on ciphertext length across variants. */

/**
 * @brief Query exact buffer sizes required for a given ML-KEM parameter set.
 * @retval PQC_OK              Query succeeded.
 * @retval PQC_ERR_UNSUPPORTED `variant` is not 512, 768, or 1024.
 */
int pqc_mlkem_sizes(pqc_mlkem_variant_t variant, size_t *pk_len, size_t *sk_len, size_t *ct_len);

/**
 * @brief Deterministic ML-KEM key generation (FIPS 203 Algorithm 16: `ML-KEM.KeyGen_internal`).
 * @warning Strictly for KAT generation & cross-verification; use `pqc_mlkem_keygen()` in production.
 * @retval PQC_OK              Key pair generated successfully.
 * @retval PQC_ERR_NULL_PTR    `pk`, `sk`, or `coins` is NULL.
 * @retval PQC_ERR_UNSUPPORTED Unknown `variant`.
 */
int pqc_mlkem_keygen_derand(pqc_mlkem_variant_t variant,
                            uint8_t *pk, uint8_t *sk,
                            const uint8_t coins[64]);

/**
 * @brief Deterministic ML-KEM encapsulation (FIPS 203 Algorithm 17: `ML-KEM.Encaps_internal`).
 * @warning Strictly for KAT generation & cross-verification; use `pqc_mlkem_encaps()` in production.
 * @retval PQC_OK              Encapsulation succeeded.
 * @retval PQC_ERR_NULL_PTR    `ct`, `ss`, `pk`, or `coins` is NULL.
 * @retval PQC_ERR_UNSUPPORTED Unknown `variant`.
 * @retval PQC_ERR_INVALID_KEY `pk` failed the FIPS 203 modulus check (coeff >= 3329).
 */
int pqc_mlkem_encaps_derand(pqc_mlkem_variant_t variant,
                            uint8_t *ct, uint8_t ss[32],
                            const uint8_t *pk,
                            const uint8_t coins[32]);

/**
 * @brief Standard randomized ML-KEM key generation (FIPS 203 Algorithm 19).
 * @retval PQC_OK              Key pair generated successfully.
 * @retval PQC_ERR_NULL_PTR    `pk` or `sk` is NULL.
 * @retval PQC_ERR_UNSUPPORTED Unknown `variant`.
 * @retval PQC_ERR_RNG_FAILED  OS CSPRNG failed.
 */
int pqc_mlkem_keygen(pqc_mlkem_variant_t variant, uint8_t *pk, uint8_t *sk);

/**
 * @brief Standard randomized ML-KEM encapsulation (FIPS 203 Algorithm 20).
 * @retval PQC_OK              Encapsulation succeeded.
 * @retval PQC_ERR_NULL_PTR    `ct`, `ss`, or `pk` is NULL.
 * @retval PQC_ERR_UNSUPPORTED Unknown `variant`.
 * @retval PQC_ERR_RNG_FAILED  OS CSPRNG failed.
 * @retval PQC_ERR_INVALID_KEY `pk` failed the FIPS 203 modulus check (coeff >= 3329).
 */
int pqc_mlkem_encaps(pqc_mlkem_variant_t variant, uint8_t *ct, uint8_t ss[32], const uint8_t *pk);

/**
 * @brief Standard ML-KEM decapsulation with constant-time FO implicit rejection (FIPS 203 Algorithm 21).
 * @note If `ct` is tampered, this function STILL returns `PQC_OK` and outputs `SHAKE256(z || ct)`.
 * @retval PQC_OK              Decapsulation completed.
 * @retval PQC_ERR_NULL_PTR    `ss`, `ct`, or `sk` is NULL.
 * @retval PQC_ERR_UNSUPPORTED Unknown `variant`.
 */
int pqc_mlkem_decaps(pqc_mlkem_variant_t variant, uint8_t ss[32], const uint8_t *ct, const uint8_t *sk);

/* ============================================================================
 * Pedagogical White-Box Trace API (controlled by PQC_ENABLE_MLKEM_TRACE)
 * ============================================================================ */

#define PQC_TRACE_COEFFS 16 /**< Number of leading polynomial coefficients captured per trace array. */

/** @brief White-box snapshot of intermediate ML-KEM polynomials and implicit rejection. */
typedef struct {
    int     variant;                    /**< ML-KEM variant number (512, 768, or 1024). */
    int     k;                          /**< Module rank k (2, 3, or 4). */
    uint8_t rho[32];                    /**< 32-byte public matrix seed rho. */
    uint8_t sigma[32];                  /**< 32-byte secret noise seed sigma. */
    int16_t a_hat_00[PQC_TRACE_COEFFS]; /**< First 16 NTT-domain coefficients of A_hat[0][0]. */
    int16_t s_poly_0[PQC_TRACE_COEFFS]; /**< First 16 time-domain coefficients of secret s[0]. */
    int16_t s_ntt_0[PQC_TRACE_COEFFS];  /**< First 16 NTT-domain coefficients of s_hat[0]. */
    int16_t e_poly_0[PQC_TRACE_COEFFS]; /**< First 16 time-domain coefficients of error e[0]. */
    int16_t t_ntt_0[PQC_TRACE_COEFFS];  /**< First 16 NTT-domain coefficients of public t_hat[0]. */
    uint8_t m_msg[32];                  /**< 32-byte ephemeral message m. */
    int16_t r_poly_0[PQC_TRACE_COEFFS]; /**< First 16 coefficients of ephemeral secret r[0]. */
    int16_t u_poly_0[PQC_TRACE_COEFFS]; /**< First 16 coefficients of u[0] before compression. */
    int16_t v_poly[PQC_TRACE_COEFFS];   /**< First 16 coefficients of v before compression. */
    int16_t dec_diff[PQC_TRACE_COEFFS]; /**< Noisy difference v - s^T * u before decoding. */
    uint8_t ss_encaps[32];              /**< Shared secret produced during encapsulation. */
    uint8_t ss_decaps[32];              /**< Shared secret recovered during valid decapsulation. */
    uint8_t ss_tampered[32];            /**< Implicit-rejection secret after flipping 1 bit of ct. */
    int     implicit_reject_triggered;  /**< 1 if `ss_tampered != ss_encaps`. */
    size_t  pk_len;                     /**< Encapsulation key length in bytes. */
    size_t  sk_len;                     /**< Decapsulation key length in bytes. */
    size_t  ct_len;                     /**< Ciphertext length in bytes. */
} pqc_mlkem_trace_t;

#if PQC_ENABLE_MLKEM_TRACE
/**
 * @brief Execute a full ML-KEM KeyGen -> Encaps -> Decaps -> Tamper demonstration and record traces.
 * @retval PQC_OK              Trace completed successfully.
 * @retval PQC_ERR_NULL_PTR    `trace` is NULL.
 * @retval PQC_ERR_UNSUPPORTED Unknown `variant`.
 * @retval PQC_ERR_RNG_FAILED  OS CSPRNG failed.
 */
int pqc_mlkem_trace_run(pqc_mlkem_variant_t variant, pqc_mlkem_trace_t *trace);
#endif /* PQC_ENABLE_MLKEM_TRACE */

#endif /* PQC_ENABLE_MLKEM */

#ifdef __cplusplus
}
#endif

#endif /* PQC_MLKEM_H */
