/**
 * @file pqc_fndsa.h
 * @brief FIPS 206 FN-DSA (FFT over NTRU-Lattice-Based Digital Signature Algorithm / FALCON) API.
 *
 * Implements the standard `FN-DSA-512` and `FN-DSA-1024` wire formats (`q = 12289`),
 * SHAKE256 `HashToPoint`, 14-bit public-key encoding/decoding, Golomb-Rice compressed
 * signature encoding/decoding, and **exact** FIPS 206 / Falcon verification (`s1 = c - h*s2 mod q`
 * over `Z_12289[x]/(x^n + 1)` with exact squared L2 norm bound checking).
 */

#ifndef PQC_FNDSA_H
#define PQC_FNDSA_H

#include "pqc_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#if PQC_ENABLE_FNDSA

/** @brief FIPS 206 FN-DSA parameter set selector (`logn` = 9 for 512, 10 for 1024). */
typedef enum {
    PQC_FNDSA_512  = 512,  /**< NIST Security Category 1 (n=512,  pk=897B,  sig_max=666B). */
    PQC_FNDSA_1024 = 1024  /**< NIST Security Category 5 (n=1024, pk=1793B, sig_max=1280B). */
} pqc_fndsa_variant_t;

#define PQC_FNDSA_Q              12289u /**< Prime modulus q = 12289. */
#define PQC_FNDSA_NONCE_BYTES    40u    /**< Signature salt/nonce length in bytes. */

#define PQC_FNDSA512_PK_BYTES    897u   /**< FN-DSA-512 encoded public key length (1B hdr + 896B). */
#define PQC_FNDSA512_SIG_MAX     666u   /**< FN-DSA-512 padded signature length (1B hdr + 40B r + 625B). */
#define PQC_FNDSA512_NORM_BOUND  34034726ULL /**< floor(beta^2) for FN-DSA-512. */

#define PQC_FNDSA1024_PK_BYTES   1793u  /**< FN-DSA-1024 encoded public key length (1B hdr + 1792B). */
#define PQC_FNDSA1024_SIG_MAX    1280u  /**< FN-DSA-1024 padded signature length (1B hdr + 40B r + 1239B). */
#define PQC_FNDSA1024_NORM_BOUND 70265242ULL /**< floor(beta^2) for FN-DSA-1024. */

#define PQC_FNDSA_MAX_N          1024u  /**< Maximum ring dimension n. */
#define PQC_FNDSA_MAX_PK_BYTES   1793u  /**< Upper bound on encoded public key length. */
#define PQC_FNDSA_MAX_SIG_BYTES  1280u  /**< Upper bound on encoded signature length. */

/**
 * @brief Query exact public-key and padded-signature byte sizes for an FN-DSA variant.
 * @retval PQC_OK              Query succeeded.
 * @retval PQC_ERR_UNSUPPORTED `variant` is not 512 or 1024.
 */
int pqc_fndsa_sizes(pqc_fndsa_variant_t variant, size_t *pk_len, size_t *sig_max_len);

/**
 * @brief Compute FIPS 206 `HashToPoint(nonce || msg, q=12289, n)` using SHAKE256.
 * @param[in]  variant FN-DSA variant (512 or 1024).
 * @param[out] c       Output polynomial coefficients in `0..12288` (`n` entries).
 * @param[in]  nonce   40-byte signature salt/nonce.
 * @param[in]  msg     Message bytes (may be NULL if `msglen == 0`).
 * @param[in]  msglen  Message length in bytes.
 * @retval PQC_OK              Point computed successfully.
 * @retval PQC_ERR_NULL_PTR    `c` or `nonce` is NULL.
 * @retval PQC_ERR_UNSUPPORTED Unknown `variant`.
 */
int pqc_fndsa_hash_to_point(pqc_fndsa_variant_t variant,
                            uint16_t *c,
                            const uint8_t nonce[PQC_FNDSA_NONCE_BYTES],
                            const uint8_t *msg, size_t msglen);

/**
 * @brief Encode a public-key polynomial `h` (`n` coeffs in `0..12288`) into FIPS 206 14-bit wire format.
 * @retval PQC_OK                   Encoding succeeded.
 * @retval PQC_ERR_NULL_PTR         `pk` or `h` is NULL.
 * @retval PQC_ERR_UNSUPPORTED      Unknown `variant`.
 * @retval PQC_ERR_BUFFER_TOO_SMALL `pk_cap < pk_len`.
 * @retval PQC_ERR_INVALID_KEY      A coefficient in `h` is `>= 12289`.
 */
int pqc_fndsa_encode_pk(pqc_fndsa_variant_t variant,
                        uint8_t *pk, size_t pk_cap,
                        const uint16_t *h);

/**
 * @brief Decode a FIPS 206 encoded public key into `h` (`n` coeffs in `0..12288`).
 * @retval PQC_OK              Decoding succeeded.
 * @retval PQC_ERR_NULL_PTR    `h` or `pk` is NULL.
 * @retval PQC_ERR_UNSUPPORTED Unknown `variant`.
 * @retval PQC_ERR_INVALID_KEY Wrong length, bad header byte, trailing padding bits, or coeff `>= 12289`.
 */
int pqc_fndsa_decode_pk(pqc_fndsa_variant_t variant,
                        uint16_t *h,
                        const uint8_t *pk, size_t pk_len);

/**
 * @brief Encode an FN-DSA compressed signature (`header || nonce[40] || Golomb-Rice(s2)`).
 * @retval PQC_OK                   Encoding succeeded.
 * @retval PQC_ERR_NULL_PTR         `sig`, `nonce`, or `s2` is NULL.
 * @retval PQC_ERR_UNSUPPORTED      Unknown `variant`.
 * @retval PQC_ERR_BUFFER_TOO_SMALL `sig_cap` too small.
 * @retval PQC_ERR_FNDSA_BAD_SIG    Coefficient out of range or compressed encoding exceeds `sig_max_len`.
 */
int pqc_fndsa_encode_sig(pqc_fndsa_variant_t variant,
                         uint8_t *sig, size_t sig_cap, size_t *sig_len,
                         const uint8_t nonce[PQC_FNDSA_NONCE_BYTES],
                         const int16_t *s2);

/**
 * @brief Decode an FN-DSA compressed signature into `nonce[40]` and signed polynomial `s2[n]`.
 * @retval PQC_OK                Decoding succeeded.
 * @retval PQC_ERR_NULL_PTR      `nonce`, `s2`, or `sig` is NULL.
 * @retval PQC_ERR_UNSUPPORTED   Unknown `variant`.
 * @retval PQC_ERR_FNDSA_BAD_SIG Bad header, non-canonical `-0`, overflow, or non-zero padding.
 */
int pqc_fndsa_decode_sig(pqc_fndsa_variant_t variant,
                         uint8_t nonce[PQC_FNDSA_NONCE_BYTES],
                         int16_t *s2,
                         const uint8_t *sig, size_t sig_len);

/**
 * @brief Verify an FN-DSA signature over `Z_12289[x]/(x^n + 1)` with exact L2 norm checking.
 *
 * Full specification verification:
 *   1. Decode public key `h` (validating header and coefficients `< 12289`).
 *   2. Decode compressed signature `(nonce, s2)` (validating header, canonical encoding, padding).
 *   3. Compute `c = HashToPoint(nonce || msg, q=12289, n)` via SHAKE256.
 *   4. Compute `s1 = c - h * s2 mod q` via negacyclic NTT mod `12289`, centered to `(-q/2, q/2]`.
 *   5. Assert `||s1||^2 + ||s2||^2 <= floor(beta^2)`.
 *
 * @retval PQC_OK                Signature is valid.
 * @retval PQC_ERR_VERIFY_FAILED L2 norm bound exceeded (`s1, s2` not short).
 * @retval PQC_ERR_INVALID_KEY   Malformed public key.
 * @retval PQC_ERR_FNDSA_BAD_SIG Malformed compressed signature.
 * @retval PQC_ERR_NULL_PTR      `sig` or `pk` is NULL.
 * @retval PQC_ERR_UNSUPPORTED   Unknown `variant`.
 */
int pqc_fndsa_verify(pqc_fndsa_variant_t variant,
                     const uint8_t *sig, size_t sig_len,
                     const uint8_t *msg, size_t msglen,
                     const uint8_t *pk, size_t pk_len);

#endif /* PQC_ENABLE_FNDSA */

#ifdef __cplusplus
}
#endif

#endif /* PQC_FNDSA_H */
