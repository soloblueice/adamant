/**
 * @file pqc_common.h
 * @brief Common error codes, zeroization, OS CSPRNG, SHA-256, SHA-512, and FIPS 202 APIs.
 *
 * Include this header directly if you only need pqccore's symmetric hash/XOF primitives,
 * error helpers, or secure memory/RNG utilities without pulling in ML-KEM or HBS headers.
 */

#ifndef PQC_COMMON_H
#define PQC_COMMON_H

#include "pqc_config.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 1. Error Codes (0 = Success; Negative Values = Categorized Failure Codes)
 * ============================================================================ */

#define PQC_OK                       0    /**< Operation completed successfully. */

/* --- General & Parameter Errors (-1 .. -19) --- */
#define PQC_ERR_NULL_PTR            -1    /**< A required pointer argument was NULL. */
#define PQC_ERR_INVALID_ARG         -2    /**< A non-pointer argument was invalid or out of domain. */
#define PQC_ERR_BUFFER_TOO_SMALL    -3    /**< Caller-supplied output buffer is smaller than required. */
#define PQC_ERR_OUT_OF_MEMORY       -4    /**< Heap allocation (malloc) failed. */
#define PQC_ERR_UNSUPPORTED         -5    /**< Unsupported algorithm variant or unimplemented feature. */
#define PQC_ERR_INTERNAL            -6    /**< Unexpected internal invariant violation. */

/* --- Entropy & Randomness Errors (-20 .. -29) --- */
#define PQC_ERR_RNG_FAILED          -20   /**< Built-in OS CSPRNG failed to generate entropy. */
#define PQC_ERR_FRNG_HOOK_FAILED    -21   /**< User-registered FRNG/TRNG callback returned a non-zero error. */

/* --- Cryptographic Key & Verification Errors (-30 .. -39) --- */
#define PQC_ERR_INVALID_KEY         -30   /**< Malformed key encoding (e.g., FIPS 203 ML-KEM ek coeff >= 3329). */
#define PQC_ERR_VERIFY_FAILED       -31   /**< Cryptographic verification failed (digest/root mismatch). */

/* --- Stateful HBS Configuration, Execution & State Errors (-40 .. -59) --- */
#define PQC_ERR_HBS_INVALID_SCHEME  -40   /**< Unknown or unsupported HBS scheme enum value. */
#define PQC_ERR_HBS_INVALID_HASH    -41   /**< Unknown HBS hash enum or hash incompatible with the selected scheme/profile. */
#define PQC_ERR_HBS_INVALID_HEIGHT  -42   /**< Subtree height h out of range (3..PQC_HBS_MAX_H), total H > 60, or snapshot limit exceeded. */
#define PQC_ERR_HBS_INVALID_LAYERS  -43   /**< Invalid layer count for the selected scheme/profile. */
#define PQC_ERR_HBS_INVALID_RESEED  -44   /**< Invalid subtree reseed policy (must be DERIVED or FRESH). */
#define PQC_ERR_HBS_STATE_EXHAUSTED -45   /**< Signature capacity exhausted (q >= 2^total_h); signing is permanently halted. */
#define PQC_ERR_HBS_NO_PERSIST_HOOK -46   /**< No persistence hook registered on ctx when pqc_hbs_persist_now() was called. */
#define PQC_ERR_HBS_PERSIST_FAILED  -47   /**< User NVSRAM/Flash persistence hook failed; signature was aborted and zeroized. */
#define PQC_ERR_HBS_INVALID_SIG     -48   /**< Malformed HBS signature structure (invalid scheme, hash, h, or levels). */
#define PQC_ERR_HBS_MISSING_PUBSEED -49   /**< NULL pub_seed passed to pqc_hbs_verify() for XMSS or XMSS^MT. */

/* --- HBS Private-Key Serialization & Integrity Errors (-60 .. -69) --- */
#define PQC_ERR_SER_BAD_MAGIC       -60   /**< Serialized blob lacks the "PQCHBSK1" magic header or is shorter than framing. */
#define PQC_ERR_SER_BAD_VERSION     -61   /**< Unsupported serialization format version (expected PQC_HBS_SK_VERSION). */
#define PQC_ERR_SER_BAD_LENGTH      -62   /**< Encoded total length mismatches in_len, or payload is truncated/has trailing bytes. */
#define PQC_ERR_SER_BAD_CHECKSUM    -63   /**< Trailing 32-byte SHA-256 integrity tag mismatch (torn write or bit-flip). */
#define PQC_ERR_SER_CORRUPT_PAYLOAD -64   /**< Deserialized parameter, counter, or BDS bounds check failed. */

/* --- ML-DSA (FIPS 204) & FN-DSA (FIPS 206) Errors (-70 .. -89) --- */
#define PQC_ERR_MLDSA_BAD_CTX       -70   /**< ML-DSA context string exceeds 255 bytes (FIPS 204 max). */
#define PQC_ERR_MLDSA_SIGN_FAIL     -71   /**< ML-DSA rejection-sampling loop exceeded maximum attempts. */
#define PQC_ERR_FNDSA_BAD_SIG       -80   /**< Malformed FN-DSA signature encoding, header, or L2 norm bound exceeded. */

/**
 * @brief Convert a PQC status/error code into a static, human-readable English description.
 * @param[in] err Any `PQC_OK` or `PQC_ERR_*` return code.
 * @return A non-NULL, NUL-terminated static string describing the error code.
 */
const char *pqc_strerror(int err);

/* ============================================================================
 * 2. Memory Hygiene & OS Entropy
 * ============================================================================ */

/**
 * @brief Securely overwrite memory with zeros resistant to compiler dead-store elimination.
 * @param[out] ptr Pointer to the memory region to wipe (NULL is safely ignored).
 * @param[in]  len Number of bytes to overwrite with zero.
 */
void pqc_zeroize(void *ptr, size_t len);

/**
 * @brief Generate cryptographically secure random bytes from the host OS CSPRNG.
 *
 * - Windows : Win32 `CryptGenRandom` (requires linking `-ladvapi32`).
 * - macOS   : `arc4random_buf`.
 * - Linux / POSIX : `getrandom(2)` with fallback to `/dev/urandom`.
 *
 * @param[out] out    Destination buffer (may be NULL only if `outlen == 0`).
 * @param[in]  outlen Number of random bytes to generate.
 * @retval PQC_OK             Entropy generated successfully.
 * @retval PQC_ERR_NULL_PTR   `out` is NULL while `outlen > 0`.
 * @retval PQC_ERR_RNG_FAILED Underlying OS CSPRNG failed.
 */
int pqc_randombytes(uint8_t *out, size_t outlen);

/* ============================================================================
 * 3. FIPS 180-4 SHA-256 (32-byte digest)
 * ============================================================================ */

/** @brief Streaming context for FIPS 180-4 SHA-256. */
typedef struct {
    uint32_t state[8];   /**< Internal 256-bit chaining state H0..H7. */
    uint64_t bitcount;   /**< Total number of message bits absorbed. */
    uint8_t  buffer[64]; /**< 64-byte (512-bit) partial block buffer. */
    size_t   buflen;     /**< Current number of buffered bytes (0..63). */
} pqc_sha256_ctx;

void pqc_sha256_init(pqc_sha256_ctx *ctx);
void pqc_sha256_update(pqc_sha256_ctx *ctx, const uint8_t *data, size_t len);
void pqc_sha256_final(pqc_sha256_ctx *ctx, uint8_t out[32]);
void pqc_sha256(uint8_t out[32], const uint8_t *data, size_t len);

/* ============================================================================
 * 4. FIPS 180-4 SHA-512 (64-byte digest; optional via PQC_ENABLE_SHA512)
 * ============================================================================ */

#if PQC_ENABLE_SHA512
/** @brief Streaming context for FIPS 180-4 SHA-512. */
typedef struct {
    uint64_t state[8];    /**< Internal 512-bit chaining state H0..H7. */
    uint64_t bitcount_lo; /**< Lower 64 bits of absorbed bit counter. */
    uint64_t bitcount_hi; /**< Upper 64 bits of absorbed bit counter. */
    uint8_t  buffer[128]; /**< 128-byte (1024-bit) partial block buffer. */
    size_t   buflen;      /**< Current number of buffered bytes (0..127). */
} pqc_sha512_ctx;

void pqc_sha512_init(pqc_sha512_ctx *ctx);
void pqc_sha512_update(pqc_sha512_ctx *ctx, const uint8_t *data, size_t len);
void pqc_sha512_final(pqc_sha512_ctx *ctx, uint8_t out[64]);
void pqc_sha512(uint8_t out[64], const uint8_t *data, size_t len);
#endif /* PQC_ENABLE_SHA512 */

/* ============================================================================
 * 5. FIPS 202 SHA-3 & SHAKE XOF (optional via PQC_ENABLE_FIPS202)
 *    Required XOF order: init() -> absorb()* -> finalize() -> squeeze()+
 * ============================================================================ */

#if PQC_ENABLE_FIPS202
#define PQC_SHAKE128_RATE 168 /**< SHAKE128 sponge rate in bytes (1344 bits). */
#define PQC_SHAKE256_RATE 136 /**< SHAKE256 sponge rate in bytes (1088 bits). */
#define PQC_SHA3_256_RATE 136 /**< SHA3-256 sponge rate in bytes (1088 bits). */
#define PQC_SHA3_512_RATE 72  /**< SHA3-512 sponge rate in bytes (576 bits). */

/** @brief Keccak-f[1600] sponge state shared by SHAKE128 and SHAKE256. */
typedef struct {
    uint64_t     s[25]; /**< 5x5 lane array (1600-bit permutation state). */
    unsigned int pos;   /**< Current byte offset within the active rate block. */
} pqc_keccak_state;

void pqc_shake128_init(pqc_keccak_state *state);
void pqc_shake128_absorb(pqc_keccak_state *state, const uint8_t *in, size_t inlen);
void pqc_shake128_finalize(pqc_keccak_state *state);
void pqc_shake128_squeeze(uint8_t *out, size_t outlen, pqc_keccak_state *state);
void pqc_shake128_squeezeblocks(uint8_t *out, size_t nblocks, pqc_keccak_state *state);

void pqc_shake256_init(pqc_keccak_state *state);
void pqc_shake256_absorb(pqc_keccak_state *state, const uint8_t *in, size_t inlen);
void pqc_shake256_finalize(pqc_keccak_state *state);
void pqc_shake256_squeeze(uint8_t *out, size_t outlen, pqc_keccak_state *state);
void pqc_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

void pqc_sha3_256(uint8_t out[32], const uint8_t *in, size_t inlen);
void pqc_sha3_512(uint8_t out[64], const uint8_t *in, size_t inlen);
#endif /* PQC_ENABLE_FIPS202 */

#ifdef __cplusplus
}
#endif

#endif /* PQC_COMMON_H */
