#include "pqccore.h"

/*
 * Constant-time, compiler-barrier memory zeroization.
 * Ensures sensitive secret keys and temporary noise buffers are wiped
 * before leaving stack or heap frames.
 */
void pqc_zeroize(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

const char *pqc_strerror(int err) {
    switch (err) {
        case PQC_OK:                       return "Success";
        case PQC_ERR_NULL_PTR:             return "Required pointer argument is NULL";
        case PQC_ERR_INVALID_ARG:          return "Invalid argument value";
        case PQC_ERR_BUFFER_TOO_SMALL:     return "Output buffer is too small";
        case PQC_ERR_OUT_OF_MEMORY:        return "Dynamic memory allocation failed";
        case PQC_ERR_UNSUPPORTED:          return "Unsupported algorithm variant or feature";
        case PQC_ERR_INTERNAL:             return "Internal invariant violation";
        case PQC_ERR_RNG_FAILED:           return "OS CSPRNG entropy generation failed";
        case PQC_ERR_FRNG_HOOK_FAILED:     return "User FRNG/TRNG hook returned failure";
        case PQC_ERR_INVALID_KEY:          return "Malformed cryptographic key encoding";
        case PQC_ERR_VERIFY_FAILED:        return "Cryptographic signature verification failed";
        case PQC_ERR_HBS_INVALID_SCHEME:   return "Invalid or unsupported HBS scheme";
        case PQC_ERR_HBS_INVALID_HASH:     return "Invalid or incompatible HBS hash algorithm";
        case PQC_ERR_HBS_INVALID_HEIGHT:   return "Invalid HBS tree height (out of bounds)";
        case PQC_ERR_HBS_INVALID_LAYERS:   return "Invalid HBS layer count for selected scheme";
        case PQC_ERR_HBS_INVALID_RESEED:   return "Invalid HBS subtree reseed policy";
        case PQC_ERR_HBS_STATE_EXHAUSTED:  return "HBS signature capacity exhausted";
        case PQC_ERR_HBS_NO_PERSIST_HOOK:  return "No NVSRAM persistence hook registered on HBS context";
        case PQC_ERR_HBS_PERSIST_FAILED:   return "NVSRAM persistence hook failed; signature aborted";
        case PQC_ERR_HBS_INVALID_SIG:      return "Malformed HBS signature structure";
        case PQC_ERR_HBS_MISSING_PUBSEED:  return "Missing required pub_seed for XMSS/XMSS^MT verification";
        case PQC_ERR_SER_BAD_MAGIC:        return "Serialized HBS key missing PQCHBSK1 magic header";
        case PQC_ERR_SER_BAD_VERSION:      return "Unsupported serialized HBS key format version";
        case PQC_ERR_SER_BAD_LENGTH:       return "Serialized HBS key length mismatch or truncated";
        case PQC_ERR_SER_BAD_CHECKSUM:     return "Serialized HBS key SHA-256 integrity check failed";
        case PQC_ERR_SER_CORRUPT_PAYLOAD:  return "Corrupted HBS key parameters or BDS state bounds";
        case PQC_ERR_MLDSA_BAD_CTX:        return "ML-DSA context string exceeds 255 bytes";
        case PQC_ERR_MLDSA_SIGN_FAIL:      return "ML-DSA rejection sampling exceeded attempt limit";
        case PQC_ERR_FNDSA_BAD_SIG:        return "Malformed FN-DSA signature or L2 norm exceeded";
        default:                           return "Unknown PQC error code";
    }
}
