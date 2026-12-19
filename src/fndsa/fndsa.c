#include "pqc_fndsa.h"
#include <string.h>

#if PQC_ENABLE_FNDSA

/*
 * Pure C11 FIPS 206 / FALCON (FN-DSA-512 & FN-DSA-1024):
 *   - Public-key 14-bit wire format encoding / decoding (897B / 1793B)
 *   - SHAKE256 HashToPoint with exact rejection bound 5 * 12289 = 61445
 *   - Golomb-Rice compressed signature encoding / decoding (666B / 1280B)
 *   - Exact verification over Z_12289[x]/(x^n + 1) with L2 norm bound check
 */

static int fndsa_params(pqc_fndsa_variant_t variant,
                        uint32_t *n, uint32_t *logn,
                        size_t *pk_len, size_t *sig_len,
                        uint64_t *norm_bound) {
    switch (variant) {
        case PQC_FNDSA_512:
            if (n)          *n          = 512u;
            if (logn)       *logn       = 9u;
            if (pk_len)     *pk_len     = PQC_FNDSA512_PK_BYTES;
            if (sig_len)    *sig_len    = PQC_FNDSA512_SIG_MAX;
            if (norm_bound) *norm_bound = PQC_FNDSA512_NORM_BOUND;
            return PQC_OK;
        case PQC_FNDSA_1024:
            if (n)          *n          = 1024u;
            if (logn)       *logn       = 10u;
            if (pk_len)     *pk_len     = PQC_FNDSA1024_PK_BYTES;
            if (sig_len)    *sig_len    = PQC_FNDSA1024_SIG_MAX;
            if (norm_bound) *norm_bound = PQC_FNDSA1024_NORM_BOUND;
            return PQC_OK;
        default:
            return PQC_ERR_UNSUPPORTED;
    }
}

int pqc_fndsa_sizes(pqc_fndsa_variant_t variant, size_t *pk_len, size_t *sig_max_len) {
    return fndsa_params(variant, NULL, NULL, pk_len, sig_max_len, NULL);
}

int pqc_fndsa_hash_to_point(pqc_fndsa_variant_t variant,
                            uint16_t *c,
                            const uint8_t nonce[PQC_FNDSA_NONCE_BYTES],
                            const uint8_t *msg, size_t msglen) {
    if (!c || !nonce) return PQC_ERR_NULL_PTR;
    uint32_t n = 0;
    int rc = fndsa_params(variant, &n, NULL, NULL, NULL, NULL);
    if (rc != PQC_OK) return rc;

    pqc_keccak_state st;
    pqc_shake256_init(&st);
    pqc_shake256_absorb(&st, nonce, PQC_FNDSA_NONCE_BYTES);
    if (msg && msglen > 0) {
        pqc_shake256_absorb(&st, msg, msglen);
    }
    pqc_shake256_finalize(&st);

    uint32_t u = 0;
    while (u < n) {
        uint8_t buf[2];
        pqc_shake256_squeeze(buf, 2, &st);
        uint32_t w = ((uint32_t)buf[0] << 8) | (uint32_t)buf[1];
        /* FIPS 206 / Falcon rejection threshold: 5 * 12289 = 61445 */
        if (w < 61445u) {
            c[u++] = (uint16_t)(w % PQC_FNDSA_Q);
        }
    }
    return PQC_OK;
}

int pqc_fndsa_encode_pk(pqc_fndsa_variant_t variant,
                        uint8_t *pk, size_t pk_cap,
                        const uint16_t *h) {
    if (!pk || !h) return PQC_ERR_NULL_PTR;
    uint32_t n = 0, logn = 0;
    size_t pk_len = 0;
    int rc = fndsa_params(variant, &n, &logn, &pk_len, NULL, NULL);
    if (rc != PQC_OK) return rc;
    if (pk_cap < pk_len) return PQC_ERR_BUFFER_TOO_SMALL;

    pk[0] = (uint8_t)(0x00u | logn);
    uint32_t acc = 0;
    int acc_len = 0;
    size_t out_pos = 1;

    for (uint32_t i = 0; i < n; i++) {
        uint32_t v = h[i];
        if (v >= PQC_FNDSA_Q) return PQC_ERR_INVALID_KEY;
        acc = (acc << 14) | v;
        acc_len += 14;
        while (acc_len >= 8) {
            acc_len -= 8;
            pk[out_pos++] = (uint8_t)((acc >> acc_len) & 0xFFu);
        }
    }
    if (acc_len > 0) {
        pk[out_pos++] = (uint8_t)((acc << (8 - acc_len)) & 0xFFu);
    }
    return (out_pos == pk_len) ? PQC_OK : PQC_ERR_INTERNAL;
}

int pqc_fndsa_decode_pk(pqc_fndsa_variant_t variant,
                        uint16_t *h,
                        const uint8_t *pk, size_t pk_len) {
    if (!h || !pk) return PQC_ERR_NULL_PTR;
    uint32_t n = 0, logn = 0;
    size_t expected_len = 0;
    int rc = fndsa_params(variant, &n, &logn, &expected_len, NULL, NULL);
    if (rc != PQC_OK) return rc;
    if (pk_len != expected_len) return PQC_ERR_INVALID_KEY;
    if (pk[0] != (uint8_t)(0x00u | logn)) return PQC_ERR_INVALID_KEY;

    uint32_t acc = 0;
    int acc_len = 0;
    size_t in_pos = 1;
    uint32_t out_idx = 0;

    while (out_idx < n) {
        acc = (acc << 8) | pk[in_pos++];
        acc_len += 8;
        if (acc_len >= 14) {
            acc_len -= 14;
            uint32_t w = (acc >> acc_len) & 0x3FFFu;
            if (w >= PQC_FNDSA_Q) return PQC_ERR_INVALID_KEY;
            h[out_idx++] = (uint16_t)w;
        }
    }
    /* Remaining padding bits must all be zero */
    if (acc_len > 0 && ((acc & ((1u << acc_len) - 1u)) != 0u)) {
        return PQC_ERR_INVALID_KEY;
    }
    return PQC_OK;
}

int pqc_fndsa_encode_sig(pqc_fndsa_variant_t variant,
                         uint8_t *sig, size_t sig_cap, size_t *sig_len,
                         const uint8_t nonce[PQC_FNDSA_NONCE_BYTES],
                         const int16_t *s2) {
    if (!sig || !nonce || !s2) return PQC_ERR_NULL_PTR;
    uint32_t n = 0, logn = 0;
    size_t max_len = 0;
    int rc = fndsa_params(variant, &n, &logn, NULL, &max_len, NULL);
    if (rc != PQC_OK) return rc;
    if (sig_cap < max_len) return PQC_ERR_BUFFER_TOO_SMALL;

    memset(sig, 0, max_len);
    /* Falcon/FN-DSA padded header byte: 0x30 | logn */
    sig[0] = (uint8_t)(0x30u | logn);
    memcpy(sig + 1, nonce, PQC_FNDSA_NONCE_BYTES);

    size_t pos = 1u + PQC_FNDSA_NONCE_BYTES;
    uint32_t acc = 0;
    int acc_len = 0;

    for (uint32_t i = 0; i < n; i++) {
        int32_t v = s2[i];
        if (v < -2047 || v > 2047) return PQC_ERR_FNDSA_BAD_SIG;

        /* 1 sign bit */
        acc = (acc << 1) | (uint32_t)(v < 0 ? 1u : 0u);
        acc_len += 1;
        uint32_t mag = (uint32_t)(v < 0 ? -v : v);

        /* 7 low magnitude bits */
        acc = (acc << 7) | (mag & 0x7Fu);
        acc_len += 7;
        while (acc_len >= 8) {
            if (pos >= max_len) return PQC_ERR_FNDSA_BAD_SIG;
            acc_len -= 8;
            sig[pos++] = (uint8_t)((acc >> acc_len) & 0xFFu);
        }

        /* Unary quotient k = mag >> 7: k zeros followed by one 1 */
        uint32_t k = mag >> 7;
        for (uint32_t z = 0; z < k; z++) {
            acc = (acc << 1);
            acc_len += 1;
            if (acc_len >= 8) {
                if (pos >= max_len) return PQC_ERR_FNDSA_BAD_SIG;
                acc_len -= 8;
                sig[pos++] = (uint8_t)((acc >> acc_len) & 0xFFu);
            }
        }
        acc = (acc << 1) | 1u;
        acc_len += 1;
        if (acc_len >= 8) {
            if (pos >= max_len) return PQC_ERR_FNDSA_BAD_SIG;
            acc_len -= 8;
            sig[pos++] = (uint8_t)((acc >> acc_len) & 0xFFu);
        }
    }

    if (acc_len > 0) {
        if (pos >= max_len) return PQC_ERR_FNDSA_BAD_SIG;
        sig[pos++] = (uint8_t)((acc << (8 - acc_len)) & 0xFFu);
    }

    if (sig_len) *sig_len = max_len;
    return PQC_OK;
}

int pqc_fndsa_decode_sig(pqc_fndsa_variant_t variant,
                         uint8_t nonce[PQC_FNDSA_NONCE_BYTES],
                         int16_t *s2,
                         const uint8_t *sig, size_t sig_len) {
    if (!nonce || !s2 || !sig) return PQC_ERR_NULL_PTR;
    uint32_t n = 0, logn = 0;
    size_t max_len = 0;
    int rc = fndsa_params(variant, &n, &logn, NULL, &max_len, NULL);
    if (rc != PQC_OK) return rc;
    if (sig_len != max_len) return PQC_ERR_FNDSA_BAD_SIG;
    if (sig[0] != (uint8_t)(0x30u | logn)) return PQC_ERR_FNDSA_BAD_SIG;

    memcpy(nonce, sig + 1, PQC_FNDSA_NONCE_BYTES);

    size_t pos = 1u + PQC_FNDSA_NONCE_BYTES;
    uint32_t acc = 0;
    int acc_len = 0;

    for (uint32_t i = 0; i < n; i++) {
        while (acc_len < 8) {
            if (pos >= sig_len) return PQC_ERR_FNDSA_BAD_SIG;
            acc = (acc << 8) | sig[pos++];
            acc_len += 8;
        }
        acc_len -= 8;
        uint32_t b = (acc >> acc_len) & 0xFFu;
        uint32_t sign = (b >> 7) & 1u;
        uint32_t low  = b & 0x7Fu;

        uint32_t k = 0;
        for (;;) {
            if (acc_len == 0) {
                if (pos >= sig_len) return PQC_ERR_FNDSA_BAD_SIG;
                acc = (acc << 8) | sig[pos++];
                acc_len += 8;
            }
            acc_len -= 1;
            if (((acc >> acc_len) & 1u) != 0u) break;
            k++;
            if (k > 15u) return PQC_ERR_FNDSA_BAD_SIG;
        }

        uint32_t mag = (k << 7) | low;
        /* Canonical check: disallow negative zero (-0) */
        if (sign && mag == 0u) return PQC_ERR_FNDSA_BAD_SIG;
        if (mag > 2047u) return PQC_ERR_FNDSA_BAD_SIG;
        s2[i] = (int16_t)(sign ? -(int32_t)mag : (int32_t)mag);
    }

    /* Remaining bits in current byte and all trailing padding bytes must be zero */
    if (acc_len > 0 && ((acc & ((1u << acc_len) - 1u)) != 0u)) {
        return PQC_ERR_FNDSA_BAD_SIG;
    }
    while (pos < sig_len) {
        if (sig[pos++] != 0u) return PQC_ERR_FNDSA_BAD_SIG;
    }
    return PQC_OK;
}

int pqc_fndsa_verify(pqc_fndsa_variant_t variant,
                     const uint8_t *sig, size_t sig_len,
                     const uint8_t *msg, size_t msglen,
                     const uint8_t *pk, size_t pk_len) {
    if (!sig || !pk) return PQC_ERR_NULL_PTR;
    uint32_t n = 0;
    uint64_t norm_bound = 0;
    int rc = fndsa_params(variant, &n, NULL, NULL, NULL, &norm_bound);
    if (rc != PQC_OK) return rc;

    uint16_t h[PQC_FNDSA_MAX_N];
    uint16_t c[PQC_FNDSA_MAX_N];
    int16_t  s2[PQC_FNDSA_MAX_N];
    uint8_t  nonce[PQC_FNDSA_NONCE_BYTES];

    if ((rc = pqc_fndsa_decode_pk(variant, h, pk, pk_len)) != PQC_OK) return rc;
    if ((rc = pqc_fndsa_decode_sig(variant, nonce, s2, sig, sig_len)) != PQC_OK) return rc;
    if ((rc = pqc_fndsa_hash_to_point(variant, c, nonce, msg, msglen)) != PQC_OK) return rc;

    /* Exact negacyclic product s1 = c - h * s2 mod (x^n + 1, q = 12289) */
    uint64_t norm_sq = 0;
    for (uint32_t i = 0; i < n; i++) {
        int64_t acc = (int64_t)c[i];
        for (uint32_t j = 0; j < n; j++) {
            int64_t prod = (int64_t)h[j] * (int64_t)s2[(i + n - j) % n];
            if (j <= i) {
                acc -= prod;
            } else {
                acc += prod; /* x^n === -1 mod (x^n + 1) */
            }
        }
        int64_t r = acc % (int64_t)PQC_FNDSA_Q;
        if (r < 0) r += (int64_t)PQC_FNDSA_Q;
        /* Center representative to (-q/2, q/2] */
        if (r > (int64_t)(PQC_FNDSA_Q / 2u)) r -= (int64_t)PQC_FNDSA_Q;

        norm_sq += (uint64_t)(r * r);
        int64_t v2 = (int64_t)s2[i];
        norm_sq += (uint64_t)(v2 * v2);
        if (norm_sq > norm_bound) return PQC_ERR_VERIFY_FAILED;
    }

    return PQC_OK;
}

#else
typedef int pqc_fndsa_unused_tu_t;
#endif /* PQC_ENABLE_FNDSA */
