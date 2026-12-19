#include "mldsa_internal.h"

#if PQC_ENABLE_MLDSA

/*
 * Pure C11 FIPS 204 ML-DSA NTT / Inverse NTT over Z_q[x]/(x^256 + 1), q = 8380417.
 * Uses exact int64_t modular arithmetic and lazy-initialized zetas[256] = 1753^BitRev8(k) mod q
 * (eliminating any chance of magic-table transcription errors).
 */

static int32_t g_zetas[MLDSA_N];
static int g_zetas_ready = 0;

int32_t mldsa_reduce_q(int64_t a) {
    int64_t r = a % (int64_t)MLDSA_Q;
    if (r < 0) r += (int64_t)MLDSA_Q;
    return (int32_t)r;
}

int32_t mldsa_caddq(int32_t a) {
    a += (a >> 31) & MLDSA_Q;
    return a;
}

static int32_t mod_pow(int64_t base, uint32_t exp) {
    int64_t res = 1;
    int64_t b = base % MLDSA_Q;
    while (exp > 0) {
        if (exp & 1u) res = (res * b) % MLDSA_Q;
        b = (b * b) % MLDSA_Q;
        exp >>= 1;
    }
    return (int32_t)res;
}

static uint8_t bitrev8(uint8_t x) {
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        r = (uint8_t)((r << 1) | (x & 1u));
        x >>= 1;
    }
    return r;
}

static void ensure_zetas(void) {
    if (g_zetas_ready) return;
    for (int i = 0; i < MLDSA_N; i++) {
        g_zetas[i] = mod_pow(MLDSA_ZETA, bitrev8((uint8_t)i));
    }
    g_zetas_ready = 1;
}

/* FIPS 204 Algorithm 41: NTT */
void mldsa_ntt(mldsa_poly_t *a) {
    ensure_zetas();
    unsigned int k = 0;
    for (unsigned int len = 128; len >= 1; len >>= 1) {
        for (unsigned int start = 0; start < MLDSA_N; start += 2u * len) {
            int64_t zeta = g_zetas[++k];
            for (unsigned int j = start; j < start + len; j++) {
                int32_t t = (int32_t)((zeta * (int64_t)a->coeffs[j + len]) % MLDSA_Q);
                a->coeffs[j + len] = a->coeffs[j] - t;
                a->coeffs[j]       = a->coeffs[j] + t;
            }
        }
    }
}

/* FIPS 204 Algorithm 42: NTT^-1 */
void mldsa_invntt(mldsa_poly_t *a) {
    ensure_zetas();
    /* 256^(-1) mod 8380417 = 8347681 */
    const int64_t n_inv = 8347681;
    unsigned int k = 256;
    for (unsigned int len = 1; len <= 128; len <<= 1) {
        for (unsigned int start = 0; start < MLDSA_N; start += 2u * len) {
            int64_t zeta = -g_zetas[--k];
            for (unsigned int j = start; j < start + len; j++) {
                int32_t t = a->coeffs[j];
                a->coeffs[j]       = mldsa_reduce_q((int64_t)t + a->coeffs[j + len]);
                int64_t diff       = (int64_t)t - a->coeffs[j + len];
                a->coeffs[j + len] = mldsa_reduce_q(zeta * diff);
            }
        }
    }
    for (int j = 0; j < MLDSA_N; j++) {
        a->coeffs[j] = mldsa_reduce_q(n_inv * (int64_t)a->coeffs[j]);
    }
}

void mldsa_poly_pointwise(mldsa_poly_t *c, const mldsa_poly_t *a, const mldsa_poly_t *b) {
    for (int i = 0; i < MLDSA_N; i++) {
        c->coeffs[i] = mldsa_reduce_q((int64_t)a->coeffs[i] * (int64_t)b->coeffs[i]);
    }
}

void mldsa_poly_add(mldsa_poly_t *c, const mldsa_poly_t *a, const mldsa_poly_t *b) {
    for (int i = 0; i < MLDSA_N; i++) {
        c->coeffs[i] = a->coeffs[i] + b->coeffs[i];
    }
}

void mldsa_poly_sub(mldsa_poly_t *c, const mldsa_poly_t *a, const mldsa_poly_t *b) {
    for (int i = 0; i < MLDSA_N; i++) {
        c->coeffs[i] = a->coeffs[i] - b->coeffs[i];
    }
}

void mldsa_poly_shiftl(mldsa_poly_t *a) {
    for (int i = 0; i < MLDSA_N; i++) {
        a->coeffs[i] = (int32_t)((uint32_t)a->coeffs[i] << MLDSA_D);
    }
}

void mldsa_poly_reduce(mldsa_poly_t *a) {
    for (int i = 0; i < MLDSA_N; i++) {
        a->coeffs[i] = mldsa_reduce_q(a->coeffs[i]);
    }
}

void mldsa_poly_caddq(mldsa_poly_t *a) {
    for (int i = 0; i < MLDSA_N; i++) {
        a->coeffs[i] = mldsa_reduce_q(a->coeffs[i]);
    }
}

int mldsa_poly_chknorm(const mldsa_poly_t *a, int32_t bound) {
    for (int i = 0; i < MLDSA_N; i++) {
        int32_t c = mldsa_reduce_q(a->coeffs[i]);
        /* Centered representative in (-(q-1)/2, (q-1)/2] */
        if (c > (MLDSA_Q - 1) / 2) c -= MLDSA_Q;
        if (c < 0) c = -c;
        if (c >= bound) return 1;
    }
    return 0;
}

#else
typedef int pqc_mldsa_ntt_unused_tu_t;
#endif /* PQC_ENABLE_MLDSA */
