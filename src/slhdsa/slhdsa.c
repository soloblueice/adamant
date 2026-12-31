/**
 * @file slhdsa.c
 * @brief Zero-dependency pure C11 implementation of NIST FIPS 205 SLH-DSA.
 *
 * Implements all 12 standardized parameter sets (SHAKE256 & SHA2, 128/192/256, s/f).
 * Written directly from FIPS 205 (August 2024) Algorithms 1-24 and Section 11.
 */

#include "pqc_config.h"

#if PQC_ENABLE_SLHDSA

#include "pqc_slhdsa.h"
#include <stdlib.h>
#include <string.h>

#define SLH_W         16u
#define SLH_LG_W      4u
#define SLH_MAX_N     32u
#define SLH_MAX_LEN   67u   /* 2*32 + 3 */
#define SLH_ADRS_LEN  32u
#define SLH_ADRSC_LEN 22u

/* FIPS 205 ADRS type constants */
#define ADRS_WOTS_HASH   0u
#define ADRS_WOTS_PK     1u
#define ADRS_HASH_TREE   2u
#define ADRS_FORS_TREE   3u
#define ADRS_FORS_ROOTS  4u
#define ADRS_WOTS_PRF    5u
#define ADRS_FORS_PRF    6u

typedef struct {
    pqc_slhdsa_variant_t id;
    uint8_t  is_shake;
    uint32_t n;
    uint32_t h;
    uint32_t d;
    uint32_t hp;   /* h / d */
    uint32_t a;
    uint32_t k;
    uint32_t m;
    uint32_t wots_len1;
    uint32_t wots_len2;
    uint32_t wots_len;
    size_t   pk_bytes;
    size_t   sk_bytes;
    size_t   sig_bytes;
} slh_params_t;

static const slh_params_t SLH_TABLE[] = {
    { PQC_SLHDSA_SHAKE_128S, 1, 16, 63,  7, 9, 12, 14, 30, 32, 3, 35, 32,  64,  7856 },
    { PQC_SLHDSA_SHAKE_128F, 1, 16, 66, 22, 3,  6, 33, 34, 32, 3, 35, 32,  64, 17088 },
    { PQC_SLHDSA_SHAKE_192S, 1, 24, 63,  7, 9, 14, 17, 39, 48, 3, 51, 48,  96, 16224 },
    { PQC_SLHDSA_SHAKE_192F, 1, 24, 66, 22, 3,  8, 33, 42, 48, 3, 51, 48,  96, 35664 },
    { PQC_SLHDSA_SHAKE_256S, 1, 32, 64,  8, 8, 14, 22, 47, 64, 3, 67, 64, 128, 29792 },
    { PQC_SLHDSA_SHAKE_256F, 1, 32, 68, 17, 4,  9, 35, 49, 64, 3, 67, 64, 128, 49856 },
    { PQC_SLHDSA_SHA2_128S,  0, 16, 63,  7, 9, 12, 14, 30, 32, 3, 35, 32,  64,  7856 },
    { PQC_SLHDSA_SHA2_128F,  0, 16, 66, 22, 3,  6, 33, 34, 32, 3, 35, 32,  64, 17088 },
    { PQC_SLHDSA_SHA2_192S,  0, 24, 63,  7, 9, 14, 17, 39, 48, 3, 51, 48,  96, 16224 },
    { PQC_SLHDSA_SHA2_192F,  0, 24, 66, 22, 3,  8, 33, 42, 48, 3, 51, 48,  96, 35664 },
    { PQC_SLHDSA_SHA2_256S,  0, 32, 64,  8, 8, 14, 22, 47, 64, 3, 67, 64, 128, 29792 },
    { PQC_SLHDSA_SHA2_256F,  0, 32, 68, 17, 4,  9, 35, 49, 64, 3, 67, 64, 128, 49856 },
};

static const slh_params_t *slh_get_params(pqc_slhdsa_variant_t v) {
    size_t i;
    for (i = 0; i < sizeof(SLH_TABLE) / sizeof(SLH_TABLE[0]); i++) {
        if (SLH_TABLE[i].id == v) return &SLH_TABLE[i];
    }
    return NULL;
}

/* ============================================================================
 * Byte & ADRS helpers
 * ============================================================================ */

static void store_be32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v >> 24);
    out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8);
    out[3] = (uint8_t)(v);
}

static void store_be64(uint8_t out[8], uint64_t v) {
    out[0] = (uint8_t)(v >> 56);
    out[1] = (uint8_t)(v >> 48);
    out[2] = (uint8_t)(v >> 40);
    out[3] = (uint8_t)(v >> 32);
    out[4] = (uint8_t)(v >> 24);
    out[5] = (uint8_t)(v >> 16);
    out[6] = (uint8_t)(v >> 8);
    out[7] = (uint8_t)(v);
}

static uint64_t load_be_n(const uint8_t *in, size_t len) {
    uint64_t v = 0;
    size_t i;
    for (i = 0; i < len; i++) {
        v = (v << 8) | in[i];
    }
    return v;
}

static void adrs_set_layer(uint8_t a[32], uint32_t l) { store_be32(a + 0, l); }
static void adrs_set_tree(uint8_t a[32], uint64_t t)  { store_be32(a + 4, 0); store_be64(a + 8, t); }
static void adrs_set_type_and_clear(uint8_t a[32], uint32_t type) {
    store_be32(a + 16, type);
    memset(a + 20, 0, 12);
}
static void adrs_set_keypair(uint8_t a[32], uint32_t kp)      { store_be32(a + 20, kp); }
static uint32_t adrs_get_keypair(const uint8_t a[32]) {
    return ((uint32_t)a[20] << 24) | ((uint32_t)a[21] << 16) | ((uint32_t)a[22] << 8) | a[23];
}
static void adrs_set_chain(uint8_t a[32], uint32_t c)         { store_be32(a + 24, c); }
static void adrs_set_tree_height(uint8_t a[32], uint32_t h)   { store_be32(a + 24, h); }
static void adrs_set_hash(uint8_t a[32], uint32_t h)          { store_be32(a + 28, h); }
static void adrs_set_tree_index(uint8_t a[32], uint32_t idx)  { store_be32(a + 28, idx); }

/* Compressed 22-byte ADRS for SHA2 instantiations (FIPS 205 Section 11.2). */
static void adrs_compress(uint8_t c[SLH_ADRSC_LEN], const uint8_t a[32]) {
    c[0] = a[3];
    memcpy(c + 1, a + 8, 8);
    c[9] = a[19];
    memcpy(c + 10, a + 20, 12);
}

/* FIPS 205 Algorithm 4: base_2b(X, b, out_len) */
static void base_2b(const uint8_t *x, uint32_t b, uint32_t out_len, uint32_t *out) {
    uint32_t in_idx = 0;
    uint32_t bits = 0;
    uint32_t total = 0;
    uint32_t mask = (1u << b) - 1u;
    uint32_t i;
    for (i = 0; i < out_len; i++) {
        while (bits < b) {
            total = (total << 8) | x[in_idx++];
            bits += 8;
        }
        bits -= b;
        out[i] = (total >> bits) & mask;
    }
}

/* ============================================================================
 * HMAC & MGF1 helpers for SHA2 instantiations (FIPS 205 Section 11.2)
 * ============================================================================ */

static void hmac_sha256(uint8_t out[32], const uint8_t *key, size_t keylen,
                        const uint8_t *m1, size_t m1len,
                        const uint8_t *m2, size_t m2len) {
    uint8_t kpad[64], ipad[64], opad[64], inner[32];
    pqc_sha256_ctx ctx;
    size_t i;
    memset(kpad, 0, sizeof(kpad));
    if (keylen > 64) pqc_sha256(kpad, key, keylen);
    else memcpy(kpad, key, keylen);
    for (i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(kpad[i] ^ 0x36u);
        opad[i] = (uint8_t)(kpad[i] ^ 0x5cu);
    }
    pqc_sha256_init(&ctx);
    pqc_sha256_update(&ctx, ipad, 64);
    if (m1len > 0) pqc_sha256_update(&ctx, m1, m1len);
    if (m2len > 0) pqc_sha256_update(&ctx, m2, m2len);
    pqc_sha256_final(&ctx, inner);

    pqc_sha256_init(&ctx);
    pqc_sha256_update(&ctx, opad, 64);
    pqc_sha256_update(&ctx, inner, 32);
    pqc_sha256_final(&ctx, out);
}

static void hmac_sha512(uint8_t out[64], const uint8_t *key, size_t keylen,
                        const uint8_t *m1, size_t m1len,
                        const uint8_t *m2, size_t m2len) {
    uint8_t kpad[128], ipad[128], opad[128], inner[64];
    pqc_sha512_ctx ctx;
    size_t i;
    memset(kpad, 0, sizeof(kpad));
    if (keylen > 128) pqc_sha512(kpad, key, keylen);
    else memcpy(kpad, key, keylen);
    for (i = 0; i < 128; i++) {
        ipad[i] = (uint8_t)(kpad[i] ^ 0x36u);
        opad[i] = (uint8_t)(kpad[i] ^ 0x5cu);
    }
    pqc_sha512_init(&ctx);
    pqc_sha512_update(&ctx, ipad, 128);
    if (m1len > 0) pqc_sha512_update(&ctx, m1, m1len);
    if (m2len > 0) pqc_sha512_update(&ctx, m2, m2len);
    pqc_sha512_final(&ctx, inner);

    pqc_sha512_init(&ctx);
    pqc_sha512_update(&ctx, opad, 128);
    pqc_sha512_update(&ctx, inner, 64);
    pqc_sha512_final(&ctx, out);
}

static void mgf1_sha256(uint8_t *out, size_t outlen, const uint8_t *seed, size_t seedlen) {
    uint32_t ctr = 0;
    size_t off = 0;
    uint8_t ctr_b[4], blk[32];
    pqc_sha256_ctx ctx;
    while (off < outlen) {
        size_t take = (outlen - off < 32) ? (outlen - off) : 32;
        store_be32(ctr_b, ctr++);
        pqc_sha256_init(&ctx);
        pqc_sha256_update(&ctx, seed, seedlen);
        pqc_sha256_update(&ctx, ctr_b, 4);
        pqc_sha256_final(&ctx, blk);
        memcpy(out + off, blk, take);
        off += take;
    }
}

static void mgf1_sha512(uint8_t *out, size_t outlen, const uint8_t *seed, size_t seedlen) {
    uint32_t ctr = 0;
    size_t off = 0;
    uint8_t ctr_b[4], blk[64];
    pqc_sha512_ctx ctx;
    while (off < outlen) {
        size_t take = (outlen - off < 64) ? (outlen - off) : 64;
        store_be32(ctr_b, ctr++);
        pqc_sha512_init(&ctx);
        pqc_sha512_update(&ctx, seed, seedlen);
        pqc_sha512_update(&ctx, ctr_b, 4);
        pqc_sha512_final(&ctx, blk);
        memcpy(out + off, blk, take);
        off += take;
    }
}

/* ============================================================================
 * FIPS 205 Hash Functions (Section 11.1 SHAKE / Section 11.2 SHA2)
 * ============================================================================ */

typedef struct {
    const slh_params_t *p;
    uint8_t pk_seed[SLH_MAX_N];
    uint8_t sk_seed[SLH_MAX_N];
    uint8_t sk_prf[SLH_MAX_N];
    /* Precomputed SHA2 states after PK.seed || zeros (optimization + clarity) */
    pqc_sha256_ctx sha256_state;
    pqc_sha512_ctx sha512_state;
} slh_ctx_t;

static void slh_init_ctx(slh_ctx_t *ctx, const slh_params_t *p,
                         const uint8_t *pk_seed, const uint8_t *sk_seed,
                         const uint8_t *sk_prf) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->p = p;
    memcpy(ctx->pk_seed, pk_seed, p->n);
    if (sk_seed) memcpy(ctx->sk_seed, sk_seed, p->n);
    if (sk_prf) memcpy(ctx->sk_prf, sk_prf, p->n);
    if (!p->is_shake) {
        uint8_t zeros[128];
        memset(zeros, 0, sizeof(zeros));
        pqc_sha256_init(&ctx->sha256_state);
        pqc_sha256_update(&ctx->sha256_state, pk_seed, p->n);
        pqc_sha256_update(&ctx->sha256_state, zeros, 64 - p->n);
        if (p->n > 16) {
            pqc_sha512_init(&ctx->sha512_state);
            pqc_sha512_update(&ctx->sha512_state, pk_seed, p->n);
            pqc_sha512_update(&ctx->sha512_state, zeros, 128 - p->n);
        }
    }
}

static void slh_f(const slh_ctx_t *ctx, const uint8_t adrs[32],
                  const uint8_t *m, uint8_t *out) {
    const slh_params_t *p = ctx->p;
    if (p->is_shake) {
        pqc_keccak_state st;
        pqc_shake256_init(&st);
        pqc_shake256_absorb(&st, ctx->pk_seed, p->n);
        pqc_shake256_absorb(&st, adrs, 32);
        pqc_shake256_absorb(&st, m, p->n);
        pqc_shake256_finalize(&st);
        pqc_shake256_squeeze(out, p->n, &st);
    } else {
        uint8_t adrsc[SLH_ADRSC_LEN], digest[32];
        pqc_sha256_ctx sc = ctx->sha256_state;
        adrs_compress(adrsc, adrs);
        pqc_sha256_update(&sc, adrsc, SLH_ADRSC_LEN);
        pqc_sha256_update(&sc, m, p->n);
        pqc_sha256_final(&sc, digest);
        memcpy(out, digest, p->n);
    }
}

static void slh_prf(const slh_ctx_t *ctx, const uint8_t adrs[32], uint8_t *out) {
    const slh_params_t *p = ctx->p;
    if (p->is_shake) {
        pqc_keccak_state st;
        pqc_shake256_init(&st);
        pqc_shake256_absorb(&st, ctx->pk_seed, p->n);
        pqc_shake256_absorb(&st, adrs, 32);
        pqc_shake256_absorb(&st, ctx->sk_seed, p->n);
        pqc_shake256_finalize(&st);
        pqc_shake256_squeeze(out, p->n, &st);
    } else {
        uint8_t adrsc[SLH_ADRSC_LEN], digest[32];
        pqc_sha256_ctx sc = ctx->sha256_state;
        adrs_compress(adrsc, adrs);
        pqc_sha256_update(&sc, adrsc, SLH_ADRSC_LEN);
        pqc_sha256_update(&sc, ctx->sk_seed, p->n);
        pqc_sha256_final(&sc, digest);
        memcpy(out, digest, p->n);
    }
}

static void slh_t_len(const slh_ctx_t *ctx, const uint8_t adrs[32],
                      const uint8_t *in, size_t inlen, uint8_t *out) {
    const slh_params_t *p = ctx->p;
    if (p->is_shake) {
        pqc_keccak_state st;
        pqc_shake256_init(&st);
        pqc_shake256_absorb(&st, ctx->pk_seed, p->n);
        pqc_shake256_absorb(&st, adrs, 32);
        pqc_shake256_absorb(&st, in, inlen);
        pqc_shake256_finalize(&st);
        pqc_shake256_squeeze(out, p->n, &st);
    } else if (p->n == 16) {
        uint8_t adrsc[SLH_ADRSC_LEN], digest[32];
        pqc_sha256_ctx sc = ctx->sha256_state;
        adrs_compress(adrsc, adrs);
        pqc_sha256_update(&sc, adrsc, SLH_ADRSC_LEN);
        pqc_sha256_update(&sc, in, inlen);
        pqc_sha256_final(&sc, digest);
        memcpy(out, digest, p->n);
    } else {
        uint8_t adrsc[SLH_ADRSC_LEN], digest[64];
        pqc_sha512_ctx sc = ctx->sha512_state;
        adrs_compress(adrsc, adrs);
        pqc_sha512_update(&sc, adrsc, SLH_ADRSC_LEN);
        pqc_sha512_update(&sc, in, inlen);
        pqc_sha512_final(&sc, digest);
        memcpy(out, digest, p->n);
    }
}

static void slh_h(const slh_ctx_t *ctx, const uint8_t adrs[32],
                  const uint8_t *m1, const uint8_t *m2, uint8_t *out) {
    uint8_t buf[2 * SLH_MAX_N];
    memcpy(buf, m1, ctx->p->n);
    memcpy(buf + ctx->p->n, m2, ctx->p->n);
    slh_t_len(ctx, adrs, buf, 2 * ctx->p->n, out);
}

static void slh_prf_msg(const slh_ctx_t *ctx, const uint8_t *opt_rand,
                        const uint8_t *m, size_t mlen, uint8_t *out) {
    const slh_params_t *p = ctx->p;
    if (p->is_shake) {
        pqc_keccak_state st;
        pqc_shake256_init(&st);
        pqc_shake256_absorb(&st, ctx->sk_prf, p->n);
        pqc_shake256_absorb(&st, opt_rand, p->n);
        if (mlen > 0) pqc_shake256_absorb(&st, m, mlen);
        pqc_shake256_finalize(&st);
        pqc_shake256_squeeze(out, p->n, &st);
    } else if (p->n == 16) {
        uint8_t digest[32];
        hmac_sha256(digest, ctx->sk_prf, p->n, opt_rand, p->n, m, mlen);
        memcpy(out, digest, p->n);
    } else {
        uint8_t digest[64];
        hmac_sha512(digest, ctx->sk_prf, p->n, opt_rand, p->n, m, mlen);
        memcpy(out, digest, p->n);
    }
}

static void slh_h_msg(const slh_ctx_t *ctx, const uint8_t *r,
                      const uint8_t *pk_root, const uint8_t *m, size_t mlen,
                      uint8_t *out) {
    const slh_params_t *p = ctx->p;
    if (p->is_shake) {
        pqc_keccak_state st;
        pqc_shake256_init(&st);
        pqc_shake256_absorb(&st, r, p->n);
        pqc_shake256_absorb(&st, ctx->pk_seed, p->n);
        pqc_shake256_absorb(&st, pk_root, p->n);
        if (mlen > 0) pqc_shake256_absorb(&st, m, mlen);
        pqc_shake256_finalize(&st);
        pqc_shake256_squeeze(out, p->m, &st);
    } else if (p->n == 16) {
        uint8_t seed[2 * SLH_MAX_N + 32];
        pqc_sha256_ctx sc;
        pqc_sha256_init(&sc);
        pqc_sha256_update(&sc, r, p->n);
        pqc_sha256_update(&sc, ctx->pk_seed, p->n);
        pqc_sha256_update(&sc, pk_root, p->n);
        if (mlen > 0) pqc_sha256_update(&sc, m, mlen);
        memcpy(seed, r, p->n);
        memcpy(seed + p->n, ctx->pk_seed, p->n);
        pqc_sha256_final(&sc, seed + 2 * p->n);
        mgf1_sha256(out, p->m, seed, 2 * p->n + 32);
    } else {
        uint8_t seed[2 * SLH_MAX_N + 64];
        pqc_sha512_ctx sc;
        pqc_sha512_init(&sc);
        pqc_sha512_update(&sc, r, p->n);
        pqc_sha512_update(&sc, ctx->pk_seed, p->n);
        pqc_sha512_update(&sc, pk_root, p->n);
        if (mlen > 0) pqc_sha512_update(&sc, m, mlen);
        memcpy(seed, r, p->n);
        memcpy(seed + p->n, ctx->pk_seed, p->n);
        pqc_sha512_final(&sc, seed + 2 * p->n);
        mgf1_sha512(out, p->m, seed, 2 * p->n + 64);
    }
}

/* ============================================================================
 * WOTS+ (FIPS 205 Section 5)
 * ============================================================================ */

static void wots_chain(const slh_ctx_t *ctx, const uint8_t *x,
                       uint32_t start, uint32_t steps,
                       uint8_t adrs[32], uint8_t *out) {
    uint32_t i;
    memcpy(out, x, ctx->p->n);
    for (i = start; i < start + steps; i++) {
        adrs_set_hash(adrs, i);
        slh_f(ctx, adrs, out, out);
    }
}

static void wots_expand_msg(const slh_params_t *p, const uint8_t *m, uint32_t *msg_out) {
    uint32_t csum = 0, i;
    uint8_t csum_b[2];
    base_2b(m, SLH_LG_W, p->wots_len1, msg_out);
    for (i = 0; i < p->wots_len1; i++) {
        csum += (SLH_W - 1u) - msg_out[i];
    }
    /* lg_w = 4, len2 = 3 => shift left by (8 - (3*4)%8) = 4 */
    csum <<= 4;
    csum_b[0] = (uint8_t)(csum >> 8);
    csum_b[1] = (uint8_t)(csum);
    base_2b(csum_b, SLH_LG_W, p->wots_len2, msg_out + p->wots_len1);
}

static void wots_pkgen(const slh_ctx_t *ctx, uint8_t adrs[32], uint8_t *pk) {
    const slh_params_t *p = ctx->p;
    uint8_t sk_adrs[32], wotspk_adrs[32];
    uint8_t tmp[SLH_MAX_LEN * SLH_MAX_N];
    uint8_t sk[SLH_MAX_N];
    uint32_t i;

    memcpy(sk_adrs, adrs, 32);
    adrs_set_type_and_clear(sk_adrs, ADRS_WOTS_PRF);
    adrs_set_keypair(sk_adrs, adrs_get_keypair(adrs));

    memcpy(wotspk_adrs, adrs, 32);
    adrs_set_type_and_clear(wotspk_adrs, ADRS_WOTS_PK);
    adrs_set_keypair(wotspk_adrs, adrs_get_keypair(adrs));

    for (i = 0; i < p->wots_len; i++) {
        adrs_set_chain(sk_adrs, i);
        slh_prf(ctx, sk_adrs, sk);
        adrs_set_chain(adrs, i);
        wots_chain(ctx, sk, 0, SLH_W - 1u, adrs, tmp + i * p->n);
    }
    slh_t_len(ctx, wotspk_adrs, tmp, p->wots_len * p->n, pk);
}

static void wots_sign(const slh_ctx_t *ctx, const uint8_t *m,
                      uint8_t adrs[32], uint8_t *sig) {
    const slh_params_t *p = ctx->p;
    uint32_t msg[SLH_MAX_LEN], i;
    uint8_t sk_adrs[32], sk[SLH_MAX_N];

    wots_expand_msg(p, m, msg);
    memcpy(sk_adrs, adrs, 32);
    adrs_set_type_and_clear(sk_adrs, ADRS_WOTS_PRF);
    adrs_set_keypair(sk_adrs, adrs_get_keypair(adrs));

    for (i = 0; i < p->wots_len; i++) {
        adrs_set_chain(sk_adrs, i);
        slh_prf(ctx, sk_adrs, sk);
        adrs_set_chain(adrs, i);
        wots_chain(ctx, sk, 0, msg[i], adrs, sig + i * p->n);
    }
}

static void wots_pk_from_sig(const slh_ctx_t *ctx, const uint8_t *sig,
                             const uint8_t *m, uint8_t adrs[32], uint8_t *pk) {
    const slh_params_t *p = ctx->p;
    uint32_t msg[SLH_MAX_LEN], i;
    uint8_t wotspk_adrs[32];
    uint8_t tmp[SLH_MAX_LEN * SLH_MAX_N];

    wots_expand_msg(p, m, msg);
    memcpy(wotspk_adrs, adrs, 32);
    adrs_set_type_and_clear(wotspk_adrs, ADRS_WOTS_PK);
    adrs_set_keypair(wotspk_adrs, adrs_get_keypair(adrs));

    for (i = 0; i < p->wots_len; i++) {
        adrs_set_chain(adrs, i);
        wots_chain(ctx, sig + i * p->n, msg[i], (SLH_W - 1u) - msg[i], adrs, tmp + i * p->n);
    }
    slh_t_len(ctx, wotspk_adrs, tmp, p->wots_len * p->n, pk);
}

/* ============================================================================
 * XMSS (FIPS 205 Section 6)
 * ============================================================================ */

static void xmss_node(const slh_ctx_t *ctx, uint32_t i, uint32_t z,
                      uint8_t adrs[32], uint8_t *out) {
    if (z == 0) {
        adrs_set_type_and_clear(adrs, ADRS_WOTS_HASH);
        adrs_set_keypair(adrs, i);
        wots_pkgen(ctx, adrs, out);
    } else {
        uint8_t lnode[SLH_MAX_N], rnode[SLH_MAX_N];
        xmss_node(ctx, 2u * i, z - 1u, adrs, lnode);
        xmss_node(ctx, 2u * i + 1u, z - 1u, adrs, rnode);
        adrs_set_type_and_clear(adrs, ADRS_HASH_TREE);
        adrs_set_tree_height(adrs, z);
        adrs_set_tree_index(adrs, i);
        slh_h(ctx, adrs, lnode, rnode, out);
    }
}

static void xmss_sign(const slh_ctx_t *ctx, const uint8_t *m, uint32_t idx,
                      uint8_t adrs[32], uint8_t *sig) {
    const slh_params_t *p = ctx->p;
    uint32_t j;
    uint8_t *auth = sig + p->wots_len * p->n;
    for (j = 0; j < p->hp; j++) {
        uint32_t k = (idx >> j) ^ 1u;
        xmss_node(ctx, k, j, adrs, auth + j * p->n);
    }
    adrs_set_type_and_clear(adrs, ADRS_WOTS_HASH);
    adrs_set_keypair(adrs, idx);
    wots_sign(ctx, m, adrs, sig);
}

static void xmss_pk_from_sig(const slh_ctx_t *ctx, uint32_t idx,
                             const uint8_t *sig, const uint8_t *m,
                             uint8_t adrs[32], uint8_t *out) {
    const slh_params_t *p = ctx->p;
    uint32_t k;
    uint8_t node[SLH_MAX_N];
    const uint8_t *auth = sig + p->wots_len * p->n;

    adrs_set_type_and_clear(adrs, ADRS_WOTS_HASH);
    adrs_set_keypair(adrs, idx);
    wots_pk_from_sig(ctx, sig, m, adrs, node);

    adrs_set_type_and_clear(adrs, ADRS_HASH_TREE);
    adrs_set_tree_index(adrs, idx);
    for (k = 0; k < p->hp; k++) {
        uint8_t next[SLH_MAX_N];
        adrs_set_tree_height(adrs, k + 1u);
        if (((idx >> k) & 1u) == 0u) {
            adrs_set_tree_index(adrs, idx >> (k + 1u));
            slh_h(ctx, adrs, node, auth + k * p->n, next);
        } else {
            adrs_set_tree_index(adrs, (idx >> (k + 1u)));
            slh_h(ctx, adrs, auth + k * p->n, node, next);
        }
        memcpy(node, next, p->n);
    }
    memcpy(out, node, p->n);
}

/* ============================================================================
 * Hypertree (FIPS 205 Section 7)
 * ============================================================================ */

static void ht_sign(const slh_ctx_t *ctx, const uint8_t *m,
                    uint64_t idx_tree, uint32_t idx_leaf, uint8_t *sig) {
    const slh_params_t *p = ctx->p;
    uint8_t adrs[32], root[SLH_MAX_N];
    size_t xmss_sig_len = (p->wots_len + p->hp) * p->n;
    uint32_t j;
    uint64_t tree = idx_tree;
    uint32_t leaf = idx_leaf;
    uint64_t leaf_mask = (1ULL << p->hp) - 1ULL;

    memset(adrs, 0, 32);
    adrs_set_tree(adrs, tree);
    xmss_sign(ctx, m, leaf, adrs, sig);
    xmss_pk_from_sig(ctx, leaf, sig, m, adrs, root);

    for (j = 1; j < p->d; j++) {
        leaf = (uint32_t)(tree & leaf_mask);
        tree >>= p->hp;
        adrs_set_layer(adrs, j);
        adrs_set_tree(adrs, tree);
        xmss_sign(ctx, root, leaf, adrs, sig + j * xmss_sig_len);
        if (j < p->d - 1u) {
            xmss_pk_from_sig(ctx, leaf, sig + j * xmss_sig_len, root, adrs, root);
        }
    }
}

static int ht_verify(const slh_ctx_t *ctx, const uint8_t *m,
                     const uint8_t *sig, uint64_t idx_tree,
                     uint32_t idx_leaf, const uint8_t *pk_root) {
    const slh_params_t *p = ctx->p;
    uint8_t adrs[32], node[SLH_MAX_N];
    size_t xmss_sig_len = (p->wots_len + p->hp) * p->n;
    uint32_t j;
    uint64_t tree = idx_tree;
    uint32_t leaf = idx_leaf;
    uint64_t leaf_mask = (1ULL << p->hp) - 1ULL;

    memset(adrs, 0, 32);
    adrs_set_tree(adrs, tree);
    xmss_pk_from_sig(ctx, leaf, sig, m, adrs, node);

    for (j = 1; j < p->d; j++) {
        leaf = (uint32_t)(tree & leaf_mask);
        tree >>= p->hp;
        adrs_set_layer(adrs, j);
        adrs_set_tree(adrs, tree);
        xmss_pk_from_sig(ctx, leaf, sig + j * xmss_sig_len, node, adrs, node);
    }
    return (memcmp(node, pk_root, p->n) == 0) ? 1 : 0;
}

/* ============================================================================
 * FORS (FIPS 205 Section 8)
 * ============================================================================ */

static void fors_skgen(const slh_ctx_t *ctx, const uint8_t adrs[32],
                       uint32_t idx, uint8_t *out) {
    uint8_t sk_adrs[32];
    memcpy(sk_adrs, adrs, 32);
    adrs_set_type_and_clear(sk_adrs, ADRS_FORS_PRF);
    adrs_set_keypair(sk_adrs, adrs_get_keypair(adrs));
    adrs_set_tree_index(sk_adrs, idx);
    slh_prf(ctx, sk_adrs, out);
}

static void fors_node(const slh_ctx_t *ctx, uint32_t i, uint32_t z,
                      uint8_t adrs[32], uint8_t *out) {
    if (z == 0) {
        uint8_t sk[SLH_MAX_N];
        fors_skgen(ctx, adrs, i, sk);
        adrs_set_tree_height(adrs, 0);
        adrs_set_tree_index(adrs, i);
        slh_f(ctx, adrs, sk, out);
    } else {
        uint8_t lnode[SLH_MAX_N], rnode[SLH_MAX_N];
        fors_node(ctx, 2u * i, z - 1u, adrs, lnode);
        fors_node(ctx, 2u * i + 1u, z - 1u, adrs, rnode);
        adrs_set_tree_height(adrs, z);
        adrs_set_tree_index(adrs, i);
        slh_h(ctx, adrs, lnode, rnode, out);
    }
}

static void fors_sign(const slh_ctx_t *ctx, const uint8_t *md,
                      uint8_t adrs[32], uint8_t *sig) {
    const slh_params_t *p = ctx->p;
    uint32_t indices[35], i, j;
    size_t off = 0;

    base_2b(md, p->a, p->k, indices);
    for (i = 0; i < p->k; i++) {
        uint32_t base = i * (1u << p->a);
        fors_skgen(ctx, adrs, base + indices[i], sig + off);
        off += p->n;
        for (j = 0; j < p->a; j++) {
            uint32_t s = (indices[i] >> j) ^ 1u;
            fors_node(ctx, (base >> j) + s, j, adrs, sig + off);
            off += p->n;
        }
    }
}

static void fors_pk_from_sig(const slh_ctx_t *ctx, const uint8_t *sig,
                             const uint8_t *md, uint8_t adrs[32], uint8_t *pk) {
    const slh_params_t *p = ctx->p;
    uint32_t indices[35], i, j;
    uint8_t roots[35 * SLH_MAX_N];
    uint8_t forspk_adrs[32];
    size_t off = 0;

    base_2b(md, p->a, p->k, indices);
    for (i = 0; i < p->k; i++) {
        uint32_t idx = i * (1u << p->a) + indices[i];
        uint8_t node[SLH_MAX_N];
        adrs_set_tree_height(adrs, 0);
        adrs_set_tree_index(adrs, idx);
        slh_f(ctx, adrs, sig + off, node);
        off += p->n;

        for (j = 0; j < p->a; j++) {
            uint8_t next[SLH_MAX_N];
            const uint8_t *auth = sig + off;
            off += p->n;
            adrs_set_tree_height(adrs, j + 1u);
            if (((indices[i] >> j) & 1u) == 0u) {
                idx >>= 1;
                adrs_set_tree_index(adrs, idx);
                slh_h(ctx, adrs, node, auth, next);
            } else {
                idx = (idx - 1u) >> 1;
                adrs_set_tree_index(adrs, idx);
                slh_h(ctx, adrs, auth, node, next);
            }
            memcpy(node, next, p->n);
        }
        memcpy(roots + i * p->n, node, p->n);
    }

    memcpy(forspk_adrs, adrs, 32);
    adrs_set_type_and_clear(forspk_adrs, ADRS_FORS_ROOTS);
    adrs_set_keypair(forspk_adrs, adrs_get_keypair(adrs));
    slh_t_len(ctx, forspk_adrs, roots, p->k * p->n, pk);
}

static void split_digest(const slh_params_t *p, const uint8_t *digest,
                         const uint8_t **md_out, uint64_t *idx_tree_out,
                         uint32_t *idx_leaf_out) {
    size_t md_len   = (p->k * p->a + 7u) / 8u;
    size_t tree_len = (p->h - p->hp + 7u) / 8u;
    size_t leaf_len = (p->hp + 7u) / 8u;
    uint32_t tree_bits = p->h - p->hp;
    uint64_t tree_mask = (tree_bits >= 64u) ? UINT64_MAX : ((1ULL << tree_bits) - 1ULL);
    uint32_t leaf_mask = (1u << p->hp) - 1u;

    *md_out = digest;
    *idx_tree_out = load_be_n(digest + md_len, tree_len) & tree_mask;
    *idx_leaf_out = (uint32_t)(load_be_n(digest + md_len + tree_len, leaf_len) & leaf_mask);
}

/* Build FIPS 205 pure external M' = 0x00 || ctxlen || ctx || msg */
static int build_m_prime(uint8_t **out_buf, size_t *out_len,
                         const uint8_t *msg, size_t msglen,
                         const uint8_t *ctx, size_t ctxlen) {
    uint8_t *buf;
    if (ctxlen > PQC_SLHDSA_MAX_CTX_BYTES) return PQC_ERR_MLDSA_BAD_CTX;
    buf = (uint8_t *)malloc(2u + ctxlen + msglen);
    if (!buf) return PQC_ERR_OUT_OF_MEMORY;
    buf[0] = 0x00u;
    buf[1] = (uint8_t)ctxlen;
    if (ctxlen > 0 && ctx) memcpy(buf + 2u, ctx, ctxlen);
    if (msglen > 0 && msg) memcpy(buf + 2u + ctxlen, msg, msglen);
    *out_buf = buf;
    *out_len = 2u + ctxlen + msglen;
    return PQC_OK;
}

/* ============================================================================
 * Public API
 * ============================================================================ */

int pqc_slhdsa_sizes(pqc_slhdsa_variant_t variant,
                     size_t *n_len, size_t *pk_len, size_t *sk_len, size_t *sig_len) {
    const slh_params_t *p = slh_get_params(variant);
    if (!p) return PQC_ERR_UNSUPPORTED;
    if (n_len)   *n_len   = p->n;
    if (pk_len)  *pk_len  = p->pk_bytes;
    if (sk_len)  *sk_len  = p->sk_bytes;
    if (sig_len) *sig_len = p->sig_bytes;
    return PQC_OK;
}

int pqc_slhdsa_keygen_derand(pqc_slhdsa_variant_t variant,
                             uint8_t *pk, uint8_t *sk,
                             const uint8_t *sk_seed,
                             const uint8_t *sk_prf,
                             const uint8_t *pk_seed) {
    const slh_params_t *p = slh_get_params(variant);
    slh_ctx_t ctx;
    uint8_t adrs[32], root[SLH_MAX_N];

    if (!pk || !sk || !sk_seed || !sk_prf || !pk_seed) return PQC_ERR_NULL_PTR;
    if (!p) return PQC_ERR_UNSUPPORTED;

    slh_init_ctx(&ctx, p, pk_seed, sk_seed, sk_prf);
    memset(adrs, 0, 32);
    adrs_set_layer(adrs, p->d - 1u);
    xmss_node(&ctx, 0, p->hp, adrs, root);

    memcpy(pk, pk_seed, p->n);
    memcpy(pk + p->n, root, p->n);
    memcpy(sk, sk_seed, p->n);
    memcpy(sk + p->n, sk_prf, p->n);
    memcpy(sk + 2u * p->n, pk_seed, p->n);
    memcpy(sk + 3u * p->n, root, p->n);

    pqc_zeroize(&ctx, sizeof(ctx));
    return PQC_OK;
}

int pqc_slhdsa_keygen(pqc_slhdsa_variant_t variant, uint8_t *pk, uint8_t *sk) {
    const slh_params_t *p = slh_get_params(variant);
    uint8_t seeds[3 * SLH_MAX_N];
    int rc;
    if (!pk || !sk) return PQC_ERR_NULL_PTR;
    if (!p) return PQC_ERR_UNSUPPORTED;
    rc = pqc_randombytes(seeds, 3u * p->n);
    if (rc != PQC_OK) return rc;
    rc = pqc_slhdsa_keygen_derand(variant, pk, sk,
                                  seeds, seeds + p->n, seeds + 2u * p->n);
    pqc_zeroize(seeds, sizeof(seeds));
    return rc;
}

int pqc_slhdsa_sign_derand(pqc_slhdsa_variant_t variant,
                           uint8_t *sig, size_t *sig_len,
                           const uint8_t *msg, size_t msglen,
                           const uint8_t *ctx, size_t ctxlen,
                           const uint8_t *addrnd,
                           const uint8_t *sk) {
    const slh_params_t *p = slh_get_params(variant);
    slh_ctx_t sctx;
    uint8_t *m_prime = NULL;
    size_t m_prime_len = 0;
    const uint8_t *sk_seed, *sk_prf, *pk_seed, *pk_root, *opt_rand, *md;
    uint8_t digest[64], fors_pk[SLH_MAX_N], adrs[32];
    uint64_t idx_tree = 0;
    uint32_t idx_leaf = 0;
    size_t fors_sig_len;
    int rc;

    if (!sig || !sk) return PQC_ERR_NULL_PTR;
    if (msglen > 0 && !msg) return PQC_ERR_NULL_PTR;
    if (ctxlen > 0 && !ctx) return PQC_ERR_NULL_PTR;
    if (!p) return PQC_ERR_UNSUPPORTED;

    rc = build_m_prime(&m_prime, &m_prime_len, msg, msglen, ctx, ctxlen);
    if (rc != PQC_OK) return rc;

    sk_seed = sk;
    sk_prf  = sk + p->n;
    pk_seed = sk + 2u * p->n;
    pk_root = sk + 3u * p->n;
    opt_rand = addrnd ? addrnd : pk_seed;

    slh_init_ctx(&sctx, p, pk_seed, sk_seed, sk_prf);

    /* R = PRF_msg(SK.prf, opt_rand, M') */
    slh_prf_msg(&sctx, opt_rand, m_prime, m_prime_len, sig);
    /* digest = H_msg(R, PK.seed, PK.root, M') */
    slh_h_msg(&sctx, sig, pk_root, m_prime, m_prime_len, digest);
    split_digest(p, digest, &md, &idx_tree, &idx_leaf);

    /* FORS sign */
    memset(adrs, 0, 32);
    adrs_set_tree(adrs, idx_tree);
    adrs_set_type_and_clear(adrs, ADRS_FORS_TREE);
    adrs_set_keypair(adrs, idx_leaf);
    fors_sign(&sctx, md, adrs, sig + p->n);
    fors_pk_from_sig(&sctx, sig + p->n, md, adrs, fors_pk);

    /* Hypertree sign */
    fors_sig_len = (size_t)p->k * (1u + p->a) * p->n;
    ht_sign(&sctx, fors_pk, idx_tree, idx_leaf, sig + p->n + fors_sig_len);

    if (sig_len) *sig_len = p->sig_bytes;
    pqc_zeroize(&sctx, sizeof(sctx));
    free(m_prime);
    return PQC_OK;
}

int pqc_slhdsa_sign(pqc_slhdsa_variant_t variant,
                    uint8_t *sig, size_t *sig_len,
                    const uint8_t *msg, size_t msglen,
                    const uint8_t *ctx, size_t ctxlen,
                    const uint8_t *sk) {
    const slh_params_t *p = slh_get_params(variant);
    uint8_t rnd[SLH_MAX_N];
    int rc;
    if (!sig || !sk) return PQC_ERR_NULL_PTR;
    if (!p) return PQC_ERR_UNSUPPORTED;
    rc = pqc_randombytes(rnd, p->n);
    if (rc != PQC_OK) return rc;
    rc = pqc_slhdsa_sign_derand(variant, sig, sig_len, msg, msglen, ctx, ctxlen, rnd, sk);
    pqc_zeroize(rnd, sizeof(rnd));
    return rc;
}

int pqc_slhdsa_verify(pqc_slhdsa_variant_t variant,
                      const uint8_t *sig, size_t siglen,
                      const uint8_t *msg, size_t msglen,
                      const uint8_t *ctx, size_t ctxlen,
                      const uint8_t *pk) {
    const slh_params_t *p = slh_get_params(variant);
    slh_ctx_t sctx;
    uint8_t *m_prime = NULL;
    size_t m_prime_len = 0, fors_sig_len;
    const uint8_t *pk_seed, *pk_root, *md;
    uint8_t digest[64], fors_pk[SLH_MAX_N], adrs[32];
    uint64_t idx_tree = 0;
    uint32_t idx_leaf = 0;
    int rc, ok;

    if (!sig || !pk) return PQC_ERR_NULL_PTR;
    if (msglen > 0 && !msg) return PQC_ERR_NULL_PTR;
    if (ctxlen > 0 && !ctx) return PQC_ERR_NULL_PTR;
    if (!p) return PQC_ERR_UNSUPPORTED;
    if (siglen != p->sig_bytes) return PQC_ERR_VERIFY_FAILED;

    rc = build_m_prime(&m_prime, &m_prime_len, msg, msglen, ctx, ctxlen);
    if (rc != PQC_OK) return rc;

    pk_seed = pk;
    pk_root = pk + p->n;
    slh_init_ctx(&sctx, p, pk_seed, NULL, NULL);

    slh_h_msg(&sctx, sig, pk_root, m_prime, m_prime_len, digest);
    split_digest(p, digest, &md, &idx_tree, &idx_leaf);

    memset(adrs, 0, 32);
    adrs_set_tree(adrs, idx_tree);
    adrs_set_type_and_clear(adrs, ADRS_FORS_TREE);
    adrs_set_keypair(adrs, idx_leaf);
    fors_pk_from_sig(&sctx, sig + p->n, md, adrs, fors_pk);

    fors_sig_len = (size_t)p->k * (1u + p->a) * p->n;
    ok = ht_verify(&sctx, fors_pk, sig + p->n + fors_sig_len, idx_tree, idx_leaf, pk_root);

    free(m_prime);
    return ok ? PQC_OK : PQC_ERR_VERIFY_FAILED;
}

#endif /* PQC_ENABLE_SLHDSA */
