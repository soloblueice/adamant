#include "hbs_internal.h"
#include <string.h>

/*
 * RFC 8391 + NIST SP 800-208: Complete XMSS & XMSS^MT (WOTS+, L-Tree, 32B ADRS)
 * Supports ALL 7 standard hash families:
 *   SHA-256 (32B), SHA-512 (64B), SHAKE128/256 (32B), SHAKE256/512 (64B),
 *   SHA-256/192 (24B), SHAKE256/256 (32B), SHAKE256/192 (24B).
 */

typedef uint32_t xmss_adrs_t[8];

static void adrs_init(xmss_adrs_t a, uint32_t layer, uint64_t tree_addr, uint32_t type) {
    a[0] = layer;
    a[1] = (uint32_t)(tree_addr >> 32);
    a[2] = (uint32_t)(tree_addr & 0xFFFFFFFFu);
    a[3] = type;
    a[4] = 0; a[5] = 0; a[6] = 0; a[7] = 0;
}

static void adrs_to_bytes(uint8_t out[32], const xmss_adrs_t a) {
    for (int i = 0; i < 8; i++) {
        hbs_u32_to_be(out + 4 * i, a[i]);
    }
}

static void xmss_prf(pqc_hbs_hash_t alg, uint8_t out[PQC_HBS_N], const uint8_t key[PQC_HBS_N],
                     const uint8_t in[32], hbs_metrics_t *m) {
    uint32_t n = hbs_hash_n(alg);
    uint8_t buf[2 * PQC_HBS_N + 32];
    memset(buf, 0, n);
    buf[n - 1u] = 3;
    memcpy(buf + n, key, n);
    memcpy(buf + 2u * n, in, 32);
    hbs_hash_oneshot(alg, out, buf, 2u * n + 32u, m);
}

static void xmss_thash_f(pqc_hbs_hash_t alg, uint8_t out[PQC_HBS_N], const uint8_t in[PQC_HBS_N],
                         const uint8_t pub_seed[PQC_HBS_N], xmss_adrs_t adrs, hbs_metrics_t *m) {
    uint32_t n = hbs_hash_n(alg);
    uint8_t adrs_b[32], key[PQC_HBS_N], bm[PQC_HBS_N], buf[3 * PQC_HBS_N];
    adrs[7] = 0;
    adrs_to_bytes(adrs_b, adrs);
    xmss_prf(alg, key, pub_seed, adrs_b, m);

    adrs[7] = 1;
    adrs_to_bytes(adrs_b, adrs);
    xmss_prf(alg, bm, pub_seed, adrs_b, m);

    memset(buf, 0, n);
    buf[n - 1u] = 0;
    memcpy(buf + n, key, n);
    for (uint32_t i = 0; i < n; i++) {
        buf[2u * n + i] = (uint8_t)(in[i] ^ bm[i]);
    }
    hbs_hash_oneshot(alg, out, buf, 3u * n, m);
}

static void xmss_rand_hash(pqc_hbs_hash_t alg, uint8_t out[PQC_HBS_N],
                           const uint8_t left[PQC_HBS_N], const uint8_t right[PQC_HBS_N],
                           const uint8_t pub_seed[PQC_HBS_N], xmss_adrs_t adrs, hbs_metrics_t *m) {
    uint32_t n = hbs_hash_n(alg);
    uint8_t adrs_b[32], key[PQC_HBS_N], bm0[PQC_HBS_N], bm1[PQC_HBS_N], buf[4 * PQC_HBS_N];
    adrs[7] = 0;
    adrs_to_bytes(adrs_b, adrs);
    xmss_prf(alg, key, pub_seed, adrs_b, m);

    adrs[7] = 1;
    adrs_to_bytes(adrs_b, adrs);
    xmss_prf(alg, bm0, pub_seed, adrs_b, m);

    adrs[7] = 2;
    adrs_to_bytes(adrs_b, adrs);
    xmss_prf(alg, bm1, pub_seed, adrs_b, m);

    memset(buf, 0, n);
    buf[n - 1u] = 1;
    memcpy(buf + n, key, n);
    for (uint32_t i = 0; i < n; i++) {
        buf[2u * n + i] = (uint8_t)(left[i] ^ bm0[i]);
        buf[3u * n + i] = (uint8_t)(right[i] ^ bm1[i]);
    }
    hbs_hash_oneshot(alg, out, buf, 4u * n, m);
}

void xmss_h_msg(pqc_hbs_hash_t alg, uint8_t out[PQC_HBS_N], const uint8_t r[PQC_HBS_N],
                const uint8_t root[PQC_HBS_N], uint64_t global_q,
                const uint8_t *msg, size_t msglen) {
    uint32_t n = hbs_hash_n(alg);
    hbs_hash_ctx_t hctx;
    uint8_t prefix[PQC_HBS_N] = {0};
    uint8_t idx_bytes[PQC_HBS_N] = {0};
    prefix[n - 1u] = 2;
    hbs_u32_to_be(idx_bytes + n - 8u, (uint32_t)(global_q >> 32));
    hbs_u32_to_be(idx_bytes + n - 4u, (uint32_t)(global_q & 0xFFFFFFFFu));

    hbs_hash_init(&hctx, alg);
    hbs_hash_update(&hctx, prefix, n);
    hbs_hash_update(&hctx, r, n);
    hbs_hash_update(&hctx, root, n);
    hbs_hash_update(&hctx, idx_bytes, n);
    if (msg && msglen > 0) {
        hbs_hash_update(&hctx, msg, msglen);
    }
    hbs_hash_final(&hctx, out, NULL);
}

void xmss_wots_expand_digits_w16(const uint8_t *msg, uint32_t n, uint8_t digits[PQC_HBS_MAX_OTS_LEN]) {
    uint16_t csum = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint8_t hi = (uint8_t)((msg[i] >> 4) & 0x0Fu);
        uint8_t lo = (uint8_t)(msg[i] & 0x0Fu);
        digits[2 * i]     = hi;
        digits[2 * i + 1] = lo;
        csum = (uint16_t)(csum + (15u - hi) + (15u - lo));
    }
    csum = (uint16_t)(csum << 4);
    uint32_t len1 = 2u * n;
    digits[len1]     = (uint8_t)((csum >> 12) & 0x0Fu);
    digits[len1 + 1] = (uint8_t)((csum >> 8)  & 0x0Fu);
    digits[len1 + 2] = (uint8_t)((csum >> 4)  & 0x0Fu);
}

static void wots_chain(pqc_hbs_hash_t alg, uint8_t inout[PQC_HBS_N], uint32_t start, uint32_t steps,
                       const uint8_t pub_seed[PQC_HBS_N], xmss_adrs_t adrs, hbs_metrics_t *m) {
    for (uint32_t j = start; j < start + steps; j++) {
        adrs[6] = j;
        xmss_thash_f(alg, inout, inout, pub_seed, adrs, m);
    }
}

static void wots_derive_sk(pqc_hbs_hash_t alg, uint8_t sk_i[PQC_HBS_N], const uint8_t seed[PQC_HBS_N],
                           uint32_t layer, uint64_t tree_addr, uint32_t leaf_q, uint32_t chain_i,
                           hbs_metrics_t *m) {
    xmss_adrs_t adrs;
    uint8_t adrs_b[32];
    adrs_init(adrs, layer, tree_addr, 0);
    adrs[4] = leaf_q;
    adrs[5] = chain_i;
    adrs_to_bytes(adrs_b, adrs);
    xmss_prf(alg, sk_i, seed, adrs_b, m);
}

static void xmss_ltree(pqc_hbs_hash_t alg, uint8_t leaf[PQC_HBS_N],
                       uint8_t pk[PQC_HBS_MAX_OTS_LEN][PQC_HBS_N], uint32_t len,
                       const uint8_t pub_seed[PQC_HBS_N],
                       uint32_t layer, uint64_t tree_addr, uint32_t leaf_q, hbs_metrics_t *m) {
    xmss_adrs_t adrs;
    adrs_init(adrs, layer, tree_addr, 1);
    adrs[4] = leaf_q;

    uint32_t height = 0;
    while (len > 1) {
        adrs[5] = height;
        for (uint32_t i = 0; i < len / 2; i++) {
            adrs[6] = i;
            xmss_rand_hash(alg, pk[i], pk[2 * i], pk[2 * i + 1], pub_seed, adrs, m);
        }
        if (len & 1u) {
            memcpy(pk[len / 2], pk[len - 1], PQC_HBS_N);
            len = len / 2 + 1;
        } else {
            len = len / 2;
        }
        height++;
    }
    memcpy(leaf, pk[0], PQC_HBS_N);
}

void xmss_gen_leaf(uint8_t out[PQC_HBS_N], uint32_t leaf_idx, const void *vctx, hbs_metrics_t *m) {
    const xmss_tree_ctx_t *ctx = (const xmss_tree_ctx_t *)vctx;
    uint32_t len = hbs_ots_len_w4(ctx->n);
    uint8_t wots_pk[PQC_HBS_MAX_OTS_LEN][PQC_HBS_N];
    xmss_adrs_t adrs;
    adrs_init(adrs, ctx->layer, ctx->tree_addr, 0);
    adrs[4] = leaf_idx;

    for (uint32_t i = 0; i < len; i++) {
        wots_derive_sk(ctx->hash_alg, wots_pk[i], ctx->seed, ctx->layer, ctx->tree_addr, leaf_idx, i, m);
        adrs[5] = i;
        wots_chain(ctx->hash_alg, wots_pk[i], 0, 15, ctx->pub_seed, adrs, m);
    }
    xmss_ltree(ctx->hash_alg, out, wots_pk, len, ctx->pub_seed, ctx->layer, ctx->tree_addr, leaf_idx, m);
    if (m) m->leaf_calcs++;
}

void xmss_wots_sign(uint8_t sig[PQC_HBS_MAX_OTS_LEN][PQC_HBS_N],
                    const xmss_tree_ctx_t *ctx, uint32_t leaf_q,
                    const uint8_t msg_digest[PQC_HBS_N], hbs_metrics_t *m) {
    uint32_t len = hbs_ots_len_w4(ctx->n);
    uint8_t digits[PQC_HBS_MAX_OTS_LEN];
    xmss_wots_expand_digits_w16(msg_digest, ctx->n, digits);

    xmss_adrs_t adrs;
    adrs_init(adrs, ctx->layer, ctx->tree_addr, 0);
    adrs[4] = leaf_q;

    for (uint32_t i = 0; i < len; i++) {
        wots_derive_sk(ctx->hash_alg, sig[i], ctx->seed, ctx->layer, ctx->tree_addr, leaf_q, i, m);
        adrs[5] = i;
        wots_chain(ctx->hash_alg, sig[i], 0, digits[i], ctx->pub_seed, adrs, m);
    }
}

void xmss_leaf_from_sig(pqc_hbs_hash_t alg, uint8_t leaf_out[PQC_HBS_N],
                        const uint8_t pub_seed[PQC_HBS_N],
                        uint32_t layer, uint64_t tree_addr, uint32_t leaf_q,
                        const uint8_t sig[PQC_HBS_MAX_OTS_LEN][PQC_HBS_N],
                        const uint8_t msg_digest[PQC_HBS_N]) {
    uint32_t n = hbs_hash_n(alg);
    uint32_t len = hbs_ots_len_w4(n);
    uint8_t digits[PQC_HBS_MAX_OTS_LEN];
    uint8_t pk[PQC_HBS_MAX_OTS_LEN][PQC_HBS_N];
    xmss_wots_expand_digits_w16(msg_digest, n, digits);

    xmss_adrs_t adrs;
    adrs_init(adrs, layer, tree_addr, 0);
    adrs[4] = leaf_q;

    for (uint32_t i = 0; i < len; i++) {
        memcpy(pk[i], sig[i], PQC_HBS_N);
        adrs[5] = i;
        wots_chain(alg, pk[i], digits[i], 15u - digits[i], pub_seed, adrs, NULL);
    }
    xmss_ltree(alg, leaf_out, pk, len, pub_seed, layer, tree_addr, leaf_q, NULL);
}

void xmss_hash_nodes(uint8_t out[PQC_HBS_N], const uint8_t left[PQC_HBS_N], const uint8_t right[PQC_HBS_N],
                     uint32_t height, uint32_t index_at_height,
                     const void *vctx, hbs_metrics_t *m) {
    const xmss_tree_ctx_t *ctx = (const xmss_tree_ctx_t *)vctx;
    xmss_adrs_t adrs;
    adrs_init(adrs, ctx->layer, ctx->tree_addr, 2);
    adrs[5] = height - 1u;
    adrs[6] = index_at_height;
    xmss_rand_hash(ctx->hash_alg, out, left, right, ctx->pub_seed, adrs, m);
}
