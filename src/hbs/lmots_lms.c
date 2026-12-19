#include "hbs_internal.h"
#include <string.h>

/*
 * RFC 8554 / NIST SP 800-208: LM-OTS & LMS supporting all approved SP 800-208 hashes.
 */

void lmots_expand_digits_w4(const uint8_t *Q, uint32_t n, uint8_t digits[PQC_HBS_MAX_OTS_LEN]) {
    uint16_t sum = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint8_t hi = (uint8_t)((Q[i] >> 4) & 0x0Fu);
        uint8_t lo = (uint8_t)(Q[i] & 0x0Fu);
        digits[2 * i]     = hi;
        digits[2 * i + 1] = lo;
        sum = (uint16_t)(sum + (15u - hi) + (15u - lo));
    }
    uint16_t cksum = (uint16_t)(sum << 4);
    uint32_t u = 2u * n;
    digits[u]     = (uint8_t)((cksum >> 12) & 0x0Fu);
    digits[u + 1] = (uint8_t)((cksum >> 8)  & 0x0Fu);
    digits[u + 2] = (uint8_t)((cksum >> 4)  & 0x0Fu);
}

static void lmots_derive_secret(pqc_hbs_hash_t alg, uint8_t x[PQC_HBS_N], const uint8_t I[16], uint32_t q,
                                uint16_t i, const uint8_t seed[PQC_HBS_N], hbs_metrics_t *m) {
    uint32_t n = hbs_hash_n(alg);
    uint8_t buf[16 + 4 + 2 + 1 + PQC_HBS_N];
    memcpy(buf, I, 16);
    hbs_u32_to_be(buf + 16, q);
    hbs_u16_to_be(buf + 20, i);
    buf[22] = 0xFF;
    memcpy(buf + 23, seed, n);
    hbs_hash_oneshot(alg, x, buf, 23u + n, m);
}

static void lmots_chain_step(pqc_hbs_hash_t alg, uint8_t tmp[PQC_HBS_N], const uint8_t I[16], uint32_t q,
                             uint16_t i, uint8_t start_j, uint8_t end_j, hbs_metrics_t *m) {
    uint32_t n = hbs_hash_n(alg);
    uint8_t buf[16 + 4 + 2 + 1 + PQC_HBS_N];
    memcpy(buf, I, 16);
    hbs_u32_to_be(buf + 16, q);
    hbs_u16_to_be(buf + 20, i);
    for (uint8_t j = start_j; j < end_j; j++) {
        buf[22] = j;
        memcpy(buf + 23, tmp, n);
        hbs_hash_oneshot(alg, tmp, buf, 23u + n, m);
    }
}

void lmots_gen_pk(pqc_hbs_hash_t alg, uint8_t K[PQC_HBS_N], const uint8_t I[16], uint32_t q,
                  const uint8_t seed[PQC_HBS_N], hbs_metrics_t *m) {
    uint32_t n = hbs_hash_n(alg);
    uint32_t p = hbs_ots_len_w4(n);
    hbs_hash_ctx_t hctx;
    uint8_t header[16 + 4 + 2];
    memcpy(header, I, 16);
    hbs_u32_to_be(header + 16, q);
    hbs_u16_to_be(header + 20, LMS_D_PBLC);

    hbs_hash_init(&hctx, alg);
    hbs_hash_update(&hctx, header, sizeof(header));

    for (uint16_t i = 0; i < (uint16_t)p; i++) {
        uint8_t y[PQC_HBS_N];
        lmots_derive_secret(alg, y, I, q, i, seed, m);
        lmots_chain_step(alg, y, I, q, i, 0, 15, m);
        hbs_hash_update(&hctx, y, n);
    }
    hbs_hash_final(&hctx, K, m);
}

static void lmots_hash_msg(pqc_hbs_hash_t alg, uint8_t Q[PQC_HBS_N], const uint8_t I[16], uint32_t q,
                           const uint8_t C[PQC_HBS_N], const uint8_t *msg, size_t msglen,
                           hbs_metrics_t *m) {
    uint32_t n = hbs_hash_n(alg);
    hbs_hash_ctx_t hctx;
    uint8_t header[16 + 4 + 2];
    memcpy(header, I, 16);
    hbs_u32_to_be(header + 16, q);
    hbs_u16_to_be(header + 20, LMS_D_MESG);

    hbs_hash_init(&hctx, alg);
    hbs_hash_update(&hctx, header, sizeof(header));
    hbs_hash_update(&hctx, C, n);
    if (msg && msglen > 0) {
        hbs_hash_update(&hctx, msg, msglen);
    }
    hbs_hash_final(&hctx, Q, m);
}

void lmots_sign(pqc_hbs_hash_t alg, uint8_t sig[PQC_HBS_MAX_OTS_LEN][PQC_HBS_N],
                const uint8_t I[16], uint32_t q, const uint8_t seed[PQC_HBS_N],
                const uint8_t C[PQC_HBS_N], const uint8_t *msg, size_t msglen,
                hbs_metrics_t *m) {
    uint32_t n = hbs_hash_n(alg);
    uint32_t p = hbs_ots_len_w4(n);
    uint8_t Q[PQC_HBS_N];
    uint8_t digits[PQC_HBS_MAX_OTS_LEN];
    lmots_hash_msg(alg, Q, I, q, C, msg, msglen, m);
    lmots_expand_digits_w4(Q, n, digits);

    for (uint16_t i = 0; i < (uint16_t)p; i++) {
        lmots_derive_secret(alg, sig[i], I, q, i, seed, m);
        lmots_chain_step(alg, sig[i], I, q, i, 0, digits[i], m);
    }
}

void lmots_pk_from_sig(pqc_hbs_hash_t alg, uint8_t K[PQC_HBS_N],
                       const uint8_t I[16], uint32_t q,
                       const uint8_t C[PQC_HBS_N], const uint8_t sig[PQC_HBS_MAX_OTS_LEN][PQC_HBS_N],
                       const uint8_t *msg, size_t msglen) {
    uint32_t n = hbs_hash_n(alg);
    uint32_t p = hbs_ots_len_w4(n);
    uint8_t Q[PQC_HBS_N];
    uint8_t digits[PQC_HBS_MAX_OTS_LEN];
    lmots_hash_msg(alg, Q, I, q, C, msg, msglen, NULL);
    lmots_expand_digits_w4(Q, n, digits);

    hbs_hash_ctx_t hctx;
    uint8_t header[16 + 4 + 2];
    memcpy(header, I, 16);
    hbs_u32_to_be(header + 16, q);
    hbs_u16_to_be(header + 20, LMS_D_PBLC);

    hbs_hash_init(&hctx, alg);
    hbs_hash_update(&hctx, header, sizeof(header));

    for (uint16_t i = 0; i < (uint16_t)p; i++) {
        uint8_t tmp[PQC_HBS_N];
        memcpy(tmp, sig[i], PQC_HBS_N);
        lmots_chain_step(alg, tmp, I, q, i, digits[i], 15, NULL);
        hbs_hash_update(&hctx, tmp, n);
    }
    hbs_hash_final(&hctx, K, NULL);
}

void lms_leaf_from_ots_pk(pqc_hbs_hash_t alg, uint8_t out[PQC_HBS_N], const uint8_t I[16], uint32_t h,
                          uint32_t leaf_q, const uint8_t K[PQC_HBS_N]) {
    uint32_t n = hbs_hash_n(alg);
    uint8_t buf[16 + 4 + 2 + PQC_HBS_N];
    uint32_t r = (1u << h) + leaf_q;
    memcpy(buf, I, 16);
    hbs_u32_to_be(buf + 16, r);
    hbs_u16_to_be(buf + 20, LMS_D_LEAF);
    memcpy(buf + 22, K, n);
    hbs_hash_oneshot(alg, out, buf, 22u + n, NULL);
}

void lms_gen_leaf(uint8_t out[PQC_HBS_N], uint32_t leaf_idx, const void *vctx, hbs_metrics_t *m) {
    const lms_tree_ctx_t *ctx = (const lms_tree_ctx_t *)vctx;
    uint8_t K[PQC_HBS_N];
    lmots_gen_pk(ctx->hash_alg, K, ctx->I, leaf_idx, ctx->seed, m);
    uint8_t buf[16 + 4 + 2 + PQC_HBS_N];
    uint32_t r = (1u << ctx->h) + leaf_idx;
    memcpy(buf, ctx->I, 16);
    hbs_u32_to_be(buf + 16, r);
    hbs_u16_to_be(buf + 20, LMS_D_LEAF);
    memcpy(buf + 22, K, ctx->n);
    hbs_hash_oneshot(ctx->hash_alg, out, buf, 22u + ctx->n, m);
    if (m) m->leaf_calcs++;
}

void lms_hash_nodes(uint8_t out[PQC_HBS_N], const uint8_t left[PQC_HBS_N], const uint8_t right[PQC_HBS_N],
                    uint32_t height, uint32_t index_at_height,
                    const void *vctx, hbs_metrics_t *m) {
    const lms_tree_ctx_t *ctx = (const lms_tree_ctx_t *)vctx;
    uint32_t level_from_root = ctx->h - height;
    uint32_t r = (1u << level_from_root) + index_at_height;
    uint8_t buf[16 + 4 + 2 + 2 * PQC_HBS_N];
    memcpy(buf, ctx->I, 16);
    hbs_u32_to_be(buf + 16, r);
    hbs_u16_to_be(buf + 20, LMS_D_INTR);
    memcpy(buf + 22, left, ctx->n);
    memcpy(buf + 22u + ctx->n, right, ctx->n);
    hbs_hash_oneshot(ctx->hash_alg, out, buf, 22u + 2u * ctx->n, m);
}
