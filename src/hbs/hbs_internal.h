#ifndef HBS_INTERNAL_H
#define HBS_INTERNAL_H

#include "pqc_hbs.h"
#include <string.h>

/* RFC 8554 domain separation constants */
#define LMS_D_PBLC 0x8080u
#define LMS_D_MESG 0x8181u
#define LMS_D_LEAF 0x8282u
#define LMS_D_INTR 0x8383u

typedef struct {
    uint32_t hash_ops;
    uint32_t leaf_calcs;
} hbs_metrics_t;

/* Callback interface allowing BDS & Naive traversal to work identically for LMS, HSS, XMSS, XMSS^MT */
typedef struct {
    void (*gen_leaf)(uint8_t out[PQC_HBS_N], uint32_t leaf_idx, const void *tree_ctx, hbs_metrics_t *m);
    void (*hash_nodes)(uint8_t out[PQC_HBS_N], const uint8_t left[PQC_HBS_N], const uint8_t right[PQC_HBS_N],
                       uint32_t height, uint32_t index_at_height,
                       const void *tree_ctx, hbs_metrics_t *m);
    const void *tree_ctx;
} hbs_tree_ops_t;

static inline uint32_t hbs_hash_n(pqc_hbs_hash_t alg) {
    switch (alg) {
        case PQC_HBS_HASH_SHA256_192:
        case PQC_HBS_HASH_SHAKE256_192:
            return 24u;
        case PQC_HBS_HASH_SHA512_512:
        case PQC_HBS_HASH_SHAKE256_512:
            return 64u;
        default:
            return 32u;
    }
}

static inline uint32_t hbs_ots_len_w4(uint32_t n) {
    /* n=24 -> 51, n=32 -> 67, n=64 -> 131 (all use len2=3, ls=4 for w=4 / 16-ary) */
    return (2u * n) + 3u;
}

/* Shared RFC 8554 / RFC 8391 / NIST SP 800-208 scheme dimension validator.
 * Checks both spec limits (from pqc_check_config.h) and compile-time caps. */
static inline int hbs_validate_scheme_dims(pqc_hbs_scheme_t scheme, uint32_t h, uint32_t levels) {
    uint32_t max_h_eff;
    uint32_t max_l_eff;
    uint32_t max_total_h;

    if (h < PQC_HBS_MIN_H_TEACHING || h > PQC_HBS_MAX_H) {
        return PQC_ERR_HBS_INVALID_HEIGHT;
    }

    switch (scheme) {
        case PQC_HBS_LMS:
            if (levels != 1u) return PQC_ERR_HBS_INVALID_LAYERS;
            max_h_eff = (PQC_HBS_MAX_H < PQC_LMS_MAX_H_SPEC) ? PQC_HBS_MAX_H : PQC_LMS_MAX_H_SPEC;
            if (h > max_h_eff) return PQC_ERR_HBS_INVALID_HEIGHT;
            return PQC_OK;

        case PQC_HBS_HSS:
            max_l_eff = (PQC_HBS_MAX_LAYERS < PQC_HSS_MAX_LAYERS_SPEC)
                            ? PQC_HBS_MAX_LAYERS
                            : PQC_HSS_MAX_LAYERS_SPEC;
            if (levels < PQC_HSS_MIN_LAYERS_SPEC || levels > max_l_eff) {
                return PQC_ERR_HBS_INVALID_LAYERS;
            }
            max_h_eff = (PQC_HBS_MAX_H < PQC_LMS_MAX_H_SPEC) ? PQC_HBS_MAX_H : PQC_LMS_MAX_H_SPEC;
            if (h > max_h_eff) return PQC_ERR_HBS_INVALID_HEIGHT;
            max_total_h = PQC_HSS_MAX_TOTAL_H_SPEC;
            if (h * levels > max_total_h) return PQC_ERR_HBS_INVALID_HEIGHT;
            return PQC_OK;

        case PQC_HBS_XMSS:
            if (levels != 1u) return PQC_ERR_HBS_INVALID_LAYERS;
            max_h_eff = (PQC_HBS_MAX_H < PQC_XMSS_MAX_H_SPEC) ? PQC_HBS_MAX_H : PQC_XMSS_MAX_H_SPEC;
            if (h > max_h_eff) return PQC_ERR_HBS_INVALID_HEIGHT;
            return PQC_OK;

        case PQC_HBS_XMSSMT:
            max_l_eff = (PQC_HBS_MAX_LAYERS < PQC_XMSSMT_MAX_LAYERS_SPEC)
                            ? PQC_HBS_MAX_LAYERS
                            : PQC_XMSSMT_MAX_LAYERS_SPEC;
            if (levels < PQC_XMSSMT_MIN_LAYERS_SPEC || levels > max_l_eff) {
                return PQC_ERR_HBS_INVALID_LAYERS;
            }
            max_h_eff = (PQC_HBS_MAX_H < PQC_XMSS_MAX_H_SPEC) ? PQC_HBS_MAX_H : PQC_XMSS_MAX_H_SPEC;
            if (h > max_h_eff) return PQC_ERR_HBS_INVALID_HEIGHT;
            max_total_h = PQC_XMSSMT_MAX_TOTAL_H_SPEC;
            if (h * levels > max_total_h) return PQC_ERR_HBS_INVALID_HEIGHT;
            return PQC_OK;

        default:
            return PQC_ERR_HBS_INVALID_SCHEME;
    }
}

static inline void hbs_u32_to_be(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v >> 24);
    out[1] = (uint8_t)(v >> 16);
    out[2] = (uint8_t)(v >> 8);
    out[3] = (uint8_t)(v);
}

static inline void hbs_u16_to_be(uint8_t out[2], uint16_t v) {
    out[0] = (uint8_t)(v >> 8);
    out[1] = (uint8_t)(v);
}

/* Streaming RFC 8391 + SP 800-208 hash wrapper (respects PQC_ENABLE_SHA512 / PQC_ENABLE_FIPS202) */
typedef struct {
    pqc_hbs_hash_t   alg;
    uint32_t         n;
    pqc_sha256_ctx   sha256;
#if PQC_ENABLE_SHA512
    pqc_sha512_ctx   sha512;
#endif
#if PQC_ENABLE_FIPS202
    pqc_keccak_state shake;
#endif
} hbs_hash_ctx_t;

static inline void hbs_hash_init(hbs_hash_ctx_t *hctx, pqc_hbs_hash_t alg) {
    hctx->alg = alg;
    hctx->n = hbs_hash_n(alg);
    switch (alg) {
#if PQC_ENABLE_SHA512
        case PQC_HBS_HASH_SHA512_512:
            pqc_sha512_init(&hctx->sha512);
            break;
#endif
#if PQC_ENABLE_FIPS202
        case PQC_HBS_HASH_SHAKE128_256:
            pqc_shake128_init(&hctx->shake);
            break;
        case PQC_HBS_HASH_SHAKE256_256:
        case PQC_HBS_HASH_SHAKE256_192:
        case PQC_HBS_HASH_SHAKE256_512:
            pqc_shake256_init(&hctx->shake);
            break;
#endif
        default:
            pqc_sha256_init(&hctx->sha256);
            break;
    }
}

static inline void hbs_hash_update(hbs_hash_ctx_t *hctx, const uint8_t *data, size_t len) {
    if (!data || len == 0) return;
    switch (hctx->alg) {
#if PQC_ENABLE_SHA512
        case PQC_HBS_HASH_SHA512_512:
            pqc_sha512_update(&hctx->sha512, data, len);
            break;
#endif
#if PQC_ENABLE_FIPS202
        case PQC_HBS_HASH_SHAKE128_256:
            pqc_shake128_absorb(&hctx->shake, data, len);
            break;
        case PQC_HBS_HASH_SHAKE256_256:
        case PQC_HBS_HASH_SHAKE256_192:
        case PQC_HBS_HASH_SHAKE256_512:
            pqc_shake256_absorb(&hctx->shake, data, len);
            break;
#endif
        default:
            pqc_sha256_update(&hctx->sha256, data, len);
            break;
    }
}

static inline void hbs_hash_final(hbs_hash_ctx_t *hctx, uint8_t out[PQC_HBS_N], hbs_metrics_t *m) {
    memset(out, 0, PQC_HBS_N);
    switch (hctx->alg) {
#if PQC_ENABLE_SHA512
        case PQC_HBS_HASH_SHA512_512:
            pqc_sha512_final(&hctx->sha512, out);
            break;
#endif
#if PQC_ENABLE_FIPS202
        case PQC_HBS_HASH_SHAKE128_256:
            pqc_shake128_finalize(&hctx->shake);
            pqc_shake128_squeeze(out, hctx->n, &hctx->shake);
            break;
        case PQC_HBS_HASH_SHAKE256_256:
        case PQC_HBS_HASH_SHAKE256_192:
        case PQC_HBS_HASH_SHAKE256_512:
            pqc_shake256_finalize(&hctx->shake);
            pqc_shake256_squeeze(out, hctx->n, &hctx->shake);
            break;
#endif
        default: {
            uint8_t tmp[32];
            pqc_sha256_final(&hctx->sha256, tmp);
            memcpy(out, tmp, hctx->n);
            break;
        }
    }
    if (m) m->hash_ops++;
}

static inline void hbs_hash_oneshot(pqc_hbs_hash_t alg, uint8_t out[PQC_HBS_N],
                                    const uint8_t *data, size_t len, hbs_metrics_t *m) {
    hbs_hash_ctx_t hctx;
    hbs_hash_init(&hctx, alg);
    hbs_hash_update(&hctx, data, len);
    hbs_hash_final(&hctx, out, m);
}

/* Tree context for LMS / HSS individual tree */
typedef struct {
    pqc_hbs_hash_t hash_alg;
    uint32_t       n;
    uint32_t       h;
    uint8_t        I[16];
    uint8_t        seed[PQC_HBS_N];
} lms_tree_ctx_t;

/* Tree context for XMSS / XMSS^MT individual tree */
typedef struct {
    pqc_hbs_hash_t hash_alg;
    uint32_t       n;
    uint32_t       h;
    uint32_t       layer;
    uint64_t       tree_addr;
    uint8_t        seed[PQC_HBS_N];
    uint8_t        pub_seed[PQC_HBS_N];
} xmss_tree_ctx_t;

/* Generic BDS Engine (bds.c) */
void hbs_bds_init(pqc_bds_state_t *st, uint8_t root[PQC_HBS_N],
                  uint32_t h, uint32_t k,
                  const hbs_tree_ops_t *ops, hbs_metrics_t *m);
void hbs_bds_step(pqc_bds_state_t *st,
                  const hbs_tree_ops_t *ops,
                  pqc_bds_step_trace_t *trace,
                  int compare_naive);
void hbs_naive_auth_path(uint8_t auth_out[PQC_HBS_MAX_H][PQC_HBS_N],
                         uint32_t h, uint32_t leaf_q,
                         const hbs_tree_ops_t *ops, hbs_metrics_t *m);
void hbs_build_full_tree(pqc_hbs_tree_snapshot_t *snap,
                         uint32_t h, const hbs_tree_ops_t *ops);

/* LMS / LM-OTS primitives (lmots_lms.c) */
void lmots_expand_digits_w4(const uint8_t *Q, uint32_t n, uint8_t digits[PQC_HBS_MAX_OTS_LEN]);
void lmots_gen_pk(pqc_hbs_hash_t alg, uint8_t K[PQC_HBS_N], const uint8_t I[16], uint32_t q,
                  const uint8_t seed[PQC_HBS_N], hbs_metrics_t *m);
void lmots_sign(pqc_hbs_hash_t alg, uint8_t sig[PQC_HBS_MAX_OTS_LEN][PQC_HBS_N],
                const uint8_t I[16], uint32_t q, const uint8_t seed[PQC_HBS_N],
                const uint8_t C[PQC_HBS_N], const uint8_t *msg, size_t msglen,
                hbs_metrics_t *m);
void lmots_pk_from_sig(pqc_hbs_hash_t alg, uint8_t K[PQC_HBS_N],
                       const uint8_t I[16], uint32_t q,
                       const uint8_t C[PQC_HBS_N], const uint8_t sig[PQC_HBS_MAX_OTS_LEN][PQC_HBS_N],
                       const uint8_t *msg, size_t msglen);
void lms_gen_leaf(uint8_t out[PQC_HBS_N], uint32_t leaf_idx, const void *vctx, hbs_metrics_t *m);
void lms_hash_nodes(uint8_t out[PQC_HBS_N], const uint8_t left[PQC_HBS_N], const uint8_t right[PQC_HBS_N],
                    uint32_t height, uint32_t index_at_height,
                    const void *vctx, hbs_metrics_t *m);
void lms_leaf_from_ots_pk(pqc_hbs_hash_t alg, uint8_t out[PQC_HBS_N], const uint8_t I[16], uint32_t h,
                          uint32_t leaf_q, const uint8_t K[PQC_HBS_N]);

/* XMSS / XMSS^MT / WOTS+ primitives (xmss.c) */
void xmss_wots_expand_digits_w16(const uint8_t *msg, uint32_t n, uint8_t digits[PQC_HBS_MAX_OTS_LEN]);
void xmss_h_msg(pqc_hbs_hash_t alg, uint8_t out[PQC_HBS_N], const uint8_t r[PQC_HBS_N],
                const uint8_t root[PQC_HBS_N], uint64_t global_q,
                const uint8_t *msg, size_t msglen);
void xmss_wots_sign(uint8_t sig[PQC_HBS_MAX_OTS_LEN][PQC_HBS_N],
                    const xmss_tree_ctx_t *ctx, uint32_t leaf_q,
                    const uint8_t msg_digest[PQC_HBS_N], hbs_metrics_t *m);
void xmss_leaf_from_sig(pqc_hbs_hash_t alg, uint8_t leaf_out[PQC_HBS_N],
                        const uint8_t pub_seed[PQC_HBS_N],
                        uint32_t layer, uint64_t tree_addr, uint32_t leaf_q,
                        const uint8_t sig[PQC_HBS_MAX_OTS_LEN][PQC_HBS_N],
                        const uint8_t msg_digest[PQC_HBS_N]);
void xmss_gen_leaf(uint8_t out[PQC_HBS_N], uint32_t leaf_idx, const void *vctx, hbs_metrics_t *m);
void xmss_hash_nodes(uint8_t out[PQC_HBS_N], const uint8_t left[PQC_HBS_N], const uint8_t right[PQC_HBS_N],
                     uint32_t height, uint32_t index_at_height,
                     const void *vctx, hbs_metrics_t *m);

#endif /* HBS_INTERNAL_H */
