#include "hbs_internal.h"
#if PQC_ENABLE_HBS_PERSIST
#include <stdlib.h>
#include <string.h>

/*
 * Portable, Endian-Safe, Integrity-Protected Serialization & Pre-Sign NVSRAM Persistence
 * for Stateful HBS (LMS / HSS / XMSS / XMSS^MT) + Complete Multi-Layer BDS State.
 *
 * Wire format ("PQCHBSK1", Version 1, Big-Endian, trailing 32-byte SHA-256 tag):
 *   - Compactly packs only active `n`, `h`, `levels`, `ots_len`, `stack_offset`,
 *     `num_treehash`, and `retain_count` (100x smaller than raw struct dump for NVSRAM!).
 *   - Never serializes runtime callback pointers (`persist_hook`, `persist_user_ctx`).
 */

#define HBS_SK_HEADER_LEN  28u
#define HBS_SK_TRAILER_LEN 32u

static inline void put_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v);
}

static inline void put_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static inline void put_u64_be(uint8_t *p, uint64_t v) {
    put_u32_be(p, (uint32_t)(v >> 32));
    put_u32_be(p + 4, (uint32_t)(v & 0xFFFFFFFFu));
}

static inline uint16_t get_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t get_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline uint64_t get_u64_be(const uint8_t *p) {
    return ((uint64_t)get_u32_be(p) << 32) | (uint64_t)get_u32_be(p + 4);
}

static int validate_ctx_params(const pqc_hbs_ctx_t *ctx) {
    if (!ctx) return 0;
    if (ctx->scheme < PQC_HBS_LMS || ctx->scheme > PQC_HBS_XMSSMT) return 0;
    if (ctx->hash_alg < PQC_HBS_HASH_SHA256_256 || ctx->hash_alg > PQC_HBS_HASH_SHAKE256_512) return 0;
    if (hbs_validate_scheme_dims(ctx->scheme, ctx->h, ctx->levels) != PQC_OK) return 0;
    if (ctx->n != hbs_hash_n(ctx->hash_alg)) return 0;
    if (ctx->ots_len != hbs_ots_len_w4(ctx->n)) return 0;
    if (ctx->bds_k > PQC_HBS_MAX_K || ctx->bds_k > ctx->h) return 0;
    if (ctx->reseed_mode != PQC_HBS_RESEED_DERIVED &&
        ctx->reseed_mode != PQC_HBS_RESEED_FRESH) return 0;

    for (uint32_t l = 0; l < ctx->levels; l++) {
        if (ctx->bds[l].stack_offset > PQC_HBS_MAX_H + 4u) return 0;
        if (ctx->bds[l].num_treehash > PQC_HBS_MAX_H) return 0;
        if (ctx->bds[l].retain_count > 16u) return 0;
    }
    return 1;
}

static size_t compute_serialized_size_internal(const pqc_hbs_ctx_t *ctx, int worst_case) {
    if (!validate_ctx_params(ctx)) return 0;

    size_t n = ctx->n;
    size_t h = ctx->h;
    size_t ots_len = ctx->ots_len;
    size_t sz = HBS_SK_HEADER_LEN;

    /* Master section: q(8) + max_sigs(8) + seed(64) + pub_seed(64) + I(16) + root(n) */
    sz += 8u + 8u + PQC_HBS_N + PQC_HBS_N + 16u + n;

    size_t max_th = (ctx->h >= ctx->bds_k) ? (size_t)(ctx->h - ctx->bds_k) : 0u;
    size_t max_ret = (ctx->bds_k >= 2u) ? (size_t)((1u << ctx->bds_k) - ctx->bds_k - 1u) : 0u;
    if (max_ret > 16u) max_ret = 16u;

    for (uint32_t l = 0; l < ctx->levels; l++) {
        size_t st_off = worst_case ? (size_t)(PQC_HBS_MAX_H + 4u) : (size_t)ctx->bds[l].stack_offset;
        size_t n_th   = worst_case ? max_th : (size_t)ctx->bds[l].num_treehash;
        size_t n_ret  = worst_case ? max_ret : (size_t)ctx->bds[l].retain_count;

        /* layer_tree_idx(8) + layer_seed(64) + layer_I(16) + layer_root(n) */
        sz += 8u + PQC_HBS_N + 16u + n;
        /* BDS header: next_leaf(4) + stack_offset(2) + num_treehash(2) + retain_count(2) */
        sz += 10u;
        /* auth(h*n) + keep(h*n) */
        sz += 2u * h * n;
        /* stack: st_off * (1B level + n B node) */
        sz += st_off * (1u + n);
        /* treehash: n_th * (height(1) + completed(1) + next_idx(4) + stack_usage(4) + node(n)) */
        sz += n_th * (10u + n);
        /* retain: n_ret * n */
        sz += n_ret * n;

        if (l >= 1u) {
            /* upper cert: leaf_q(4) + I(16) + C_or_r(n) + child_root(n) + ots_sig(ots_len*n) + auth_path(h*n) */
            sz += 4u + 16u + n + n + (ots_len * n) + (h * n);
        }
    }

    sz += HBS_SK_TRAILER_LEN;
    return sz;
}

int pqc_hbs_set_reseed_policy(pqc_hbs_ctx_t *ctx,
                              pqc_hbs_reseed_mode_t mode,
                              pqc_hbs_rng_hook_fn rng_hook,
                              void *user_ctx) {
    if (!ctx) return PQC_ERR_NULL_PTR;
    if (mode != PQC_HBS_RESEED_DERIVED && mode != PQC_HBS_RESEED_FRESH) {
        return PQC_ERR_HBS_INVALID_RESEED;
    }
    ctx->reseed_mode  = mode;
    ctx->rng_hook     = rng_hook;
    ctx->rng_user_ctx = user_ctx;
    return PQC_OK;
}

int pqc_hbs_set_persist_hook(pqc_hbs_ctx_t *ctx, pqc_hbs_persist_hook_fn hook, void *user_ctx) {
    if (!ctx) return PQC_ERR_NULL_PTR;
    ctx->persist_hook = hook;
    ctx->persist_user_ctx = user_ctx;
    return PQC_OK;
}

size_t pqc_hbs_sk_serialized_size(const pqc_hbs_ctx_t *ctx) {
    return compute_serialized_size_internal(ctx, 0);
}

size_t pqc_hbs_sk_max_serialized_size(const pqc_hbs_ctx_t *ctx) {
    return compute_serialized_size_internal(ctx, 1);
}

int pqc_hbs_sk_serialize(const pqc_hbs_ctx_t *ctx, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!ctx) return PQC_ERR_NULL_PTR;
    if (!validate_ctx_params(ctx)) return PQC_ERR_INVALID_ARG;

    size_t needed = compute_serialized_size_internal(ctx, 0);
    if (needed == 0 || needed > 0xFFFFFFFFu) return PQC_ERR_INTERNAL;
    if (out_len) *out_len = needed;
    if (!out || out_cap < needed) return PQC_ERR_BUFFER_TOO_SMALL;

    size_t n = ctx->n;
    size_t h = ctx->h;
    size_t ots_len = ctx->ots_len;
    size_t pos = 0;

    /* 28-byte Header */
    memcpy(out + pos, PQC_HBS_SK_MAGIC, 8); pos += 8;
    put_u32_be(out + pos, PQC_HBS_SK_VERSION); pos += 4;
    put_u32_be(out + pos, (uint32_t)needed); pos += 4;
    out[pos++] = (uint8_t)ctx->scheme;
    out[pos++] = (uint8_t)ctx->hash_alg;
    out[pos++] = (uint8_t)ctx->h;
    out[pos++] = (uint8_t)ctx->levels;
    out[pos++] = (uint8_t)ctx->w;
    out[pos++] = (uint8_t)ctx->bds_k;
    out[pos++] = (uint8_t)ctx->n;
    out[pos++] = (uint8_t)ctx->ots_len;
    out[pos++] = (uint8_t)ctx->reseed_mode;
    out[pos++] = 0u;
    out[pos++] = 0u;
    out[pos++] = 0u;

    /* Master Key & Global State */
    put_u64_be(out + pos, ctx->q); pos += 8;
    put_u64_be(out + pos, ctx->max_sigs); pos += 8;
    memcpy(out + pos, ctx->seed, PQC_HBS_N); pos += PQC_HBS_N;
    memcpy(out + pos, ctx->pub_seed, PQC_HBS_N); pos += PQC_HBS_N;
    memcpy(out + pos, ctx->I, 16); pos += 16;
    memcpy(out + pos, ctx->root, n); pos += n;

    /* Per-Layer State + Full BDS State + Upper-Layer Certificates */
    for (uint32_t l = 0; l < ctx->levels; l++) {
        const pqc_bds_state_t *bds = &ctx->bds[l];

        put_u64_be(out + pos, ctx->layer_tree_idx[l]); pos += 8;
        memcpy(out + pos, ctx->layer_seed[l], PQC_HBS_N); pos += PQC_HBS_N;
        memcpy(out + pos, ctx->layer_I[l], 16); pos += 16;
        memcpy(out + pos, ctx->layer_root[l], n); pos += n;

        put_u32_be(out + pos, bds->next_leaf); pos += 4;
        put_u16_be(out + pos, (uint16_t)bds->stack_offset); pos += 2;
        put_u16_be(out + pos, (uint16_t)bds->num_treehash); pos += 2;
        put_u16_be(out + pos, (uint16_t)bds->retain_count); pos += 2;

        for (size_t i = 0; i < h; i++) {
            memcpy(out + pos, bds->auth[i], n); pos += n;
        }
        for (size_t i = 0; i < h; i++) {
            memcpy(out + pos, bds->keep[i], n); pos += n;
        }
        for (uint32_t i = 0; i < bds->stack_offset; i++) {
            out[pos++] = (uint8_t)bds->stack_levels[i];
            memcpy(out + pos, bds->stack[i], n); pos += n;
        }
        for (uint32_t i = 0; i < bds->num_treehash; i++) {
            const pqc_bds_treehash_t *th = &bds->treehash[i];
            out[pos++] = (uint8_t)th->height;
            out[pos++] = (uint8_t)(th->completed ? 1u : 0u);
            put_u32_be(out + pos, th->next_idx); pos += 4;
            put_u32_be(out + pos, th->stack_usage); pos += 4;
            memcpy(out + pos, th->node, n); pos += n;
        }
        for (uint32_t i = 0; i < bds->retain_count; i++) {
            memcpy(out + pos, bds->retain[i], n); pos += n;
        }

        if (l >= 1u) {
            const pqc_hbs_layer_sig_t *cert = &ctx->layer_cert[l];
            put_u32_be(out + pos, cert->leaf_q); pos += 4;
            memcpy(out + pos, cert->I, 16); pos += 16;
            memcpy(out + pos, cert->C_or_r, n); pos += n;
            memcpy(out + pos, cert->child_root, n); pos += n;
            for (size_t c = 0; c < ots_len; c++) {
                memcpy(out + pos, cert->ots_sig[c], n); pos += n;
            }
            for (size_t i = 0; i < h; i++) {
                memcpy(out + pos, cert->auth_path[i], n); pos += n;
            }
        }
    }

    if (pos + HBS_SK_TRAILER_LEN != needed) {
        pqc_zeroize(out, needed);
        return PQC_ERR_INTERNAL;
    }

    /* 32-byte SHA-256 Integrity Trailer */
    pqc_sha256(out + pos, out, pos);
    return PQC_OK;
}

static int ensure_avail(size_t pos, size_t need, size_t limit) {
    return (need <= limit && pos <= limit - need);
}

int pqc_hbs_sk_deserialize(pqc_hbs_ctx_t *ctx, const uint8_t *in, size_t in_len) {
    if (!ctx || !in) return PQC_ERR_NULL_PTR;
    pqc_zeroize(ctx, sizeof(*ctx));

    if (in_len < HBS_SK_HEADER_LEN + HBS_SK_TRAILER_LEN) return PQC_ERR_SER_BAD_MAGIC;
    if (memcmp(in, PQC_HBS_SK_MAGIC, 8) != 0) return PQC_ERR_SER_BAD_MAGIC;

    uint32_t version = get_u32_be(in + 8);
    uint32_t total_len = get_u32_be(in + 12);
    if (version != PQC_HBS_SK_VERSION) {
        return PQC_ERR_SER_BAD_VERSION;
    }
    if ((size_t)total_len != in_len) {
        return PQC_ERR_SER_BAD_LENGTH;
    }

    /* Constant-time SHA-256 integrity verification */
    size_t payload_end = in_len - HBS_SK_TRAILER_LEN;
    uint8_t calc_tag[32];
    pqc_sha256(calc_tag, in, payload_end);
    uint8_t diff = 0;
    for (size_t i = 0; i < 32; i++) {
        diff |= (uint8_t)(calc_tag[i] ^ in[payload_end + i]);
    }
    if (diff != 0) return PQC_ERR_SER_BAD_CHECKSUM;

    size_t pos = 16;
    pqc_hbs_scheme_t scheme = (pqc_hbs_scheme_t)in[pos++];
    pqc_hbs_hash_t hash_alg = (pqc_hbs_hash_t)in[pos++];
    uint32_t h       = in[pos++];
    uint32_t levels  = in[pos++];
    uint32_t w       = in[pos++];
    uint32_t bds_k   = in[pos++];
    uint32_t n       = in[pos++];
    uint32_t ots_len = in[pos++];
    uint8_t  rmode   = in[pos++];
    uint8_t  rsv0    = in[pos++];
    uint8_t  rsv1    = in[pos++];
    uint8_t  rsv2    = in[pos++];
    if ((rmode != PQC_HBS_RESEED_DERIVED && rmode != PQC_HBS_RESEED_FRESH) ||
        rsv0 != 0u || rsv1 != 0u || rsv2 != 0u) {
        goto corrupt;
    }

    /* Validate header parameters against scheme & SP 800-208 / RFC 8391 rules */
    if (scheme < PQC_HBS_LMS || scheme > PQC_HBS_XMSSMT) goto corrupt;
    if (hash_alg < PQC_HBS_HASH_SHA256_256 || hash_alg > PQC_HBS_HASH_SHAKE256_512) goto corrupt;
    if ((scheme == PQC_HBS_LMS || scheme == PQC_HBS_HSS) &&
        (hash_alg == PQC_HBS_HASH_SHA512_512 ||
         hash_alg == PQC_HBS_HASH_SHAKE128_256 ||
         hash_alg == PQC_HBS_HASH_SHAKE256_512)) {
        goto corrupt;
    }
    if (hbs_validate_scheme_dims(scheme, h, levels) != PQC_OK) goto corrupt;
    if (w != 4u) goto corrupt;
    if (bds_k > PQC_HBS_MAX_K || bds_k > h) goto corrupt;
    if (n != hbs_hash_n(hash_alg) || ots_len != hbs_ots_len_w4(n)) goto corrupt;

    ctx->scheme   = scheme;
    ctx->hash_alg = hash_alg;
    ctx->n        = n;
    ctx->ots_len  = ots_len;
    ctx->h        = h;
    ctx->total_h  = h * levels;
    ctx->levels   = levels;
    ctx->w           = w;
    ctx->bds_k       = bds_k;
    ctx->reseed_mode = (pqc_hbs_reseed_mode_t)rmode;

    if (!ensure_avail(pos, 8u + 8u + PQC_HBS_N + PQC_HBS_N + 16u + n, payload_end)) goto corrupt;
    ctx->q        = get_u64_be(in + pos); pos += 8;
    ctx->max_sigs = get_u64_be(in + pos); pos += 8;
    uint64_t expected_max = (ctx->total_h >= 63u) ? (~0ULL) : (1ULL << ctx->total_h);
    if (ctx->max_sigs != expected_max || ctx->q > ctx->max_sigs) goto corrupt;

    memcpy(ctx->seed, in + pos, PQC_HBS_N); pos += PQC_HBS_N;
    memcpy(ctx->pub_seed, in + pos, PQC_HBS_N); pos += PQC_HBS_N;
    memcpy(ctx->I, in + pos, 16); pos += 16;
    memcpy(ctx->root, in + pos, n); pos += n;

    for (uint32_t l = 0; l < levels; l++) {
        pqc_bds_state_t *bds = &ctx->bds[l];
        bds->h = h;
        bds->k = bds_k;

        if (!ensure_avail(pos, 8u + PQC_HBS_N + 16u + n + 10u, payload_end)) goto corrupt;
        ctx->layer_tree_idx[l] = get_u64_be(in + pos); pos += 8;
        memcpy(ctx->layer_seed[l], in + pos, PQC_HBS_N); pos += PQC_HBS_N;
        memcpy(ctx->layer_I[l], in + pos, 16); pos += 16;
        memcpy(ctx->layer_root[l], in + pos, n); pos += n;

        bds->next_leaf    = get_u32_be(in + pos); pos += 4;
        bds->stack_offset = get_u16_be(in + pos); pos += 2;
        bds->num_treehash = get_u16_be(in + pos); pos += 2;
        bds->retain_count = get_u16_be(in + pos); pos += 2;

        if (bds->next_leaf > (1u << h)) goto corrupt;
        if (bds->stack_offset > PQC_HBS_MAX_H + 4u) goto corrupt;
        if (bds->num_treehash > PQC_HBS_MAX_H) goto corrupt;
        if (bds->retain_count > 16u) goto corrupt;

        if (!ensure_avail(pos, 2u * h * n, payload_end)) goto corrupt;
        for (uint32_t i = 0; i < h; i++) {
            memcpy(bds->auth[i], in + pos, n); pos += n;
        }
        for (uint32_t i = 0; i < h; i++) {
            memcpy(bds->keep[i], in + pos, n); pos += n;
        }

        if (!ensure_avail(pos, (size_t)bds->stack_offset * (1u + n), payload_end)) goto corrupt;
        for (uint32_t i = 0; i < bds->stack_offset; i++) {
            bds->stack_levels[i] = in[pos++];
            memcpy(bds->stack[i], in + pos, n); pos += n;
        }

        if (!ensure_avail(pos, (size_t)bds->num_treehash * (10u + n), payload_end)) goto corrupt;
        for (uint32_t i = 0; i < bds->num_treehash; i++) {
            pqc_bds_treehash_t *th = &bds->treehash[i];
            th->height      = (int)in[pos++];
            th->completed   = (int)(in[pos++] != 0u);
            th->next_idx    = get_u32_be(in + pos); pos += 4;
            th->stack_usage = get_u32_be(in + pos); pos += 4;
            memcpy(th->node, in + pos, n); pos += n;
        }

        if (!ensure_avail(pos, (size_t)bds->retain_count * n, payload_end)) goto corrupt;
        for (uint32_t i = 0; i < bds->retain_count; i++) {
            memcpy(bds->retain[i], in + pos, n); pos += n;
        }

        if (l >= 1u) {
            pqc_hbs_layer_sig_t *cert = &ctx->layer_cert[l];
            size_t cert_need = 4u + 16u + n + n + (size_t)ots_len * n + (size_t)h * n;
            if (!ensure_avail(pos, cert_need, payload_end)) goto corrupt;

            cert->leaf_q = get_u32_be(in + pos); pos += 4;
            cert->ots_len = ots_len;
            memcpy(cert->I, in + pos, 16); pos += 16;
            memcpy(cert->C_or_r, in + pos, n); pos += n;
            memcpy(cert->child_root, in + pos, n); pos += n;
            for (uint32_t c = 0; c < ots_len; c++) {
                memcpy(cert->ots_sig[c], in + pos, n); pos += n;
            }
            for (uint32_t i = 0; i < h; i++) {
                memcpy(cert->auth_path[i], in + pos, n); pos += n;
            }
        }
    }

    if (pos != payload_end) {
        pqc_zeroize(ctx, sizeof(*ctx));
        return PQC_ERR_SER_BAD_LENGTH;
    }

    /* Runtime hooks are never persisted; caller re-attaches via pqc_hbs_set_*() */
    ctx->persist_hook     = NULL;
    ctx->persist_user_ctx = NULL;
    ctx->rng_hook         = NULL;
    ctx->rng_user_ctx     = NULL;
    return PQC_OK;

corrupt:
    pqc_zeroize(ctx, sizeof(*ctx));
    return PQC_ERR_SER_CORRUPT_PAYLOAD;
}

int pqc_hbs_persist_now(const pqc_hbs_ctx_t *ctx) {
    if (!ctx) return PQC_ERR_NULL_PTR;
    if (!ctx->persist_hook) return PQC_ERR_HBS_NO_PERSIST_HOOK;

    size_t needed = pqc_hbs_sk_serialized_size(ctx);
    if (needed == 0) return PQC_ERR_INVALID_ARG;

    uint8_t *buf = (uint8_t *)malloc(needed);
    if (!buf) return PQC_ERR_OUT_OF_MEMORY;

    size_t actual_len = 0;
    int rc = pqc_hbs_sk_serialize(ctx, buf, needed, &actual_len);
    if (rc == PQC_OK) {
        int hook_rc = ctx->persist_hook(buf, actual_len, ctx->persist_user_ctx);
        rc = (hook_rc == PQC_OK) ? PQC_OK : PQC_ERR_HBS_PERSIST_FAILED;
    }

    pqc_zeroize(buf, needed);
    free(buf);
    return rc;
}
#else
typedef int pqc_hbs_persist_unused_tu_t;
#endif /* PQC_ENABLE_HBS_PERSIST */
