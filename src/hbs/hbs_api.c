#include "hbs_internal.h"
#include <string.h>

/*
 * Unified Stateful HBS Public API:
 *   - LMS    (RFC 8554 / SP 800-208, single tree h=3..16)
 *   - HSS    (RFC 8554 / SP 800-208, multi-tree L=2..3 -> total H up to 30)
 *   - XMSS   (RFC 8391 / SP 800-208, single tree h=3..16, all 7 hashes!)
 *   - XMSS^MT(RFC 8391 / SP 800-208, multi-tree d=2..12 -> total H=20, 40, 60!)
 * All accelerated by the pure C11 BDS engine.
 */

static uint32_t normalize_bds_k(uint32_t h, uint32_t req_k) {
    uint32_t k = req_k;
    if (k > PQC_HBS_MAX_K) k = PQC_HBS_MAX_K;
    if (k + 2u > h) k = (h >= 2u) ? (h - 2u) : 0u;
    if (((h - k) & 1u) != 0u) {
        if (k > 1u) k--;
        else if (k + 1u + 2u <= h) k++;
        else k = 1u;
    }
    return k;
}

static int is_xmss_family(pqc_hbs_scheme_t sc) {
    return (sc == PQC_HBS_XMSS || sc == PQC_HBS_XMSSMT);
}

/* Pull random bytes from user's FRNG/TRNG hook if registered, else OS CSPRNG */
static int hbs_rng_bytes(const pqc_hbs_ctx_t *ctx, uint8_t *out, size_t len) {
    if (ctx && ctx->rng_hook) {
        return (ctx->rng_hook(out, len, ctx->rng_user_ctx) == PQC_OK)
                   ? PQC_OK
                   : PQC_ERR_FRNG_HOOK_FAILED;
    }
    return pqc_randombytes(out, len);
}

static void derive_lms_layer_keys(pqc_hbs_hash_t alg, uint8_t out_seed[PQC_HBS_N], uint8_t out_I[16],
                                  const uint8_t master_seed[PQC_HBS_N], uint32_t layer, uint64_t tree_idx,
                                  const uint8_t root_I[16], uint32_t top_layer) {
    if (layer == top_layer && tree_idx == 0) {
        memcpy(out_seed, master_seed, PQC_HBS_N);
        memcpy(out_I, root_I, 16);
        return;
    }
    uint8_t in[PQC_HBS_N + 12];
    memcpy(in, master_seed, PQC_HBS_N);
    hbs_u32_to_be(in + PQC_HBS_N, layer);
    hbs_u32_to_be(in + PQC_HBS_N + 4, (uint32_t)(tree_idx >> 32));
    hbs_u32_to_be(in + PQC_HBS_N + 8, (uint32_t)(tree_idx & 0xFFFFFFFFu));
    hbs_hash_oneshot(alg, out_seed, in, sizeof(in), NULL);

    uint8_t in_I[sizeof(in) + 1];
    memcpy(in_I, in, sizeof(in));
    in_I[sizeof(in)] = 0xA5;
    uint8_t digest[PQC_HBS_N];
    hbs_hash_oneshot(alg, digest, in_I, sizeof(in_I), NULL);
    memcpy(out_I, digest, 16);
}

/* Build BDS state & root for layer `l` at tree index `tree_idx` */
static int build_layer_tree(pqc_hbs_ctx_t *ctx, uint32_t l, uint64_t tree_idx) {
    ctx->layer_tree_idx[l] = tree_idx;

    if (ctx->reseed_mode == PQC_HBS_RESEED_FRESH) {
        /* Wipe previous exhausted subtree's seed and draw a fresh independent seed from FRNG/CSPRNG */
        pqc_zeroize(ctx->layer_seed[l], PQC_HBS_N);
        int rng_rc = hbs_rng_bytes(ctx, ctx->layer_seed[l], PQC_HBS_N);
        if (rng_rc != PQC_OK) {
            return rng_rc;
        }
        if (!is_xmss_family(ctx->scheme)) {
            rng_rc = hbs_rng_bytes(ctx, ctx->layer_I[l], 16);
            if (rng_rc != PQC_OK) {
                pqc_zeroize(ctx->layer_seed[l], PQC_HBS_N);
                return rng_rc;
            }
            if (l == ctx->levels - 1u && tree_idx == 0) {
                memcpy(ctx->I, ctx->layer_I[l], 16);
            }
        }
    } else {
        if (is_xmss_family(ctx->scheme)) {
            memcpy(ctx->layer_seed[l], ctx->seed, PQC_HBS_N);
        } else {
            derive_lms_layer_keys(ctx->hash_alg, ctx->layer_seed[l], ctx->layer_I[l],
                                  ctx->seed, l, tree_idx, ctx->I, ctx->levels - 1u);
        }
    }

    if (is_xmss_family(ctx->scheme)) {
        xmss_tree_ctx_t tctx;
        tctx.hash_alg  = ctx->hash_alg;
        tctx.n         = ctx->n;
        tctx.h         = ctx->h;
        tctx.layer     = l;
        tctx.tree_addr = tree_idx;
        memcpy(tctx.seed, ctx->layer_seed[l], PQC_HBS_N);
        memcpy(tctx.pub_seed, ctx->pub_seed, PQC_HBS_N);
        hbs_tree_ops_t ops = { xmss_gen_leaf, xmss_hash_nodes, &tctx };
        hbs_bds_init(&ctx->bds[l], ctx->layer_root[l], ctx->h, ctx->bds_k, &ops, NULL);
        pqc_zeroize(tctx.seed, sizeof(tctx.seed));
    } else {
        lms_tree_ctx_t tctx;
        tctx.hash_alg = ctx->hash_alg;
        tctx.n        = ctx->n;
        tctx.h        = ctx->h;
        memcpy(tctx.I, ctx->layer_I[l], 16);
        memcpy(tctx.seed, ctx->layer_seed[l], PQC_HBS_N);
        hbs_tree_ops_t ops = { lms_gen_leaf, lms_hash_nodes, &tctx };
        hbs_bds_init(&ctx->bds[l], ctx->layer_root[l], ctx->h, ctx->bds_k, &ops, NULL);
        pqc_zeroize(tctx.seed, sizeof(tctx.seed));
    }
    return PQC_OK;
}

/* Sign layer (l-1)'s root using layer l's next available leaf, and advance layer l's BDS state */
static int certify_child_with_layer(pqc_hbs_ctx_t *ctx, uint32_t l, int deterministic) {
    pqc_hbs_layer_sig_t *cert = &ctx->layer_cert[l];
    memset(cert, 0, sizeof(*cert));

    uint32_t leaf_q = ctx->bds[l].next_leaf;
    cert->leaf_q = leaf_q;
    cert->ots_len = ctx->ots_len;
    memcpy(cert->child_root, ctx->layer_root[l - 1u], PQC_HBS_N);
    for (uint32_t i = 0; i < ctx->h; i++) {
        memcpy(cert->auth_path[i], ctx->bds[l].auth[i], PQC_HBS_N);
    }

    if (is_xmss_family(ctx->scheme)) {
        xmss_tree_ctx_t tctx;
        tctx.hash_alg  = ctx->hash_alg;
        tctx.n         = ctx->n;
        tctx.h         = ctx->h;
        tctx.layer     = l;
        tctx.tree_addr = ctx->layer_tree_idx[l];
        memcpy(tctx.seed, ctx->layer_seed[l], PQC_HBS_N);
        memcpy(tctx.pub_seed, ctx->pub_seed, PQC_HBS_N);
        /* RFC 8391 XMSS^MT: upper layers sign child_root directly via WOTS+! */
        xmss_wots_sign(cert->ots_sig, &tctx, leaf_q, cert->child_root, NULL);
        hbs_tree_ops_t ops = { xmss_gen_leaf, xmss_hash_nodes, &tctx };
        hbs_bds_step(&ctx->bds[l], &ops, NULL, 0);
        pqc_zeroize(tctx.seed, sizeof(tctx.seed));
    } else {
        memcpy(cert->I, ctx->layer_I[l], 16);
        if (deterministic && ctx->reseed_mode == PQC_HBS_RESEED_DERIVED) {
            uint8_t c_in[PQC_HBS_N + 12];
            memcpy(c_in, ctx->seed, PQC_HBS_N);
            hbs_u32_to_be(c_in + PQC_HBS_N, 0x48535343u);
            hbs_u32_to_be(c_in + PQC_HBS_N + 4, l);
            hbs_u32_to_be(c_in + PQC_HBS_N + 8, (uint32_t)ctx->layer_tree_idx[l - 1u]);
            hbs_hash_oneshot(ctx->hash_alg, cert->C_or_r, c_in, sizeof(c_in), NULL);
        } else {
            int rng_rc = hbs_rng_bytes(ctx, cert->C_or_r, ctx->n);
            if (rng_rc != PQC_OK) {
                return rng_rc;
            }
        }
        lmots_sign(ctx->hash_alg, cert->ots_sig, cert->I, leaf_q, ctx->layer_seed[l],
                   cert->C_or_r, cert->child_root, ctx->n, NULL);
        lms_tree_ctx_t tctx;
        tctx.hash_alg = ctx->hash_alg;
        tctx.n        = ctx->n;
        tctx.h        = ctx->h;
        memcpy(tctx.I, cert->I, 16);
        memcpy(tctx.seed, ctx->layer_seed[l], PQC_HBS_N);
        hbs_tree_ops_t ops = { lms_gen_leaf, lms_hash_nodes, &tctx };
        hbs_bds_step(&ctx->bds[l], &ops, NULL, 0);
        pqc_zeroize(tctx.seed, sizeof(tctx.seed));
    }
    return PQC_OK;
}

/* Recursively rollover exhausted subtree at layer l (and parent layers if also exhausted) */
static int rollover_layer(pqc_hbs_ctx_t *ctx, uint32_t l, int deterministic, uint32_t *out_rolled) {
    uint32_t rolled = 1;
    uint32_t leaves_per_tree = 1u << ctx->h;

    if (l + 1u < ctx->levels && ctx->bds[l + 1u].next_leaf >= leaves_per_tree) {
        uint32_t parent_rolled = 0;
        int prc = rollover_layer(ctx, l + 1u, deterministic, &parent_rolled);
        if (prc != PQC_OK) return prc;
        rolled += parent_rolled;
    }

    int rc = build_layer_tree(ctx, l, ctx->layer_tree_idx[l] + 1u);
    if (rc != PQC_OK) return rc;
    if (l + 1u < ctx->levels) {
        rc = certify_child_with_layer(ctx, l + 1u, deterministic);
        if (rc != PQC_OK) return rc;
    }
    if (out_rolled) *out_rolled = rolled;
    return PQC_OK;
}

static int hbs_init_core(pqc_hbs_ctx_t *ctx,
                         pqc_hbs_scheme_t scheme, pqc_hbs_hash_t hash_alg,
                         uint32_t h, uint32_t levels, uint32_t bds_k,
                         pqc_hbs_reseed_mode_t reseed_mode,
                         pqc_hbs_rng_hook_fn rng_hook, void *rng_user_ctx,
                         pqc_hbs_persist_hook_fn persist_hook, void *persist_user_ctx,
                         const uint8_t seed[PQC_HBS_N], const uint8_t pub_seed[PQC_HBS_N],
                         int deterministic) {
    if (!ctx || !seed || !pub_seed) return PQC_ERR_NULL_PTR;
    if (h < 3 || h > PQC_HBS_MAX_H) return PQC_ERR_HBS_INVALID_HEIGHT;
    if (reseed_mode != PQC_HBS_RESEED_DERIVED && reseed_mode != PQC_HBS_RESEED_FRESH) {
        return PQC_ERR_HBS_INVALID_RESEED;
    }
    if (hash_alg < PQC_HBS_HASH_SHA256_256 || hash_alg > PQC_HBS_HASH_SHAKE256_512) {
        return PQC_ERR_HBS_INVALID_HASH;
    }

    if (scheme == PQC_HBS_LMS || scheme == PQC_HBS_XMSS) {
        levels = 1u;
    }
    int dim_rc = hbs_validate_scheme_dims(scheme, h, levels);
    if (dim_rc != PQC_OK) return dim_rc;

    /* Respect compile-time hash availability (PQC_HBS_N, PQC_ENABLE_SHA512, PQC_ENABLE_FIPS202) */
#if !PQC_ENABLE_SHA512
    if (hash_alg == PQC_HBS_HASH_SHA512_512) return PQC_ERR_HBS_INVALID_HASH;
#endif
#if !PQC_ENABLE_FIPS202
    if (hash_alg == PQC_HBS_HASH_SHAKE256_256 || hash_alg == PQC_HBS_HASH_SHAKE256_192 ||
        hash_alg == PQC_HBS_HASH_SHAKE128_256 || hash_alg == PQC_HBS_HASH_SHAKE256_512) {
        return PQC_ERR_HBS_INVALID_HASH;
    }
#endif
#if PQC_HBS_N < 64
    if (hash_alg == PQC_HBS_HASH_SHA512_512 || hash_alg == PQC_HBS_HASH_SHAKE256_512) {
        return PQC_ERR_HBS_INVALID_HASH;
    }
#endif

    /* LMS/HSS only allow 24B/32B hashes per SP 800-208; XMSS/XMSS^MT allow all 7 */
    if (!is_xmss_family(scheme) &&
        (hash_alg == PQC_HBS_HASH_SHA512_512 || hash_alg == PQC_HBS_HASH_SHAKE128_256 || hash_alg == PQC_HBS_HASH_SHAKE256_512)) {
        return PQC_ERR_HBS_INVALID_HASH;
    }

    uint32_t total_h = h * levels;

    memset(ctx, 0, sizeof(*ctx));
    ctx->scheme           = scheme;
    ctx->hash_alg         = hash_alg;
    ctx->n                = hbs_hash_n(hash_alg);
    ctx->ots_len          = hbs_ots_len_w4(ctx->n);
    ctx->h                = h;
    ctx->total_h          = total_h;
    ctx->levels           = levels;
    ctx->w                = 4;
    ctx->bds_k            = normalize_bds_k(h, bds_k);
    ctx->q                = 0;
    ctx->max_sigs         = (total_h >= 63u) ? (~0ULL) : (1ULL << total_h);
    ctx->reseed_mode      = reseed_mode;
    ctx->rng_hook         = rng_hook;
    ctx->rng_user_ctx     = rng_user_ctx;
    ctx->persist_hook     = persist_hook;
    ctx->persist_user_ctx = persist_user_ctx;

    memcpy(ctx->seed, seed, PQC_HBS_N);
    memcpy(ctx->pub_seed, pub_seed, PQC_HBS_N);
    memcpy(ctx->I, ctx->pub_seed, 16);

    /* Initialize from top layer (levels - 1) down to bottom layer (0) */
    for (int l = (int)levels - 1; l >= 0; l--) {
        int rc = build_layer_tree(ctx, (uint32_t)l, 0);
        if (rc != PQC_OK) {
            pqc_zeroize(ctx, sizeof(*ctx));
            return rc;
        }
        if (l == (int)levels - 1) {
            memcpy(ctx->root, ctx->layer_root[l], PQC_HBS_N);
        } else {
            rc = certify_child_with_layer(ctx, (uint32_t)l + 1u, deterministic);
            if (rc != PQC_OK) {
                pqc_zeroize(ctx, sizeof(*ctx));
                return rc;
            }
        }
    }

    return PQC_OK;
}

int pqc_hbs_init_derand_ex(pqc_hbs_ctx_t *ctx, pqc_hbs_scheme_t scheme, pqc_hbs_hash_t hash_alg,
                           uint32_t h, uint32_t levels, uint32_t bds_k,
                           const uint8_t seed[PQC_HBS_N], const uint8_t pub_seed[PQC_HBS_N]) {
    return hbs_init_core(ctx, scheme, hash_alg, h, levels, bds_k,
                         PQC_HBS_RESEED_DERIVED, NULL, NULL, NULL, NULL,
                         seed, pub_seed, 1);
}

static pqc_hbs_hash_base_t base_from_hash_alg(pqc_hbs_hash_t alg) {
    switch (alg) {
        case PQC_HBS_HASH_SHA256_256:
        case PQC_HBS_HASH_SHA256_192:
            return PQC_HBS_BASE_SHA256;
        case PQC_HBS_HASH_SHAKE256_256:
        case PQC_HBS_HASH_SHAKE256_192:
        case PQC_HBS_HASH_SHAKE256_512:
            return PQC_HBS_BASE_SHAKE256;
        case PQC_HBS_HASH_SHA512_512:
            return PQC_HBS_BASE_SHA512;
        case PQC_HBS_HASH_SHAKE128_256:
            return PQC_HBS_BASE_SHAKE128;
        default:
            return PQC_HBS_BASE_UNSPECIFIED;
    }
}

int pqc_hbs_resolve_hash(pqc_hbs_scheme_t scheme,
                         pqc_hbs_hash_base_t base,
                         uint32_t n_bytes,
                         pqc_hbs_hash_t *out_hash) {
    if (!out_hash) return PQC_ERR_NULL_PTR;
    if (scheme < PQC_HBS_LMS || scheme > PQC_HBS_XMSSMT) {
        return PQC_ERR_HBS_INVALID_SCHEME;
    }

    pqc_hbs_hash_t resolved;
    switch (base) {
        case PQC_HBS_BASE_SHA256:
            if (n_bytes == 0u || n_bytes == 32u)      resolved = PQC_HBS_HASH_SHA256_256;
            else if (n_bytes == 24u)                  resolved = PQC_HBS_HASH_SHA256_192;
            else return PQC_ERR_HBS_INVALID_HASH;
            break;
        case PQC_HBS_BASE_SHAKE256:
#if !PQC_ENABLE_FIPS202
            return PQC_ERR_HBS_INVALID_HASH;
#else
            if (n_bytes == 0u || n_bytes == 32u)      resolved = PQC_HBS_HASH_SHAKE256_256;
            else if (n_bytes == 24u)                  resolved = PQC_HBS_HASH_SHAKE256_192;
#if PQC_HBS_N >= 64
            else if (n_bytes == 64u && is_xmss_family(scheme)) resolved = PQC_HBS_HASH_SHAKE256_512;
#endif
            else return PQC_ERR_HBS_INVALID_HASH;
            break;
#endif
        case PQC_HBS_BASE_SHA512:
#if !PQC_ENABLE_SHA512 || (PQC_HBS_N < 64)
            return PQC_ERR_HBS_INVALID_HASH;
#else
            if (!is_xmss_family(scheme)) return PQC_ERR_HBS_INVALID_HASH;
            if (n_bytes == 0u || n_bytes == 64u)      resolved = PQC_HBS_HASH_SHA512_512;
            else return PQC_ERR_HBS_INVALID_HASH;
            break;
#endif
        case PQC_HBS_BASE_SHAKE128:
#if !PQC_ENABLE_FIPS202
            return PQC_ERR_HBS_INVALID_HASH;
#else
            if (!is_xmss_family(scheme)) return PQC_ERR_HBS_INVALID_HASH;
            if (n_bytes == 0u || n_bytes == 32u)      resolved = PQC_HBS_HASH_SHAKE128_256;
            else return PQC_ERR_HBS_INVALID_HASH;
            break;
#endif
        default:
            return PQC_ERR_HBS_INVALID_HASH;
    }

    *out_hash = resolved;
    return PQC_OK;
}

int pqc_hbs_init_derand_by_hash_m(pqc_hbs_ctx_t *ctx,
                                  pqc_hbs_scheme_t scheme,
                                  pqc_hbs_hash_base_t base,
                                  uint32_t n_bytes,
                                  uint32_t h,
                                  uint32_t levels,
                                  uint32_t bds_k,
                                  const uint8_t seed[PQC_HBS_N],
                                  const uint8_t pub_seed[PQC_HBS_N]) {
    if (!ctx || !seed || !pub_seed) return PQC_ERR_NULL_PTR;
    pqc_hbs_hash_t resolved;
    int rc = pqc_hbs_resolve_hash(scheme, base, n_bytes, &resolved);
    if (rc != PQC_OK) return rc;
    return pqc_hbs_init_derand_ex(ctx, scheme, resolved, h, levels, bds_k, seed, pub_seed);
}

int pqc_hbs_init_by_hash_m(pqc_hbs_ctx_t *ctx,
                           pqc_hbs_scheme_t scheme,
                           pqc_hbs_hash_base_t base,
                           uint32_t n_bytes,
                           uint32_t h,
                           uint32_t levels,
                           uint32_t bds_k) {
    if (!ctx) return PQC_ERR_NULL_PTR;
    pqc_hbs_hash_t resolved;
    int rc = pqc_hbs_resolve_hash(scheme, base, n_bytes, &resolved);
    if (rc != PQC_OK) return rc;
    return pqc_hbs_init_ex(ctx, scheme, resolved, h, levels, bds_k);
}

int pqc_hbs_init_with_opts(pqc_hbs_ctx_t *ctx, const pqc_hbs_init_opts_t *opts) {
    if (!ctx || !opts) return PQC_ERR_NULL_PTR;

    /* Resolve decoupled (hash_base, n_bytes) or optional n_bytes override on hash_alg */
    pqc_hbs_hash_t effective_hash = opts->hash_alg;
    if (opts->hash_base != PQC_HBS_BASE_UNSPECIFIED) {
        int hrc = pqc_hbs_resolve_hash(opts->scheme, opts->hash_base, opts->n_bytes, &effective_hash);
        if (hrc != PQC_OK) return hrc;
    } else if (opts->n_bytes != 0u) {
        pqc_hbs_hash_base_t derived_base = base_from_hash_alg(opts->hash_alg);
        int hrc = pqc_hbs_resolve_hash(opts->scheme, derived_base, opts->n_bytes, &effective_hash);
        if (hrc != PQC_OK) return hrc;
    }

    uint8_t seed[PQC_HBS_N], pub_seed[PQC_HBS_N];
    int rc;
    if (opts->rng_hook) {
        rc = (opts->rng_hook(seed, PQC_HBS_N, opts->rng_user_ctx) == PQC_OK &&
              opts->rng_hook(pub_seed, PQC_HBS_N, opts->rng_user_ctx) == PQC_OK)
                 ? PQC_OK
                 : PQC_ERR_FRNG_HOOK_FAILED;
    } else {
        rc = (pqc_randombytes(seed, PQC_HBS_N) == PQC_OK &&
              pqc_randombytes(pub_seed, PQC_HBS_N) == PQC_OK)
                 ? PQC_OK
                 : PQC_ERR_RNG_FAILED;
    }
    if (rc != PQC_OK) {
        pqc_zeroize(seed, sizeof(seed));
        return rc;
    }

    rc = hbs_init_core(ctx, opts->scheme, effective_hash, opts->h, opts->levels, opts->bds_k,
                       opts->reseed_mode, opts->rng_hook, opts->rng_user_ctx,
                       opts->persist_hook, opts->persist_user_ctx,
                       seed, pub_seed, 0);
    pqc_zeroize(seed, sizeof(seed));
    if (rc != PQC_OK) return rc;

    /* Automatically persist initial q=0 key + full BDS state if persist_hook was provided */
#if PQC_ENABLE_HBS_PERSIST
    if (ctx->persist_hook != NULL) {
        rc = pqc_hbs_persist_now(ctx);
        if (rc != PQC_OK) {
            pqc_zeroize(ctx, sizeof(*ctx));
            return rc;
        }
    }
#endif
    return PQC_OK;
}

int pqc_hbs_init_derand(pqc_hbs_ctx_t *ctx, pqc_hbs_scheme_t scheme,
                        uint32_t h, uint32_t levels, uint32_t bds_k,
                        const uint8_t seed[PQC_HBS_N], const uint8_t pub_seed[PQC_HBS_N]) {
    return pqc_hbs_init_derand_ex(ctx, scheme, PQC_HBS_HASH_SHA256_256, h, levels, bds_k, seed, pub_seed);
}

int pqc_hbs_init_ex(pqc_hbs_ctx_t *ctx, pqc_hbs_scheme_t scheme, pqc_hbs_hash_t hash_alg,
                    uint32_t h, uint32_t levels, uint32_t bds_k) {
    if (!ctx) return PQC_ERR_NULL_PTR;
    uint8_t seed[PQC_HBS_N], pub_seed[PQC_HBS_N];
    if (pqc_randombytes(seed, PQC_HBS_N) != PQC_OK) return PQC_ERR_RNG_FAILED;
    if (pqc_randombytes(pub_seed, PQC_HBS_N) != PQC_OK) return PQC_ERR_RNG_FAILED;
    int rc = pqc_hbs_init_derand_ex(ctx, scheme, hash_alg, h, levels, bds_k, seed, pub_seed);
    pqc_zeroize(seed, sizeof(seed));
    return rc;
}

int pqc_hbs_init(pqc_hbs_ctx_t *ctx, pqc_hbs_scheme_t scheme,
                 uint32_t h, uint32_t levels, uint32_t bds_k) {
    return pqc_hbs_init_ex(ctx, scheme, PQC_HBS_HASH_SHA256_256, h, levels, bds_k);
}

#if PQC_ENABLE_HBS_TRACE
int pqc_hbs_tree_snapshot(const pqc_hbs_ctx_t *ctx, int layer_idx, pqc_hbs_tree_snapshot_t *snap) {
    if (!ctx || !snap) return PQC_ERR_NULL_PTR;
    if (ctx->h > (PQC_HBS_MAX_NODES >= 64 ? 5u : 4u)) return PQC_ERR_HBS_INVALID_HEIGHT;
    uint32_t l = (layer_idx >= 0 && (uint32_t)layer_idx < ctx->levels) ? (uint32_t)layer_idx : 0u;

    if (is_xmss_family(ctx->scheme)) {
        xmss_tree_ctx_t tctx;
        tctx.hash_alg  = ctx->hash_alg;
        tctx.n         = ctx->n;
        tctx.h         = ctx->h;
        tctx.layer     = l;
        tctx.tree_addr = ctx->layer_tree_idx[l];
        memcpy(tctx.seed, ctx->layer_seed[l], PQC_HBS_N);
        memcpy(tctx.pub_seed, ctx->pub_seed, PQC_HBS_N);
        hbs_tree_ops_t ops = { xmss_gen_leaf, xmss_hash_nodes, &tctx };
        hbs_build_full_tree(snap, ctx->h, &ops);
        pqc_zeroize(tctx.seed, sizeof(tctx.seed));
    } else {
        lms_tree_ctx_t tctx;
        tctx.hash_alg = ctx->hash_alg;
        tctx.n        = ctx->n;
        tctx.h        = ctx->h;
        memcpy(tctx.I, ctx->layer_I[l], 16);
        memcpy(tctx.seed, ctx->layer_seed[l], PQC_HBS_N);
        hbs_tree_ops_t ops = { lms_gen_leaf, lms_hash_nodes, &tctx };
        hbs_build_full_tree(snap, ctx->h, &ops);
        pqc_zeroize(tctx.seed, sizeof(tctx.seed));
    }
    return PQC_OK;
}
#endif /* PQC_ENABLE_HBS_TRACE */

int pqc_hbs_sign_derand(pqc_hbs_ctx_t *ctx,
                        const uint8_t *msg, size_t msglen,
                        const uint8_t rand_c[PQC_HBS_N],
                        int compare_naive,
                        pqc_hbs_sig_t *sig,
                        pqc_bds_step_trace_t *trace) {
    if (!ctx || !sig || !rand_c) return PQC_ERR_NULL_PTR;
    if (ctx->q >= ctx->max_sigs) return PQC_ERR_HBS_STATE_EXHAUSTED;

    memset(sig, 0, sizeof(*sig));

    /* 1. Multi-tree rollover if bottom subtree is exhausted (updates upper layers + certs;
     *    when reseed_mode == PQC_HBS_RESEED_FRESH, draws brand-new independent FRNG seeds!) */
    uint32_t leaves_per_tree = 1u << ctx->h;
    int rollover_occurred = 0;
    uint32_t rollover_layers = 0;
    if (ctx->levels > 1u && ctx->bds[0].next_leaf >= leaves_per_tree) {
        int rrc = rollover_layer(ctx, 0, (ctx->reseed_mode == PQC_HBS_RESEED_DERIVED), &rollover_layers);
        if (rrc != PQC_OK) {
            pqc_zeroize(sig, sizeof(*sig));
            return rrc;
        }
        rollover_occurred = 1;
    }

    /* 2. Snapshot current leaf's signing coordinates, layer-0 seed & auth path BEFORE advancing state */
    uint64_t sig_global_q = ctx->q;
    uint32_t sig_leaf_q   = ctx->bds[0].next_leaf;
    uint64_t sig_tree_idx = ctx->layer_tree_idx[0];
    uint8_t  lseed[PQC_HBS_N];
    memcpy(lseed, ctx->layer_seed[0], PQC_HBS_N);

    sig->scheme            = ctx->scheme;
    sig->hash_alg          = ctx->hash_alg;
    sig->n                 = ctx->n;
    sig->h                 = ctx->h;
    sig->total_h           = ctx->total_h;
    sig->levels            = ctx->levels;
    sig->w                 = ctx->w;
    sig->global_q          = sig_global_q;
    sig->leaf_q            = sig_leaf_q;
    sig->ots_len           = ctx->ots_len;
    sig->rollover_occurred = rollover_occurred;
    sig->rollover_layers   = rollover_layers;
    memcpy(sig->I, ctx->layer_I[0], 16);
    memcpy(sig->C_or_r, rand_c, ctx->n);
    for (uint32_t i = 0; i < ctx->h; i++) {
        memcpy(sig->auth_path[i], ctx->bds[0].auth[i], PQC_HBS_N);
    }
    for (uint32_t l = 1; l < ctx->levels; l++) {
        sig->upper_certs[l] = ctx->layer_cert[l];
    }

    /* 3. Advance bottom-layer BDS state and increment global counter (q -> q+1) */
    if (is_xmss_family(ctx->scheme)) {
        xmss_tree_ctx_t tctx;
        tctx.hash_alg  = ctx->hash_alg;
        tctx.n         = ctx->n;
        tctx.h         = ctx->h;
        tctx.layer     = 0;
        tctx.tree_addr = sig_tree_idx;
        memcpy(tctx.seed, lseed, PQC_HBS_N);
        memcpy(tctx.pub_seed, ctx->pub_seed, PQC_HBS_N);
        hbs_tree_ops_t ops = { xmss_gen_leaf, xmss_hash_nodes, &tctx };
        hbs_bds_step(&ctx->bds[0], &ops, trace, compare_naive);
        pqc_zeroize(tctx.seed, sizeof(tctx.seed));
    } else {
        lms_tree_ctx_t tctx;
        tctx.hash_alg = ctx->hash_alg;
        tctx.n        = ctx->n;
        tctx.h        = ctx->h;
        memcpy(tctx.I, sig->I, 16);
        memcpy(tctx.seed, lseed, PQC_HBS_N);
        hbs_tree_ops_t ops = { lms_gen_leaf, lms_hash_nodes, &tctx };
        hbs_bds_step(&ctx->bds[0], &ops, trace, compare_naive);
        pqc_zeroize(tctx.seed, sizeof(tctx.seed));
    }
    ctx->q++;

    /* 4. NIST SP 800-208 Write-Ahead Persistence Hook:
     *    Serialize the updated private key + layer seeds + full BDS state and persist to NVSRAM
     *    STRICTLY BEFORE computing/releasing the OTS signature! */
#if PQC_ENABLE_HBS_PERSIST
    if (ctx->persist_hook != NULL) {
        int prc = pqc_hbs_persist_now(ctx);
        if (prc != PQC_OK) {
            pqc_zeroize(lseed, sizeof(lseed));
            pqc_zeroize(sig, sizeof(*sig));
            return prc;
        }
    }
#endif

    /* 5. Persistence succeeded (or hook not installed): compute & release OTS signature */
    if (is_xmss_family(ctx->scheme)) {
        uint8_t msg_hash[PQC_HBS_N];
        xmss_h_msg(ctx->hash_alg, msg_hash, sig->C_or_r, ctx->root, sig_global_q, msg, msglen);

        xmss_tree_ctx_t tctx;
        tctx.hash_alg  = ctx->hash_alg;
        tctx.n         = ctx->n;
        tctx.h         = ctx->h;
        tctx.layer     = 0;
        tctx.tree_addr = sig_tree_idx;
        memcpy(tctx.seed, lseed, PQC_HBS_N);
        memcpy(tctx.pub_seed, ctx->pub_seed, PQC_HBS_N);
        xmss_wots_sign(sig->ots_sig, &tctx, sig_leaf_q, msg_hash, NULL);
        pqc_zeroize(tctx.seed, sizeof(tctx.seed));
    } else {
        lmots_sign(ctx->hash_alg, sig->ots_sig, sig->I, sig_leaf_q, lseed,
                   sig->C_or_r, msg, msglen, NULL);
    }

    pqc_zeroize(lseed, sizeof(lseed));
    return PQC_OK;
}

int pqc_hbs_sign(pqc_hbs_ctx_t *ctx,
                 const uint8_t *msg, size_t msglen,
                 int compare_naive,
                 pqc_hbs_sig_t *sig,
                 pqc_bds_step_trace_t *trace) {
    if (!ctx || !sig) return PQC_ERR_NULL_PTR;
    if (ctx->q >= ctx->max_sigs) return PQC_ERR_HBS_STATE_EXHAUSTED;
    uint8_t rand_c[PQC_HBS_N];
    int rng_rc = hbs_rng_bytes(ctx, rand_c, PQC_HBS_N);
    if (rng_rc != PQC_OK) {
        pqc_zeroize(sig, sizeof(*sig));
        return rng_rc;
    }
    int rc = pqc_hbs_sign_derand(ctx, msg, msglen, rand_c, compare_naive, sig, trace);
    pqc_zeroize(rand_c, sizeof(rand_c));
    return rc;
}

static void climb_lms_merkle(pqc_hbs_hash_t alg,
                             uint8_t computed_root[PQC_HBS_N],
                             uint8_t climb_nodes[PQC_HBS_MAX_H + 1][PQC_HBS_N],
                             int is_right_child[PQC_HBS_MAX_H],
                             const uint8_t I[16], uint32_t h, uint32_t leaf_q,
                             const uint8_t leaf[PQC_HBS_N],
                             const uint8_t auth_path[PQC_HBS_MAX_H][PQC_HBS_N]) {
    lms_tree_ctx_t tctx;
    memset(&tctx, 0, sizeof(tctx));
    tctx.hash_alg = alg;
    tctx.n = hbs_hash_n(alg);
    tctx.h = h;
    memcpy(tctx.I, I, 16);

    uint8_t cur[PQC_HBS_N];
    memcpy(cur, leaf, PQC_HBS_N);
    if (climb_nodes) memcpy(climb_nodes[0], cur, PQC_HBS_N);

    uint32_t idx = leaf_q;
    for (uint32_t level = 0; level < h; level++) {
        uint8_t next[PQC_HBS_N];
        int right = (int)(idx & 1u);
        if (is_right_child) is_right_child[level] = right;
        idx >>= 1;
        if (right) {
            lms_hash_nodes(next, auth_path[level], cur, level + 1u, idx, &tctx, NULL);
        } else {
            lms_hash_nodes(next, cur, auth_path[level], level + 1u, idx, &tctx, NULL);
        }
        memcpy(cur, next, PQC_HBS_N);
        if (climb_nodes) memcpy(climb_nodes[level + 1u], cur, PQC_HBS_N);
    }
    memcpy(computed_root, cur, PQC_HBS_N);
}

static void climb_xmss_merkle(pqc_hbs_hash_t alg,
                              uint8_t computed_root[PQC_HBS_N],
                              uint8_t climb_nodes[PQC_HBS_MAX_H + 1][PQC_HBS_N],
                              int is_right_child[PQC_HBS_MAX_H],
                              const uint8_t pub_seed[PQC_HBS_N],
                              uint32_t layer, uint64_t tree_addr, uint32_t h, uint32_t leaf_q,
                              const uint8_t leaf[PQC_HBS_N],
                              const uint8_t auth_path[PQC_HBS_MAX_H][PQC_HBS_N]) {
    xmss_tree_ctx_t tctx;
    memset(&tctx, 0, sizeof(tctx));
    tctx.hash_alg = alg;
    tctx.n = hbs_hash_n(alg);
    tctx.h = h;
    tctx.layer = layer;
    tctx.tree_addr = tree_addr;
    memcpy(tctx.pub_seed, pub_seed, PQC_HBS_N);

    uint8_t cur[PQC_HBS_N];
    memcpy(cur, leaf, PQC_HBS_N);
    if (climb_nodes) memcpy(climb_nodes[0], cur, PQC_HBS_N);

    uint32_t idx = leaf_q;
    for (uint32_t level = 0; level < h; level++) {
        uint8_t next[PQC_HBS_N];
        int right = (int)(idx & 1u);
        if (is_right_child) is_right_child[level] = right;
        idx >>= 1;
        if (right) {
            xmss_hash_nodes(next, auth_path[level], cur, level + 1u, idx, &tctx, NULL);
        } else {
            xmss_hash_nodes(next, cur, auth_path[level], level + 1u, idx, &tctx, NULL);
        }
        memcpy(cur, next, PQC_HBS_N);
        if (climb_nodes) memcpy(climb_nodes[level + 1u], cur, PQC_HBS_N);
    }
    memcpy(computed_root, cur, PQC_HBS_N);
}

int pqc_hbs_verify(const uint8_t root[PQC_HBS_N],
                   const uint8_t pub_seed[PQC_HBS_N],
                   const uint8_t *msg, size_t msglen,
                   const pqc_hbs_sig_t *sig,
                   pqc_hbs_verify_trace_t *vtrace) {
    if (!root || !sig) return PQC_ERR_NULL_PTR;
    if (hbs_validate_scheme_dims(sig->scheme, sig->h, sig->levels) != PQC_OK) {
        return PQC_ERR_HBS_INVALID_SIG;
    }

    pqc_hbs_hash_t alg = sig->hash_alg ? sig->hash_alg : PQC_HBS_HASH_SHA256_256;
    if (alg < PQC_HBS_HASH_SHA256_256 || alg > PQC_HBS_HASH_SHAKE256_512) return PQC_ERR_HBS_INVALID_SIG;
    uint32_t n = hbs_hash_n(alg);

    pqc_hbs_verify_trace_t local_vt;
    memset(&local_vt, 0, sizeof(local_vt));
    local_vt.h = sig->h;
    local_vt.levels = sig->levels;
    local_vt.leaf_q = sig->leaf_q;
    memcpy(local_vt.expected_root, root, PQC_HBS_N);
    for (uint32_t i = 0; i < sig->h; i++) {
        memcpy(local_vt.auth_path[i], sig->auth_path[i], PQC_HBS_N);
    }

    uint8_t cur_root[PQC_HBS_N];

    if (is_xmss_family(sig->scheme)) {
        if (!pub_seed) return PQC_ERR_HBS_MISSING_PUBSEED;
        uint8_t msg_hash[PQC_HBS_N], leaf[PQC_HBS_N];
        xmss_h_msg(alg, msg_hash, sig->C_or_r, root, sig->global_q, msg, msglen);

        uint64_t tree_addr = sig->global_q >> sig->h;
        xmss_leaf_from_sig(alg, leaf, pub_seed, 0, tree_addr, sig->leaf_q, sig->ots_sig, msg_hash);
        memcpy(local_vt.recovered_leaf, leaf, PQC_HBS_N);
        climb_xmss_merkle(alg, cur_root, local_vt.climb_nodes, local_vt.is_right_child,
                          pub_seed, 0, tree_addr, sig->h, sig->leaf_q, leaf, sig->auth_path);

        /* Verify layers 1 .. levels - 1 upward to master root */
        for (uint32_t l = 1; l < sig->levels; l++) {
            const pqc_hbs_layer_sig_t *cert = &sig->upper_certs[l];
            uint32_t idx_leaf = (uint32_t)(tree_addr & ((1ULL << sig->h) - 1u));
            tree_addr >>= sig->h;

            uint8_t up_leaf[PQC_HBS_N];
            xmss_leaf_from_sig(alg, up_leaf, pub_seed, l, tree_addr, idx_leaf, cert->ots_sig, cur_root);
            if (l == sig->levels - 1u) {
                local_vt.has_top_climb = 1;
                local_vt.top_leaf_q = idx_leaf;
                for (uint32_t i = 0; i < sig->h; i++) {
                    memcpy(local_vt.top_auth_path[i], cert->auth_path[i], PQC_HBS_N);
                }
                climb_xmss_merkle(alg, cur_root, local_vt.top_climb_nodes, NULL,
                                  pub_seed, l, tree_addr, sig->h, idx_leaf, up_leaf, cert->auth_path);
            } else {
                climb_xmss_merkle(alg, cur_root, NULL, NULL,
                                  pub_seed, l, tree_addr, sig->h, idx_leaf, up_leaf, cert->auth_path);
            }
        }
    } else {
        uint8_t K[PQC_HBS_N], leaf[PQC_HBS_N];
        lmots_pk_from_sig(alg, K, sig->I, sig->leaf_q, sig->C_or_r, sig->ots_sig, msg, msglen);
        lms_leaf_from_ots_pk(alg, leaf, sig->I, sig->h, sig->leaf_q, K);
        memcpy(local_vt.recovered_leaf, leaf, PQC_HBS_N);
        climb_lms_merkle(alg, cur_root, local_vt.climb_nodes, local_vt.is_right_child,
                         sig->I, sig->h, sig->leaf_q, leaf, sig->auth_path);

        for (uint32_t l = 1; l < sig->levels; l++) {
            const pqc_hbs_layer_sig_t *cert = &sig->upper_certs[l];
            uint8_t K_up[PQC_HBS_N], leaf_up[PQC_HBS_N];
            lmots_pk_from_sig(alg, K_up, cert->I, cert->leaf_q, cert->C_or_r,
                              cert->ots_sig, cur_root, n);
            lms_leaf_from_ots_pk(alg, leaf_up, cert->I, sig->h, cert->leaf_q, K_up);
            if (l == sig->levels - 1u) {
                local_vt.has_top_climb = 1;
                local_vt.top_leaf_q = cert->leaf_q;
                for (uint32_t i = 0; i < sig->h; i++) {
                    memcpy(local_vt.top_auth_path[i], cert->auth_path[i], PQC_HBS_N);
                }
                climb_lms_merkle(alg, cur_root, local_vt.top_climb_nodes, NULL,
                                 cert->I, sig->h, cert->leaf_q, leaf_up, cert->auth_path);
            } else {
                climb_lms_merkle(alg, cur_root, NULL, NULL,
                                 cert->I, sig->h, cert->leaf_q, leaf_up, cert->auth_path);
            }
        }
    }

    int valid = (memcmp(cur_root, root, n) == 0);
    local_vt.valid = valid;
    if (vtrace) {
        *vtrace = local_vt;
    }
    return valid ? PQC_OK : PQC_ERR_VERIFY_FAILED;
}

#if PQC_ENABLE_HBS_TRACE
int pqc_hbs_simulate_reuse(const pqc_hbs_ctx_t *ctx,
                           uint32_t target_q,
                           const uint8_t *msg1, size_t msg1_len,
                           const uint8_t *msg2, size_t msg2_len,
                           pqc_hbs_reuse_report_t *report) {
    if (!ctx || !report) return PQC_ERR_NULL_PTR;
    memset(report, 0, sizeof(*report));
    report->reused_q = target_q;
    report->total_chains = ctx->ots_len;

    uint8_t c1[PQC_HBS_N], c2[PQC_HBS_N], q1[PQC_HBS_N], q2[PQC_HBS_N];
    if (pqc_randombytes(c1, PQC_HBS_N) != PQC_OK ||
        pqc_randombytes(c2, PQC_HBS_N) != PQC_OK) {
        return PQC_ERR_RNG_FAILED;
    }

    if (is_xmss_family(ctx->scheme)) {
        xmss_h_msg(ctx->hash_alg, q1, c1, ctx->root, target_q, msg1, msg1_len);
        xmss_h_msg(ctx->hash_alg, q2, c2, ctx->root, target_q, msg2, msg2_len);
        xmss_wots_expand_digits_w16(q1, ctx->n, report->msg1_digits);
        xmss_wots_expand_digits_w16(q2, ctx->n, report->msg2_digits);
    } else {
        hbs_hash_ctx_t s1, s2;
        uint8_t hdr[22];
        memcpy(hdr, ctx->layer_I[0], 16);
        hbs_u32_to_be(hdr + 16, target_q);
        hbs_u16_to_be(hdr + 20, LMS_D_MESG);

        hbs_hash_init(&s1, ctx->hash_alg);
        hbs_hash_update(&s1, hdr, 22);
        hbs_hash_update(&s1, c1, ctx->n);
        if (msg1 && msg1_len) hbs_hash_update(&s1, msg1, msg1_len);
        hbs_hash_final(&s1, q1, NULL);

        hbs_hash_init(&s2, ctx->hash_alg);
        hbs_hash_update(&s2, hdr, 22);
        hbs_hash_update(&s2, c2, ctx->n);
        if (msg2 && msg2_len) hbs_hash_update(&s2, msg2, msg2_len);
        hbs_hash_final(&s2, q2, NULL);

        lmots_expand_digits_w4(q1, ctx->n, report->msg1_digits);
        lmots_expand_digits_w4(q2, ctx->n, report->msg2_digits);
    }

    for (uint32_t i = 0; i < ctx->ots_len; i++) {
        uint8_t d1 = report->msg1_digits[i];
        uint8_t d2 = report->msg2_digits[i];
        uint8_t mn = (d1 < d2) ? d1 : d2;
        report->min_digits[i] = mn;
        if (d1 != d2) {
            report->exposed_chains++;
            report->forgery_budget += (uint32_t)((d1 > d2) ? (d1 - d2) : (d2 - d1));
        }
    }
    return PQC_OK;
}
#endif /* PQC_ENABLE_HBS_TRACE */
