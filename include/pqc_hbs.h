/**
 * @file pqc_hbs.h
 * @brief Stateful Hash-Based Signatures (LMS, HSS, XMSS, XMSS^MT) with BDS acceleration,
 *        write-ahead NVSRAM persistence hooks, and independent FRNG subtree reseeding.
 *
 * References: RFC 8554 / RFC 9858 (LMS/HSS), RFC 8391 (XMSS/XMSS^MT),
 *             NIST SP 800-208, Buchmann-Dahmen-Schneider (BDS 2008).
 *
 * Include this header directly if your application only needs stateful HBS without ML-KEM.
 * Sizing macros (`PQC_HBS_N`, `PQC_HBS_MAX_H`, `PQC_HBS_MAX_LAYERS`, `PQC_HBS_MAX_K`) are
 * configured in `pqc_config.h` and can be overridden via `-D` flags to minimize SRAM usage.
 */

#ifndef PQC_HBS_H
#define PQC_HBS_H

#include "pqc_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#if PQC_ENABLE_HBS

/* ============================================================================
 * 1. Schemes, Hash Families & Decoupled M24 / M32 / M64 Width Selection
 * ============================================================================ */

/** @brief Supported stateful HBS scheme identifiers. */
typedef enum {
    PQC_HBS_LMS    = 1, /**< Single-tree LMS (RFC 8554 / SP 800-208; levels = 1, h = 3..PQC_HBS_MAX_H). */
    PQC_HBS_HSS    = 2, /**< Multi-tree HSS (RFC 8554 / SP 800-208; levels = 2..3). */
    PQC_HBS_XMSS   = 3, /**< Single-tree XMSS (RFC 8391 / SP 800-208; levels = 1, h = 3..PQC_HBS_MAX_H). */
    PQC_HBS_XMSSMT = 4  /**< Multi-tree XMSS^MT (RFC 8391 / SP 800-208; levels = 2..PQC_HBS_MAX_LAYERS, H <= 60). */
} pqc_hbs_scheme_t;

/**
 * @brief Supported underlying hash functions across RFC 8391 and NIST SP 800-208.
 *
 * Availability matrix:
 *   - `PQC_HBS_LMS` / `PQC_HBS_HSS`    : Values 1..4 (SP 800-208 24B/32B hashes).
 *   - `PQC_HBS_XMSS` / `PQC_HBS_XMSSMT`: Values 1..7 (512-bit hashes require `PQC_HBS_N == 64`
 *                                        and `PQC_ENABLE_SHA512 == 1` for SHA-512).
 */
typedef enum {
    PQC_HBS_HASH_SHA256_256   = 1, /**< SHA-256      (n=32B, 256-bit, 67 OTS chains). */
    PQC_HBS_HASH_SHA256_192   = 2, /**< SHA-256/192  (n=24B, 192-bit, 51 OTS chains). */
    PQC_HBS_HASH_SHAKE256_256 = 3, /**< SHAKE256/256 (n=32B, 256-bit, 67 OTS chains). */
    PQC_HBS_HASH_SHAKE256_192 = 4, /**< SHAKE256/192 (n=24B, 192-bit, 51 OTS chains). */
    PQC_HBS_HASH_SHA512_512   = 5, /**< SHA-512      (n=64B, 512-bit, 131 OTS chains; XMSS/XMSS^MT only). */
    PQC_HBS_HASH_SHAKE128_256 = 6, /**< SHAKE128/256 (n=32B, 256-bit, 67 OTS chains; XMSS/XMSS^MT only). */
    PQC_HBS_HASH_SHAKE256_512 = 7  /**< SHAKE256/512 (n=64B, 512-bit, 131 OTS chains; XMSS/XMSS^MT only). */
} pqc_hbs_hash_t;

/** @brief Base hash primitive family for decoupled `(hash_base, n_bytes)` selection. */
typedef enum {
    PQC_HBS_BASE_UNSPECIFIED = 0, /**< Use `hash_alg` directly (default when zero-initialized). */
    PQC_HBS_BASE_SHA256      = 1, /**< SHA-256 base family (M24 = 24B, M32 = 32B). */
    PQC_HBS_BASE_SHAKE256    = 2, /**< SHAKE256 base family (24B, 32B; 64B for XMSS/XMSS^MT). */
    PQC_HBS_BASE_SHA512      = 3, /**< SHA-512 base family (64B for XMSS/XMSS^MT). */
    PQC_HBS_BASE_SHAKE128    = 4  /**< SHAKE128 base family (32B for XMSS/XMSS^MT). */
} pqc_hbs_hash_base_t;

#define PQC_HBS_SK_MAGIC     "PQCHBSK1" /**< 8-byte magic prefix for serialized HBS private-key blobs. */
#define PQC_HBS_SK_VERSION   2u         /**< Current binary serialization format version (v2). */

/** @brief Subtree private-seed generation policy for multi-tree schemes (HSS and XMSS^MT). */
typedef enum {
    PQC_HBS_RESEED_DERIVED = 0, /**< Derive subtree seeds deterministically from master `ctx->seed`. */
    PQC_HBS_RESEED_FRESH   = 1  /**< Generate an independent FRNG/CSPRNG seed on every new subtree & rollover. */
} pqc_hbs_reseed_mode_t;

/**
 * @brief Optional hardware FRNG/TRNG callback for independent subtree reseeding and randomization.
 * @return Return `PQC_OK` (0) on success; non-zero aborts with `PQC_ERR_FRNG_HOOK_FAILED`.
 */
typedef int (*pqc_hbs_rng_hook_fn)(uint8_t *out, size_t outlen, void *user_ctx);

/**
 * @brief Write-ahead NVSRAM/Flash persistence hook invoked strictly BEFORE releasing a signature.
 * @return Return `PQC_OK` (0) only after durable commit; non-zero aborts signing & zeroizes `sig`.
 */
typedef int (*pqc_hbs_persist_hook_fn)(const uint8_t *sk_blob, size_t sk_len, void *user_ctx);

/* ============================================================================
 * 2. BDS, Context, Signature & Trace Data Structures
 * ============================================================================ */

/** @brief State snapshot of a single BDS TreeHash background computation instance. */
typedef struct {
    int      height;          /**< Target tree height (0 = leaf level). */
    uint32_t next_idx;        /**< Next leaf index to evaluate for this subtree. */
    uint32_t stack_usage;     /**< Nodes currently held by this instance on the shared stack. */
    int      completed;       /**< 1 if ready; 0 while still building. */
    uint8_t  node[PQC_HBS_N]; /**< Completed node digest (first `ctx->n` bytes valid). */
} pqc_bds_treehash_t;

/** @brief Complete BDS traversal state machine for a single Merkle subtree. */
typedef struct {
    uint32_t           h;                                   /**< Subtree height. */
    uint32_t           k;                                   /**< BDS retain parameter k. */
    uint32_t           next_leaf;                           /**< Next unconsumed leaf index (0..2^h). */
    uint8_t            auth[PQC_HBS_MAX_H][PQC_HBS_N];      /**< Current authentication path for `next_leaf`. */
    uint8_t            keep[PQC_HBS_MAX_H][PQC_HBS_N];      /**< Stashed left-sibling nodes. */
    uint8_t            stack[PQC_HBS_MAX_H + 4][PQC_HBS_N]; /**< Shared internal-node stack. */
    uint32_t           stack_levels[PQC_HBS_MAX_H + 4];     /**< Tree height of each entry on `stack`. */
    uint32_t           stack_offset;                        /**< Current number of entries on `stack`. */
    pqc_bds_treehash_t treehash[PQC_HBS_MAX_H];             /**< Array of `h - k` TreeHash instances. */
    uint32_t           num_treehash;                        /**< Active TreeHash count (`h - k`). */
    uint8_t            retain[16][PQC_HBS_N];               /**< Cached upper-level right nodes (`2^k - k - 1`). */
    uint32_t           retain_count;                        /**< Number of active entries in `retain`. */
} pqc_bds_state_t;

/** @brief Per-signature BDS transition telemetry captured during `q -> q+1`. */
typedef struct {
    uint32_t           signed_leaf;
    uint32_t           next_leaf;
    uint32_t           bds_leaf_calcs;
    uint32_t           bds_hash_ops;
    uint32_t           naive_leaf_calcs;
    uint32_t           naive_hash_ops;
    int                auth_exact_match;
    uint32_t           bds_stack_depth;
    uint32_t           treehash_updates;
    int                updated_heights[PQC_HBS_MAX_H];
    uint32_t           updated_count;
    pqc_bds_treehash_t treehash_snapshot[PQC_HBS_MAX_H];
    uint32_t           num_treehash;
    uint8_t            auth_path[PQC_HBS_MAX_H][PQC_HBS_N];
} pqc_bds_step_trace_t;

/** @brief Cached upper-layer certificate signing a child subtree root (HSS and XMSS^MT). */
typedef struct {
    uint32_t leaf_q;
    uint8_t  I[16];
    uint8_t  C_or_r[PQC_HBS_N];
    uint32_t ots_len;
    uint8_t  ots_sig[PQC_HBS_MAX_OTS_LEN][PQC_HBS_N];
    uint8_t  auth_path[PQC_HBS_MAX_H][PQC_HBS_N];
    uint8_t  child_root[PQC_HBS_N];
} pqc_hbs_layer_sig_t;

/**
 * @brief Unified stateful HBS signer context.
 * @warning Size scales with `PQC_HBS_N`, `PQC_HBS_MAX_H`, and `PQC_HBS_MAX_LAYERS`.
 *          Heap-allocate via `calloc()` and wipe with `pqc_zeroize()` before freeing.
 */
typedef struct {
    pqc_hbs_scheme_t      scheme;
    pqc_hbs_hash_t        hash_alg;
    uint32_t              n;
    uint32_t              ots_len;
    uint32_t              h;
    uint32_t              total_h;
    uint32_t              levels;
    uint32_t              w;
    uint32_t              bds_k;
    uint8_t               seed[PQC_HBS_N];
    uint8_t               pub_seed[PQC_HBS_N];
    uint8_t               I[16];
    uint8_t               root[PQC_HBS_N];
    uint64_t              q;
    uint64_t              max_sigs;

    pqc_bds_state_t       bds[PQC_HBS_MAX_LAYERS];
    uint64_t              layer_tree_idx[PQC_HBS_MAX_LAYERS];
    uint8_t               layer_seed[PQC_HBS_MAX_LAYERS][PQC_HBS_N];
    uint8_t               layer_I[PQC_HBS_MAX_LAYERS][16];
    uint8_t               layer_root[PQC_HBS_MAX_LAYERS][PQC_HBS_N];
    pqc_hbs_layer_sig_t   layer_cert[PQC_HBS_MAX_LAYERS];
    pqc_hbs_reseed_mode_t reseed_mode;

    pqc_hbs_persist_hook_fn persist_hook;
    void                   *persist_user_ctx;
    pqc_hbs_rng_hook_fn     rng_hook;
    void                   *rng_user_ctx;
} pqc_hbs_ctx_t;

/** @brief Unified production initialization options for `pqc_hbs_init_with_opts()`. */
typedef struct {
    pqc_hbs_scheme_t        scheme;
    pqc_hbs_hash_t          hash_alg;
    uint32_t                h;
    uint32_t                levels;
    uint32_t                bds_k;
    pqc_hbs_reseed_mode_t   reseed_mode;
    pqc_hbs_rng_hook_fn     rng_hook;
    void                   *rng_user_ctx;
    pqc_hbs_persist_hook_fn persist_hook;
    void                   *persist_user_ctx;
    pqc_hbs_hash_base_t     hash_base; /**< Optional base hash family (overrides `hash_alg` if non-zero). */
    uint32_t                n_bytes;   /**< Optional width override: 0 = default, 24 (M24), 32 (M32), 64 (M64). */
} pqc_hbs_init_opts_t;

/** @brief Structured HBS digital signature. */
typedef struct {
    pqc_hbs_scheme_t    scheme;
    pqc_hbs_hash_t      hash_alg;
    uint32_t            n;
    uint32_t            h;
    uint32_t            total_h;
    uint32_t            levels;
    uint32_t            w;
    uint64_t            global_q;
    uint32_t            leaf_q;
    uint8_t             I[16];
    uint8_t             C_or_r[PQC_HBS_N];
    uint32_t            ots_len;
    uint8_t             ots_sig[PQC_HBS_MAX_OTS_LEN][PQC_HBS_N];
    uint8_t             auth_path[PQC_HBS_MAX_H][PQC_HBS_N];
    pqc_hbs_layer_sig_t upper_certs[PQC_HBS_MAX_LAYERS];
    int                 rollover_occurred;
    uint32_t            rollover_layers;
} pqc_hbs_sig_t;

/** @brief Verification Merkle climb trace. */
typedef struct {
    int      valid;
    uint32_t h;
    uint32_t levels;
    uint32_t leaf_q;
    uint8_t  recovered_leaf[PQC_HBS_N];
    uint8_t  auth_path[PQC_HBS_MAX_H][PQC_HBS_N];
    uint8_t  climb_nodes[PQC_HBS_MAX_H + 1][PQC_HBS_N];
    int      is_right_child[PQC_HBS_MAX_H];
    uint8_t  expected_root[PQC_HBS_N];
    int      has_top_climb;
    uint32_t top_leaf_q;
    uint8_t  top_climb_nodes[PQC_HBS_MAX_H + 1][PQC_HBS_N];
    uint8_t  top_auth_path[PQC_HBS_MAX_H][PQC_HBS_N];
} pqc_hbs_verify_trace_t;

/** @brief Full Merkle tree node snapshot for small trees (`h <= 5`). */
typedef struct {
    uint32_t h;
    uint32_t num_leaves;
    uint32_t total_nodes;
    uint8_t  nodes[PQC_HBS_MAX_NODES][PQC_HBS_N];
} pqc_hbs_tree_snapshot_t;

/** @brief Read-only OTS state-reuse vulnerability report. */
typedef struct {
    uint32_t reused_q;
    uint32_t total_chains;
    uint32_t exposed_chains;
    uint32_t forgery_budget;
    uint8_t  msg1_digits[PQC_HBS_MAX_OTS_LEN];
    uint8_t  msg2_digits[PQC_HBS_MAX_OTS_LEN];
    uint8_t  min_digits[PQC_HBS_MAX_OTS_LEN];
} pqc_hbs_reuse_report_t;

/* ============================================================================
 * 3. Public HBS Functions (Initialization, Sign, Verify, Persist, Trace)
 * ============================================================================ */

int pqc_hbs_resolve_hash(pqc_hbs_scheme_t scheme,
                         pqc_hbs_hash_base_t base,
                         uint32_t n_bytes,
                         pqc_hbs_hash_t *out_hash);

int pqc_hbs_init(pqc_hbs_ctx_t *ctx, pqc_hbs_scheme_t scheme, uint32_t h, uint32_t levels, uint32_t bds_k);
int pqc_hbs_init_ex(pqc_hbs_ctx_t *ctx, pqc_hbs_scheme_t scheme, pqc_hbs_hash_t hash_alg,
                    uint32_t h, uint32_t levels, uint32_t bds_k);
int pqc_hbs_init_by_hash_m(pqc_hbs_ctx_t *ctx, pqc_hbs_scheme_t scheme,
                           pqc_hbs_hash_base_t base, uint32_t n_bytes,
                           uint32_t h, uint32_t levels, uint32_t bds_k);
int pqc_hbs_init_derand(pqc_hbs_ctx_t *ctx, pqc_hbs_scheme_t scheme,
                        uint32_t h, uint32_t levels, uint32_t bds_k,
                        const uint8_t seed[PQC_HBS_N], const uint8_t pub_seed[PQC_HBS_N]);
int pqc_hbs_init_derand_ex(pqc_hbs_ctx_t *ctx, pqc_hbs_scheme_t scheme, pqc_hbs_hash_t hash_alg,
                           uint32_t h, uint32_t levels, uint32_t bds_k,
                           const uint8_t seed[PQC_HBS_N], const uint8_t pub_seed[PQC_HBS_N]);
int pqc_hbs_init_derand_by_hash_m(pqc_hbs_ctx_t *ctx, pqc_hbs_scheme_t scheme,
                                  pqc_hbs_hash_base_t base, uint32_t n_bytes,
                                  uint32_t h, uint32_t levels, uint32_t bds_k,
                                  const uint8_t seed[PQC_HBS_N], const uint8_t pub_seed[PQC_HBS_N]);
int pqc_hbs_init_with_opts(pqc_hbs_ctx_t *ctx, const pqc_hbs_init_opts_t *opts);

int pqc_hbs_sign(pqc_hbs_ctx_t *ctx,
                 const uint8_t *msg, size_t msglen,
                 int compare_naive,
                 pqc_hbs_sig_t *sig,
                 pqc_bds_step_trace_t *trace);
int pqc_hbs_sign_derand(pqc_hbs_ctx_t *ctx,
                        const uint8_t *msg, size_t msglen,
                        const uint8_t rand_c[PQC_HBS_N],
                        int compare_naive,
                        pqc_hbs_sig_t *sig,
                        pqc_bds_step_trace_t *trace);
int pqc_hbs_verify(const uint8_t root[PQC_HBS_N],
                   const uint8_t pub_seed[PQC_HBS_N],
                   const uint8_t *msg, size_t msglen,
                   const pqc_hbs_sig_t *sig,
                   pqc_hbs_verify_trace_t *vtrace);

#if PQC_ENABLE_HBS_PERSIST
int    pqc_hbs_set_reseed_policy(pqc_hbs_ctx_t *ctx,
                                 pqc_hbs_reseed_mode_t mode,
                                 pqc_hbs_rng_hook_fn rng_hook,
                                 void *user_ctx);
int    pqc_hbs_set_persist_hook(pqc_hbs_ctx_t *ctx, pqc_hbs_persist_hook_fn hook, void *user_ctx);
size_t pqc_hbs_sk_serialized_size(const pqc_hbs_ctx_t *ctx);
size_t pqc_hbs_sk_max_serialized_size(const pqc_hbs_ctx_t *ctx);
int    pqc_hbs_sk_serialize(const pqc_hbs_ctx_t *ctx, uint8_t *out, size_t out_cap, size_t *out_len);
int    pqc_hbs_sk_deserialize(pqc_hbs_ctx_t *ctx, const uint8_t *in, size_t in_len);
int    pqc_hbs_persist_now(const pqc_hbs_ctx_t *ctx);
#endif /* PQC_ENABLE_HBS_PERSIST */

#if PQC_ENABLE_HBS_TRACE
int pqc_hbs_tree_snapshot(const pqc_hbs_ctx_t *ctx, int layer_idx, pqc_hbs_tree_snapshot_t *snap);
int pqc_hbs_simulate_reuse(const pqc_hbs_ctx_t *ctx,
                           uint32_t target_q,
                           const uint8_t *msg1, size_t msg1_len,
                           const uint8_t *msg2, size_t msg2_len,
                           pqc_hbs_reuse_report_t *report);
#endif /* PQC_ENABLE_HBS_TRACE */

#endif /* PQC_ENABLE_HBS */

#ifdef __cplusplus
}
#endif

#endif /* PQC_HBS_H */
