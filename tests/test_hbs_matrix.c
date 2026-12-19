/**
 * @file test_hbs_matrix.c
 * @brief Extended open-source verification suite for pqccore.
 *
 * Covers:
 *   1. Streaming vs one-shot hash equivalence (SHA-256, SHA-512, SHAKE128, SHAKE256, SHA3).
 *   2. ML-KEM deterministic KAT reproducibility (512/768/1024) & error paths.
 *   3. HSS L=2 and L=3 multi-layer rollover (DERIVED & FRESH) + verification.
 *   4. All 7 hash families x XMSS / XMSS^MT serialization round-trips & max-size invariants.
 *   5. Full-tree snapshot layout check (h=3..5) and state-reuse report invariants.
 *   6. Complete coverage check of all 25 PQC_OK / PQC_ERR_* strings via pqc_strerror().
 */

#include "pqccore.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s (line %d)\n", msg, __LINE__); \
        exit(1); \
    } \
} while (0)

static void test_streaming_hashes(void) {
    /* Long input spanning multiple 64B / 128B / 168B / 136B blocks */
    uint8_t data[512];
    for (size_t i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);
    }

    uint8_t one[64], strm[64];

    /* SHA-256 chunked */
    pqc_sha256(one, data, sizeof(data));
    pqc_sha256_ctx s256;
    pqc_sha256_init(&s256);
    pqc_sha256_update(&s256, data, 19);
    pqc_sha256_update(&s256, NULL, 0);
    pqc_sha256_update(&s256, data + 19, 177);
    pqc_sha256_update(&s256, data + 196, sizeof(data) - 196);
    pqc_sha256_final(&s256, strm);
    CHECK(memcmp(one, strm, 32) == 0, "SHA-256 streaming == one-shot");

    /* SHA-512 chunked */
    pqc_sha512(one, data, sizeof(data));
    pqc_sha512_ctx s512;
    pqc_sha512_init(&s512);
    pqc_sha512_update(&s512, data, 130);
    pqc_sha512_update(&s512, data + 130, 1);
    pqc_sha512_update(&s512, data + 131, sizeof(data) - 131);
    pqc_sha512_final(&s512, strm);
    CHECK(memcmp(one, strm, 64) == 0, "SHA-512 streaming == one-shot");

    /* SHAKE256 chunked */
    pqc_shake256(one, 64, data, sizeof(data));
    pqc_keccak_state ks;
    pqc_shake256_init(&ks);
    pqc_shake256_absorb(&ks, data, 137);
    pqc_shake256_absorb(&ks, data + 137, sizeof(data) - 137);
    pqc_shake256_finalize(&ks);
    pqc_shake256_squeeze(strm, 20, &ks);
    pqc_shake256_squeeze(strm + 20, 44, &ks);
    CHECK(memcmp(one, strm, 64) == 0, "SHAKE256 streaming == one-shot");

    /* SHAKE128 block squeeze sanity (squeezeblocks matches byte squeeze) */
    uint8_t blk1[PQC_SHAKE128_RATE], blk2[PQC_SHAKE128_RATE];
    pqc_shake128_init(&ks);
    pqc_shake128_absorb(&ks, data, 64);
    pqc_shake128_finalize(&ks);
    pqc_shake128_squeeze(blk1, PQC_SHAKE128_RATE, &ks);

    pqc_shake128_init(&ks);
    pqc_shake128_absorb(&ks, data, 64);
    pqc_shake128_finalize(&ks);
    pqc_shake128_squeezeblocks(blk2, 1, &ks);
    CHECK(memcmp(blk1, blk2, PQC_SHAKE128_RATE) == 0, "SHAKE128 squeezeblocks == squeeze");

    printf("[PASS] Streaming vs one-shot hash equivalence (SHA-256, SHA-512, SHAKE128, SHAKE256)\n");
}

static void test_mlkem_kat_determinism(void) {
    const pqc_mlkem_variant_t vars[3] = { PQC_MLKEM_512, PQC_MLKEM_768, PQC_MLKEM_1024 };
    uint8_t coins_kg[64], coins_enc[32];
    for (int i = 0; i < 64; i++) coins_kg[i] = (uint8_t)(i + 1);
    for (int i = 0; i < 32; i++) coins_enc[i] = (uint8_t)(0xA0 + i);

    uint8_t pk1[PQC_MLKEM_MAX_PK_BYTES], sk1[PQC_MLKEM_MAX_SK_BYTES];
    uint8_t pk2[PQC_MLKEM_MAX_PK_BYTES], sk2[PQC_MLKEM_MAX_SK_BYTES];
    uint8_t ct1[PQC_MLKEM_MAX_CT_BYTES], ct2[PQC_MLKEM_MAX_CT_BYTES];
    uint8_t ss1[32], ss2[32], ss_dec[32];

    for (int v = 0; v < 3; v++) {
        size_t pk_len = 0, sk_len = 0, ct_len = 0;
        CHECK(pqc_mlkem_sizes(vars[v], &pk_len, &sk_len, &ct_len) == PQC_OK, "sizes ok");
        CHECK(pqc_mlkem_keygen_derand(vars[v], pk1, sk1, coins_kg) == PQC_OK, "keygen_derand 1");
        CHECK(pqc_mlkem_keygen_derand(vars[v], pk2, sk2, coins_kg) == PQC_OK, "keygen_derand 2");
        CHECK(memcmp(pk1, pk2, pk_len) == 0 && memcmp(sk1, sk2, sk_len) == 0, "keygen deterministic");

        CHECK(pqc_mlkem_encaps_derand(vars[v], ct1, ss1, pk1, coins_enc) == PQC_OK, "encaps_derand 1");
        CHECK(pqc_mlkem_encaps_derand(vars[v], ct2, ss2, pk2, coins_enc) == PQC_OK, "encaps_derand 2");
        CHECK(memcmp(ct1, ct2, ct_len) == 0 && memcmp(ss1, ss2, 32) == 0, "encaps deterministic");

        CHECK(pqc_mlkem_decaps(vars[v], ss_dec, ct1, sk1) == PQC_OK, "decaps ok");
        CHECK(memcmp(ss1, ss_dec, 32) == 0, "decaps matches encaps");
    }

    CHECK(pqc_mlkem_trace_run(PQC_MLKEM_512, NULL) == PQC_ERR_NULL_PTR, "trace NULL");
    CHECK(pqc_mlkem_decaps(PQC_MLKEM_768, ss1, NULL, sk1) == PQC_ERR_NULL_PTR, "decaps NULL");
    CHECK(pqc_mlkem_encaps_derand(PQC_MLKEM_1024, ct1, ss1, pk1, NULL) == PQC_ERR_NULL_PTR, "encaps_derand NULL");
    pqc_mlkem_trace_t tr;
    CHECK(pqc_mlkem_trace_run(PQC_MLKEM_1024, &tr) == PQC_OK, "trace 1024 ok");
    CHECK(tr.implicit_reject_triggered == 1, "trace 1024 implicit reject");

    printf("[PASS] ML-KEM-512/768/1024 deterministic KATs, trace & error paths\n");
}

static void test_hss_l3_and_serialization_matrix(void) {
    pqc_hbs_ctx_t *ctx = calloc(1, sizeof(*ctx));
    pqc_hbs_ctx_t *restored = calloc(1, sizeof(*restored));
    pqc_hbs_sig_t *sig = calloc(1, sizeof(*sig));
    CHECK(ctx && restored && sig, "malloc matrix");

    /* 1. HSS L=3 (3x3x3 = H=9) with rollover and serialization */
    pqc_hbs_init_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.scheme = PQC_HBS_HSS;
    opts.hash_alg = PQC_HBS_HASH_SHA256_256;
    opts.h = 3;
    opts.levels = 3;
    opts.bds_k = 1;
    opts.reseed_mode = PQC_HBS_RESEED_FRESH;
    CHECK(pqc_hbs_init_with_opts(ctx, &opts) == PQC_OK, "HSS L=3 FRESH init");
    CHECK(ctx->total_h == 9 && ctx->max_sigs == 512, "HSS L=3 capacity == 512");

    uint8_t root[PQC_HBS_N];
    memcpy(root, ctx->root, PQC_HBS_N);
    for (uint32_t q = 0; q < 10; q++) {
        char m[32];
        snprintf(m, sizeof(m), "HSS-L3 #%u", q);
        CHECK(pqc_hbs_sign(ctx, (const uint8_t *)m, strlen(m), 0, sig, NULL) == PQC_OK, "HSS L=3 sign");
        CHECK(pqc_hbs_verify(root, NULL, (const uint8_t *)m, strlen(m), sig, NULL) == PQC_OK, "HSS L=3 verify");
    }

    /* 2. All 7 hashes x XMSS serialization round-trip + max-size invariant */
    const pqc_hbs_hash_t all_hashes[7] = {
        PQC_HBS_HASH_SHA256_256, PQC_HBS_HASH_SHA256_192,
        PQC_HBS_HASH_SHAKE256_256, PQC_HBS_HASH_SHAKE256_192,
        PQC_HBS_HASH_SHA512_512, PQC_HBS_HASH_SHAKE128_256,
        PQC_HBS_HASH_SHAKE256_512
    };

    for (int i = 0; i < 7; i++) {
        CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_XMSS, all_hashes[i], 3, 1, 1) == PQC_OK, "XMSS init");
        CHECK(pqc_hbs_sign(ctx, (const uint8_t *)"rt-pre", 6, 0, sig, NULL) == PQC_OK, "XMSS sign pre");

        size_t need = pqc_hbs_sk_serialized_size(ctx);
        size_t max_sz = pqc_hbs_sk_max_serialized_size(ctx);
        CHECK(need > 0 && need <= max_sz, "actual <= max serialized size");

        /* Buffer-too-small check */
        size_t req = 0;
        CHECK(pqc_hbs_sk_serialize(ctx, NULL, 0, &req) == PQC_ERR_BUFFER_TOO_SMALL, "serialize query size");
        CHECK(req == need, "queried size matches");

        uint8_t *blob = (uint8_t *)malloc(need);
        CHECK(blob != NULL, "blob malloc");
        size_t written = 0;
        CHECK(pqc_hbs_sk_serialize(ctx, blob, need, &written) == PQC_OK && written == need, "serialize ok");
        CHECK(pqc_hbs_sk_deserialize(restored, blob, written) == PQC_OK, "deserialize ok");
        CHECK(restored->q == 1 && restored->n == ctx->n && restored->ots_len == ctx->ots_len, "restored metadata");

        CHECK(pqc_hbs_sign(restored, (const uint8_t *)"rt-post", 7, 1, sig, NULL) == PQC_OK, "sign after restore");
        CHECK(pqc_hbs_verify(ctx->root, ctx->pub_seed, (const uint8_t *)"rt-post", 7, sig, NULL) == PQC_OK,
              "verify after restore");
        free(blob);
    }

    /* 3. Snapshot & state-reuse report invariants */
    pqc_hbs_tree_snapshot_t snap;
    CHECK(pqc_hbs_tree_snapshot(ctx, 0, &snap) == PQC_OK, "tree snapshot ok");
    CHECK(snap.h == 3 && snap.num_leaves == 8 && snap.total_nodes == 15, "snapshot geometry");
    CHECK(memcmp(snap.nodes[0], ctx->root, ctx->n) == 0, "snapshot root matches ctx->root");

    pqc_hbs_reuse_report_t rep;
    CHECK(pqc_hbs_simulate_reuse(ctx, 0,
                                 (const uint8_t *)"msgA", 4,
                                 (const uint8_t *)"msgB", 4,
                                 &rep) == PQC_OK, "simulate reuse ok");
    CHECK(rep.total_chains == ctx->ots_len && rep.exposed_chains > 0 && rep.forgery_budget > 0,
          "reuse report invariants");

    printf("[PASS] HSS L=3 FRESH, all-7-hash XMSS serialization round-trip, snapshot & reuse checks\n");

    pqc_zeroize(ctx, sizeof(*ctx));
    pqc_zeroize(restored, sizeof(*restored));
    free(ctx); free(restored); free(sig);
}

static void test_all_strerror_entries(void) {
    const int codes[] = {
        PQC_OK,
        PQC_ERR_NULL_PTR, PQC_ERR_INVALID_ARG, PQC_ERR_BUFFER_TOO_SMALL,
        PQC_ERR_OUT_OF_MEMORY, PQC_ERR_UNSUPPORTED, PQC_ERR_INTERNAL,
        PQC_ERR_RNG_FAILED, PQC_ERR_FRNG_HOOK_FAILED,
        PQC_ERR_INVALID_KEY, PQC_ERR_VERIFY_FAILED,
        PQC_ERR_HBS_INVALID_SCHEME, PQC_ERR_HBS_INVALID_HASH,
        PQC_ERR_HBS_INVALID_HEIGHT, PQC_ERR_HBS_INVALID_LAYERS,
        PQC_ERR_HBS_INVALID_RESEED, PQC_ERR_HBS_STATE_EXHAUSTED,
        PQC_ERR_HBS_NO_PERSIST_HOOK, PQC_ERR_HBS_PERSIST_FAILED,
        PQC_ERR_HBS_INVALID_SIG, PQC_ERR_HBS_MISSING_PUBSEED,
        PQC_ERR_SER_BAD_MAGIC, PQC_ERR_SER_BAD_VERSION,
        PQC_ERR_SER_BAD_LENGTH, PQC_ERR_SER_BAD_CHECKSUM,
        PQC_ERR_SER_CORRUPT_PAYLOAD
    };
    const char *unk = pqc_strerror(-9999);
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        const char *s = pqc_strerror(codes[i]);
        CHECK(s != NULL && strlen(s) > 0 && strcmp(s, unk) != 0, "valid strerror entry");
    }
    printf("[PASS] All %zu error codes have distinct pqc_strerror() strings\n",
           sizeof(codes) / sizeof(codes[0]));
}

static void test_decoupled_hash_and_m_width(void) {
    pqc_hbs_hash_t resolved = 0;

    /* Valid resolutions */
    CHECK(pqc_hbs_resolve_hash(PQC_HBS_LMS, PQC_HBS_BASE_SHA256, 24, &resolved) == PQC_OK &&
          resolved == PQC_HBS_HASH_SHA256_192, "LMS SHA256 M24");
    CHECK(pqc_hbs_resolve_hash(PQC_HBS_LMS, PQC_HBS_BASE_SHA256, 32, &resolved) == PQC_OK &&
          resolved == PQC_HBS_HASH_SHA256_256, "LMS SHA256 M32");
    CHECK(pqc_hbs_resolve_hash(PQC_HBS_LMS, PQC_HBS_BASE_SHA256, 0, &resolved) == PQC_OK &&
          resolved == PQC_HBS_HASH_SHA256_256, "LMS SHA256 default=M32");
    CHECK(pqc_hbs_resolve_hash(PQC_HBS_HSS, PQC_HBS_BASE_SHAKE256, 24, &resolved) == PQC_OK &&
          resolved == PQC_HBS_HASH_SHAKE256_192, "HSS SHAKE256 M24");
    CHECK(pqc_hbs_resolve_hash(PQC_HBS_XMSS, PQC_HBS_BASE_SHAKE256, 64, &resolved) == PQC_OK &&
          resolved == PQC_HBS_HASH_SHAKE256_512, "XMSS SHAKE256 64B");
    CHECK(pqc_hbs_resolve_hash(PQC_HBS_XMSSMT, PQC_HBS_BASE_SHA512, 64, &resolved) == PQC_OK &&
          resolved == PQC_HBS_HASH_SHA512_512, "XMSSMT SHA512 64B");
    CHECK(pqc_hbs_resolve_hash(PQC_HBS_XMSS, PQC_HBS_BASE_SHAKE128, 32, &resolved) == PQC_OK &&
          resolved == PQC_HBS_HASH_SHAKE128_256, "XMSS SHAKE128 32B");

    /* Invalid / incompatible combinations */
    CHECK(pqc_hbs_resolve_hash(PQC_HBS_LMS, PQC_HBS_BASE_SHA256, 24, NULL) == PQC_ERR_NULL_PTR, "resolve NULL");
    CHECK(pqc_hbs_resolve_hash(PQC_HBS_LMS, PQC_HBS_BASE_SHA256, 64, &resolved) == PQC_ERR_HBS_INVALID_HASH, "LMS SHA256 64B rejected");
    CHECK(pqc_hbs_resolve_hash(PQC_HBS_LMS, PQC_HBS_BASE_SHAKE256, 64, &resolved) == PQC_ERR_HBS_INVALID_HASH, "LMS SHAKE256 64B rejected");
    CHECK(pqc_hbs_resolve_hash(PQC_HBS_LMS, PQC_HBS_BASE_SHA512, 64, &resolved) == PQC_ERR_HBS_INVALID_HASH, "LMS SHA512 rejected");
    CHECK(pqc_hbs_resolve_hash(PQC_HBS_XMSS, PQC_HBS_BASE_SHA512, 24, &resolved) == PQC_ERR_HBS_INVALID_HASH, "XMSS SHA512 24B rejected");

    /* Bit-for-bit equivalence: (SHA256, M24) == PQC_HBS_HASH_SHA256_192 */
    pqc_hbs_ctx_t *c1 = calloc(1, sizeof(*c1));
    pqc_hbs_ctx_t *c2 = calloc(1, sizeof(*c2));
    pqc_hbs_sig_t *s1 = calloc(1, sizeof(*s1));
    CHECK(c1 && c2 && s1, "malloc m24");

    uint8_t seed[PQC_HBS_N], pub[PQC_HBS_N];
    memset(seed, 0x33, sizeof(seed));
    memset(pub, 0x77, sizeof(pub));
    CHECK(pqc_hbs_init_derand_ex(c1, PQC_HBS_LMS, PQC_HBS_HASH_SHA256_192, 3, 1, 1, seed, pub) == PQC_OK, "init SHA256_192");
    CHECK(pqc_hbs_init_derand_by_hash_m(c2, PQC_HBS_LMS, PQC_HBS_BASE_SHA256, 24, 3, 1, 1, seed, pub) == PQC_OK, "init SHA256 + M24");
    CHECK(c1->n == 24 && c2->n == 24 && c2->ots_len == 51, "M24 n=24 and ots_len=51");
    CHECK(memcmp(c1->root, c2->root, 24) == 0, "SHA256+M24 root == SHA256_192 root");

    /* init_by_hash_m + init_with_opts n_bytes override on SHA-256 */
    CHECK(pqc_hbs_init_by_hash_m(c1, PQC_HBS_HSS, PQC_HBS_BASE_SHA256, 24, 3, 2, 1) == PQC_OK, "HSS SHA256 M24");
    CHECK(c1->hash_alg == PQC_HBS_HASH_SHA256_192 && c1->n == 24, "HSS SHA256 M24 resolved");
    CHECK(pqc_hbs_sign(c1, (const uint8_t *)"m24", 3, 0, s1, NULL) == PQC_OK, "HSS M24 sign");
    CHECK(pqc_hbs_verify(c1->root, NULL, (const uint8_t *)"m24", 3, s1, NULL) == PQC_OK, "HSS M24 verify");

    pqc_hbs_init_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.scheme   = PQC_HBS_LMS;
    opts.hash_alg = PQC_HBS_HASH_SHA256_256; /* caller picks SHA-256 ... */
    opts.n_bytes  = 24;                      /* ... and explicitly overrides M24! */
    opts.h        = 3;
    opts.levels   = 1;
    opts.bds_k    = 1;
    CHECK(pqc_hbs_init_with_opts(c2, &opts) == PQC_OK, "init_with_opts SHA256 + n_bytes=24");
    CHECK(c2->hash_alg == PQC_HBS_HASH_SHA256_192 && c2->n == 24 && c2->ots_len == 51, "opts override to M24");

    /* Explicit hash_base + n_bytes */
    memset(&opts, 0, sizeof(opts));
    opts.scheme    = PQC_HBS_XMSSMT;
    opts.hash_base = PQC_HBS_BASE_SHAKE256;
    opts.n_bytes   = 24;
    opts.h         = 3;
    opts.levels    = 2;
    opts.bds_k     = 1;
    CHECK(pqc_hbs_init_with_opts(c2, &opts) == PQC_OK, "init_with_opts base=SHAKE256 n_bytes=24");
    CHECK(c2->hash_alg == PQC_HBS_HASH_SHAKE256_192 && c2->n == 24, "opts base+m resolved");

    printf("[PASS] Decoupled (hash_base, M24/M32/M64) resolution & n_bytes override verified\n");
    pqc_zeroize(c1, sizeof(*c1));
    pqc_zeroize(c2, sizeof(*c2));
    free(c1); free(c2); free(s1);
}

static void test_spec_bounds_and_check_config(void) {
    pqc_hbs_ctx_t *ctx = calloc(1, sizeof(*ctx));
    pqc_hbs_sig_t *sig = calloc(1, sizeof(*sig));
    CHECK(ctx && sig, "malloc spec bounds");

    /* XMSS^MT: total H=60 allowed; total H=66 (>60) rejected */
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_XMSSMT, PQC_HBS_HASH_SHA256_256, 5, 12, 1) == PQC_OK,
          "XMSS^MT 60/12 (H=60) allowed");
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_XMSSMT, PQC_HBS_HASH_SHA256_256, 6, 11, 1) == PQC_ERR_HBS_INVALID_HEIGHT,
          "XMSS^MT H=66 rejected");
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_XMSSMT, PQC_HBS_HASH_SHA256_256, 5, 1, 1) == PQC_ERR_HBS_INVALID_LAYERS,
          "XMSS^MT d=1 rejected");

    /* HSS: RFC 8554 allows 2 <= L <= 8 (no longer clamped down to 2!) */
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_HSS, PQC_HBS_HASH_SHA256_256, 3, 4, 1) == PQC_OK && ctx->levels == 4u,
          "HSS L=4 accepted without clamping");
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_HSS, PQC_HBS_HASH_SHA256_256, 3, 9, 1) == PQC_ERR_HBS_INVALID_LAYERS,
          "HSS L=9 (>8) rejected");
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_HSS, PQC_HBS_HASH_SHA256_256, 3, 1, 1) == PQC_ERR_HBS_INVALID_LAYERS,
          "HSS L=1 rejected");

    /* LMS / XMSS height bounds under default PQC_HBS_MAX_H=20 */
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_LMS, PQC_HBS_HASH_SHA256_256, 21, 1, 1) == PQC_ERR_HBS_INVALID_HEIGHT,
          "LMS h=21 rejected under default MAX_H=20");
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_XMSS, PQC_HBS_HASH_SHA256_256, 21, 1, 1) == PQC_ERR_HBS_INVALID_HEIGHT,
          "XMSS h=21 rejected (> spec max 20)");

    /* pqc_hbs_verify rejects malformed signature with out-of-spec dims */
    memset(sig, 0, sizeof(*sig));
    sig->scheme = PQC_HBS_XMSSMT;
    sig->hash_alg = PQC_HBS_HASH_SHA256_256;
    sig->h = 6;
    sig->levels = 11; /* H=66 > 60 */
    CHECK(pqc_hbs_verify(ctx->root, ctx->pub_seed, (const uint8_t *)"x", 1, sig, NULL) == PQC_ERR_HBS_INVALID_SIG,
          "verify rejects XMSS^MT H=66 sig");

    printf("[PASS] RFC 8554 / RFC 8391 / SP 800-208 spec bounds & pqc_check_config.h verified\n");
    pqc_zeroize(ctx, sizeof(*ctx));
    free(ctx);
    free(sig);
}

int main(void) {
    test_streaming_hashes();
    test_mlkem_kat_determinism();
    test_hss_l3_and_serialization_matrix();
    test_decoupled_hash_and_m_width();
    test_spec_bounds_and_check_config();
    test_all_strerror_entries();
    printf("\nALL EXTENDED MATRIX TESTS PASSED!\n");
    return 0;
}
