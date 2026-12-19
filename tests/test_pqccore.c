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

static void hex_to_bytes(uint8_t *out, const char *hex, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned int v = 0;
        sscanf(hex + 2 * i, "%02x", &v);
        out[i] = (uint8_t)v;
    }
}

static void test_hashes(void) {
    uint8_t out[64], exp[64];

    pqc_sha256(out, (const uint8_t *)"abc", 3);
    hex_to_bytes(exp, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 32);
    CHECK(memcmp(out, exp, 32) == 0, "SHA-256(\"abc\") NIST vector");

    pqc_sha512(out, (const uint8_t *)"abc", 3);
    hex_to_bytes(exp,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", 64);
    CHECK(memcmp(out, exp, 64) == 0, "SHA-512(\"abc\") NIST vector");

    pqc_sha3_256(out, (const uint8_t *)"abc", 3);
    hex_to_bytes(exp, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", 32);
    CHECK(memcmp(out, exp, 32) == 0, "SHA3-256(\"abc\") NIST vector");

    pqc_shake256(out, 32, (const uint8_t *)"abc", 3);
    hex_to_bytes(exp, "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739", 32);
    CHECK(memcmp(out, exp, 32) == 0, "SHAKE256(\"abc\", 32) NIST vector");

    printf("[PASS] SHA-256, SHA-512 & FIPS 202 (SHA3/SHAKE) NIST vectors\n");
}

static void test_mlkem_variant(pqc_mlkem_variant_t v, const char *name) {
    uint8_t pk[PQC_MLKEM_MAX_PK_BYTES];
    uint8_t sk[PQC_MLKEM_MAX_SK_BYTES];
    uint8_t ct[PQC_MLKEM_MAX_CT_BYTES];
    uint8_t ss1[32], ss2[32], ss_bad1[32], ss_bad2[32];

    CHECK(pqc_mlkem_keygen(v, pk, sk) == PQC_OK, "ML-KEM keygen");
    CHECK(pqc_mlkem_encaps(v, ct, ss1, pk) == PQC_OK, "ML-KEM encaps");
    CHECK(pqc_mlkem_decaps(v, ss2, ct, sk) == PQC_OK, "ML-KEM decaps");
    CHECK(memcmp(ss1, ss2, 32) == 0, "ML-KEM shared secrets match");

    ct[17] ^= 0x04;
    CHECK(pqc_mlkem_decaps(v, ss_bad1, ct, sk) == PQC_OK, "ML-KEM tampered decaps 1");
    CHECK(pqc_mlkem_decaps(v, ss_bad2, ct, sk) == PQC_OK, "ML-KEM tampered decaps 2");
    CHECK(memcmp(ss1, ss_bad1, 32) != 0, "ML-KEM implicit rejection differs");
    CHECK(memcmp(ss_bad1, ss_bad2, 32) == 0, "ML-KEM implicit rejection deterministic");

    printf("[PASS] %s (KeyGen/Encaps/Decaps/ImplicitReject)\n", name);
}

static void test_hbs_exhaustive(pqc_hbs_scheme_t scheme, uint32_t h, uint32_t k, const char *label) {
    pqc_hbs_ctx_t *ctx = calloc(1, sizeof(*ctx));
    pqc_hbs_sig_t *sig = calloc(1, sizeof(*sig));
    pqc_bds_step_trace_t *trace = calloc(1, sizeof(*trace));
    pqc_hbs_verify_trace_t *vtrace = calloc(1, sizeof(*vtrace));
    CHECK(ctx && sig && trace && vtrace, "malloc");

    CHECK(pqc_hbs_init(ctx, scheme, h, 1, k) == PQC_OK, "HBS init");
    uint32_t total = 1u << h;
    uint32_t total_bds = 0, total_naive = 0;

    for (uint32_t q = 0; q < total; q++) {
        char msg[64];
        snprintf(msg, sizeof(msg), "PQC Lab msg #%u", q);
        CHECK(pqc_hbs_sign(ctx, (const uint8_t *)msg, strlen(msg), 1, sig, trace) == PQC_OK, "HBS sign");
        CHECK(trace->auth_exact_match == 1, "BDS == Naive bit-for-bit");
        total_bds += trace->bds_leaf_calcs;
        total_naive += trace->naive_leaf_calcs;
        CHECK(pqc_hbs_verify(ctx->root, ctx->pub_seed, (const uint8_t *)msg, strlen(msg), sig, vtrace) == PQC_OK, "HBS verify");
        msg[0] ^= 0x01;
        CHECK(pqc_hbs_verify(ctx->root, ctx->pub_seed, (const uint8_t *)msg, strlen(msg), sig, vtrace) == PQC_ERR_VERIFY_FAILED, "HBS reject tamper");
    }
    CHECK(pqc_hbs_sign(ctx, (const uint8_t *)"over", 4, 0, sig, NULL) == PQC_ERR_HBS_STATE_EXHAUSTED, "exhausted");
    printf("[PASS] %s (all %u leaves: BDS=%u vs Naive=%u)\n", label, total, total_bds, total_naive);

    free(ctx); free(sig); free(trace); free(vtrace);
}

static void test_all_7_xmss_hashes_and_mt_h60(void) {
    const pqc_hbs_hash_t algs[7] = {
        PQC_HBS_HASH_SHA256_256, PQC_HBS_HASH_SHA256_192,
        PQC_HBS_HASH_SHAKE256_256, PQC_HBS_HASH_SHAKE256_192,
        PQC_HBS_HASH_SHA512_512, PQC_HBS_HASH_SHAKE128_256,
        PQC_HBS_HASH_SHAKE256_512
    };
    const char *names[7] = {
        "SHA-256", "SHA-256/192", "SHAKE256/256", "SHAKE256/192",
        "SHA-512", "SHAKE128/256", "SHAKE256/512"
    };

    pqc_hbs_ctx_t *ctx = calloc(1, sizeof(*ctx));
    pqc_hbs_sig_t *sig = calloc(1, sizeof(*sig));
    pqc_bds_step_trace_t *tr = calloc(1, sizeof(*tr));
    pqc_hbs_verify_trace_t *vt = calloc(1, sizeof(*vt));

    for (int i = 0; i < 7; i++) {
        CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_XMSS, algs[i], 3, 1, 1) == PQC_OK, "XMSS 7-hash init");
        CHECK(pqc_hbs_sign(ctx, (const uint8_t *)"RFC8391+SP800-208", 17, 1, sig, tr) == PQC_OK, "XMSS 7-hash sign");
        CHECK(tr->auth_exact_match == 1, "XMSS 7-hash BDS==Naive");
        CHECK(pqc_hbs_verify(ctx->root, ctx->pub_seed, (const uint8_t *)"RFC8391+SP800-208", 17, sig, vt) == PQC_OK, "XMSS 7-hash verify");
        printf("[PASS] XMSS Hash %-12s (n=%uB, OTS chains=%u) verified\n", names[i], ctx->n, ctx->ots_len);
    }

    /* Real XMSSMT-SHA2_60/12_256 (Total H=60, d=12 layers, subtree h=5, capacity=2^60!) */
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_XMSSMT, PQC_HBS_HASH_SHA256_256, 5, 12, 1) == PQC_OK, "XMSSMT 60/12 init");
    CHECK(ctx->total_h == 60, "XMSSMT total_h == 60");
    int saw_rollover = 0;
    for (uint32_t q = 0; q < 35; q++) {
        char msg[64];
        snprintf(msg, sizeof(msg), "XMSSMT H=60/12 msg #%u", q);
        CHECK(pqc_hbs_sign(ctx, (const uint8_t *)msg, strlen(msg), 1, sig, tr) == PQC_OK, "XMSSMT 60/12 sign");
        if (q == 32) {
            CHECK(sig->rollover_occurred == 1, "XMSSMT layer rollover at q=32");
            saw_rollover = 1;
        }
        CHECK(pqc_hbs_verify(ctx->root, ctx->pub_seed, (const uint8_t *)msg, strlen(msg), sig, vt) == PQC_OK, "XMSSMT 60/12 verify");
    }
    CHECK(saw_rollover == 1, "saw XMSSMT rollover");
    printf("[PASS] XMSSMT-SHA2_60/12_256 (Total H=60, d=12 layers, 35 sigs + rollover verified!)\n");

    /* Real SP 800-208 LMS_SHA256_M32_H10 (H=10, 1024 leaves) */
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_LMS, PQC_HBS_HASH_SHA256_256, 10, 1, 2) == PQC_OK, "LMS H=10 init");
    CHECK(pqc_hbs_sign(ctx, (const uint8_t *)"LMS H=10 test", 13, 0, sig, tr) == PQC_OK, "LMS H=10 sign");
    CHECK(pqc_hbs_verify(ctx->root, ctx->pub_seed, (const uint8_t *)"LMS H=10 test", 13, sig, vt) == PQC_OK, "LMS H=10 verify");
    printf("[PASS] LMS_SHA256_M32_H10 (H=10, 1024 leaves, BDS=%u vs Naive=%u)\n", tr->bds_leaf_calcs, tr->naive_leaf_calcs);

    free(ctx); free(sig); free(tr); free(vt);
}

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
    uint32_t write_count;
    int      fail_next;
} mock_nvsram_t;

static int mock_nvsram_persist_hook(const uint8_t *sk_blob, size_t sk_len, void *user_ctx) {
    mock_nvsram_t *nv = (mock_nvsram_t *)user_ctx;
    if (!nv || nv->fail_next) {
        if (nv) nv->fail_next = 0;
        return -1;
    }
    if (sk_len > nv->cap) return -2;
    memcpy(nv->buf, sk_blob, sk_len);
    nv->len = sk_len;
    nv->write_count++;
    return PQC_OK;
}

static void test_hbs_persist_and_powerloss(void) {
    pqc_hbs_ctx_t *ctx = calloc(1, sizeof(*ctx));
    pqc_hbs_sig_t *sig = calloc(1, sizeof(*sig));
    pqc_bds_step_trace_t *tr = calloc(1, sizeof(*tr));
    pqc_hbs_verify_trace_t *vt = calloc(1, sizeof(*vt));
    CHECK(ctx && sig && tr && vt, "malloc persist test");

    /* ------------------------------------------------------------------
     * Case 1: LMS H=5 (SHA-256) — mid-BDS power loss & full exhaustion
     * ------------------------------------------------------------------ */
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_LMS, PQC_HBS_HASH_SHA256_256, 5, 1, 1) == PQC_OK, "LMS persist init");
    size_t max_sz = pqc_hbs_sk_max_serialized_size(ctx);
    CHECK(max_sz > 0 && max_sz < 4096, "LMS H=5 compact NVSRAM size < 4KB");

    mock_nvsram_t nv = { (uint8_t *)calloc(1, max_sz), max_sz, 0, 0, 0 };
    CHECK(nv.buf != NULL, "nvsram alloc");
    uint8_t orig_root[PQC_HBS_N], orig_pub[PQC_HBS_N];
    memcpy(orig_root, ctx->root, PQC_HBS_N);
    memcpy(orig_pub, ctx->pub_seed, PQC_HBS_N);

    CHECK(pqc_hbs_set_persist_hook(ctx, mock_nvsram_persist_hook, &nv) == PQC_OK, "set hook");
    CHECK(pqc_hbs_persist_now(ctx) == PQC_OK, "initial persist q=0");
    CHECK(nv.write_count == 1 && nv.len <= max_sz, "initial nvsram written");

    /* Sign q=0..6 (mid-TreeHash building with non-empty BDS stack) */
    for (uint32_t q = 0; q < 7; q++) {
        char m[64];
        snprintf(m, sizeof(m), "LMS pre-powerloss #%u", q);
        CHECK(pqc_hbs_sign(ctx, (const uint8_t *)m, strlen(m), 1, sig, tr) == PQC_OK, "LMS pre-loss sign");
        CHECK(tr->auth_exact_match == 1, "LMS pre-loss BDS==Naive");
        CHECK(pqc_hbs_verify(orig_root, orig_pub, (const uint8_t *)m, strlen(m), sig, vt) == PQC_OK, "LMS pre-loss verify");
    }
    CHECK(nv.write_count == 8, "hook invoked before every signature (1 init + 7 signs)");

    /* Simulate sudden power loss: completely zeroize RAM! */
    pqc_zeroize(ctx, sizeof(*ctx));

    /* Corrupt/torn-write checks before real recovery (granular serialization error codes!) */
    nv.buf[0] ^= 0xFF;
    CHECK(pqc_hbs_sk_deserialize(ctx, nv.buf, nv.len) == PQC_ERR_SER_BAD_MAGIC, "detect bad magic");
    nv.buf[0] ^= 0xFF;

    nv.buf[11] = 99;
    CHECK(pqc_hbs_sk_deserialize(ctx, nv.buf, nv.len) == PQC_ERR_SER_BAD_VERSION, "detect bad version");
    nv.buf[11] = (uint8_t)PQC_HBS_SK_VERSION;

    CHECK(pqc_hbs_sk_deserialize(ctx, nv.buf, nv.len - 1) == PQC_ERR_SER_BAD_LENGTH, "detect truncated blob");

    nv.buf[nv.len / 2] ^= 0x80;
    CHECK(pqc_hbs_sk_deserialize(ctx, nv.buf, nv.len) == PQC_ERR_SER_BAD_CHECKSUM, "detect payload bitflip");
    nv.buf[nv.len / 2] ^= 0x80;
    nv.buf[nv.len - 1] ^= 0x01;
    CHECK(pqc_hbs_sk_deserialize(ctx, nv.buf, nv.len) == PQC_ERR_SER_BAD_CHECKSUM, "detect SHA-256 tag bitflip");
    nv.buf[nv.len - 1] ^= 0x01;

    /* Reboot & restore complete private key + BDS state from NVSRAM */
    CHECK(pqc_hbs_sk_deserialize(ctx, nv.buf, nv.len) == PQC_OK, "LMS reboot deserialize");
    CHECK(ctx->q == 7 && ctx->persist_hook == NULL, "restored q=7 & hook cleared");
    CHECK(pqc_hbs_persist_now(ctx) == PQC_ERR_HBS_NO_PERSIST_HOOK, "persist_now without hook");
    CHECK(pqc_hbs_set_persist_hook(ctx, mock_nvsram_persist_hook, &nv) == PQC_OK, "re-attach hook");

    /* Test fail-closed: when NVSRAM hook fails, NO signature is released! */
    nv.fail_next = 1;
    CHECK(pqc_hbs_sign(ctx, (const uint8_t *)"must-fail", 9, 0, sig, NULL) == PQC_ERR_HBS_PERSIST_FAILED, "fail-closed on hook error");
    CHECK(sig->ots_len == 0 && sig->global_q == 0 && sig->scheme == 0, "sig buffer zeroized on persist fail");

    /* Reload consistent state q=7 from NVSRAM after failed write and sign remaining leaves q=7..31 */
    CHECK(pqc_hbs_sk_deserialize(ctx, nv.buf, nv.len) == PQC_OK, "reload after hook error");
    CHECK(pqc_hbs_set_persist_hook(ctx, mock_nvsram_persist_hook, &nv) == PQC_OK, "re-attach hook 2");
    for (uint32_t q = 7; q < 32; q++) {
        char m[64];
        snprintf(m, sizeof(m), "LMS post-powerloss #%u", q);
        CHECK(pqc_hbs_sign(ctx, (const uint8_t *)m, strlen(m), 1, sig, tr) == PQC_OK, "LMS post-loss sign");
        CHECK(sig->global_q == q, "exact q continuity");
        CHECK(tr->auth_exact_match == 1, "LMS post-loss BDS==Naive");
        CHECK(pqc_hbs_verify(orig_root, orig_pub, (const uint8_t *)m, strlen(m), sig, vt) == PQC_OK, "LMS post-loss verify");
    }
    CHECK(pqc_hbs_sign(ctx, (const uint8_t *)"over", 4, 0, sig, NULL) == PQC_ERR_HBS_STATE_EXHAUSTED, "LMS exhausted after reboot");
    printf("[PASS] LMS H=5 NVSRAM Persist Hook + Power-Loss Recovery (%u B blob, max %u B, all 32 leaves BDS-exact)\n",
           (unsigned)nv.len, (unsigned)max_sz);
    free(nv.buf);

    /* ------------------------------------------------------------------
     * Case 2: HSS L=2 (3x2, SHAKE256/192 24B) — power loss across Rollover!
     * ------------------------------------------------------------------ */
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_HSS, PQC_HBS_HASH_SHAKE256_192, 3, 2, 1) == PQC_OK, "HSS persist init");
    size_t hss_max = pqc_hbs_sk_max_serialized_size(ctx);
    mock_nvsram_t hnv = { (uint8_t *)calloc(1, hss_max), hss_max, 0, 0, 0 };
    CHECK(hnv.buf != NULL, "hss nvsram alloc");
    memcpy(orig_root, ctx->root, PQC_HBS_N);
    memcpy(orig_pub, ctx->pub_seed, PQC_HBS_N);
    CHECK(pqc_hbs_set_persist_hook(ctx, mock_nvsram_persist_hook, &hnv) == PQC_OK, "hss set hook");

    for (uint32_t q = 0; q < 10; q++) {
        if (q == 5 || q == 8) {
            /* Power loss right before rollover (q=5) AND right at rollover boundary (q=8) */
            pqc_zeroize(ctx, sizeof(*ctx));
            CHECK(pqc_hbs_sk_deserialize(ctx, hnv.buf, hnv.len) == PQC_OK, "HSS reboot deserialize");
            CHECK(pqc_hbs_set_persist_hook(ctx, mock_nvsram_persist_hook, &hnv) == PQC_OK, "HSS re-attach hook");
        }
        char m[64];
        snprintf(m, sizeof(m), "HSS-24B reboot #%u", q);
        CHECK(pqc_hbs_sign(ctx, (const uint8_t *)m, strlen(m), 1, sig, tr) == PQC_OK, "HSS sign");
        CHECK(tr->auth_exact_match == 1, "HSS post-reboot BDS==Naive");
        CHECK(pqc_hbs_verify(orig_root, NULL, (const uint8_t *)m, strlen(m), sig, vt) == PQC_OK, "HSS verify");
    }
    printf("[PASS] HSS L=2 (SHAKE256/192) NVSRAM Persist + Dual Power-Loss Across Rollover (%u B blob)\n",
           (unsigned)hnv.len);
    free(hnv.buf);

    /* ------------------------------------------------------------------
     * Case 3: XMSS^MT 60/12 (SHA-512 64B) — 12-layer hyper-tree power loss!
     * ------------------------------------------------------------------ */
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_XMSSMT, PQC_HBS_HASH_SHA512_512, 5, 12, 1) == PQC_OK, "XMSSMT-512 persist init");
    size_t mt_max = pqc_hbs_sk_max_serialized_size(ctx);
    mock_nvsram_t mnv = { (uint8_t *)calloc(1, mt_max), mt_max, 0, 0, 0 };
    CHECK(mnv.buf != NULL, "mt nvsram alloc");
    memcpy(orig_root, ctx->root, PQC_HBS_N);
    memcpy(orig_pub, ctx->pub_seed, PQC_HBS_N);
    CHECK(pqc_hbs_set_persist_hook(ctx, mock_nvsram_persist_hook, &mnv) == PQC_OK, "mt set hook");

    for (uint32_t q = 0; q < 34; q++) {
        if (q == 11 || q == 32) {
            /* Reboot mid-tree and right on 12-layer rollover boundary */
            pqc_zeroize(ctx, sizeof(*ctx));
            CHECK(pqc_hbs_sk_deserialize(ctx, mnv.buf, mnv.len) == PQC_OK, "XMSSMT-512 reboot deserialize");
            CHECK(pqc_hbs_set_persist_hook(ctx, mock_nvsram_persist_hook, &mnv) == PQC_OK, "XMSSMT-512 re-attach hook");
        }
        char m[64];
        snprintf(m, sizeof(m), "XMSSMT-60/12-SHA512 #%u", q);
        CHECK(pqc_hbs_sign(ctx, (const uint8_t *)m, strlen(m), 0, sig, tr) == PQC_OK, "XMSSMT-512 sign");
        CHECK(pqc_hbs_verify(orig_root, orig_pub, (const uint8_t *)m, strlen(m), sig, vt) == PQC_OK, "XMSSMT-512 verify");
    }
    printf("[PASS] XMSSMT-SHA2_60/12_512 (64B, 12 layers) NVSRAM Persist + Rollover Reboot (%u B blob)\n",
           (unsigned)mnv.len);
    free(mnv.buf);

    free(ctx); free(sig); free(tr); free(vt);
}

typedef struct {
    uint64_t counter;
    uint32_t call_count;
    int      fail_next;
} mock_frng_t;

static int mock_frng_hook(uint8_t *out, size_t outlen, void *user_ctx) {
    mock_frng_t *rng = (mock_frng_t *)user_ctx;
    if (!rng || rng->fail_next) {
        if (rng) rng->fail_next = 0;
        return -1;
    }
    rng->call_count++;
    uint8_t in[16];
    for (size_t off = 0; off < outlen; ) {
        rng->counter++;
        for (int i = 0; i < 8; i++) in[i] = (uint8_t)(rng->counter >> (i * 8));
        for (int i = 0; i < 8; i++) in[8 + i] = (uint8_t)(rng->call_count >> (i * 8));
        uint8_t blk[32];
        pqc_sha256(blk, in, sizeof(in));
        size_t take = (outlen - off < 32) ? (outlen - off) : 32;
        memcpy(out + off, blk, take);
        off += take;
    }
    return PQC_OK;
}

static void test_hbs_fresh_frng_reseed(void) {
    pqc_hbs_ctx_t *ctx = calloc(1, sizeof(*ctx));
    pqc_hbs_sig_t *sig = calloc(1, sizeof(*sig));
    pqc_bds_step_trace_t *tr = calloc(1, sizeof(*tr));
    pqc_hbs_verify_trace_t *vt = calloc(1, sizeof(*vt));
    CHECK(ctx && sig && tr && vt, "malloc frng test");

    /* ------------------------------------------------------------------
     * Case 1: HSS L=2 (3x2, SHA-256) with PQC_HBS_RESEED_FRESH + FRNG + NVSRAM
     * ------------------------------------------------------------------ */
    mock_frng_t frng = { 0x12345678ULL, 0, 0 };
    mock_nvsram_t nv = { (uint8_t *)calloc(1, 16384), 16384, 0, 0, 0 };
    CHECK(nv.buf != NULL, "frng nvsram alloc");

    pqc_hbs_init_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.scheme           = PQC_HBS_HSS;
    opts.hash_alg         = PQC_HBS_HASH_SHA256_256;
    opts.h                = 3;
    opts.levels           = 2;
    opts.bds_k            = 1;
    opts.reseed_mode      = PQC_HBS_RESEED_FRESH;
    opts.rng_hook         = mock_frng_hook;
    opts.rng_user_ctx     = &frng;
    opts.persist_hook     = mock_nvsram_persist_hook;
    opts.persist_user_ctx = &nv;

    CHECK(pqc_hbs_init_with_opts(ctx, &opts) == PQC_OK, "HSS fresh FRNG init_with_opts");
    CHECK(nv.write_count == 1, "init_with_opts auto-persisted q=0");
    CHECK(frng.call_count >= 6, "FRNG called for master + independent layer seeds/I");
    CHECK(memcmp(ctx->layer_seed[0], ctx->layer_seed[1], PQC_HBS_N) != 0, "HSS layer 0 & 1 seeds independent");
    CHECK(memcmp(ctx->layer_I[0], ctx->layer_I[1], 16) != 0, "HSS layer 0 & 1 I independent");

    uint8_t orig_root[PQC_HBS_N], orig_pub[PQC_HBS_N];
    uint8_t seed0_tree0[PQC_HBS_N], I0_tree0[16];
    memcpy(orig_root, ctx->root, PQC_HBS_N);
    memcpy(orig_pub, ctx->pub_seed, PQC_HBS_N);
    memcpy(seed0_tree0, ctx->layer_seed[0], PQC_HBS_N);
    memcpy(I0_tree0, ctx->layer_I[0], 16);

    for (uint32_t q = 0; q < 16; q++) {
        if (q == 9) {
            /* Reboot right after rollover with new independent FRNG seed! */
            uint8_t seed0_tree1[PQC_HBS_N];
            memcpy(seed0_tree1, ctx->layer_seed[0], PQC_HBS_N);
            pqc_zeroize(ctx, sizeof(*ctx));
            CHECK(pqc_hbs_sk_deserialize(ctx, nv.buf, nv.len) == PQC_OK, "HSS fresh deserialize");
            CHECK(ctx->reseed_mode == PQC_HBS_RESEED_FRESH, "reseed_mode preserved");
            CHECK(memcmp(ctx->layer_seed[0], seed0_tree1, PQC_HBS_N) == 0, "independent layer_seed[0] restored");
            CHECK(pqc_hbs_set_reseed_policy(ctx, ctx->reseed_mode, mock_frng_hook, &frng) == PQC_OK, "re-attach FRNG");
            CHECK(pqc_hbs_set_persist_hook(ctx, mock_nvsram_persist_hook, &nv) == PQC_OK, "re-attach NVSRAM");
        }
        char m[64];
        snprintf(m, sizeof(m), "HSS-FRESH-FRNG #%u", q);
        CHECK(pqc_hbs_sign(ctx, (const uint8_t *)m, strlen(m), 1, sig, tr) == PQC_OK, "HSS fresh sign");
        if (q == 8) {
            CHECK(sig->rollover_occurred == 1, "HSS rollover at q=8");
            CHECK(memcmp(ctx->layer_seed[0], seed0_tree0, PQC_HBS_N) != 0, "HSS new subtree got fresh FRNG seed!");
            CHECK(memcmp(ctx->layer_I[0], I0_tree0, 16) != 0, "HSS new subtree got fresh tree I!");
        }
        CHECK(tr->auth_exact_match == 1, "HSS fresh BDS==Naive");
        CHECK(pqc_hbs_verify(orig_root, NULL, (const uint8_t *)m, strlen(m), sig, vt) == PQC_OK, "HSS fresh verify");
    }
    printf("[PASS] HSS L=2 FRESH FRNG Reseed + Independent Layer Seeds + Rollover Reboot (%u FRNG calls)\n",
           frng.call_count);

    /* ------------------------------------------------------------------
     * Case 2: XMSS^MT 20/4 (h=5, d=4, SHA-256) with PQC_HBS_RESEED_FRESH + FRNG failure check
     * ------------------------------------------------------------------ */
    mock_frng_t xfrng = { 0xCAFEBABEULL, 0, 0 };
    nv.len = 0; nv.write_count = 0; nv.fail_next = 0;
    opts.scheme       = PQC_HBS_XMSSMT;
    opts.hash_alg     = PQC_HBS_HASH_SHA256_256;
    opts.h            = 5;
    opts.levels       = 4;
    opts.bds_k        = 1;
    opts.reseed_mode  = PQC_HBS_RESEED_FRESH;
    opts.rng_hook     = mock_frng_hook;
    opts.rng_user_ctx = &xfrng;

    CHECK(pqc_hbs_init_with_opts(ctx, &opts) == PQC_OK, "XMSSMT fresh FRNG init");
    CHECK(memcmp(ctx->layer_seed[0], ctx->layer_seed[1], PQC_HBS_N) != 0 &&
          memcmp(ctx->layer_seed[1], ctx->layer_seed[2], PQC_HBS_N) != 0 &&
          memcmp(ctx->layer_seed[2], ctx->layer_seed[3], PQC_HBS_N) != 0,
          "XMSSMT all 4 layers have distinct independent seeds");
    memcpy(orig_root, ctx->root, PQC_HBS_N);
    memcpy(orig_pub, ctx->pub_seed, PQC_HBS_N);
    memcpy(seed0_tree0, ctx->layer_seed[0], PQC_HBS_N);

    for (uint32_t q = 0; q < 32; q++) {
        char m[64];
        snprintf(m, sizeof(m), "XMSSMT-FRESH #%u", q);
        CHECK(pqc_hbs_sign(ctx, (const uint8_t *)m, strlen(m), 0, sig, tr) == PQC_OK, "XMSSMT fresh sign 0..31");
        CHECK(pqc_hbs_verify(orig_root, orig_pub, (const uint8_t *)m, strlen(m), sig, vt) == PQC_OK, "XMSSMT fresh verify");
    }

    /* Fail FRNG right at rollover q=32: must fail cleanly with PQC_ERR_FRNG_HOOK_FAILED and zeroize sig */
    xfrng.fail_next = 1;
    uint8_t dummy_c[PQC_HBS_N];
    memset(dummy_c, 0x42, sizeof(dummy_c));
    CHECK(pqc_hbs_sign_derand(ctx, (const uint8_t *)"fail-rollover", 13, dummy_c, 0, sig, NULL) == PQC_ERR_FRNG_HOOK_FAILED,
          "XMSSMT rollover aborts on FRNG failure");
    CHECK(sig->ots_len == 0 && sig->scheme == 0, "sig zeroized on FRNG failure");

    /* Recover from NVSRAM at q=32 and complete rollover with working FRNG + reboot at q=33 */
    CHECK(pqc_hbs_sk_deserialize(ctx, nv.buf, nv.len) == PQC_OK, "XMSSMT reload q=32");
    CHECK(pqc_hbs_set_reseed_policy(ctx, ctx->reseed_mode, mock_frng_hook, &xfrng) == PQC_OK, "XMSSMT re-attach FRNG");
    CHECK(pqc_hbs_set_persist_hook(ctx, mock_nvsram_persist_hook, &nv) == PQC_OK, "XMSSMT re-attach NVSRAM");

    CHECK(pqc_hbs_sign(ctx, (const uint8_t *)"XMSSMT-ROLLOVER-32", 18, 1, sig, tr) == PQC_OK, "XMSSMT rollover sign");
    CHECK(sig->rollover_occurred == 1, "XMSSMT rollover flag set");
    CHECK(memcmp(ctx->layer_seed[0], seed0_tree0, PQC_HBS_N) != 0, "XMSSMT layer 0 reseeded with fresh FRNG seed");
    CHECK(tr->auth_exact_match == 1, "XMSSMT rollover BDS==Naive");
    CHECK(pqc_hbs_verify(orig_root, orig_pub, (const uint8_t *)"XMSSMT-ROLLOVER-32", 18, sig, vt) == PQC_OK,
          "RFC 8391 standard verify passes with independent subtree FRNG seed!");

    pqc_zeroize(ctx, sizeof(*ctx));
    CHECK(pqc_hbs_sk_deserialize(ctx, nv.buf, nv.len) == PQC_OK, "XMSSMT reboot after fresh rollover");
    CHECK(pqc_hbs_set_reseed_policy(ctx, ctx->reseed_mode, mock_frng_hook, &xfrng) == PQC_OK, "re-attach FRNG 2");
    CHECK(pqc_hbs_set_persist_hook(ctx, mock_nvsram_persist_hook, &nv) == PQC_OK, "re-attach NVSRAM 2");
    CHECK(pqc_hbs_sign(ctx, (const uint8_t *)"XMSSMT-POST-REBOOT-33", 21, 1, sig, tr) == PQC_OK, "XMSSMT post-reboot sign");
    CHECK(tr->auth_exact_match == 1, "XMSSMT post-reboot BDS==Naive");
    CHECK(pqc_hbs_verify(orig_root, orig_pub, (const uint8_t *)"XMSSMT-POST-REBOOT-33", 21, sig, vt) == PQC_OK,
          "XMSSMT post-reboot verify");
    printf("[PASS] XMSS^MT 20/4 FRESH FRNG Reseed + FRNG-Fail Guard + Rollover Reboot (RFC 8391 verify OK)\n");

    free(nv.buf);
    free(ctx); free(sig); free(tr); free(vt);
}

static void test_granular_error_codes(void) {
    pqc_hbs_ctx_t *ctx = calloc(1, sizeof(*ctx));
    pqc_hbs_sig_t *sig = calloc(1, sizeof(*sig));
    CHECK(ctx && sig, "malloc err test");

    /* Null pointer & invalid variant checks */
    CHECK(pqc_randombytes(NULL, 16) == PQC_ERR_NULL_PTR, "randombytes NULL");
    CHECK(pqc_mlkem_sizes((pqc_mlkem_variant_t)999, NULL, NULL, NULL) == PQC_ERR_UNSUPPORTED, "mlkem unsupported");
    CHECK(pqc_mlkem_keygen(PQC_MLKEM_768, NULL, NULL) == PQC_ERR_NULL_PTR, "mlkem keygen NULL");

    /* ML-KEM FIPS 203 modulus check -> PQC_ERR_INVALID_KEY */
    uint8_t bad_pk[PQC_MLKEM768_PK_BYTES], ct[PQC_MLKEM768_CT_BYTES], ss[32];
    memset(bad_pk, 0xFF, sizeof(bad_pk));
    CHECK(pqc_mlkem_encaps(PQC_MLKEM_768, ct, ss, bad_pk) == PQC_ERR_INVALID_KEY, "mlkem bad ek modulus check");

    /* Granular HBS init & verify errors */
    CHECK(pqc_hbs_init_ex(NULL, PQC_HBS_LMS, PQC_HBS_HASH_SHA256_256, 3, 1, 1) == PQC_ERR_NULL_PTR, "hbs NULL ctx");
    CHECK(pqc_hbs_init_ex(ctx, (pqc_hbs_scheme_t)99, PQC_HBS_HASH_SHA256_256, 3, 1, 1) == PQC_ERR_HBS_INVALID_SCHEME, "hbs invalid scheme");
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_LMS, PQC_HBS_HASH_SHA512_512, 3, 1, 1) == PQC_ERR_HBS_INVALID_HASH, "lms incompatible sha512");
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_LMS, PQC_HBS_HASH_SHA256_256, 2, 1, 1) == PQC_ERR_HBS_INVALID_HEIGHT, "hbs height < 3");
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_XMSSMT, PQC_HBS_HASH_SHA256_256, 5, 1, 1) == PQC_ERR_HBS_INVALID_LAYERS, "xmssmt layers < 2");
    CHECK(pqc_hbs_set_reseed_policy(ctx, (pqc_hbs_reseed_mode_t)7, NULL, NULL) == PQC_ERR_HBS_INVALID_RESEED, "hbs invalid reseed");

    /* Missing pub_seed on XMSS verify */
    CHECK(pqc_hbs_init_ex(ctx, PQC_HBS_XMSS, PQC_HBS_HASH_SHA256_256, 3, 1, 1) == PQC_OK, "xmss init");
    CHECK(pqc_hbs_sign(ctx, (const uint8_t *)"hi", 2, 0, sig, NULL) == PQC_OK, "xmss sign");
    CHECK(pqc_hbs_verify(ctx->root, NULL, (const uint8_t *)"hi", 2, sig, NULL) == PQC_ERR_HBS_MISSING_PUBSEED, "xmss missing pub_seed");

    /* pqc_strerror coverage */
    CHECK(strcmp(pqc_strerror(PQC_OK), "Success") == 0, "strerror OK");
    CHECK(strlen(pqc_strerror(PQC_ERR_HBS_PERSIST_FAILED)) > 5, "strerror persist");
    CHECK(strlen(pqc_strerror(PQC_ERR_SER_BAD_CHECKSUM)) > 5, "strerror checksum");

    printf("[PASS] All granular error codes & pqc_strerror() verified\n");
    free(ctx); free(sig);
}

int main(void) {
    test_hashes();
    test_mlkem_variant(PQC_MLKEM_512,  "FIPS 203 ML-KEM-512");
    test_mlkem_variant(PQC_MLKEM_768,  "FIPS 203 ML-KEM-768");
    test_mlkem_variant(PQC_MLKEM_1024, "FIPS 203 ML-KEM-1024");
    test_hbs_exhaustive(PQC_HBS_LMS,  3, 1, "LMS h=3");
    test_hbs_exhaustive(PQC_HBS_LMS,  4, 2, "LMS h=4");
    test_hbs_exhaustive(PQC_HBS_LMS,  5, 1, "LMS h=5 (SP800-208 H5)");
    test_hbs_exhaustive(PQC_HBS_XMSS, 4, 2, "XMSS h=4");
    test_all_7_xmss_hashes_and_mt_h60();
    test_hbs_persist_and_powerloss();
    test_hbs_fresh_frng_reseed();
    test_granular_error_codes();
    printf("\nALL PURE C11 PQC CORE TESTS PASSED!\n");
    return 0;
}
