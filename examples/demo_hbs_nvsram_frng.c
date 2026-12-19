/**
 * @file demo_hbs_nvsram_frng.c
 * @brief Embedded HSM reference demo: Write-ahead NVSRAM persistence + independent FRNG reseeding.
 *
 * Demonstrates a power-fail-safe integration pattern aligned with NIST SP 800-208 Section 6.2:
 *   1. Initialize XMSS^MT 20/4 with PQC_HBS_RESEED_FRESH, a custom FRNG hook, and a dual-slot
 *      A/B ping-pong NVSRAM persistence hook via pqc_hbs_init_with_opts().
 *   2. Sign normally: before every OTS signature is computed, the library advances q & BDS,
 *      serializes the updated key + all-layer BDS state + SHA-256 tag, and commits to NVSRAM.
 *   3. Simulate sudden power loss (zeroize RAM), deserialize the latest valid slot from NVSRAM,
 *      and re-attach both runtime hooks.
 *   4. Demonstrate fail-closed behavior: if NVSRAM write fails, signing aborts cleanly with
 *      PQC_ERR_HBS_PERSIST_FAILED and zeroizes the signature buffer without leaking an OTS.
 *   5. Cross a subtree rollover boundary and confirm fresh FRNG reseeding + standard verification.
 *
 * Build & run:
 *   make examples
 *   ./examples/demo_hbs_nvsram_frng
 */

#include "pqccore.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Simulated dual-slot (A/B ping-pong) power-fail-safe NVSRAM */
typedef struct {
    uint8_t *slot[2];
    size_t   slot_len[2];
    size_t   slot_cap;
    int      active_slot;
    uint32_t commits;
    int      inject_write_fault;
} nvsram_ab_t;

static int nvsram_ab_persist_hook(const uint8_t *sk_blob, size_t sk_len, void *user_ctx) {
    nvsram_ab_t *nv = (nvsram_ab_t *)user_ctx;
    if (!nv || nv->inject_write_fault) {
        if (nv) nv->inject_write_fault = 0;
        return -1; /* Triggers PQC_ERR_HBS_PERSIST_FAILED & zeroizes sig */
    }
    if (sk_len > nv->slot_cap) return -2;

    int next = nv->active_slot ^ 1;
    memcpy(nv->slot[next], sk_blob, sk_len);
    nv->slot_len[next] = sk_len;
    /* In real hardware: execute flash/NVSRAM flush barrier before flipping active pointer */
    nv->active_slot = next;
    nv->commits++;
    return PQC_OK;
}

/* Simulated hardware TRNG/FRNG callback (replace with your platform's TRNG driver!) */
typedef struct {
    uint64_t ctr;
    uint32_t calls;
} demo_frng_t;

static int demo_frng_hook(uint8_t *out, size_t outlen, void *user_ctx) {
    demo_frng_t *rng = (demo_frng_t *)user_ctx;
    rng->calls++;
    uint8_t seed_in[16];
    for (size_t off = 0; off < outlen; ) {
        rng->ctr++;
        for (int i = 0; i < 8; i++) seed_in[i] = (uint8_t)(rng->ctr >> (i * 8));
        for (int i = 0; i < 8; i++) seed_in[8 + i] = (uint8_t)(rng->calls >> (i * 8));
        uint8_t blk[32];
        pqc_sha256(blk, seed_in, sizeof(seed_in));
        size_t take = (outlen - off < 32) ? (outlen - off) : 32;
        memcpy(out + off, blk, take);
        off += take;
    }
    return PQC_OK;
}

int main(void) {
    printf("PQC Lab Embedded HSM Demo: NVSRAM A/B Persistence + FRNG Subtree Reseeding\n\n");

    pqc_hbs_ctx_t *ctx = calloc(1, sizeof(*ctx));
    pqc_hbs_sig_t *sig = calloc(1, sizeof(*sig));
    if (!ctx || !sig) {
        free(ctx); free(sig);
        return 1;
    }

    size_t slot_cap = 65536;
    nvsram_ab_t nv = {
        .slot = { calloc(1, slot_cap), calloc(1, slot_cap) },
        .slot_len = { 0, 0 },
        .slot_cap = slot_cap,
        .active_slot = 0,
        .commits = 0,
        .inject_write_fault = 0
    };
    demo_frng_t frng = { 0xA55A1234ULL, 0 };

    if (!nv.slot[0] || !nv.slot[1]) {
        free(nv.slot[0]); free(nv.slot[1]); free(ctx); free(sig);
        return 1;
    }

    /* 1. Initialize XMSS^MT 20/4 (h=5, d=4) with FRESH per-subtree seeds + NVSRAM commit */
    pqc_hbs_init_opts_t opts = {
        .scheme           = PQC_HBS_XMSSMT,
        .hash_alg         = PQC_HBS_HASH_SHA256_256,
        .h                = 5,
        .levels           = 4,
        .bds_k            = 1,
        .reseed_mode      = PQC_HBS_RESEED_FRESH,
        .rng_hook         = demo_frng_hook,
        .rng_user_ctx     = &frng,
        .persist_hook     = nvsram_ab_persist_hook,
        .persist_user_ctx = &nv
    };

    int rc = pqc_hbs_init_with_opts(ctx, &opts);
    if (rc != PQC_OK) {
        fprintf(stderr, "init_with_opts failed: %s\n", pqc_strerror(rc));
        free(nv.slot[0]); free(nv.slot[1]); free(ctx); free(sig);
        return 1;
    }

    uint8_t master_root[PQC_HBS_N], pub_seed[PQC_HBS_N], tree0_seed[PQC_HBS_N];
    memcpy(master_root, ctx->root, PQC_HBS_N);
    memcpy(pub_seed, ctx->pub_seed, PQC_HBS_N);
    memcpy(tree0_seed, ctx->layer_seed[0], PQC_HBS_N);

    printf("[1] Initialized XMSS^MT 20/4 (FRESH mode)\n");
    printf("    NVSRAM slot size      : %zu B (worst-case bound: %zu B)\n",
           nv.slot_len[nv.active_slot], pqc_hbs_sk_max_serialized_size(ctx));
    printf("    Initial commits       : %u | FRNG calls: %u\n\n", nv.commits, frng.calls);

    /* 2. Sign q=0..31, injecting a power loss at q=10 and a write fault before q=15 */
    for (uint32_t q = 0; q < 34; q++) {
        if (q == 10) {
            printf("[2] Simulating sudden power loss at q=%u (zeroizing RAM)...\n", q);
            pqc_zeroize(ctx, sizeof(*ctx));
            rc = pqc_hbs_sk_deserialize(ctx, nv.slot[nv.active_slot], nv.slot_len[nv.active_slot]);
            if (rc != PQC_OK) {
                fprintf(stderr, "    NVSRAM recovery failed: %s\n", pqc_strerror(rc));
                break;
            }
            pqc_hbs_set_reseed_policy(ctx, ctx->reseed_mode, demo_frng_hook, &frng);
            pqc_hbs_set_persist_hook(ctx, nvsram_ab_persist_hook, &nv);
            printf("    Recovered q=%llu, reseed_mode=%s, full BDS restored.\n\n",
                   (unsigned long long)ctx->q,
                   ctx->reseed_mode == PQC_HBS_RESEED_FRESH ? "FRESH" : "DERIVED");
        }

        if (q == 15) {
            nv.inject_write_fault = 1;
            rc = pqc_hbs_sign(ctx, (const uint8_t *)"blocked", 7, 0, sig, NULL);
            printf("[3] Injected NVSRAM fault at q=%u: rc=%d (%s)\n", q, rc, pqc_strerror(rc));
            printf("    Reloading last consistent NVSRAM slot...\n\n");
            pqc_hbs_sk_deserialize(ctx, nv.slot[nv.active_slot], nv.slot_len[nv.active_slot]);
            pqc_hbs_set_reseed_policy(ctx, ctx->reseed_mode, demo_frng_hook, &frng);
            pqc_hbs_set_persist_hook(ctx, nvsram_ab_persist_hook, &nv);
        }

        char msg[64];
        snprintf(msg, sizeof(msg), "HSM-signed record #%u", q);
        if ((rc = pqc_hbs_sign(ctx, (const uint8_t *)msg, strlen(msg), 0, sig, NULL)) != PQC_OK) {
            fprintf(stderr, "sign failed at q=%u: %s\n", q, pqc_strerror(rc));
            break;
        }
        if ((rc = pqc_hbs_verify(master_root, pub_seed,
                                 (const uint8_t *)msg, strlen(msg), sig, NULL)) != PQC_OK) {
            fprintf(stderr, "verify failed at q=%u: %s\n", q, pqc_strerror(rc));
            break;
        }
        if (q == 32) {
            printf("[4] Rollover at q=32 completed with fresh FRNG seed!\n");
            printf("    layer_seed[0] rotated : %s\n",
                   memcmp(ctx->layer_seed[0], tree0_seed, PQC_HBS_N) != 0 ? "YES (independent)" : "NO");
            printf("    RFC 8391 verify       : PASS\n\n");
        }
    }

    printf("[5] Finished cleanly: total NVSRAM commits=%u, total FRNG calls=%u\n",
           nv.commits, frng.calls);

    pqc_zeroize(ctx, sizeof(*ctx));
    pqc_zeroize(nv.slot[0], nv.slot_cap);
    pqc_zeroize(nv.slot[1], nv.slot_cap);
    free(nv.slot[0]);
    free(nv.slot[1]);
    free(ctx);
    free(sig);
    return (rc == PQC_OK) ? 0 : 1;
}
