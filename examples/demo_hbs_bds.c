/**
 * @file demo_hbs_bds.c
 * @brief Standalone demo for Stateful HBS (LMS / HSS / XMSS / XMSS^MT) with BDS acceleration.
 *
 * Demonstrates:
 *   1. LMS H=5 (SHA-256) signing all 32 leaves while comparing BDS vs Naive O(2^h) leaf calcs.
 *   2. XMSS^MT 60/12 (total height H=60, 2^60 capacity) signing across a subtree rollover.
 *   3. Read-only OTS state-reuse vulnerability simulation (pqc_hbs_simulate_reuse).
 *
 * Note: HBS structs are large (~100-250 KB), so they are allocated on the heap via calloc().
 *
 * Build & run:
 *   make examples
 *   ./examples/demo_hbs_bds
 */

#include "pqccore.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int demo_lms_bds_comparison(void) {
    pqc_hbs_ctx_t *ctx = calloc(1, sizeof(*ctx));
    pqc_hbs_sig_t *sig = calloc(1, sizeof(*sig));
    pqc_bds_step_trace_t *tr = calloc(1, sizeof(*tr));
    pqc_hbs_verify_trace_t *vt = calloc(1, sizeof(*vt));
    if (!ctx || !sig || !tr || !vt) {
        free(ctx); free(sig); free(tr); free(vt);
        return 1;
    }

    int rc = pqc_hbs_init_ex(ctx, PQC_HBS_LMS, PQC_HBS_HASH_SHA256_256, 5, 1, 1);
    if (rc != PQC_OK) {
        fprintf(stderr, "pqc_hbs_init_ex failed: %s\n", pqc_strerror(rc));
        free(ctx); free(sig); free(tr); free(vt);
        return 1;
    }

    uint32_t total_bds = 0, total_naive = 0;
    printf("=== LMS_SHA256_M32_H5 (32 leaves, BDS k=%u) ===\n", ctx->bds_k);
    for (uint32_t q = 0; q < 32; q++) {
        char msg[64];
        snprintf(msg, sizeof(msg), "Firmware release #%u", q);
        rc = pqc_hbs_sign(ctx, (const uint8_t *)msg, strlen(msg), 1, sig, tr);
        if (rc != PQC_OK) {
            fprintf(stderr, "sign failed at q=%u: %s\n", q, pqc_strerror(rc));
            break;
        }
        total_bds += tr->bds_leaf_calcs;
        total_naive += tr->naive_leaf_calcs;

        int vrc = pqc_hbs_verify(ctx->root, NULL, (const uint8_t *)msg, strlen(msg), sig, vt);
        if (vrc != PQC_OK || !tr->auth_exact_match) {
            fprintf(stderr, "verification or BDS match failed at q=%u\n", q);
            pqc_zeroize(ctx, sizeof(*ctx));
            free(ctx); free(sig); free(tr); free(vt);
            return 1;
        }
    }

    printf("  Cumulative BDS leaves   : %u\n", total_bds);
    printf("  Cumulative Naive leaves : %u\n", total_naive);
    printf("  Speedup ratio           : %.2fx (100%% bit-exact auth paths)\n",
           total_bds > 0 ? (double)total_naive / (double)total_bds : 0.0);

    rc = pqc_hbs_sign(ctx, (const uint8_t *)"extra", 5, 0, sig, NULL);
    printf("  Post-exhaustion sign    : %d (%s)\n\n", rc, pqc_strerror(rc));

    /* Read-only demonstration of why reusing leaf q is catastrophic */
    pqc_hbs_reuse_report_t report;
    if (pqc_hbs_simulate_reuse(ctx, 0,
                               (const uint8_t *)"Pay Alice 10", 12,
                               (const uint8_t *)"Pay Eve 9999", 12,
                               &report) == PQC_OK) {
        printf("=== State-Reuse Attack Simulation (Read-Only) ===\n");
        printf("  Exposed OTS chains      : %u / %u\n", report.exposed_chains, report.total_chains);
        printf("  Attacker forgery budget : %u forward hash steps\n\n", report.forgery_budget);
    }

    pqc_zeroize(ctx, sizeof(*ctx));
    free(ctx); free(sig); free(tr); free(vt);
    return 0;
}

static int demo_xmssmt_h60_rollover(void) {
    pqc_hbs_ctx_t *ctx = calloc(1, sizeof(*ctx));
    pqc_hbs_sig_t *sig = calloc(1, sizeof(*sig));
    pqc_hbs_verify_trace_t *vt = calloc(1, sizeof(*vt));
    if (!ctx || !sig || !vt) {
        free(ctx); free(sig); free(vt);
        return 1;
    }

    /* XMSSMT-SHA2_60/12_256: subtree h=5, d=12 layers -> total H=60 (2^60 capacity) */
    int rc = pqc_hbs_init_ex(ctx, PQC_HBS_XMSSMT, PQC_HBS_HASH_SHA256_256, 5, 12, 1);
    if (rc != PQC_OK) {
        fprintf(stderr, "XMSS^MT init failed: %s\n", pqc_strerror(rc));
        free(ctx); free(sig); free(vt);
        return 1;
    }

    printf("=== XMSSMT-SHA2_60/12_256 (Total H=%u, d=%u layers) ===\n",
           ctx->total_h, ctx->levels);
    for (uint32_t q = 0; q < 34; q++) {
        char msg[64];
        snprintf(msg, sizeof(msg), "XMSSMT audit log #%u", q);
        if ((rc = pqc_hbs_sign(ctx, (const uint8_t *)msg, strlen(msg), 0, sig, NULL)) != PQC_OK) {
            fprintf(stderr, "XMSSMT sign failed at q=%u: %s\n", q, pqc_strerror(rc));
            pqc_zeroize(ctx, sizeof(*ctx));
            free(ctx); free(sig); free(vt);
            return 1;
        }
        if ((rc = pqc_hbs_verify(ctx->root, ctx->pub_seed,
                                 (const uint8_t *)msg, strlen(msg), sig, vt)) != PQC_OK) {
            fprintf(stderr, "XMSSMT verify failed at q=%u: %s\n", q, pqc_strerror(rc));
            pqc_zeroize(ctx, sizeof(*ctx));
            free(ctx); free(sig); free(vt);
            return 1;
        }
        if (sig->rollover_occurred) {
            printf("  Subtree rollover at q=%u (rebuilt %u layer(s)); verify=OK\n",
                   q, sig->rollover_layers);
        }
    }
    printf("  All 34 signatures verified cleanly across rollover boundary.\n");

    pqc_zeroize(ctx, sizeof(*ctx));
    free(ctx); free(sig); free(vt);
    return 0;
}

int main(void) {
    printf("PQC Lab pure C11 Stateful HBS + BDS Demo\n\n");
    if (demo_lms_bds_comparison() != 0) return 1;
    if (demo_xmssmt_h60_rollover() != 0) return 1;
    return 0;
}
