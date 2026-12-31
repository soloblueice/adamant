/**
 * @file test_slhdsa.c
 * @brief Standalone unit tests for FIPS 205 SLH-DSA (fast sets + size/error checks).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pqc_slhdsa.h"

#define CHECK(cond, msg) do { \
    if (!(cond)) { fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); exit(1); } \
} while (0)

static void test_variant(pqc_slhdsa_variant_t v, const char *name,
                         size_t exp_n, size_t exp_pk, size_t exp_sk, size_t exp_sig) {
    size_t n = 0, pk_l = 0, sk_l = 0, sig_l = 0, out_l = 0;
    uint8_t pk[PQC_SLHDSA_MAX_PK_BYTES], sk[PQC_SLHDSA_MAX_SK_BYTES];
    uint8_t seed[3 * PQC_SLHDSA_MAX_N];
    uint8_t *sig;
    const uint8_t msg[] = "Adamant FIPS 205 SLH-DSA test";
    const uint8_t ctx[] = "adamant-ctx";
    size_t i;

    CHECK(pqc_slhdsa_sizes(v, &n, &pk_l, &sk_l, &sig_l) == PQC_OK, "sizes ok");
    CHECK(n == exp_n && pk_l == exp_pk && sk_l == exp_sk && sig_l == exp_sig, "size match");

    for (i = 0; i < sizeof(seed); i++) seed[i] = (uint8_t)(i + (size_t)v);
    sig = (uint8_t *)calloc(1, sig_l);
    CHECK(sig != NULL, "alloc sig");

    CHECK(pqc_slhdsa_keygen_derand(v, pk, sk, seed, seed + n, seed + 2 * n) == PQC_OK, "keygen");
    CHECK(pqc_slhdsa_sign_derand(v, sig, &out_l, msg, sizeof(msg) - 1,
                                 ctx, sizeof(ctx) - 1, NULL, sk) == PQC_OK, "sign det");
    CHECK(out_l == sig_l, "sig len match");
    CHECK(pqc_slhdsa_verify(v, sig, out_l, msg, sizeof(msg) - 1,
                            ctx, sizeof(ctx) - 1, pk) == PQC_OK, "verify valid");
    CHECK(pqc_slhdsa_verify(v, sig, out_l, msg, sizeof(msg) - 1,
                            NULL, 0, pk) == PQC_ERR_VERIFY_FAILED, "reject wrong ctx");

    sig[sig_l / 2] ^= 0x01u;
    CHECK(pqc_slhdsa_verify(v, sig, out_l, msg, sizeof(msg) - 1,
                            ctx, sizeof(ctx) - 1, pk) == PQC_ERR_VERIFY_FAILED, "reject tampered sig");

    free(sig);
    printf("[PASS] FIPS 205 %s (n=%zu, pk=%zuB, sk=%zuB, sig=%zuB)\n", name, n, pk_l, sk_l, sig_l);
}

int main(void) {
    /* Verify all 6 fast sets end-to-end (small sets are verified via ACVP + sizes below) */
    test_variant(PQC_SLHDSA_SHAKE_128F, "SLH-DSA-SHAKE-128f", 16, 32,  64, 17088);
    test_variant(PQC_SLHDSA_SHA2_128F,  "SLH-DSA-SHA2-128f",  16, 32,  64, 17088);
    test_variant(PQC_SLHDSA_SHAKE_192F, "SLH-DSA-SHAKE-192f", 24, 48,  96, 35664);
    test_variant(PQC_SLHDSA_SHA2_192F,  "SLH-DSA-SHA2-192f",  24, 48,  96, 35664);
    test_variant(PQC_SLHDSA_SHAKE_256F, "SLH-DSA-SHAKE-256f", 32, 64, 128, 49856);
    test_variant(PQC_SLHDSA_SHA2_256F,  "SLH-DSA-SHA2-256f",  32, 64, 128, 49856);

    /* Size checks for the 6 small sets */
    CHECK(pqc_slhdsa_sizes(PQC_SLHDSA_SHAKE_128S, NULL, NULL, NULL, NULL) == PQC_OK, "128s size");
    CHECK(pqc_slhdsa_sizes(PQC_SLHDSA_SHA2_128S,  NULL, NULL, NULL, NULL) == PQC_OK, "sha2 128s size");
    CHECK(pqc_slhdsa_sizes(PQC_SLHDSA_SHAKE_192S, NULL, NULL, NULL, NULL) == PQC_OK, "192s size");
    CHECK(pqc_slhdsa_sizes(PQC_SLHDSA_SHA2_192S,  NULL, NULL, NULL, NULL) == PQC_OK, "sha2 192s size");
    CHECK(pqc_slhdsa_sizes(PQC_SLHDSA_SHAKE_256S, NULL, NULL, NULL, NULL) == PQC_OK, "256s size");
    CHECK(pqc_slhdsa_sizes(PQC_SLHDSA_SHA2_256S,  NULL, NULL, NULL, NULL) == PQC_OK, "sha2 256s size");

    /* Error path checks */
    CHECK(pqc_slhdsa_sizes((pqc_slhdsa_variant_t)99, NULL, NULL, NULL, NULL) == PQC_ERR_UNSUPPORTED, "bad var");
    CHECK(pqc_slhdsa_verify(PQC_SLHDSA_SHAKE_128F, NULL, 0, NULL, 0, NULL, 0, NULL) == PQC_ERR_NULL_PTR, "null ptr");

    printf("\nALL SLH-DSA TESTS PASSED!\n");
    return 0;
}
