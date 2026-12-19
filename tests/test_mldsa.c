/**
 * @file test_mldsa.c
 * @brief Standalone verification suite for pure C11 FIPS 204 ML-DSA (44 / 65 / 87).
 */

#include "adamant.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s (line %d)\n", msg, __LINE__); \
        exit(1); \
    } \
} while (0)

static void test_mldsa_variant(pqc_mldsa_variant_t v, const char *name) {
    size_t pk_len = 0, sk_len = 0, sig_len = 0;
    CHECK(pqc_mldsa_sizes(v, &pk_len, &sk_len, &sig_len) == PQC_OK, "mldsa sizes");

    uint8_t *pk   = calloc(1, pk_len);
    uint8_t *sk   = calloc(1, sk_len);
    uint8_t *sig  = calloc(1, sig_len);
    uint8_t *sig2 = calloc(1, sig_len);
    CHECK(pk && sk && sig && sig2, "mldsa malloc");

    const uint8_t msg[]     = "Adamant pure C11 FIPS 204 ML-DSA verification message";
    const uint8_t ctx[]     = "adamant-ctx";
    const uint8_t bad_ctx[] = "wrong-ctx!!";

    /* 1. Randomized keygen + hedged sign + verify */
    CHECK(pqc_mldsa_keygen(v, pk, sk) == PQC_OK, "mldsa keygen");
    size_t actual_sig = 0;
    CHECK(pqc_mldsa_sign(v, sig, &actual_sig, msg, sizeof(msg) - 1,
                         ctx, sizeof(ctx) - 1, sk) == PQC_OK, "mldsa sign");
    CHECK(actual_sig == sig_len, "mldsa sig_len exact");
    CHECK(pqc_mldsa_verify(v, sig, actual_sig, msg, sizeof(msg) - 1,
                           ctx, sizeof(ctx) - 1, pk) == PQC_OK, "mldsa verify ok");

    /* 2. Negative tamper checks */
    CHECK(pqc_mldsa_verify(v, sig, actual_sig, msg, sizeof(msg) - 1,
                           bad_ctx, sizeof(bad_ctx) - 1, pk) == PQC_ERR_VERIFY_FAILED,
          "mldsa reject wrong ctx");

    uint8_t msg_bad[sizeof(msg)];
    memcpy(msg_bad, msg, sizeof(msg));
    msg_bad[0] ^= 0x01;
    CHECK(pqc_mldsa_verify(v, sig, actual_sig, msg_bad, sizeof(msg) - 1,
                           ctx, sizeof(ctx) - 1, pk) == PQC_ERR_VERIFY_FAILED,
          "mldsa reject tampered msg");

    sig[0] ^= 0x80;
    CHECK(pqc_mldsa_verify(v, sig, actual_sig, msg, sizeof(msg) - 1,
                           ctx, sizeof(ctx) - 1, pk) == PQC_ERR_VERIFY_FAILED,
          "mldsa reject tampered sig");
    sig[0] ^= 0x80;

    /* 3. Deterministic keygen & signing reproducibility */
    uint8_t xi[32], rnd_zero[32];
    memset(xi, 0x5A, sizeof(xi));
    memset(rnd_zero, 0, sizeof(rnd_zero));
    CHECK(pqc_mldsa_keygen_derand(v, pk, sk, xi) == PQC_OK, "mldsa keygen_derand");
    CHECK(pqc_mldsa_sign_derand(v, sig, &actual_sig, msg, sizeof(msg) - 1,
                                NULL, 0, rnd_zero, sk) == PQC_OK, "mldsa det sign 1");
    CHECK(pqc_mldsa_sign_derand(v, sig2, &actual_sig, msg, sizeof(msg) - 1,
                                NULL, 0, rnd_zero, sk) == PQC_OK, "mldsa det sign 2");
    CHECK(memcmp(sig, sig2, sig_len) == 0, "mldsa deterministic sig identical");
    CHECK(pqc_mldsa_verify(v, sig, actual_sig, msg, sizeof(msg) - 1,
                           NULL, 0, pk) == PQC_OK, "mldsa det verify ok");

    /* 4. Context > 255 bytes rejected */
    uint8_t long_ctx[256];
    memset(long_ctx, 0x11, sizeof(long_ctx));
    CHECK(pqc_mldsa_sign(v, sig, NULL, msg, 1, long_ctx, 256, sk) == PQC_ERR_MLDSA_BAD_CTX,
          "mldsa reject ctx > 255");

    printf("[PASS] %s (pk=%zuB, sk=%zuB, sig=%zuB)\n", name, pk_len, sk_len, sig_len);

    pqc_zeroize(sk, sk_len);
    free(pk);
    free(sk);
    free(sig);
    free(sig2);
}

static void test_mldsa_error_paths(void) {
    CHECK(pqc_mldsa_sizes((pqc_mldsa_variant_t)99, NULL, NULL, NULL) == PQC_ERR_UNSUPPORTED,
          "mldsa unsupported variant");
    CHECK(pqc_mldsa_keygen(PQC_MLDSA_44, NULL, NULL) == PQC_ERR_NULL_PTR, "mldsa keygen NULL");
    CHECK(pqc_mldsa_verify(PQC_MLDSA_44, NULL, 0, NULL, 0, NULL, 0, NULL) == PQC_ERR_NULL_PTR,
          "mldsa verify NULL");
    printf("[PASS] ML-DSA error-path checks\n");
}

int main(void) {
    test_mldsa_variant(PQC_MLDSA_44, "FIPS 204 ML-DSA-44");
    test_mldsa_variant(PQC_MLDSA_65, "FIPS 204 ML-DSA-65");
    test_mldsa_variant(PQC_MLDSA_87, "FIPS 204 ML-DSA-87");
    test_mldsa_error_paths();
    printf("\nALL ML-DSA TESTS PASSED!\n");
    return 0;
}
