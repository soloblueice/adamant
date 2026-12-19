/**
 * @file test_fndsa.c
 * @brief Standalone verification suite for pure C11 FIPS 206 FN-DSA (512 / 1024).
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

static void test_fndsa_variant(pqc_fndsa_variant_t v, const char *name) {
    size_t pk_len = 0, sig_max = 0;
    CHECK(pqc_fndsa_sizes(v, &pk_len, &sig_max) == PQC_OK, "fndsa sizes");
    uint32_t n = (uint32_t)v;

    uint16_t *h_in   = calloc(n, sizeof(uint16_t));
    uint16_t *h_out  = calloc(n, sizeof(uint16_t));
    uint16_t *c      = calloc(n, sizeof(uint16_t));
    int16_t  *s2_in  = calloc(n, sizeof(int16_t));
    int16_t  *s2_out = calloc(n, sizeof(int16_t));
    uint8_t  *pk     = calloc(1, pk_len);
    uint8_t  *sig    = calloc(1, sig_max);
    CHECK(h_in && h_out && c && s2_in && s2_out && pk && sig, "fndsa malloc");

    /* 1. Public-key 14-bit wire-format round-trip */
    for (uint32_t i = 0; i < n; i++) {
        h_in[i] = (uint16_t)((i * 37u + 19u) % PQC_FNDSA_Q);
    }
    CHECK(pqc_fndsa_encode_pk(v, pk, pk_len, h_in) == PQC_OK, "fndsa encode_pk");
    CHECK(pqc_fndsa_decode_pk(v, h_out, pk, pk_len) == PQC_OK, "fndsa decode_pk");
    CHECK(memcmp(h_in, h_out, n * sizeof(uint16_t)) == 0, "fndsa pk round-trip exact");

    pk[0] ^= 0x01;
    CHECK(pqc_fndsa_decode_pk(v, h_out, pk, pk_len) == PQC_ERR_INVALID_KEY, "fndsa reject bad pk hdr");
    pk[0] ^= 0x01;

    /* 2. HashToPoint range & determinism check */
    uint8_t nonce[PQC_FNDSA_NONCE_BYTES];
    memset(nonce, 0x3C, sizeof(nonce));
    const uint8_t msg[] = "FN-DSA FIPS 206 verification vector";
    CHECK(pqc_fndsa_hash_to_point(v, c, nonce, msg, sizeof(msg) - 1) == PQC_OK, "fndsa hash_to_point");
    for (uint32_t i = 0; i < n; i++) {
        CHECK(c[i] < PQC_FNDSA_Q, "hash_to_point < 12289");
    }

    /* 3. Compressed Golomb-Rice signature round-trip */
    for (uint32_t i = 0; i < n; i++) {
        s2_in[i] = (int16_t)((i % 13u) - 6);
    }
    size_t written = 0;
    CHECK(pqc_fndsa_encode_sig(v, sig, sig_max, &written, nonce, s2_in) == PQC_OK && written == sig_max,
          "fndsa encode_sig");
    uint8_t nonce_out[PQC_FNDSA_NONCE_BYTES];
    CHECK(pqc_fndsa_decode_sig(v, nonce_out, s2_out, sig, written) == PQC_OK, "fndsa decode_sig");
    CHECK(memcmp(nonce, nonce_out, PQC_FNDSA_NONCE_BYTES) == 0, "fndsa nonce exact");
    CHECK(memcmp(s2_in, s2_out, n * sizeof(int16_t)) == 0, "fndsa s2 round-trip exact");

    /* 4. Exact algebraic verification: h = c, s2 = [1, 0, ...] -> s1 = 0, ||s1||^2 + ||s2||^2 = 1 <= bound */
    memset(h_in, 0, n * sizeof(uint16_t));
    memset(s2_in, 0, n * sizeof(int16_t));
    for (uint32_t i = 0; i < n; i++) h_in[i] = c[i];
    s2_in[0] = 1;
    CHECK(pqc_fndsa_encode_pk(v, pk, pk_len, h_in) == PQC_OK, "fndsa encode valid algebraic pk");
    CHECK(pqc_fndsa_encode_sig(v, sig, sig_max, &written, nonce, s2_in) == PQC_OK, "fndsa encode valid algebraic sig");
    CHECK(pqc_fndsa_verify(v, sig, written, msg, sizeof(msg) - 1, pk, pk_len) == PQC_OK,
          "fndsa verify accepts short exact solution (s1=0, s2=1)");

    /* Tamper message -> HashToPoint changes -> L2 norm exceeds bound -> reject */
    uint8_t msg_tampered[sizeof(msg)];
    memcpy(msg_tampered, msg, sizeof(msg));
    msg_tampered[0] ^= 0x01;
    CHECK(pqc_fndsa_verify(v, sig, written, msg_tampered, sizeof(msg) - 1, pk, pk_len) == PQC_ERR_VERIFY_FAILED,
          "fndsa verify rejects tampered message");

    /* Non-zero trailing padding byte -> PQC_ERR_FNDSA_BAD_SIG */
    sig[sig_max - 1] = 0x01;
    CHECK(pqc_fndsa_verify(v, sig, written, msg, sizeof(msg) - 1, pk, pk_len) == PQC_ERR_FNDSA_BAD_SIG,
          "fndsa verify rejects non-zero padding");

    printf("[PASS] %s (pk=%zuB, sig_max=%zuB, Golomb-Rice & exact L2 verify)\n", name, pk_len, sig_max);
    free(h_in);
    free(h_out);
    free(c);
    free(s2_in);
    free(s2_out);
    free(pk);
    free(sig);
}

static void test_fndsa_error_paths(void) {
    CHECK(pqc_fndsa_sizes((pqc_fndsa_variant_t)256, NULL, NULL) == PQC_ERR_UNSUPPORTED,
          "fndsa unsupported variant");
    CHECK(pqc_fndsa_verify(PQC_FNDSA_512, NULL, 0, NULL, 0, NULL, 0) == PQC_ERR_NULL_PTR,
          "fndsa verify NULL");
    printf("[PASS] FN-DSA error-path checks\n");
}

int main(void) {
    test_fndsa_variant(PQC_FNDSA_512,  "FIPS 206 FN-DSA-512");
    test_fndsa_variant(PQC_FNDSA_1024, "FIPS 206 FN-DSA-1024");
    test_fndsa_error_paths();
    printf("\nALL FN-DSA TESTS PASSED!\n");
    return 0;
}
