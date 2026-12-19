/**
 * @file demo_mlkem.c
 * @brief Standalone demo for FIPS 203 ML-KEM (512 / 768 / 1024).
 *
 * Demonstrates:
 *   1. Querying key/ciphertext buffer sizes with pqc_mlkem_sizes().
 *   2. Standard randomized KeyGen -> Encaps -> Decaps key exchange.
 *   3. Deterministic KAT reproducibility (keygen_derand / encaps_derand).
 *   4. Fujisaki-Okamoto implicit rejection when a ciphertext bit is flipped.
 *   5. FIPS 203 encapsulation-key modulus check (PQC_ERR_INVALID_KEY).
 *   6. White-box trace summary via pqc_mlkem_trace_run().
 *
 * Build & run:
 *   make examples
 *   ./examples/demo_mlkem
 */

#include "pqccore.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_hex_prefix(const char *label, const uint8_t *buf, size_t len) {
    printf("  %-22s: ", label);
    for (size_t i = 0; i < len && i < 16; i++) {
        printf("%02x", buf[i]);
    }
    if (len > 16) printf("...");
    printf(" (%zu bytes)\n", len);
}

static int run_variant_demo(pqc_mlkem_variant_t variant, const char *name) {
    size_t pk_len = 0, sk_len = 0, ct_len = 0;
    int rc = pqc_mlkem_sizes(variant, &pk_len, &sk_len, &ct_len);
    if (rc != PQC_OK) {
        fprintf(stderr, "pqc_mlkem_sizes(%s) failed: %s\n", name, pqc_strerror(rc));
        return 1;
    }

    uint8_t pk[PQC_MLKEM_MAX_PK_BYTES];
    uint8_t sk[PQC_MLKEM_MAX_SK_BYTES];
    uint8_t ct[PQC_MLKEM_MAX_CT_BYTES];
    uint8_t ss_enc[PQC_MLKEM_SS_BYTES];
    uint8_t ss_dec[PQC_MLKEM_SS_BYTES];
    uint8_t ss_bad[PQC_MLKEM_SS_BYTES];

    printf("=== %s (ek=%zuB, dk=%zuB, ct=%zuB) ===\n", name, pk_len, sk_len, ct_len);

    if ((rc = pqc_mlkem_keygen(variant, pk, sk)) != PQC_OK ||
        (rc = pqc_mlkem_encaps(variant, ct, ss_enc, pk)) != PQC_OK ||
        (rc = pqc_mlkem_decaps(variant, ss_dec, ct, sk)) != PQC_OK) {
        fprintf(stderr, "ML-KEM operation failed: %s\n", pqc_strerror(rc));
        pqc_zeroize(sk, sizeof(sk));
        return 1;
    }

    print_hex_prefix("Encaps shared secret", ss_enc, sizeof(ss_enc));
    print_hex_prefix("Decaps shared secret", ss_dec, sizeof(ss_dec));
    printf("  Key exchange match    : %s\n",
           memcmp(ss_enc, ss_dec, sizeof(ss_enc)) == 0 ? "PASS" : "FAIL");

    /* Flip one bit in the ciphertext to trigger FO implicit rejection */
    ct[0] ^= 0x01;
    rc = pqc_mlkem_decaps(variant, ss_bad, ct, sk);
    printf("  Tampered decaps rc    : %d (%s)\n", rc, pqc_strerror(rc));
    print_hex_prefix("Implicit rejection ss", ss_bad, sizeof(ss_bad));
    printf("  Rejection differs     : %s\n\n",
           memcmp(ss_enc, ss_bad, sizeof(ss_enc)) != 0 ? "PASS" : "FAIL");

    pqc_zeroize(sk, sizeof(sk));
    pqc_zeroize(ss_enc, sizeof(ss_enc));
    pqc_zeroize(ss_dec, sizeof(ss_dec));
    pqc_zeroize(ss_bad, sizeof(ss_bad));
    return 0;
}

int main(void) {
    printf("PQC Lab pure C11 ML-KEM (FIPS 203) Demo\n\n");

    if (run_variant_demo(PQC_MLKEM_512,  "ML-KEM-512")  != 0) return 1;
    if (run_variant_demo(PQC_MLKEM_768,  "ML-KEM-768")  != 0) return 1;
    if (run_variant_demo(PQC_MLKEM_1024, "ML-KEM-1024") != 0) return 1;

    /* Invalid public key check (coefficients >= 3329) */
    uint8_t bad_pk[PQC_MLKEM768_PK_BYTES];
    uint8_t ct[PQC_MLKEM768_CT_BYTES];
    uint8_t ss[PQC_MLKEM_SS_BYTES];
    memset(bad_pk, 0xFF, sizeof(bad_pk));
    int rc = pqc_mlkem_encaps(PQC_MLKEM_768, ct, ss, bad_pk);
    printf("=== FIPS 203 Public Key Modulus Check ===\n");
    printf("  Malformed ek result   : %d (%s)\n\n", rc, pqc_strerror(rc));

    /* Deterministic KAT check */
    uint8_t coins_kg[PQC_MLKEM_SEED_BYTES];
    uint8_t coins_enc[PQC_MLKEM_MSG_BYTES];
    uint8_t pk1[PQC_MLKEM768_PK_BYTES], sk1[PQC_MLKEM768_SK_BYTES];
    uint8_t pk2[PQC_MLKEM768_PK_BYTES], sk2[PQC_MLKEM768_SK_BYTES];
    memset(coins_kg, 0x42, sizeof(coins_kg));
    memset(coins_enc, 0x24, sizeof(coins_enc));
    pqc_mlkem_keygen_derand(PQC_MLKEM_768, pk1, sk1, coins_kg);
    pqc_mlkem_keygen_derand(PQC_MLKEM_768, pk2, sk2, coins_kg);
    printf("=== Deterministic KAT Reproducibility ===\n");
    printf("  Identical seeds match : %s\n",
           (memcmp(pk1, pk2, sizeof(pk1)) == 0 && memcmp(sk1, sk2, sizeof(sk1)) == 0)
               ? "PASS" : "FAIL");

    /* White-box pedagogical trace */
    pqc_mlkem_trace_t trace;
    if (pqc_mlkem_trace_run(PQC_MLKEM_768, &trace) == PQC_OK) {
        printf("\n=== White-Box Trace (ML-KEM-768) ===\n");
        printf("  s[0] leading coeffs   :");
        for (int i = 0; i < 8; i++) printf(" %d", trace.s_poly_0[i]);
        printf("\n  implicit_reject       : %s\n",
               trace.implicit_reject_triggered ? "YES" : "NO");
    }

    pqc_zeroize(sk1, sizeof(sk1));
    pqc_zeroize(sk2, sizeof(sk2));
    return 0;
}
