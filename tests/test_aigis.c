#include "pqc_aigis.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_variant(pqc_aigis_variant_t v, const char *name) {
    uint8_t pk[PQC_AIGIS_MAX_PK_BYTES];
    uint8_t sk[PQC_AIGIS_MAX_SK_BYTES];
    uint8_t ct[PQC_AIGIS_MAX_CT_BYTES];
    uint8_t ss1[32], ss2[32], ss_bad[32];
    size_t pk_len = 0, sk_len = 0, ct_len = 0;

    assert(pqc_aigis_sizes(v, &pk_len, &sk_len, &ct_len) == PQC_OK);
    for (int i = 0; i < 3; i++) {
        assert(pqc_aigis_keygen(v, pk, sk) == PQC_OK);
        assert(pqc_aigis_encaps(v, ct, ss1, pk) == PQC_OK);
        assert(pqc_aigis_decaps(v, ss2, ct, sk) == PQC_OK);
        assert(memcmp(ss1, ss2, 32) == 0);

        /* Implicit rejection check */
        ct[0] ^= 0x01;
        assert(pqc_aigis_decaps(v, ss_bad, ct, sk) == PQC_OK);
        assert(memcmp(ss1, ss_bad, 32) != 0);
    }

    /* Deterministic reproducibility check */
    uint8_t d[32], z[32], m[32], pk_b[PQC_AIGIS_MAX_PK_BYTES], sk_b[PQC_AIGIS_MAX_SK_BYTES];
    memset(d, 0x11, 32); memset(z, 0x22, 32); memset(m, 0x33, 32);
    assert(pqc_aigis_keygen_derand(v, d, z, pk, sk) == PQC_OK);
    assert(pqc_aigis_keygen_derand(v, d, z, pk_b, sk_b) == PQC_OK);
    assert(memcmp(pk, pk_b, pk_len) == 0 && memcmp(sk, sk_b, sk_len) == 0);
    assert(pqc_aigis_encaps_derand(v, m, ct, ss1, pk) == PQC_OK);
    assert(pqc_aigis_decaps(v, ss2, ct, sk) == PQC_OK);
    assert(memcmp(ss1, ss2, 32) == 0);

    printf("[PASS] %s (pk=%zuB, sk=%zuB, ct=%zuB)\n", name, pk_len, sk_len, ct_len);
}

int main(void) {
    test_variant(PQC_AIGIS_512,  "Aigis-Enc-512");
    test_variant(PQC_AIGIS_768,  "Aigis-Enc-768");
    test_variant(PQC_AIGIS_1024, "Aigis-Enc-1024");
    printf("\nALL AIGIS-ENC TESTS PASSED!\n");
    return 0;
}
