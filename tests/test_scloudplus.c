#include "pqc_scloudplus.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_variant(pqc_scloud_variant_t v, const char *name) {
    uint8_t pk[PQC_SCLOUD_MAX_PK_BYTES];
    uint8_t sk[PQC_SCLOUD_MAX_SK_BYTES];
    uint8_t ct[PQC_SCLOUD_MAX_CT_BYTES];
    uint8_t ss1[32], ss2[32], ss_bad[32];
    size_t pk_len = 0, sk_len = 0, ct_len = 0;

    assert(pqc_scloud_sizes(v, &pk_len, &sk_len, &ct_len) == PQC_OK);
    for (int i = 0; i < 3; i++) {
        assert(pqc_scloud_keygen(v, pk, sk) == PQC_OK);
        assert(pqc_scloud_encaps(v, ct, ss1, pk) == PQC_OK);
        assert(pqc_scloud_decaps(v, ss2, ct, sk) == PQC_OK);
        assert(memcmp(ss1, ss2, 32) == 0);

        ct[0] ^= 0x01;
        assert(pqc_scloud_decaps(v, ss_bad, ct, sk) == PQC_OK);
        assert(memcmp(ss1, ss_bad, 32) != 0);
    }

    uint8_t d[32], z[32], m[32], pk_b[PQC_SCLOUD_MAX_PK_BYTES], sk_b[PQC_SCLOUD_MAX_SK_BYTES];
    memset(d, 0x77, 32); memset(z, 0x88, 32); memset(m, 0x99, 32);
    assert(pqc_scloud_keygen_derand(v, d, z, pk, sk) == PQC_OK);
    assert(pqc_scloud_keygen_derand(v, d, z, pk_b, sk_b) == PQC_OK);
    assert(memcmp(pk, pk_b, pk_len) == 0 && memcmp(sk, sk_b, sk_len) == 0);
    assert(pqc_scloud_encaps_derand(v, m, ct, ss1, pk) == PQC_OK);
    assert(pqc_scloud_decaps(v, ss2, ct, sk) == PQC_OK);
    assert(memcmp(ss1, ss2, 32) == 0);

    printf("[PASS] %s (pk=%zuB, sk=%zuB, ct=%zuB)\n", name, pk_len, sk_len, ct_len);
}

int main(void) {
    test_variant(PQC_SCLOUD_128, "SCloud+-128 (compact demo)");
    test_variant(PQC_SCLOUD_192, "SCloud+-192 (compact demo)");
    printf("\nALL SCLOUD+ TESTS PASSED!\n");
    return 0;
}
