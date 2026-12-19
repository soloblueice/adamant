#include "mlkem_internal.h"
#include <string.h>

/*
 * FIPS 203 ML-KEM Outer Layer (Fujisaki-Okamoto Transform & Implicit Rejection)
 * Implements Algorithms 16 (KeyGen), 17 (Encaps), 18 (Decaps) + White-box Trace.
 */

int mlkem_get_params(pqc_mlkem_variant_t variant, mlkem_params_t *p) {
    if (!p) return PQC_ERR_NULL_PTR;
    switch (variant) {
        case PQC_MLKEM_512:
            p->k = 2; p->eta1 = 3; p->eta2 = 2; p->du = 10; p->dv = 4;
            p->pk_bytes = PQC_MLKEM512_PK_BYTES;
            p->sk_bytes = PQC_MLKEM512_SK_BYTES;
            p->ct_bytes = PQC_MLKEM512_CT_BYTES;
            return PQC_OK;
        case PQC_MLKEM_768:
            p->k = 3; p->eta1 = 2; p->eta2 = 2; p->du = 10; p->dv = 4;
            p->pk_bytes = PQC_MLKEM768_PK_BYTES;
            p->sk_bytes = PQC_MLKEM768_SK_BYTES;
            p->ct_bytes = PQC_MLKEM768_CT_BYTES;
            return PQC_OK;
        case PQC_MLKEM_1024:
            p->k = 4; p->eta1 = 2; p->eta2 = 2; p->du = 11; p->dv = 5;
            p->pk_bytes = PQC_MLKEM1024_PK_BYTES;
            p->sk_bytes = PQC_MLKEM1024_SK_BYTES;
            p->ct_bytes = PQC_MLKEM1024_CT_BYTES;
            return PQC_OK;
        default:
            return PQC_ERR_UNSUPPORTED;
    }
}

int pqc_mlkem_sizes(pqc_mlkem_variant_t variant, size_t *pk_len, size_t *sk_len, size_t *ct_len) {
    mlkem_params_t p;
    int rc = mlkem_get_params(variant, &p);
    if (rc != PQC_OK) return rc;
    if (pk_len) *pk_len = p.pk_bytes;
    if (sk_len) *sk_len = p.sk_bytes;
    if (ct_len) *ct_len = p.ct_bytes;
    return PQC_OK;
}

/* Constant-time byte comparison: returns 0 if equal, 1 if different */
static int ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (int)((uint32_t)(-(int32_t)diff) >> 31);
}

/* Constant-time conditional copy: if sel == 1 copy src into dst */
static void ct_cmov(uint8_t *dst, const uint8_t *src, size_t len, uint8_t sel) {
    uint8_t mask = (uint8_t)(-sel);
    for (size_t i = 0; i < len; i++) {
        dst[i] ^= mask & (dst[i] ^ src[i]);
    }
}

int pqc_mlkem_keygen_derand(pqc_mlkem_variant_t variant,
                            uint8_t *pk, uint8_t *sk,
                            const uint8_t coins[64]) {
    mlkem_params_t p;
    if (!pk || !sk || !coins) return PQC_ERR_NULL_PTR;
    int rc = mlkem_get_params(variant, &p);
    if (rc != PQC_OK) return rc;

    size_t dk_pke_len = (size_t)p.k * MLKEM_POLYBYTES;
    mlkem_indcpa_keypair(&p, pk, sk, coins, NULL);

    /* dk = dk_pke || ek || H(ek) || z */
    memcpy(sk + dk_pke_len, pk, p.pk_bytes);
    pqc_sha3_256(sk + dk_pke_len + p.pk_bytes, pk, p.pk_bytes);
    memcpy(sk + dk_pke_len + p.pk_bytes + 32, coins + 32, 32);
    return PQC_OK;
}

int pqc_mlkem_keygen(pqc_mlkem_variant_t variant, uint8_t *pk, uint8_t *sk) {
    if (!pk || !sk) return PQC_ERR_NULL_PTR;
    uint8_t coins[64];
    int rc = pqc_randombytes(coins, sizeof(coins));
    if (rc != PQC_OK) return rc;
    rc = pqc_mlkem_keygen_derand(variant, pk, sk, coins);
    pqc_zeroize(coins, sizeof(coins));
    return rc;
}

int pqc_mlkem_encaps_derand(pqc_mlkem_variant_t variant,
                            uint8_t *ct, uint8_t ss[32],
                            const uint8_t *pk,
                            const uint8_t coins[32]) {
    mlkem_params_t p;
    if (!ct || !ss || !pk || !coins) return PQC_ERR_NULL_PTR;
    int rc = mlkem_get_params(variant, &p);
    if (rc != PQC_OK) return rc;

    uint8_t buf[64];
    uint8_t kr[64];
    memcpy(buf, coins, 32);
    pqc_sha3_256(buf + 32, pk, p.pk_bytes); /* H(ek) */
    pqc_sha3_512(kr, buf, 64);              /* (K, r) = G(m || H(ek)) */

    rc = mlkem_indcpa_enc(&p, ct, coins, pk, kr + 32, NULL);
    if (rc == PQC_OK) {
        memcpy(ss, kr, 32);
    }

    pqc_zeroize(buf, sizeof(buf));
    pqc_zeroize(kr, sizeof(kr));
    return rc;
}

int pqc_mlkem_encaps(pqc_mlkem_variant_t variant, uint8_t *ct, uint8_t ss[32], const uint8_t *pk) {
    if (!ct || !ss || !pk) return PQC_ERR_NULL_PTR;
    uint8_t coins[32];
    int rc = pqc_randombytes(coins, sizeof(coins));
    if (rc != PQC_OK) return rc;
    rc = pqc_mlkem_encaps_derand(variant, ct, ss, pk, coins);
    pqc_zeroize(coins, sizeof(coins));
    return rc;
}

int pqc_mlkem_decaps(pqc_mlkem_variant_t variant, uint8_t ss[32], const uint8_t *ct, const uint8_t *sk) {
    mlkem_params_t p;
    if (!ss || !ct || !sk) return PQC_ERR_NULL_PTR;
    int rc = mlkem_get_params(variant, &p);
    if (rc != PQC_OK) return rc;

    size_t dk_pke_len = (size_t)p.k * MLKEM_POLYBYTES;
    const uint8_t *ek = sk + dk_pke_len;
    const uint8_t *h  = ek + p.pk_bytes;
    const uint8_t *z  = h + 32;

    uint8_t buf[64];
    uint8_t kr[64];
    uint8_t cmp_ct[PQC_MLKEM_MAX_CT_BYTES];
    uint8_t k_bar[32];
    uint8_t j_in[32 + PQC_MLKEM_MAX_CT_BYTES];

    /* 1. Decrypt candidate m' */
    mlkem_indcpa_dec(&p, buf, ct, sk, NULL);
    memcpy(buf + 32, h, 32);
    pqc_sha3_512(kr, buf, 64); /* (K', r') = G(m' || h) */

    /* 2. Compute implicit rejection key K_bar = J(z || c) = SHAKE256(z || c, 32) */
    memcpy(j_in, z, 32);
    memcpy(j_in + 32, ct, p.ct_bytes);
    pqc_shake256(k_bar, 32, j_in, 32 + p.ct_bytes);

    /* 3. Re-encrypt m' with r' and compare against received ciphertext ct */
    rc = mlkem_indcpa_enc(&p, cmp_ct, buf, ek, kr + 32, NULL);
    int fail = (rc != PQC_OK) ? 1 : ct_memcmp(ct, cmp_ct, p.ct_bytes);

    /* 4. Constant-time select: valid -> K', tampered -> K_bar (Implicit Rejection!) */
    memcpy(ss, kr, 32);
    ct_cmov(ss, k_bar, 32, (uint8_t)fail);

    pqc_zeroize(buf, sizeof(buf));
    pqc_zeroize(kr, sizeof(kr));
    pqc_zeroize(k_bar, sizeof(k_bar));
    pqc_zeroize(j_in, sizeof(j_in));
    return PQC_OK;
}

#if PQC_ENABLE_MLKEM_TRACE
/* White-box pedagogical trace capturing real intermediate polynomials & implicit rejection */
int pqc_mlkem_trace_run(pqc_mlkem_variant_t variant, pqc_mlkem_trace_t *trace) {
    mlkem_params_t p;
    if (!trace) return PQC_ERR_NULL_PTR;
    int rc = mlkem_get_params(variant, &p);
    if (rc != PQC_OK) return rc;

    memset(trace, 0, sizeof(*trace));
    trace->variant = (int)variant;
    trace->k = p.k;
    trace->pk_len = p.pk_bytes;
    trace->sk_len = p.sk_bytes;
    trace->ct_len = p.ct_bytes;

    uint8_t coins_kg[64];
    uint8_t coins_enc[32];
    if (pqc_randombytes(coins_kg, sizeof(coins_kg)) != PQC_OK) return PQC_ERR_RNG_FAILED;
    if (pqc_randombytes(coins_enc, sizeof(coins_enc)) != PQC_OK) return PQC_ERR_RNG_FAILED;
    memcpy(trace->m_msg, coins_enc, 32);

    uint8_t pk[PQC_MLKEM_MAX_PK_BYTES];
    uint8_t sk[PQC_MLKEM_MAX_SK_BYTES];
    uint8_t ct[PQC_MLKEM_MAX_CT_BYTES];

    /* KeyGen with trace */
    size_t dk_pke_len = (size_t)p.k * MLKEM_POLYBYTES;
    mlkem_indcpa_keypair(&p, pk, sk, coins_kg, trace);
    memcpy(sk + dk_pke_len, pk, p.pk_bytes);
    pqc_sha3_256(sk + dk_pke_len + p.pk_bytes, pk, p.pk_bytes);
    memcpy(sk + dk_pke_len + p.pk_bytes + 32, coins_kg + 32, 32);

    /* Encaps with trace */
    uint8_t buf[64], kr[64];
    memcpy(buf, coins_enc, 32);
    pqc_sha3_256(buf + 32, pk, p.pk_bytes);
    pqc_sha3_512(kr, buf, 64);
    rc = mlkem_indcpa_enc(&p, ct, coins_enc, pk, kr + 32, trace);
    if (rc != PQC_OK) return rc;
    memcpy(trace->ss_encaps, kr, 32);

    /* Decaps with trace */
    uint8_t m_dec[32];
    mlkem_indcpa_dec(&p, m_dec, ct, sk, trace);
    rc = pqc_mlkem_decaps(variant, trace->ss_decaps, ct, sk);
    if (rc != PQC_OK) return rc;

    /* Flip 1 bit in ciphertext to demonstrate FO Implicit Rejection */
    ct[0] ^= 0x01;
    rc = pqc_mlkem_decaps(variant, trace->ss_tampered, ct, sk);
    if (rc != PQC_OK) return rc;
    trace->implicit_reject_triggered = ct_memcmp(trace->ss_encaps, trace->ss_tampered, 32);

    pqc_zeroize(coins_kg, sizeof(coins_kg));
    pqc_zeroize(coins_enc, sizeof(coins_enc));
    pqc_zeroize(sk, sizeof(sk));
    return PQC_OK;
}
#endif /* PQC_ENABLE_MLKEM_TRACE */
