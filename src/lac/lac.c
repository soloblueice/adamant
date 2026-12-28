#include "pqc_lac.h"
#include <string.h>

#if PQC_ENABLE_FIPS202

typedef struct {
    int n;
    int msg_bytes;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t ct_bytes;
} lac_params_t;

static int get_params(pqc_lac_variant_t v, lac_params_t *p) {
    switch (v) {
        case PQC_LAC_128:
            p->n = 512; p->msg_bytes = 16;
            p->pk_bytes = PQC_LAC128_PK_BYTES;
            p->sk_bytes = PQC_LAC128_SK_BYTES;
            p->ct_bytes = PQC_LAC128_CT_BYTES;
            return PQC_OK;
        case PQC_LAC_256:
            p->n = 1024; p->msg_bytes = 32;
            p->pk_bytes = PQC_LAC256_PK_BYTES;
            p->sk_bytes = PQC_LAC256_SK_BYTES;
            p->ct_bytes = PQC_LAC256_CT_BYTES;
            return PQC_OK;
        default:
            return PQC_ERR_UNSUPPORTED;
    }
}

static uint8_t mod251(int32_t x) {
    int32_t r = x % PQC_LAC_Q;
    if (r < 0) r += PQC_LAC_Q;
    return (uint8_t)r;
}

static void poly_mul_251(uint8_t *r, const uint8_t *a, const int8_t *b, int n) {
    int32_t acc[PQC_LAC_MAX_N];
    memset(acc, 0, (size_t)n * sizeof(int32_t));
    for (int i = 0; i < n; i++) {
        int32_t ai = a[i];
        if (ai == 0) continue;
        for (int j = 0; j < n; j++) {
            int8_t bj = b[j];
            if (bj == 0) continue;
            int idx = i + j;
            if (idx < n) acc[idx] += ai * bj;
            else acc[idx - n] -= ai * bj;
        }
    }
    for (int i = 0; i < n; i++) r[i] = mod251(acc[i]);
}

static void sample_uniform_251(uint8_t *a, int n, const uint8_t seed[32]) {
    pqc_keccak_state st;
    pqc_shake128_init(&st);
    pqc_shake128_absorb(&st, seed, 32);
    pqc_shake128_finalize(&st);
    int ctr = 0;
    uint8_t buf[168];
    while (ctr < n) {
        pqc_shake128_squeeze(buf, sizeof(buf), &st);
        for (size_t i = 0; i < sizeof(buf) && ctr < n; i++) {
            if (buf[i] < PQC_LAC_Q) a[ctr++] = buf[i];
        }
    }
}

/* Sample ternary vector in {-1, 0, +1} with Pr[+1]=Pr[-1]=0.25, Pr[0]=0.5 */
static void sample_ternary(int8_t *e, int n, const uint8_t seed[32], uint8_t nonce) {
    uint8_t ext[33];
    memcpy(ext, seed, 32);
    ext[32] = nonce;
    uint8_t buf[PQC_LAC_MAX_N];
    pqc_shake256(buf, (size_t)n, ext, 33);
    for (int i = 0; i < n; i++) {
        uint8_t b = buf[i] & 3U;
        e[i] = (b == 1) ? 1 : ((b == 2) ? -1 : 0);
    }
}

/* Encode msg_bytes into 4*8*msg_bytes = n coefficients in Z_251 (0 or 125) */
static void encode_msg_rep4(uint8_t *c, const uint8_t *msg, int msg_bytes) {
    int nbits = msg_bytes * 8;
    for (int i = 0; i < nbits; i++) {
        uint8_t bit = (msg[i >> 3] >> (i & 7)) & 1U;
        uint8_t val = bit ? 125U : 0U;
        for (int r = 0; r < 4; r++) c[r * nbits + i] = val;
    }
}

/* Decode n noisy Z_251 values back into msg_bytes via soft-decision over 4 repetitions */
static void decode_msg_rep4(uint8_t *msg, const uint8_t *diff, int msg_bytes) {
    int nbits = msg_bytes * 8;
    memset(msg, 0, 32);
    for (int i = 0; i < nbits; i++) {
        int32_t dist0 = 0, dist1 = 0;
        for (int r = 0; r < 4; r++) {
            int32_t v = diff[r * nbits + i];
            int32_t d0 = v < (PQC_LAC_Q - v) ? v : (PQC_LAC_Q - v);
            int32_t d1 = v > 125 ? (v - 125) : (125 - v);
            dist0 += d0;
            dist1 += d1;
        }
        if (dist1 < dist0) msg[i >> 3] |= (uint8_t)(1U << (i & 7));
    }
}

static void indcpa_enc(const lac_params_t *pm, const uint8_t *m32, const uint8_t *pk,
                       const uint8_t coins[32], uint8_t *ct) {
    uint8_t a[PQC_LAC_MAX_N], c1[PQC_LAC_MAX_N], c2[PQC_LAC_MAX_N], mp[PQC_LAC_MAX_N];
    int8_t r[PQC_LAC_MAX_N], e1[PQC_LAC_MAX_N], e2[PQC_LAC_MAX_N];

    sample_uniform_251(a, pm->n, pk + pm->n);
    sample_ternary(r, pm->n, coins, 0);
    sample_ternary(e1, pm->n, coins, 1);
    sample_ternary(e2, pm->n, coins, 2);

    poly_mul_251(c1, a, r, pm->n);
    for (int i = 0; i < pm->n; i++) c1[i] = mod251((int32_t)c1[i] + e1[i]);

    poly_mul_251(c2, pk, r, pm->n);
    encode_msg_rep4(mp, m32, pm->msg_bytes);
    for (int i = 0; i < pm->n; i++) c2[i] = mod251((int32_t)c2[i] + e2[i] + mp[i]);

    memcpy(ct, c1, (size_t)pm->n);
    memcpy(ct + pm->n, c2, (size_t)pm->n);
}

int pqc_lac_sizes(pqc_lac_variant_t variant, size_t *pk_bytes, size_t *sk_bytes, size_t *ct_bytes) {
    lac_params_t pm;
    int rc = get_params(variant, &pm);
    if (rc != PQC_OK) return rc;
    if (pk_bytes) *pk_bytes = pm.pk_bytes;
    if (sk_bytes) *sk_bytes = pm.sk_bytes;
    if (ct_bytes) *ct_bytes = pm.ct_bytes;
    return PQC_OK;
}

int pqc_lac_keygen_derand(pqc_lac_variant_t variant, const uint8_t d[32], const uint8_t z[32],
                          uint8_t *pk, uint8_t *sk) {
    if (!d || !z || !pk || !sk) return PQC_ERR_NULL_PTR;
    lac_params_t pm;
    int rc = get_params(variant, &pm);
    if (rc != PQC_OK) return rc;

    uint8_t buf[64], a[PQC_LAC_MAX_N];
    int8_t s[PQC_LAC_MAX_N], e[PQC_LAC_MAX_N];
    pqc_sha3_512(buf, d, 32);

    sample_uniform_251(a, pm.n, buf);
    sample_ternary(s, pm.n, buf + 32, 0);
    sample_ternary(e, pm.n, buf + 32, 1);

    poly_mul_251(pk, a, s, pm.n);
    for (int i = 0; i < pm.n; i++) {
        pk[i] = mod251((int32_t)pk[i] + e[i]);
        sk[i] = (uint8_t)(s[i] + 1); /* encode {-1,0,1} -> {0,1,2} */
    }
    memcpy(pk + pm.n, buf, 32);
    memcpy(sk + pm.n, pk, pm.pk_bytes);
    pqc_sha3_256(sk + pm.n + pm.pk_bytes, pk, pm.pk_bytes);
    memcpy(sk + pm.n + pm.pk_bytes + 32, z, 32);
    pqc_zeroize(s, sizeof(s));
    pqc_zeroize(e, sizeof(e));
    return PQC_OK;
}

int pqc_lac_keygen(pqc_lac_variant_t variant, uint8_t *pk, uint8_t *sk) {
    uint8_t d[32], z[32];
    if (pqc_randombytes(d, 32) != PQC_OK || pqc_randombytes(z, 32) != PQC_OK) return PQC_ERR_RNG_FAILED;
    int rc = pqc_lac_keygen_derand(variant, d, z, pk, sk);
    pqc_zeroize(d, 32);
    pqc_zeroize(z, 32);
    return rc;
}

int pqc_lac_encaps_derand(pqc_lac_variant_t variant, const uint8_t m[32],
                          uint8_t *ct, uint8_t ss[32], const uint8_t *pk) {
    if (!m || !ct || !ss || !pk) return PQC_ERR_NULL_PTR;
    lac_params_t pm;
    int rc = get_params(variant, &pm);
    if (rc != PQC_OK) return rc;

    uint8_t m_eff[32], buf[64], kr[64];
    memset(m_eff, 0, sizeof(m_eff));
    memcpy(m_eff, m, (size_t)pm.msg_bytes);
    memcpy(buf, m_eff, 32);
    pqc_sha3_256(buf + 32, pk, pm.pk_bytes);
    pqc_sha3_512(kr, buf, 64);
    indcpa_enc(&pm, m_eff, pk, kr + 32, ct);
    memcpy(ss, kr, 32);
    pqc_zeroize(kr, sizeof(kr));
    return PQC_OK;
}

int pqc_lac_encaps(pqc_lac_variant_t variant, uint8_t *ct, uint8_t ss[32], const uint8_t *pk) {
    uint8_t m[32];
    if (pqc_randombytes(m, 32) != PQC_OK) return PQC_ERR_RNG_FAILED;
    int rc = pqc_lac_encaps_derand(variant, m, ct, ss, pk);
    pqc_zeroize(m, 32);
    return rc;
}

int pqc_lac_decaps(pqc_lac_variant_t variant, uint8_t ss[32], const uint8_t *ct, const uint8_t *sk) {
    if (!ss || !ct || !sk) return PQC_ERR_NULL_PTR;
    lac_params_t pm;
    int rc = get_params(variant, &pm);
    if (rc != PQC_OK) return rc;

    const uint8_t *pk = sk + pm.n;
    const uint8_t *hpk = pk + pm.pk_bytes;
    const uint8_t *z = hpk + 32;

    int8_t s[PQC_LAC_MAX_N];
    uint8_t prod[PQC_LAC_MAX_N], diff[PQC_LAC_MAX_N];
    for (int i = 0; i < pm.n; i++) s[i] = (int8_t)((int)sk[i] - 1);
    poly_mul_251(prod, ct, s, pm.n);
    for (int i = 0; i < pm.n; i++) diff[i] = mod251((int32_t)ct[pm.n + i] - prod[i]);

    uint8_t m2[32], buf[64], kr[64], cmp[PQC_LAC_MAX_CT_BYTES];
    decode_msg_rep4(m2, diff, pm.msg_bytes);
    memcpy(buf, m2, 32);
    memcpy(buf + 32, hpk, 32);
    pqc_sha3_512(kr, buf, 64);
    indcpa_enc(&pm, m2, pk, kr + 32, cmp);

    uint8_t bad = 0;
    for (size_t i = 0; i < pm.ct_bytes; i++) bad |= (uint8_t)(ct[i] ^ cmp[i]);

    uint8_t rej[32 + PQC_LAC_MAX_CT_BYTES], k_rej[32];
    memcpy(rej, z, 32);
    memcpy(rej + 32, ct, pm.ct_bytes);
    pqc_shake256(k_rej, 32, rej, 32 + pm.ct_bytes);

    uint8_t mask = (uint8_t)(-((int)bad != 0));
    for (int i = 0; i < 32; i++) ss[i] = (uint8_t)((kr[i] & ~mask) | (k_rej[i] & mask));

    pqc_zeroize(s, sizeof(s));
    pqc_zeroize(m2, sizeof(m2));
    pqc_zeroize(kr, sizeof(kr));
    return PQC_OK;
}

#endif /* PQC_ENABLE_FIPS202 */
