#include "pqc_aigis.h"
#include <string.h>

#if PQC_ENABLE_FIPS202

typedef struct {
    int k;
    int eta_s;
    int eta_e;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t ct_bytes;
} aigis_params_t;

static int get_params(pqc_aigis_variant_t v, aigis_params_t *p) {
    switch (v) {
        case PQC_AIGIS_512:
            p->k = 2; p->eta_s = 2; p->eta_e = 3;
            p->pk_bytes = PQC_AIGIS512_PK_BYTES;
            p->sk_bytes = PQC_AIGIS512_SK_BYTES;
            p->ct_bytes = PQC_AIGIS512_CT_BYTES;
            return PQC_OK;
        case PQC_AIGIS_768:
            p->k = 3; p->eta_s = 2; p->eta_e = 2;
            p->pk_bytes = PQC_AIGIS768_PK_BYTES;
            p->sk_bytes = PQC_AIGIS768_SK_BYTES;
            p->ct_bytes = PQC_AIGIS768_CT_BYTES;
            return PQC_OK;
        case PQC_AIGIS_1024:
            p->k = 4; p->eta_s = 2; p->eta_e = 2;
            p->pk_bytes = PQC_AIGIS1024_PK_BYTES;
            p->sk_bytes = PQC_AIGIS1024_SK_BYTES;
            p->ct_bytes = PQC_AIGIS1024_CT_BYTES;
            return PQC_OK;
        default:
            return PQC_ERR_UNSUPPORTED;
    }
}

static int16_t mod_q(int32_t x) {
    int32_t r = x % PQC_AIGIS_Q;
    if (r < 0) r += PQC_AIGIS_Q;
    return (int16_t)r;
}

static void poly_add(int16_t r[PQC_AIGIS_N], const int16_t a[PQC_AIGIS_N], const int16_t b[PQC_AIGIS_N]) {
    for (int i = 0; i < PQC_AIGIS_N; i++) r[i] = mod_q((int32_t)a[i] + b[i]);
}

static void poly_sub(int16_t r[PQC_AIGIS_N], const int16_t a[PQC_AIGIS_N], const int16_t b[PQC_AIGIS_N]) {
    for (int i = 0; i < PQC_AIGIS_N; i++) r[i] = mod_q((int32_t)a[i] - b[i]);
}

static void poly_mul_acc(int16_t r[PQC_AIGIS_N], const int16_t a[PQC_AIGIS_N], const int16_t b[PQC_AIGIS_N]) {
    int32_t acc[PQC_AIGIS_N];
    memset(acc, 0, sizeof(acc));
    for (int i = 0; i < PQC_AIGIS_N; i++) {
        int32_t ai = a[i];
        if (ai == 0) continue;
        for (int j = 0; j < PQC_AIGIS_N; j++) {
            int idx = i + j;
            if (idx < PQC_AIGIS_N) {
                acc[idx] += ai * b[j];
            } else {
                acc[idx - PQC_AIGIS_N] -= ai * b[j];
            }
        }
    }
    for (int i = 0; i < PQC_AIGIS_N; i++) {
        r[i] = mod_q((int32_t)r[i] + acc[i]);
    }
}

static void poly_pack12(uint8_t out[PQC_AIGIS_POLY_BYTES], const int16_t p[PQC_AIGIS_N]) {
    for (int i = 0; i < PQC_AIGIS_N / 2; i++) {
        uint16_t t0 = (uint16_t)mod_q(p[2 * i]);
        uint16_t t1 = (uint16_t)mod_q(p[2 * i + 1]);
        out[3 * i + 0] = (uint8_t)(t0 & 0xFF);
        out[3 * i + 1] = (uint8_t)((t0 >> 8) | ((t1 & 0x0F) << 4));
        out[3 * i + 2] = (uint8_t)(t1 >> 4);
    }
}

static void poly_unpack12(int16_t p[PQC_AIGIS_N], const uint8_t in[PQC_AIGIS_POLY_BYTES]) {
    for (int i = 0; i < PQC_AIGIS_N / 2; i++) {
        uint16_t t0 = (uint16_t)in[3 * i + 0] | ((uint16_t)(in[3 * i + 1] & 0x0F) << 8);
        uint16_t t1 = ((uint16_t)(in[3 * i + 1] >> 4)) | ((uint16_t)in[3 * i + 2] << 4);
        p[2 * i]     = (int16_t)(t0 % PQC_AIGIS_Q);
        p[2 * i + 1] = (int16_t)(t1 % PQC_AIGIS_Q);
    }
}

static void poly_from_msg(int16_t r[PQC_AIGIS_N], const uint8_t msg[32]) {
    for (int i = 0; i < 32; i++) {
        for (int j = 0; j < 8; j++) {
            uint8_t bit = (msg[i] >> j) & 1U;
            r[8 * i + j] = bit ? (int16_t)((PQC_AIGIS_Q + 1) / 2) : 0;
        }
    }
}

static void poly_to_msg(uint8_t msg[32], const int16_t r[PQC_AIGIS_N]) {
    memset(msg, 0, 32);
    for (int i = 0; i < 32; i++) {
        for (int j = 0; j < 8; j++) {
            uint32_t t = (uint32_t)mod_q(r[8 * i + j]);
            uint32_t bit = ((t << 1) + (PQC_AIGIS_Q / 2)) / PQC_AIGIS_Q & 1U;
            msg[i] |= (uint8_t)(bit << j);
        }
    }
}

static void sample_uniform(int16_t p[PQC_AIGIS_N], const uint8_t seed[32], uint8_t row, uint8_t col) {
    uint8_t ext[34];
    memcpy(ext, seed, 32);
    ext[32] = row;
    ext[33] = col;
    pqc_keccak_state st;
    pqc_shake128_init(&st);
    pqc_shake128_absorb(&st, ext, 34);
    pqc_shake128_finalize(&st);
    int ctr = 0;
    uint8_t buf[168];
    while (ctr < PQC_AIGIS_N) {
        pqc_shake128_squeeze(buf, sizeof(buf), &st);
        for (size_t pos = 0; pos + 2 < sizeof(buf) && ctr < PQC_AIGIS_N; pos += 3) {
            uint16_t d1 = (uint16_t)buf[pos] | ((uint16_t)(buf[pos + 1] & 0x0F) << 8);
            uint16_t d2 = ((uint16_t)(buf[pos + 1] >> 4)) | ((uint16_t)buf[pos + 2] << 4);
            if (d1 < PQC_AIGIS_Q) p[ctr++] = (int16_t)d1;
            if (d2 < PQC_AIGIS_Q && ctr < PQC_AIGIS_N) p[ctr++] = (int16_t)d2;
        }
    }
}

static void sample_cbd(int16_t p[PQC_AIGIS_N], const uint8_t seed[32], uint8_t nonce, int eta) {
    uint8_t ext[33];
    memcpy(ext, seed, 32);
    ext[32] = nonce;
    uint8_t buf[256]; /* max needed for eta=3 is 256*6/8 = 192 bytes */
    size_t need = (size_t)(PQC_AIGIS_N * 2 * eta / 8);
    pqc_shake256(buf, need, ext, 33);
    for (int i = 0; i < PQC_AIGIS_N; i++) {
        int a = 0, b = 0;
        for (int j = 0; j < eta; j++) {
            int bit_a = (i * 2 * eta) + j;
            int bit_b = (i * 2 * eta) + eta + j;
            a += (buf[bit_a >> 3] >> (bit_a & 7)) & 1;
            b += (buf[bit_b >> 3] >> (bit_b & 7)) & 1;
        }
        p[i] = mod_q(a - b);
    }
}

static void indcpa_keygen(const aigis_params_t *pm, const uint8_t d[32], uint8_t *pk, uint8_t *sk_s) {
    uint8_t buf[64];
    pqc_sha3_512(buf, d, 32);
    const uint8_t *rho = buf;
    const uint8_t *sigma = buf + 32;

    int16_t s[PQC_AIGIS_MAX_K][PQC_AIGIS_N];
    int16_t e[PQC_AIGIS_MAX_K][PQC_AIGIS_N];
    int16_t t[PQC_AIGIS_MAX_K][PQC_AIGIS_N];
    int16_t a[PQC_AIGIS_N];
    uint8_t nonce = 0;

    for (int i = 0; i < pm->k; i++) sample_cbd(s[i], sigma, nonce++, pm->eta_s);
    for (int i = 0; i < pm->k; i++) sample_cbd(e[i], sigma, nonce++, pm->eta_e);

    for (int i = 0; i < pm->k; i++) {
        memset(t[i], 0, sizeof(t[i]));
        for (int j = 0; j < pm->k; j++) {
            sample_uniform(a, rho, (uint8_t)i, (uint8_t)j);
            poly_mul_acc(t[i], a, s[j]);
        }
        poly_add(t[i], t[i], e[i]);
        poly_pack12(pk + (size_t)i * PQC_AIGIS_POLY_BYTES, t[i]);
        poly_pack12(sk_s + (size_t)i * PQC_AIGIS_POLY_BYTES, s[i]);
    }
    memcpy(pk + (size_t)pm->k * PQC_AIGIS_POLY_BYTES, rho, 32);
    pqc_zeroize(s, sizeof(s));
    pqc_zeroize(e, sizeof(e));
}

static void indcpa_enc(const aigis_params_t *pm, const uint8_t m[32], const uint8_t *pk,
                       const uint8_t coins[32], uint8_t *ct) {
    const uint8_t *rho = pk + (size_t)pm->k * PQC_AIGIS_POLY_BYTES;
    int16_t t[PQC_AIGIS_MAX_K][PQC_AIGIS_N];
    int16_t r[PQC_AIGIS_MAX_K][PQC_AIGIS_N];
    int16_t e1[PQC_AIGIS_MAX_K][PQC_AIGIS_N];
    int16_t u[PQC_AIGIS_MAX_K][PQC_AIGIS_N];
    int16_t e2[PQC_AIGIS_N], v[PQC_AIGIS_N], mp[PQC_AIGIS_N], a[PQC_AIGIS_N];
    uint8_t nonce = 0;

    for (int i = 0; i < pm->k; i++) {
        poly_unpack12(t[i], pk + (size_t)i * PQC_AIGIS_POLY_BYTES);
        sample_cbd(r[i], coins, nonce++, pm->eta_s);
    }
    for (int i = 0; i < pm->k; i++) sample_cbd(e1[i], coins, nonce++, pm->eta_e);
    sample_cbd(e2, coins, nonce++, pm->eta_e);

    for (int i = 0; i < pm->k; i++) {
        memset(u[i], 0, sizeof(u[i]));
        for (int j = 0; j < pm->k; j++) {
            sample_uniform(a, rho, (uint8_t)j, (uint8_t)i); /* A^T */
            poly_mul_acc(u[i], a, r[j]);
        }
        poly_add(u[i], u[i], e1[i]);
        poly_pack12(ct + (size_t)i * PQC_AIGIS_POLY_BYTES, u[i]);
    }

    memset(v, 0, sizeof(v));
    for (int i = 0; i < pm->k; i++) poly_mul_acc(v, t[i], r[i]);
    poly_from_msg(mp, m);
    poly_add(v, v, e2);
    poly_add(v, v, mp);
    poly_pack12(ct + (size_t)pm->k * PQC_AIGIS_POLY_BYTES, v);
}

static void indcpa_dec(const aigis_params_t *pm, uint8_t m[32], const uint8_t *ct, const uint8_t *sk_s) {
    int16_t s[PQC_AIGIS_MAX_K][PQC_AIGIS_N];
    int16_t u[PQC_AIGIS_MAX_K][PQC_AIGIS_N];
    int16_t v[PQC_AIGIS_N], acc[PQC_AIGIS_N];
    memset(acc, 0, sizeof(acc));
    for (int i = 0; i < pm->k; i++) {
        poly_unpack12(s[i], sk_s + (size_t)i * PQC_AIGIS_POLY_BYTES);
        poly_unpack12(u[i], ct + (size_t)i * PQC_AIGIS_POLY_BYTES);
        poly_mul_acc(acc, s[i], u[i]);
    }
    poly_unpack12(v, ct + (size_t)pm->k * PQC_AIGIS_POLY_BYTES);
    poly_sub(v, v, acc);
    poly_to_msg(m, v);
    pqc_zeroize(s, sizeof(s));
}

int pqc_aigis_sizes(pqc_aigis_variant_t variant, size_t *pk_bytes, size_t *sk_bytes, size_t *ct_bytes) {
    aigis_params_t pm;
    int rc = get_params(variant, &pm);
    if (rc != PQC_OK) return rc;
    if (pk_bytes) *pk_bytes = pm.pk_bytes;
    if (sk_bytes) *sk_bytes = pm.sk_bytes;
    if (ct_bytes) *ct_bytes = pm.ct_bytes;
    return PQC_OK;
}

int pqc_aigis_keygen_derand(pqc_aigis_variant_t variant, const uint8_t d[32], const uint8_t z[32],
                            uint8_t *pk, uint8_t *sk) {
    if (!d || !z || !pk || !sk) return PQC_ERR_NULL_PTR;
    aigis_params_t pm;
    int rc = get_params(variant, &pm);
    if (rc != PQC_OK) return rc;
    size_t s_len = (size_t)pm.k * PQC_AIGIS_POLY_BYTES;
    indcpa_keygen(&pm, d, pk, sk);
    memcpy(sk + s_len, pk, pm.pk_bytes);
    pqc_sha3_256(sk + s_len + pm.pk_bytes, pk, pm.pk_bytes);
    memcpy(sk + s_len + pm.pk_bytes + 32, z, 32);
    return PQC_OK;
}

int pqc_aigis_keygen(pqc_aigis_variant_t variant, uint8_t *pk, uint8_t *sk) {
    uint8_t d[32], z[32];
    if (pqc_randombytes(d, 32) != PQC_OK || pqc_randombytes(z, 32) != PQC_OK) return PQC_ERR_RNG_FAILED;
    int rc = pqc_aigis_keygen_derand(variant, d, z, pk, sk);
    pqc_zeroize(d, 32);
    pqc_zeroize(z, 32);
    return rc;
}

int pqc_aigis_encaps_derand(pqc_aigis_variant_t variant, const uint8_t m[32],
                            uint8_t *ct, uint8_t ss[32], const uint8_t *pk) {
    if (!m || !ct || !ss || !pk) return PQC_ERR_NULL_PTR;
    aigis_params_t pm;
    int rc = get_params(variant, &pm);
    if (rc != PQC_OK) return rc;
    uint8_t buf[64], kr[64];
    memcpy(buf, m, 32);
    pqc_sha3_256(buf + 32, pk, pm.pk_bytes);
    pqc_sha3_512(kr, buf, 64); /* K || r */
    indcpa_enc(&pm, m, pk, kr + 32, ct);
    memcpy(ss, kr, 32);
    pqc_zeroize(kr, sizeof(kr));
    return PQC_OK;
}

int pqc_aigis_encaps(pqc_aigis_variant_t variant, uint8_t *ct, uint8_t ss[32], const uint8_t *pk) {
    uint8_t m[32];
    if (pqc_randombytes(m, 32) != PQC_OK) return PQC_ERR_RNG_FAILED;
    int rc = pqc_aigis_encaps_derand(variant, m, ct, ss, pk);
    pqc_zeroize(m, 32);
    return rc;
}

int pqc_aigis_decaps(pqc_aigis_variant_t variant, uint8_t ss[32], const uint8_t *ct, const uint8_t *sk) {
    if (!ss || !ct || !sk) return PQC_ERR_NULL_PTR;
    aigis_params_t pm;
    int rc = get_params(variant, &pm);
    if (rc != PQC_OK) return rc;

    size_t s_len = (size_t)pm.k * PQC_AIGIS_POLY_BYTES;
    const uint8_t *pk = sk + s_len;
    const uint8_t *hpk = pk + pm.pk_bytes;
    const uint8_t *z = hpk + 32;

    uint8_t m2[32], buf[64], kr[64], cmp[PQC_AIGIS_MAX_CT_BYTES];
    uint8_t rej[32 + PQC_AIGIS_MAX_CT_BYTES];

    indcpa_dec(&pm, m2, ct, sk);
    memcpy(buf, m2, 32);
    memcpy(buf + 32, hpk, 32);
    pqc_sha3_512(kr, buf, 64);
    indcpa_enc(&pm, m2, pk, kr + 32, cmp);

    uint8_t diff = 0;
    for (size_t i = 0; i < pm.ct_bytes; i++) diff |= (uint8_t)(ct[i] ^ cmp[i]);

    memcpy(rej, z, 32);
    memcpy(rej + 32, ct, pm.ct_bytes);
    uint8_t k_rej[32];
    pqc_shake256(k_rej, 32, rej, 32 + pm.ct_bytes);

    uint8_t mask = (uint8_t)(-((int)diff != 0));
    for (int i = 0; i < 32; i++) ss[i] = (uint8_t)((kr[i] & ~mask) | (k_rej[i] & mask));

    pqc_zeroize(m2, sizeof(m2));
    pqc_zeroize(kr, sizeof(kr));
    return PQC_OK;
}

#endif /* PQC_ENABLE_FIPS202 */
