#include "pqc_scloudplus.h"
#include <string.h>

#if PQC_ENABLE_FIPS202

typedef struct {
    int n;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t ct_bytes;
} scloud_params_t;

static int get_params(pqc_scloud_variant_t v, scloud_params_t *p) {
    switch (v) {
        case PQC_SCLOUD_128:
            p->n = 128;
            p->pk_bytes = PQC_SCLOUD128_PK_BYTES;
            p->sk_bytes = PQC_SCLOUD128_SK_BYTES;
            p->ct_bytes = PQC_SCLOUD128_CT_BYTES;
            return PQC_OK;
        case PQC_SCLOUD_192:
            p->n = 192;
            p->pk_bytes = PQC_SCLOUD192_PK_BYTES;
            p->sk_bytes = PQC_SCLOUD192_SK_BYTES;
            p->ct_bytes = PQC_SCLOUD192_CT_BYTES;
            return PQC_OK;
        default:
            return PQC_ERR_UNSUPPORTED;
    }
}

static void pack12(uint8_t *out, const uint16_t *in, int count) {
    for (int i = 0; i < count / 2; i++) {
        uint16_t a = in[2 * i] & 0x0FFF;
        uint16_t b = in[2 * i + 1] & 0x0FFF;
        out[3 * i + 0] = (uint8_t)(a & 0xFF);
        out[3 * i + 1] = (uint8_t)((a >> 8) | ((b & 0x0F) << 4));
        out[3 * i + 2] = (uint8_t)(b >> 4);
    }
}

static void unpack12(uint16_t *out, const uint8_t *in, int count) {
    for (int i = 0; i < count / 2; i++) {
        out[2 * i]     = (uint16_t)in[3 * i + 0] | ((uint16_t)(in[3 * i + 1] & 0x0F) << 8);
        out[2 * i + 1] = ((uint16_t)(in[3 * i + 1] >> 4)) | ((uint16_t)in[3 * i + 2] << 4);
    }
}

/* Sample ternary matrix in {-1, 0, +1} */
static void sample_ternary_mat(int8_t *mat, int count, const uint8_t seed[32], uint8_t nonce) {
    uint8_t ext[33];
    memcpy(ext, seed, 32);
    ext[32] = nonce;
    uint8_t buf[PQC_SCLOUD_MAX_N * PQC_SCLOUD_NBAR];
    pqc_shake256(buf, (size_t)count, ext, 33);
    for (int i = 0; i < count; i++) {
        uint8_t b = buf[i] & 3U;
        mat[i] = (b == 1) ? 1 : ((b == 2) ? -1 : 0);
    }
}

/* Expand row i of public matrix A (n x n) in Z_4096 */
static void expand_a_row(uint16_t *row, int n, const uint8_t seed_a[32], int i) {
    uint8_t ext[34];
    memcpy(ext, seed_a, 32);
    ext[32] = (uint8_t)(i & 0xFF);
    ext[33] = (uint8_t)(i >> 8);
    uint8_t buf[PQC_SCLOUD_MAX_N * 2];
    pqc_shake256(buf, (size_t)(n * 2), ext, 34);
    for (int j = 0; j < n; j++) {
        row[j] = (uint16_t)((buf[2 * j] | ((uint16_t)buf[2 * j + 1] << 8)) & 0x0FFF);
    }
}

static void encode_msg_4bit(uint16_t out[64], const uint8_t m[32]) {
    for (int i = 0; i < 32; i++) {
        out[2 * i]     = (uint16_t)((m[i] & 0x0F) << 8);        /* step = 256 */
        out[2 * i + 1] = (uint16_t)(((m[i] >> 4) & 0x0F) << 8);
    }
}

static void decode_msg_4bit(uint8_t m[32], const uint16_t in[64]) {
    for (int i = 0; i < 32; i++) {
        uint8_t lo = (uint8_t)(((in[2 * i] + 128) >> 8) & 0x0F);
        uint8_t hi = (uint8_t)(((in[2 * i + 1] + 128) >> 8) & 0x0F);
        m[i] = (uint8_t)(lo | (hi << 4));
    }
}

static void indcpa_enc(const scloud_params_t *pm, const uint8_t m[32], const uint8_t *pk,
                       const uint8_t coins[32], uint8_t *ct) {
    int n = pm->n;
    const uint8_t *seed_a = pk + (size_t)n * PQC_SCLOUD_NBAR * 3 / 2;

    uint16_t B[PQC_SCLOUD_MAX_N * PQC_SCLOUD_NBAR];
    unpack12(B, pk, n * PQC_SCLOUD_NBAR);

    int8_t R[PQC_SCLOUD_MBAR * PQC_SCLOUD_MAX_N];
    int8_t E1[PQC_SCLOUD_MBAR * PQC_SCLOUD_MAX_N];
    int8_t E2[PQC_SCLOUD_MBAR * PQC_SCLOUD_NBAR];
    sample_ternary_mat(R, PQC_SCLOUD_MBAR * n, coins, 0);
    sample_ternary_mat(E1, PQC_SCLOUD_MBAR * n, coins, 1);
    sample_ternary_mat(E2, PQC_SCLOUD_MBAR * PQC_SCLOUD_NBAR, coins, 2);

    /* C1 = R * A + E1 (mbar x n) */
    uint16_t C1[PQC_SCLOUD_MBAR * PQC_SCLOUD_MAX_N];
    for (int r = 0; r < PQC_SCLOUD_MBAR; r++) {
        for (int c = 0; c < n; c++) C1[r * n + c] = (uint16_t)E1[r * n + c];
    }
    uint16_t a_row[PQC_SCLOUD_MAX_N];
    for (int k = 0; k < n; k++) {
        expand_a_row(a_row, n, seed_a, k);
        for (int r = 0; r < PQC_SCLOUD_MBAR; r++) {
            int8_t rk = R[r * n + k];
            if (rk == 0) continue;
            uint16_t *dst = C1 + r * n;
            if (rk > 0) {
                for (int c = 0; c < n; c++) dst[c] = (uint16_t)((dst[c] + a_row[c]) & 0x0FFF);
            } else {
                for (int c = 0; c < n; c++) dst[c] = (uint16_t)((dst[c] - a_row[c]) & 0x0FFF);
            }
        }
    }

    /* C2 = R * B + E2 + Encode(m) (mbar x nbar) */
    uint16_t C2[PQC_SCLOUD_MBAR * PQC_SCLOUD_NBAR], mp[64];
    encode_msg_4bit(mp, m);
    for (int r = 0; r < PQC_SCLOUD_MBAR; r++) {
        for (int c = 0; c < PQC_SCLOUD_NBAR; c++) {
            int32_t acc = (int32_t)E2[r * PQC_SCLOUD_NBAR + c] + (int32_t)mp[r * PQC_SCLOUD_NBAR + c];
            for (int k = 0; k < n; k++) {
                acc += (int32_t)R[r * n + k] * (int32_t)B[k * PQC_SCLOUD_NBAR + c];
            }
            C2[r * PQC_SCLOUD_NBAR + c] = (uint16_t)(acc & 0x0FFF);
        }
    }

    pack12(ct, C1, PQC_SCLOUD_MBAR * n);
    pack12(ct + (size_t)PQC_SCLOUD_MBAR * n * 3 / 2, C2, PQC_SCLOUD_MBAR * PQC_SCLOUD_NBAR);
}

int pqc_scloud_sizes(pqc_scloud_variant_t variant, size_t *pk_bytes, size_t *sk_bytes, size_t *ct_bytes) {
    scloud_params_t pm;
    int rc = get_params(variant, &pm);
    if (rc != PQC_OK) return rc;
    if (pk_bytes) *pk_bytes = pm.pk_bytes;
    if (sk_bytes) *sk_bytes = pm.sk_bytes;
    if (ct_bytes) *ct_bytes = pm.ct_bytes;
    return PQC_OK;
}

int pqc_scloud_keygen_derand(pqc_scloud_variant_t variant, const uint8_t d[32], const uint8_t z[32],
                             uint8_t *pk, uint8_t *sk) {
    if (!d || !z || !pk || !sk) return PQC_ERR_NULL_PTR;
    scloud_params_t pm;
    int rc = get_params(variant, &pm);
    if (rc != PQC_OK) return rc;

    int n = pm.n;
    uint8_t buf[64];
    pqc_sha3_512(buf, d, 32);
    const uint8_t *seed_a = buf;
    const uint8_t *seed_s = buf + 32;

    int8_t S[PQC_SCLOUD_MAX_N * PQC_SCLOUD_NBAR];
    int8_t E[PQC_SCLOUD_MAX_N * PQC_SCLOUD_NBAR];
    sample_ternary_mat(S, n * PQC_SCLOUD_NBAR, seed_s, 0);
    sample_ternary_mat(E, n * PQC_SCLOUD_NBAR, seed_s, 1);

    /* B = A * S + E (n x nbar) */
    uint16_t B[PQC_SCLOUD_MAX_N * PQC_SCLOUD_NBAR];
    uint16_t a_row[PQC_SCLOUD_MAX_N];
    for (int i = 0; i < n; i++) {
        expand_a_row(a_row, n, seed_a, i);
        for (int c = 0; c < PQC_SCLOUD_NBAR; c++) {
            int32_t acc = E[i * PQC_SCLOUD_NBAR + c];
            for (int k = 0; k < n; k++) {
                acc += (int32_t)a_row[k] * (int32_t)S[k * PQC_SCLOUD_NBAR + c];
            }
            B[i * PQC_SCLOUD_NBAR + c] = (uint16_t)(acc & 0x0FFF);
        }
    }

    size_t b_len = (size_t)n * PQC_SCLOUD_NBAR * 3 / 2;
    size_t s_len = (size_t)n * PQC_SCLOUD_NBAR;
    pack12(pk, B, n * PQC_SCLOUD_NBAR);
    memcpy(pk + b_len, seed_a, 32);

    for (size_t i = 0; i < s_len; i++) sk[i] = (uint8_t)(S[i] + 1);
    memcpy(sk + s_len, pk, pm.pk_bytes);
    pqc_sha3_256(sk + s_len + pm.pk_bytes, pk, pm.pk_bytes);
    memcpy(sk + s_len + pm.pk_bytes + 32, z, 32);

    pqc_zeroize(S, sizeof(S));
    pqc_zeroize(E, sizeof(E));
    return PQC_OK;
}

int pqc_scloud_keygen(pqc_scloud_variant_t variant, uint8_t *pk, uint8_t *sk) {
    uint8_t d[32], z[32];
    if (pqc_randombytes(d, 32) != PQC_OK || pqc_randombytes(z, 32) != PQC_OK) return PQC_ERR_RNG_FAILED;
    int rc = pqc_scloud_keygen_derand(variant, d, z, pk, sk);
    pqc_zeroize(d, 32);
    pqc_zeroize(z, 32);
    return rc;
}

int pqc_scloud_encaps_derand(pqc_scloud_variant_t variant, const uint8_t m[32],
                             uint8_t *ct, uint8_t ss[32], const uint8_t *pk) {
    if (!m || !ct || !ss || !pk) return PQC_ERR_NULL_PTR;
    scloud_params_t pm;
    int rc = get_params(variant, &pm);
    if (rc != PQC_OK) return rc;

    uint8_t buf[64], kr[64];
    memcpy(buf, m, 32);
    pqc_sha3_256(buf + 32, pk, pm.pk_bytes);
    pqc_sha3_512(kr, buf, 64);
    indcpa_enc(&pm, m, pk, kr + 32, ct);
    memcpy(ss, kr, 32);
    pqc_zeroize(kr, sizeof(kr));
    return PQC_OK;
}

int pqc_scloud_encaps(pqc_scloud_variant_t variant, uint8_t *ct, uint8_t ss[32], const uint8_t *pk) {
    uint8_t m[32];
    if (pqc_randombytes(m, 32) != PQC_OK) return PQC_ERR_RNG_FAILED;
    int rc = pqc_scloud_encaps_derand(variant, m, ct, ss, pk);
    pqc_zeroize(m, 32);
    return rc;
}

int pqc_scloud_decaps(pqc_scloud_variant_t variant, uint8_t ss[32], const uint8_t *ct, const uint8_t *sk) {
    if (!ss || !ct || !sk) return PQC_ERR_NULL_PTR;
    scloud_params_t pm;
    int rc = get_params(variant, &pm);
    if (rc != PQC_OK) return rc;

    int n = pm.n;
    size_t s_len = (size_t)n * PQC_SCLOUD_NBAR;
    const uint8_t *pk = sk + s_len;
    const uint8_t *hpk = pk + pm.pk_bytes;
    const uint8_t *z = hpk + 32;

    uint16_t C1[PQC_SCLOUD_MBAR * PQC_SCLOUD_MAX_N];
    uint16_t C2[PQC_SCLOUD_MBAR * PQC_SCLOUD_NBAR];
    uint16_t diff[64];
    unpack12(C1, ct, PQC_SCLOUD_MBAR * n);
    unpack12(C2, ct + (size_t)PQC_SCLOUD_MBAR * n * 3 / 2, PQC_SCLOUD_MBAR * PQC_SCLOUD_NBAR);

    int8_t S[PQC_SCLOUD_MAX_N * PQC_SCLOUD_NBAR];
    for (size_t i = 0; i < s_len; i++) S[i] = (int8_t)((int)sk[i] - 1);

    for (int r = 0; r < PQC_SCLOUD_MBAR; r++) {
        for (int c = 0; c < PQC_SCLOUD_NBAR; c++) {
            int32_t acc = C2[r * PQC_SCLOUD_NBAR + c];
            for (int k = 0; k < n; k++) {
                acc -= (int32_t)C1[r * n + k] * (int32_t)S[k * PQC_SCLOUD_NBAR + c];
            }
            diff[r * PQC_SCLOUD_NBAR + c] = (uint16_t)(acc & 0x0FFF);
        }
    }

    uint8_t m2[32], buf[64], kr[64], cmp[PQC_SCLOUD_MAX_CT_BYTES];
    decode_msg_4bit(m2, diff);
    memcpy(buf, m2, 32);
    memcpy(buf + 32, hpk, 32);
    pqc_sha3_512(kr, buf, 64);
    indcpa_enc(&pm, m2, pk, kr + 32, cmp);

    uint8_t bad = 0;
    for (size_t i = 0; i < pm.ct_bytes; i++) bad |= (uint8_t)(ct[i] ^ cmp[i]);

    uint8_t rej[32 + PQC_SCLOUD_MAX_CT_BYTES], k_rej[32];
    memcpy(rej, z, 32);
    memcpy(rej + 32, ct, pm.ct_bytes);
    pqc_shake256(k_rej, 32, rej, 32 + pm.ct_bytes);

    uint8_t mask = (uint8_t)(-((int)bad != 0));
    for (int i = 0; i < 32; i++) ss[i] = (uint8_t)((kr[i] & ~mask) | (k_rej[i] & mask));

    pqc_zeroize(S, sizeof(S));
    pqc_zeroize(m2, sizeof(m2));
    pqc_zeroize(kr, sizeof(kr));
    return PQC_OK;
}

#endif /* PQC_ENABLE_FIPS202 */
