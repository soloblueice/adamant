#include "mldsa_internal.h"
#include <stdlib.h>

#if PQC_ENABLE_MLDSA

/*
 * Pure C11 FIPS 204 ML-DSA (44 / 65 / 87) — KeyGen, Sign, Verify.
 * Uses SHAKE128/SHAKE256 from pqc_common.h.
 */

int mldsa_get_params(pqc_mldsa_variant_t variant, mldsa_params_t *p) {
    if (!p) return PQC_ERR_NULL_PTR;
    switch (variant) {
        case PQC_MLDSA_44:
            *p = (mldsa_params_t){
                PQC_MLDSA_44, 4, 4, 2, 39, 78,
                (1 << 17), (MLDSA_Q - 1) / 88, 80, 32,
                MLDSA_POLY_ETA2_BYTES, MLDSA_POLY_Z17_BYTES, MLDSA_POLY_W1_6_BYTES,
                PQC_MLDSA44_PK_BYTES, PQC_MLDSA44_SK_BYTES, PQC_MLDSA44_SIG_BYTES
            };
            return PQC_OK;
        case PQC_MLDSA_65:
            *p = (mldsa_params_t){
                PQC_MLDSA_65, 6, 5, 4, 49, 196,
                (1 << 19), (MLDSA_Q - 1) / 32, 55, 48,
                MLDSA_POLY_ETA4_BYTES, MLDSA_POLY_Z19_BYTES, MLDSA_POLY_W1_4_BYTES,
                PQC_MLDSA65_PK_BYTES, PQC_MLDSA65_SK_BYTES, PQC_MLDSA65_SIG_BYTES
            };
            return PQC_OK;
        case PQC_MLDSA_87:
            *p = (mldsa_params_t){
                PQC_MLDSA_87, 8, 7, 2, 60, 120,
                (1 << 19), (MLDSA_Q - 1) / 32, 75, 64,
                MLDSA_POLY_ETA2_BYTES, MLDSA_POLY_Z19_BYTES, MLDSA_POLY_W1_4_BYTES,
                PQC_MLDSA87_PK_BYTES, PQC_MLDSA87_SK_BYTES, PQC_MLDSA87_SIG_BYTES
            };
            return PQC_OK;
        default:
            return PQC_ERR_UNSUPPORTED;
    }
}

int pqc_mldsa_sizes(pqc_mldsa_variant_t variant, size_t *pk_len, size_t *sk_len, size_t *sig_len) {
    mldsa_params_t p;
    int rc = mldsa_get_params(variant, &p);
    if (rc != PQC_OK) return rc;
    if (pk_len)  *pk_len  = p.pk_bytes;
    if (sk_len)  *sk_len  = p.sk_bytes;
    if (sig_len) *sig_len = p.sig_bytes;
    return PQC_OK;
}

/* FIPS 204 Algorithm 30: RejNTTPoly */
static void sample_uniform(mldsa_poly_t *a, const uint8_t rho[32], uint8_t j, uint8_t i) {
    pqc_keccak_state st;
    uint8_t ext[34];
    memcpy(ext, rho, 32);
    ext[32] = j;
    ext[33] = i;
    pqc_shake128_init(&st);
    pqc_shake128_absorb(&st, ext, 34);
    pqc_shake128_finalize(&st);

    int ctr = 0;
    uint8_t buf[PQC_SHAKE128_RATE];
    while (ctr < MLDSA_N) {
        pqc_shake128_squeeze(buf, sizeof(buf), &st);
        for (size_t pos = 0; pos + 3 <= sizeof(buf) && ctr < MLDSA_N; pos += 3) {
            uint32_t t = ((uint32_t)buf[pos]) |
                         ((uint32_t)buf[pos + 1] << 8) |
                         ((uint32_t)(buf[pos + 2] & 0x7Fu) << 16);
            if (t < (uint32_t)MLDSA_Q) {
                a->coeffs[ctr++] = (int32_t)t;
            }
        }
    }
}

static void expand_a(mldsa_poly_t mat[MLDSA_MAX_K][MLDSA_MAX_L], const mldsa_params_t *p, const uint8_t rho[32]) {
    for (int i = 0; i < p->k; i++) {
        for (int j = 0; j < p->l; j++) {
            sample_uniform(&mat[i][j], rho, (uint8_t)j, (uint8_t)i);
        }
    }
}

/* FIPS 204 Algorithm 31: RejBoundedPoly */
static void sample_eta(mldsa_poly_t *a, const uint8_t seed[64], uint16_t nonce, int eta) {
    pqc_keccak_state st;
    uint8_t in[66];
    memcpy(in, seed, 64);
    in[64] = (uint8_t)(nonce & 0xFFu);
    in[65] = (uint8_t)(nonce >> 8);
    pqc_shake256_init(&st);
    pqc_shake256_absorb(&st, in, 66);
    pqc_shake256_finalize(&st);

    int ctr = 0;
    uint8_t buf[PQC_SHAKE256_RATE];
    while (ctr < MLDSA_N) {
        pqc_shake256_squeeze(buf, sizeof(buf), &st);
        for (size_t pos = 0; pos < sizeof(buf) && ctr < MLDSA_N; pos++) {
            uint32_t t0 = buf[pos] & 0x0Fu;
            uint32_t t1 = buf[pos] >> 4;
            if (eta == 2) {
                if (t0 < 15u) {
                    t0 = t0 - (205u * t0 >> 10) * 5u;
                    a->coeffs[ctr++] = 2 - (int32_t)t0;
                }
                if (t1 < 15u && ctr < MLDSA_N) {
                    t1 = t1 - (205u * t1 >> 10) * 5u;
                    a->coeffs[ctr++] = 2 - (int32_t)t1;
                }
            } else {
                if (t0 < 9u) a->coeffs[ctr++] = 4 - (int32_t)t0;
                if (t1 < 9u && ctr < MLDSA_N) a->coeffs[ctr++] = 4 - (int32_t)t1;
            }
        }
    }
}

/* FIPS 204 Algorithm 34: ExpandMask */
static void sample_mask(mldsa_poly_t *y, const uint8_t rhoprime[64], uint16_t nonce, int32_t gamma1) {
    pqc_keccak_state st;
    uint8_t in[66];
    memcpy(in, rhoprime, 64);
    in[64] = (uint8_t)(nonce & 0xFFu);
    in[65] = (uint8_t)(nonce >> 8);
    pqc_shake256_init(&st);
    pqc_shake256_absorb(&st, in, 66);
    pqc_shake256_finalize(&st);

    uint8_t buf[MLDSA_POLY_Z19_BYTES];
    size_t nbytes = (gamma1 == (1 << 17)) ? MLDSA_POLY_Z17_BYTES : MLDSA_POLY_Z19_BYTES;
    pqc_shake256_squeeze(buf, nbytes, &st);
    mldsa_polyz_unpack(y, buf, gamma1);
}

/* FIPS 204 Algorithm 29: SampleInBall */
static void sample_in_ball(mldsa_poly_t *c, const uint8_t *seed, int seed_len, int tau) {
    pqc_keccak_state st;
    uint8_t buf[PQC_SHAKE256_RATE];
    pqc_shake256_init(&st);
    pqc_shake256_absorb(&st, seed, (size_t)seed_len);
    pqc_shake256_finalize(&st);
    pqc_shake256_squeeze(buf, sizeof(buf), &st);

    uint64_t signs = 0;
    for (int i = 0; i < 8; i++) {
        signs |= ((uint64_t)buf[i]) << (8 * i);
    }
    size_t pos = 8;
    memset(c, 0, sizeof(*c));
    for (int i = MLDSA_N - tau; i < MLDSA_N; i++) {
        uint8_t b;
        do {
            if (pos >= sizeof(buf)) {
                pqc_shake256_squeeze(buf, sizeof(buf), &st);
                pos = 0;
            }
            b = buf[pos++];
        } while ((int)b > i);
        c->coeffs[i] = c->coeffs[b];
        c->coeffs[b] = 1 - 2 * (int32_t)(signs & 1u);
        signs >>= 1;
    }
}

static void pack_pk(uint8_t *pk, const uint8_t rho[32], const mldsa_poly_t t1[MLDSA_MAX_K], const mldsa_params_t *p) {
    memcpy(pk, rho, 32);
    for (int i = 0; i < p->k; i++) {
        mldsa_polyt1_pack(pk + 32 + (size_t)i * MLDSA_POLY_T1_BYTES, &t1[i]);
    }
}

static void unpack_pk(uint8_t rho[32], mldsa_poly_t t1[MLDSA_MAX_K], const uint8_t *pk, const mldsa_params_t *p) {
    memcpy(rho, pk, 32);
    for (int i = 0; i < p->k; i++) {
        mldsa_polyt1_unpack(&t1[i], pk + 32 + (size_t)i * MLDSA_POLY_T1_BYTES);
    }
}

static void pack_sk(uint8_t *sk, const uint8_t rho[32], const uint8_t tr[64], const uint8_t key[32],
                    const mldsa_poly_t t0[MLDSA_MAX_K], const mldsa_poly_t s1[MLDSA_MAX_L],
                    const mldsa_poly_t s2[MLDSA_MAX_K], const mldsa_params_t *p) {
    size_t off = 0;
    memcpy(sk + off, rho, 32); off += 32;
    memcpy(sk + off, key, 32); off += 32;
    memcpy(sk + off, tr,  64); off += 64;
    for (int i = 0; i < p->l; i++) {
        mldsa_polyeta_pack(sk + off, &s1[i], p->eta);
        off += (size_t)p->poly_eta_bytes;
    }
    for (int i = 0; i < p->k; i++) {
        mldsa_polyeta_pack(sk + off, &s2[i], p->eta);
        off += (size_t)p->poly_eta_bytes;
    }
    for (int i = 0; i < p->k; i++) {
        mldsa_polyt0_pack(sk + off, &t0[i]);
        off += MLDSA_POLY_T0_BYTES;
    }
}

static void unpack_sk(uint8_t rho[32], uint8_t tr[64], uint8_t key[32],
                      mldsa_poly_t t0[MLDSA_MAX_K], mldsa_poly_t s1[MLDSA_MAX_L],
                      mldsa_poly_t s2[MLDSA_MAX_K], const uint8_t *sk, const mldsa_params_t *p) {
    size_t off = 0;
    memcpy(rho, sk + off, 32); off += 32;
    memcpy(key, sk + off, 32); off += 32;
    memcpy(tr,  sk + off, 64); off += 64;
    for (int i = 0; i < p->l; i++) {
        mldsa_polyeta_unpack(&s1[i], sk + off, p->eta);
        off += (size_t)p->poly_eta_bytes;
    }
    for (int i = 0; i < p->k; i++) {
        mldsa_polyeta_unpack(&s2[i], sk + off, p->eta);
        off += (size_t)p->poly_eta_bytes;
    }
    for (int i = 0; i < p->k; i++) {
        mldsa_polyt0_unpack(&t0[i], sk + off);
        off += MLDSA_POLY_T0_BYTES;
    }
}

static void pack_sig(uint8_t *sig, const uint8_t *c, const mldsa_poly_t z[MLDSA_MAX_L],
                     const mldsa_poly_t h[MLDSA_MAX_K], const mldsa_params_t *p) {
    size_t off = 0;
    memcpy(sig + off, c, (size_t)p->ctilde_bytes);
    off += (size_t)p->ctilde_bytes;
    for (int i = 0; i < p->l; i++) {
        mldsa_polyz_pack(sig + off, &z[i], p->gamma1);
        off += (size_t)p->poly_z_bytes;
    }
    /* Encode hints */
    memset(sig + off, 0, (size_t)(p->omega + p->k));
    int k_idx = 0;
    for (int i = 0; i < p->k; i++) {
        for (int j = 0; j < MLDSA_N; j++) {
            if (h[i].coeffs[j] != 0) {
                sig[off + k_idx++] = (uint8_t)j;
            }
        }
        sig[off + p->omega + i] = (uint8_t)k_idx;
    }
}

static int unpack_sig(uint8_t *c, mldsa_poly_t z[MLDSA_MAX_L], mldsa_poly_t h[MLDSA_MAX_K],
                      const uint8_t *sig, const mldsa_params_t *p) {
    size_t off = 0;
    memcpy(c, sig + off, (size_t)p->ctilde_bytes);
    off += (size_t)p->ctilde_bytes;
    for (int i = 0; i < p->l; i++) {
        mldsa_polyz_unpack(&z[i], sig + off, p->gamma1);
        off += (size_t)p->poly_z_bytes;
    }
    /* Decode & strictly validate hint indices (FIPS 204 Algorithm 21) */
    int k_idx = 0;
    for (int i = 0; i < p->k; i++) {
        memset(&h[i], 0, sizeof(h[i]));
        int limit = (int)sig[off + p->omega + i];
        if (limit < k_idx || limit > p->omega) return 1;
        for (int j = k_idx; j < limit; j++) {
            if (j > k_idx && sig[off + j] <= sig[off + j - 1]) return 1;
            h[i].coeffs[sig[off + j]] = 1;
        }
        k_idx = limit;
    }
    for (int j = k_idx; j < p->omega; j++) {
        if (sig[off + j] != 0) return 1;
    }
    return 0;
}

typedef struct {
    mldsa_poly_t mat[MLDSA_MAX_K][MLDSA_MAX_L];
    mldsa_poly_t s1[MLDSA_MAX_L];
    mldsa_poly_t s1hat[MLDSA_MAX_L];
    mldsa_poly_t s2[MLDSA_MAX_K];
    mldsa_poly_t t0[MLDSA_MAX_K];
    mldsa_poly_t t1[MLDSA_MAX_K];
    mldsa_poly_t y[MLDSA_MAX_L];
    mldsa_poly_t z[MLDSA_MAX_L];
    mldsa_poly_t w1[MLDSA_MAX_K];
    mldsa_poly_t w0[MLDSA_MAX_K];
    mldsa_poly_t h[MLDSA_MAX_K];
} mldsa_work_t;

int pqc_mldsa_keygen_derand(pqc_mldsa_variant_t variant,
                            uint8_t *pk, uint8_t *sk,
                            const uint8_t xi[32]) {
    if (!pk || !sk || !xi) return PQC_ERR_NULL_PTR;
    mldsa_params_t p;
    int rc = mldsa_get_params(variant, &p);
    if (rc != PQC_OK) return rc;

    mldsa_work_t *wk = (mldsa_work_t *)calloc(1, sizeof(*wk));
    if (!wk) return PQC_ERR_OUT_OF_MEMORY;

    uint8_t seed_in[34];
    uint8_t seedbuf[128];
    memcpy(seed_in, xi, 32);
    seed_in[32] = (uint8_t)p.k;
    seed_in[33] = (uint8_t)p.l;
    pqc_shake256(seedbuf, sizeof(seedbuf), seed_in, sizeof(seed_in));

    const uint8_t *rho      = seedbuf;
    const uint8_t *rhoprime = seedbuf + 32;
    const uint8_t *key      = seedbuf + 96;

    expand_a(wk->mat, &p, rho);

    uint16_t nonce = 0;
    for (int i = 0; i < p.l; i++) {
        sample_eta(&wk->s1[i], rhoprime, nonce++, p.eta);
        wk->s1hat[i] = wk->s1[i];
        mldsa_ntt(&wk->s1hat[i]);
    }
    for (int i = 0; i < p.k; i++) {
        sample_eta(&wk->s2[i], rhoprime, nonce++, p.eta);
    }

    for (int i = 0; i < p.k; i++) {
        mldsa_poly_t t;
        memset(&t, 0, sizeof(t));
        for (int j = 0; j < p.l; j++) {
            mldsa_poly_t prod;
            mldsa_poly_pointwise(&prod, &wk->mat[i][j], &wk->s1hat[j]);
            mldsa_poly_add(&t, &t, &prod);
        }
        mldsa_invntt(&t);
        mldsa_poly_add(&t, &t, &wk->s2[i]);
        mldsa_poly_caddq(&t);
        for (int j = 0; j < MLDSA_N; j++) {
            mldsa_power2round(&wk->t1[i].coeffs[j], &wk->t0[i].coeffs[j], t.coeffs[j]);
        }
    }

    pack_pk(pk, rho, wk->t1, &p);
    uint8_t tr[64];
    pqc_shake256(tr, 64, pk, p.pk_bytes);
    pack_sk(sk, rho, tr, key, wk->t0, wk->s1, wk->s2, &p);

    pqc_zeroize(seedbuf, sizeof(seedbuf));
    pqc_zeroize(wk, sizeof(*wk));
    free(wk);
    return PQC_OK;
}

int pqc_mldsa_keygen(pqc_mldsa_variant_t variant, uint8_t *pk, uint8_t *sk) {
    if (!pk || !sk) return PQC_ERR_NULL_PTR;
    uint8_t xi[32];
    int rc = pqc_randombytes(xi, sizeof(xi));
    if (rc != PQC_OK) return rc;
    rc = pqc_mldsa_keygen_derand(variant, pk, sk, xi);
    pqc_zeroize(xi, sizeof(xi));
    return rc;
}

int pqc_mldsa_sign_derand(pqc_mldsa_variant_t variant,
                          uint8_t *sig, size_t *sig_len,
                          const uint8_t *msg, size_t msglen,
                          const uint8_t *ctx, size_t ctxlen,
                          const uint8_t rnd[32],
                          const uint8_t *sk) {
    if (!sig || !rnd || !sk) return PQC_ERR_NULL_PTR;
    if (ctxlen > PQC_MLDSA_MAX_CTX_BYTES) return PQC_ERR_MLDSA_BAD_CTX;

    mldsa_params_t p;
    int rc = mldsa_get_params(variant, &p);
    if (rc != PQC_OK) return rc;

    mldsa_work_t *wk = (mldsa_work_t *)calloc(1, sizeof(*wk));
    if (!wk) return PQC_ERR_OUT_OF_MEMORY;

    uint8_t rho[32], tr[64], key[32];
    unpack_sk(rho, tr, key, wk->t0, wk->s1, wk->s2, sk, &p);

    expand_a(wk->mat, &p, rho);
    for (int i = 0; i < p.l; i++) mldsa_ntt(&wk->s1[i]);
    for (int i = 0; i < p.k; i++) {
        mldsa_ntt(&wk->s2[i]);
        mldsa_ntt(&wk->t0[i]);
    }

    /* mu = H(tr || 0x00 || len(ctx) || ctx || msg, 64) */
    uint8_t mu[64], rhoprime[64], prefix[2];
    prefix[0] = 0x00;
    prefix[1] = (uint8_t)ctxlen;
    pqc_keccak_state st;
    pqc_shake256_init(&st);
    pqc_shake256_absorb(&st, tr, 64);
    pqc_shake256_absorb(&st, prefix, 2);
    if (ctx && ctxlen > 0) pqc_shake256_absorb(&st, ctx, ctxlen);
    if (msg && msglen > 0) pqc_shake256_absorb(&st, msg, msglen);
    pqc_shake256_finalize(&st);
    pqc_shake256_squeeze(mu, 64, &st);

    /* rhoprime = H(K || rnd || mu, 64) */
    pqc_shake256_init(&st);
    pqc_shake256_absorb(&st, key, 32);
    pqc_shake256_absorb(&st, rnd, 32);
    pqc_shake256_absorb(&st, mu, 64);
    pqc_shake256_finalize(&st);
    pqc_shake256_squeeze(rhoprime, 64, &st);

    uint16_t kappa = 0;
    uint8_t ctilde[64];
    uint8_t w1_packed[MLDSA_MAX_K * MLDSA_POLY_W1_6_BYTES];
    int accepted = 0;

    for (int attempt = 0; attempt < 2048; attempt++) {
        for (int i = 0; i < p.l; i++) {
            sample_mask(&wk->y[i], rhoprime, kappa++, p.gamma1);
            wk->z[i] = wk->y[i];
            mldsa_ntt(&wk->z[i]);
        }

        for (int i = 0; i < p.k; i++) {
            mldsa_poly_t wi;
            memset(&wi, 0, sizeof(wi));
            for (int j = 0; j < p.l; j++) {
                mldsa_poly_t prod;
                mldsa_poly_pointwise(&prod, &wk->mat[i][j], &wk->z[j]);
                mldsa_poly_add(&wi, &wi, &prod);
            }
            mldsa_invntt(&wi);
            mldsa_poly_caddq(&wi);
            for (int j = 0; j < MLDSA_N; j++) {
                mldsa_decompose(&wk->w1[i].coeffs[j], &wk->w0[i].coeffs[j], wi.coeffs[j], p.gamma2);
            }
            mldsa_polyw1_pack(w1_packed + (size_t)i * p.poly_w1_bytes, &wk->w1[i], p.gamma2);
        }

        pqc_shake256_init(&st);
        pqc_shake256_absorb(&st, mu, 64);
        pqc_shake256_absorb(&st, w1_packed, (size_t)p.k * p.poly_w1_bytes);
        pqc_shake256_finalize(&st);
        pqc_shake256_squeeze(ctilde, (size_t)p.ctilde_bytes, &st);

        mldsa_poly_t cp;
        sample_in_ball(&cp, ctilde, p.ctilde_bytes, p.tau);
        mldsa_ntt(&cp);

        /* z = y + c*s1, check ||z||_inf < gamma1 - beta */
        int reject = 0;
        for (int i = 0; i < p.l; i++) {
            mldsa_poly_pointwise(&wk->z[i], &cp, &wk->s1[i]);
            mldsa_invntt(&wk->z[i]);
            mldsa_poly_add(&wk->z[i], &wk->z[i], &wk->y[i]);
            mldsa_poly_reduce(&wk->z[i]);
            if (mldsa_poly_chknorm(&wk->z[i], p.gamma1 - p.beta)) {
                reject = 1;
                break;
            }
        }
        if (reject) continue;

        /* Check ||w0 - c*s2||_inf < gamma2 - beta */
        for (int i = 0; i < p.k; i++) {
            mldsa_poly_t cs2;
            mldsa_poly_pointwise(&cs2, &cp, &wk->s2[i]);
            mldsa_invntt(&cs2);
            mldsa_poly_sub(&wk->w0[i], &wk->w0[i], &cs2);
            mldsa_poly_reduce(&wk->w0[i]);
            if (mldsa_poly_chknorm(&wk->w0[i], p.gamma2 - p.beta)) {
                reject = 1;
                break;
            }
        }
        if (reject) continue;

        /* Compute hints h = MakeHint(-c*t0, w0 - c*s2 + c*t0) */
        int hint_weight = 0;
        for (int i = 0; i < p.k; i++) {
            mldsa_poly_t ct0;
            mldsa_poly_pointwise(&ct0, &cp, &wk->t0[i]);
            mldsa_invntt(&ct0);
            mldsa_poly_reduce(&ct0);
            if (mldsa_poly_chknorm(&ct0, p.gamma2)) {
                reject = 1;
                break;
            }
            for (int j = 0; j < MLDSA_N; j++) {
                int32_t neg_ct0 = mldsa_reduce_q(-(int64_t)ct0.coeffs[j]);
                int32_t sum = mldsa_reduce_q((int64_t)wk->w0[i].coeffs[j] + ct0.coeffs[j]);
                wk->h[i].coeffs[j] = mldsa_make_hint(neg_ct0, sum, p.gamma2);
                hint_weight += wk->h[i].coeffs[j];
            }
        }
        if (reject || hint_weight > p.omega) continue;

        /* Normalize z coefficients to centered representation before packing */
        for (int i = 0; i < p.l; i++) {
            for (int j = 0; j < MLDSA_N; j++) {
                int32_t c = mldsa_reduce_q(wk->z[i].coeffs[j]);
                if (c > (MLDSA_Q - 1) / 2) c -= MLDSA_Q;
                wk->z[i].coeffs[j] = c;
            }
        }

        pack_sig(sig, ctilde, wk->z, wk->h, &p);
        if (sig_len) *sig_len = p.sig_bytes;
        accepted = 1;
        break;
    }

    pqc_zeroize(key, sizeof(key));
    pqc_zeroize(rhoprime, sizeof(rhoprime));
    pqc_zeroize(wk, sizeof(*wk));
    free(wk);
    return accepted ? PQC_OK : PQC_ERR_MLDSA_SIGN_FAIL;
}

int pqc_mldsa_sign(pqc_mldsa_variant_t variant,
                   uint8_t *sig, size_t *sig_len,
                   const uint8_t *msg, size_t msglen,
                   const uint8_t *ctx, size_t ctxlen,
                   const uint8_t *sk) {
    if (!sig || !sk) return PQC_ERR_NULL_PTR;
    uint8_t rnd[32];
    int rc = pqc_randombytes(rnd, sizeof(rnd));
    if (rc != PQC_OK) return rc;
    rc = pqc_mldsa_sign_derand(variant, sig, sig_len, msg, msglen, ctx, ctxlen, rnd, sk);
    pqc_zeroize(rnd, sizeof(rnd));
    return rc;
}

int pqc_mldsa_verify(pqc_mldsa_variant_t variant,
                     const uint8_t *sig, size_t siglen,
                     const uint8_t *msg, size_t msglen,
                     const uint8_t *ctx, size_t ctxlen,
                     const uint8_t *pk) {
    if (!sig || !pk) return PQC_ERR_NULL_PTR;
    if (ctxlen > PQC_MLDSA_MAX_CTX_BYTES) return PQC_ERR_MLDSA_BAD_CTX;

    mldsa_params_t p;
    int rc = mldsa_get_params(variant, &p);
    if (rc != PQC_OK) return rc;
    if (siglen != p.sig_bytes) return PQC_ERR_VERIFY_FAILED;

    mldsa_work_t *wk = (mldsa_work_t *)calloc(1, sizeof(*wk));
    if (!wk) return PQC_ERR_OUT_OF_MEMORY;

    uint8_t rho[32], ctilde[64], cprime[64], tr[64], mu[64], prefix[2];
    unpack_pk(rho, wk->t1, pk, &p);
    if (unpack_sig(ctilde, wk->z, wk->h, sig, &p) != 0) {
        free(wk);
        return PQC_ERR_VERIFY_FAILED;
    }

    for (int i = 0; i < p.l; i++) {
        if (mldsa_poly_chknorm(&wk->z[i], p.gamma1 - p.beta)) {
            free(wk);
            return PQC_ERR_VERIFY_FAILED;
        }
    }

    pqc_shake256(tr, 64, pk, p.pk_bytes);
    prefix[0] = 0x00;
    prefix[1] = (uint8_t)ctxlen;
    pqc_keccak_state st;
    pqc_shake256_init(&st);
    pqc_shake256_absorb(&st, tr, 64);
    pqc_shake256_absorb(&st, prefix, 2);
    if (ctx && ctxlen > 0) pqc_shake256_absorb(&st, ctx, ctxlen);
    if (msg && msglen > 0) pqc_shake256_absorb(&st, msg, msglen);
    pqc_shake256_finalize(&st);
    pqc_shake256_squeeze(mu, 64, &st);

    mldsa_poly_t cp;
    sample_in_ball(&cp, ctilde, p.ctilde_bytes, p.tau);
    expand_a(wk->mat, &p, rho);

    mldsa_ntt(&cp);
    for (int i = 0; i < p.l; i++) mldsa_ntt(&wk->z[i]);
    for (int i = 0; i < p.k; i++) {
        mldsa_poly_shiftl(&wk->t1[i]);
        mldsa_ntt(&wk->t1[i]);
    }

    uint8_t w1_packed[MLDSA_MAX_K * MLDSA_POLY_W1_6_BYTES];
    for (int i = 0; i < p.k; i++) {
        mldsa_poly_t w, ct1;
        memset(&w, 0, sizeof(w));
        for (int j = 0; j < p.l; j++) {
            mldsa_poly_t prod;
            mldsa_poly_pointwise(&prod, &wk->mat[i][j], &wk->z[j]);
            mldsa_poly_add(&w, &w, &prod);
        }
        mldsa_poly_pointwise(&ct1, &cp, &wk->t1[i]);
        mldsa_poly_sub(&w, &w, &ct1);
        mldsa_invntt(&w);
        mldsa_poly_caddq(&w);
        for (int j = 0; j < MLDSA_N; j++) {
            wk->w1[i].coeffs[j] = mldsa_use_hint(wk->h[i].coeffs[j], w.coeffs[j], p.gamma2);
        }
        mldsa_polyw1_pack(w1_packed + (size_t)i * p.poly_w1_bytes, &wk->w1[i], p.gamma2);
    }

    pqc_shake256_init(&st);
    pqc_shake256_absorb(&st, mu, 64);
    pqc_shake256_absorb(&st, w1_packed, (size_t)p.k * p.poly_w1_bytes);
    pqc_shake256_finalize(&st);
    pqc_shake256_squeeze(cprime, (size_t)p.ctilde_bytes, &st);

    uint8_t diff = 0;
    for (int i = 0; i < p.ctilde_bytes; i++) {
        diff |= (uint8_t)(ctilde[i] ^ cprime[i]);
    }

    free(wk);
    return (diff == 0) ? PQC_OK : PQC_ERR_VERIFY_FAILED;
}

#else
typedef int pqc_mldsa_unused_tu_t;
#endif /* PQC_ENABLE_MLDSA */
