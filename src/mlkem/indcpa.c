#include "mlkem_internal.h"
#include <string.h>

/*
 * FIPS 203 Internal K-PKE (CPA-Secure Lattice Encryption Layer)
 * Implements Algorithms 13 (K-PKE.KeyGen), 14 (K-PKE.Encrypt), and 15 (K-PKE.Decrypt).
 */

static void copy_trace_coeffs(int16_t dst[PQC_TRACE_COEFFS], const mlkem_poly_t *src, int centered) {
    for (int i = 0; i < PQC_TRACE_COEFFS; i++) {
        int16_t v = src->coeffs[i];
        if (centered && v > MLKEM_Q / 2) {
            v = (int16_t)(v - MLKEM_Q);
        }
        dst[i] = v;
    }
}

/* FIPS 203 Algorithm 13: K-PKE.KeyGen */
void mlkem_indcpa_keypair(const mlkem_params_t *p, uint8_t *pk, uint8_t *sk,
                          const uint8_t d[32], pqc_mlkem_trace_t *trace) {
    uint8_t g_in[33];
    uint8_t g_out[64];
    memcpy(g_in, d, 32);
    g_in[32] = (uint8_t)p->k; /* FIPS 203 domain separator k */
    pqc_sha3_512(g_out, g_in, 33);

    const uint8_t *rho   = g_out;
    const uint8_t *sigma = g_out + 32;

    if (trace) {
        memcpy(trace->rho, rho, 32);
        memcpy(trace->sigma, sigma, 32);
    }

    mlkem_polyvec_t s, e, t_hat;
    uint8_t nonce = 0;
    for (int i = 0; i < p->k; i++) {
        mlkem_sample_cbd(&s.vec[i], sigma, nonce++, p->eta1);
    }
    for (int i = 0; i < p->k; i++) {
        mlkem_sample_cbd(&e.vec[i], sigma, nonce++, p->eta1);
    }

    if (trace) {
        copy_trace_coeffs(trace->s_poly_0, &s.vec[0], 1);
        copy_trace_coeffs(trace->e_poly_0, &e.vec[0], 1);
    }

    for (int i = 0; i < p->k; i++) {
        mlkem_ntt(&s.vec[i]);
        mlkem_ntt(&e.vec[i]);
    }

    if (trace) {
        copy_trace_coeffs(trace->s_ntt_0, &s.vec[0], 0);
    }

    /* Compute t_hat = A_hat * s_hat + e_hat */
    for (int i = 0; i < p->k; i++) {
        mlkem_poly_t a_ij;
        for (int j = 0; j < p->k; j++) {
            mlkem_sample_ntt(&a_ij, rho, (uint8_t)j, (uint8_t)i);
            if (trace && i == 0 && j == 0) {
                copy_trace_coeffs(trace->a_hat_00, &a_ij, 0);
            }
            mlkem_basemul_acc(&t_hat.vec[i], &a_ij, &s.vec[j], j > 0);
        }
        mlkem_poly_add(&t_hat.vec[i], &t_hat.vec[i], &e.vec[i]);
    }

    if (trace) {
        copy_trace_coeffs(trace->t_ntt_0, &t_hat.vec[0], 0);
    }

    /* Serialize ek = ByteEncode_12(t_hat) || rho, dk_pke = ByteEncode_12(s_hat) */
    for (int i = 0; i < p->k; i++) {
        mlkem_poly_tobytes(pk + (size_t)i * MLKEM_POLYBYTES, &t_hat.vec[i]);
        mlkem_poly_tobytes(sk + (size_t)i * MLKEM_POLYBYTES, &s.vec[i]);
    }
    memcpy(pk + (size_t)p->k * MLKEM_POLYBYTES, rho, 32);

    pqc_zeroize(&s, sizeof(s));
    pqc_zeroize(&e, sizeof(e));
    pqc_zeroize(g_in, sizeof(g_in));
    pqc_zeroize(g_out, sizeof(g_out));
}

/* FIPS 203 Algorithm 14: K-PKE.Encrypt */
int mlkem_indcpa_enc(const mlkem_params_t *p, uint8_t *ct, const uint8_t m[32],
                     const uint8_t *pk, const uint8_t coins[32],
                     pqc_mlkem_trace_t *trace) {
    mlkem_polyvec_t t_hat, r, e1, u;
    mlkem_poly_t e2, mu, v;

    /* Decode and strictly validate public key coefficients (< q) */
    for (int i = 0; i < p->k; i++) {
        if (mlkem_poly_frombytes_checked(&t_hat.vec[i], pk + (size_t)i * MLKEM_POLYBYTES) != PQC_OK) {
            return PQC_ERR_INVALID_KEY;
        }
    }
    const uint8_t *rho = pk + (size_t)p->k * MLKEM_POLYBYTES;

    uint8_t nonce = 0;
    for (int i = 0; i < p->k; i++) {
        mlkem_sample_cbd(&r.vec[i], coins, nonce++, p->eta1);
    }
    for (int i = 0; i < p->k; i++) {
        mlkem_sample_cbd(&e1.vec[i], coins, nonce++, p->eta2);
    }
    mlkem_sample_cbd(&e2, coins, nonce++, p->eta2);

    if (trace) {
        copy_trace_coeffs(trace->r_poly_0, &r.vec[0], 1);
    }

    for (int i = 0; i < p->k; i++) {
        mlkem_ntt(&r.vec[i]);
    }

    /* u = NTT^-1(A_hat^T * r_hat) + e1 */
    for (int i = 0; i < p->k; i++) {
        mlkem_poly_t a_ji;
        for (int j = 0; j < p->k; j++) {
            /* Transpose: SampleNTT(rho || i || j) */
            mlkem_sample_ntt(&a_ji, rho, (uint8_t)i, (uint8_t)j);
            mlkem_basemul_acc(&u.vec[i], &a_ji, &r.vec[j], j > 0);
        }
        mlkem_invntt(&u.vec[i]);
        mlkem_poly_add(&u.vec[i], &u.vec[i], &e1.vec[i]);
    }

    /* v = NTT^-1(t_hat^T * r_hat) + e2 + Decompress_1(m) */
    for (int i = 0; i < p->k; i++) {
        mlkem_basemul_acc(&v, &t_hat.vec[i], &r.vec[i], i > 0);
    }
    mlkem_invntt(&v);
    mlkem_poly_frommsg(&mu, m);
    mlkem_poly_add(&v, &v, &e2);
    mlkem_poly_add(&v, &v, &mu);

    if (trace) {
        copy_trace_coeffs(trace->u_poly_0, &u.vec[0], 0);
        copy_trace_coeffs(trace->v_poly, &v, 0);
    }

    /* Compress u and v into ciphertext c1 || c2 */
    size_t u_poly_bytes = (size_t)(32 * p->du);
    for (int i = 0; i < p->k; i++) {
        mlkem_poly_compress(ct + (size_t)i * u_poly_bytes, &u.vec[i], p->du);
    }
    mlkem_poly_compress(ct + (size_t)p->k * u_poly_bytes, &v, p->dv);

    pqc_zeroize(&r, sizeof(r));
    pqc_zeroize(&e1, sizeof(e1));
    pqc_zeroize(&e2, sizeof(e2));
    return PQC_OK;
}

/* FIPS 203 Algorithm 15: K-PKE.Decrypt */
void mlkem_indcpa_dec(const mlkem_params_t *p, uint8_t m[32], const uint8_t *ct,
                      const uint8_t *sk, pqc_mlkem_trace_t *trace) {
    mlkem_polyvec_t u, s_hat;
    mlkem_poly_t v, mp;

    size_t u_poly_bytes = (size_t)(32 * p->du);
    for (int i = 0; i < p->k; i++) {
        mlkem_poly_decompress(&u.vec[i], ct + (size_t)i * u_poly_bytes, p->du);
        mlkem_poly_frombytes(&s_hat.vec[i], sk + (size_t)i * MLKEM_POLYBYTES);
        mlkem_ntt(&u.vec[i]);
    }
    mlkem_poly_decompress(&v, ct + (size_t)p->k * u_poly_bytes, p->dv);

    /* w = v - NTT^-1(s_hat^T * NTT(u)) */
    for (int i = 0; i < p->k; i++) {
        mlkem_basemul_acc(&mp, &s_hat.vec[i], &u.vec[i], i > 0);
    }
    mlkem_invntt(&mp);
    mlkem_poly_sub(&mp, &v, &mp);

    if (trace) {
        copy_trace_coeffs(trace->dec_diff, &mp, 0);
    }

    mlkem_poly_tomsg(m, &mp);
    pqc_zeroize(&s_hat, sizeof(s_hat));
    pqc_zeroize(&mp, sizeof(mp));
}
