#ifndef MLKEM_INTERNAL_H
#define MLKEM_INTERNAL_H

#include "pqccore.h"

#define MLKEM_N     256
#define MLKEM_Q     3329
#define MLKEM_MAX_K 4
#define MLKEM_POLYBYTES 384

typedef struct {
    int k;
    int eta1;
    int eta2;
    int du;
    int dv;
    size_t pk_bytes;
    size_t sk_bytes;
    size_t ct_bytes;
} mlkem_params_t;

typedef struct {
    int16_t coeffs[MLKEM_N];
} mlkem_poly_t;

typedef struct {
    mlkem_poly_t vec[MLKEM_MAX_K];
} mlkem_polyvec_t;

int mlkem_get_params(pqc_mlkem_variant_t variant, mlkem_params_t *p);

/* Constant-time modular arithmetic mod q = 3329 (reduce.c) */
int16_t mlkem_barrett_reduce(int32_t a);
int16_t mlkem_csubq(int16_t a);
int16_t mlkem_add_modq(int16_t a, int16_t b);
int16_t mlkem_sub_modq(int16_t a, int16_t b);
int16_t mlkem_mul_modq(int16_t a, int16_t b);

/* Number Theoretic Transform (ntt.c) */
void mlkem_ntt(mlkem_poly_t *p);
void mlkem_invntt(mlkem_poly_t *p);
void mlkem_basemul_acc(mlkem_poly_t *r, const mlkem_poly_t *a, const mlkem_poly_t *b, int acc);

/* Polynomial sampling, encoding & compression (poly.c) */
void mlkem_sample_ntt(mlkem_poly_t *a, const uint8_t rho[32], uint8_t j, uint8_t i);
void mlkem_sample_cbd(mlkem_poly_t *r, const uint8_t sigma[32], uint8_t nonce, int eta);
void mlkem_poly_tobytes(uint8_t r[MLKEM_POLYBYTES], const mlkem_poly_t *a);
int  mlkem_poly_frombytes_checked(mlkem_poly_t *r, const uint8_t a[MLKEM_POLYBYTES]);
void mlkem_poly_frombytes(mlkem_poly_t *r, const uint8_t a[MLKEM_POLYBYTES]);
void mlkem_poly_frommsg(mlkem_poly_t *r, const uint8_t msg[32]);
void mlkem_poly_tomsg(uint8_t msg[32], const mlkem_poly_t *a);
void mlkem_poly_compress(uint8_t *r, const mlkem_poly_t *a, int d);
void mlkem_poly_decompress(mlkem_poly_t *r, const uint8_t *a, int d);
void mlkem_poly_add(mlkem_poly_t *r, const mlkem_poly_t *a, const mlkem_poly_t *b);
void mlkem_poly_sub(mlkem_poly_t *r, const mlkem_poly_t *a, const mlkem_poly_t *b);

/* K-PKE internal encryption layer (indcpa.c) */
void mlkem_indcpa_keypair(const mlkem_params_t *p, uint8_t *pk, uint8_t *sk,
                          const uint8_t d[32], pqc_mlkem_trace_t *trace);
int  mlkem_indcpa_enc(const mlkem_params_t *p, uint8_t *ct, const uint8_t m[32],
                      const uint8_t *pk, const uint8_t coins[32],
                      pqc_mlkem_trace_t *trace);
void mlkem_indcpa_dec(const mlkem_params_t *p, uint8_t m[32], const uint8_t *ct,
                      const uint8_t *sk, pqc_mlkem_trace_t *trace);

#endif /* MLKEM_INTERNAL_H */
