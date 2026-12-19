#ifndef MLDSA_INTERNAL_H
#define MLDSA_INTERNAL_H

#include "pqc_mldsa.h"
#include <string.h>

#if PQC_ENABLE_MLDSA

#define MLDSA_N       256
#define MLDSA_Q       8380417
#define MLDSA_D       13
#define MLDSA_ZETA    1753
#define MLDSA_MAX_K   8
#define MLDSA_MAX_L   7

#define MLDSA_POLY_T1_BYTES     320
#define MLDSA_POLY_T0_BYTES     416
#define MLDSA_POLY_ETA2_BYTES   96
#define MLDSA_POLY_ETA4_BYTES   128
#define MLDSA_POLY_Z17_BYTES    576
#define MLDSA_POLY_Z19_BYTES    640
#define MLDSA_POLY_W1_6_BYTES   192
#define MLDSA_POLY_W1_4_BYTES   128

typedef struct {
    pqc_mldsa_variant_t variant;
    int      k;
    int      l;
    int      eta;
    int      tau;
    int32_t  beta;
    int32_t  gamma1;
    int32_t  gamma2;
    int      omega;
    int      ctilde_bytes;
    int      poly_eta_bytes;
    int      poly_z_bytes;
    int      poly_w1_bytes;
    size_t   pk_bytes;
    size_t   sk_bytes;
    size_t   sig_bytes;
} mldsa_params_t;

typedef struct {
    int32_t coeffs[MLDSA_N];
} mldsa_poly_t;

int mldsa_get_params(pqc_mldsa_variant_t variant, mldsa_params_t *p);

/* Pure C11 modular & NTT arithmetic (mldsa_ntt.c) */
int32_t mldsa_caddq(int32_t a);
int32_t mldsa_reduce_q(int64_t a);
void mldsa_ntt(mldsa_poly_t *a);
void mldsa_invntt(mldsa_poly_t *a);
void mldsa_poly_pointwise(mldsa_poly_t *c, const mldsa_poly_t *a, const mldsa_poly_t *b);
void mldsa_poly_add(mldsa_poly_t *c, const mldsa_poly_t *a, const mldsa_poly_t *b);
void mldsa_poly_sub(mldsa_poly_t *c, const mldsa_poly_t *a, const mldsa_poly_t *b);
void mldsa_poly_shiftl(mldsa_poly_t *a);
void mldsa_poly_reduce(mldsa_poly_t *a);
void mldsa_poly_caddq(mldsa_poly_t *a);
int  mldsa_poly_chknorm(const mldsa_poly_t *a, int32_t bound);

/* Rounding, hints & bit packing (mldsa_packing.c) */
void mldsa_power2round(int32_t *a1, int32_t *a0, int32_t a);
void mldsa_decompose(int32_t *a1, int32_t *a0, int32_t a, int32_t gamma2);
int32_t mldsa_highbits(int32_t a, int32_t gamma2);
int32_t mldsa_lowbits(int32_t a, int32_t gamma2);
int  mldsa_make_hint(int32_t a0, int32_t a1, int32_t gamma2);
int32_t mldsa_use_hint(int h, int32_t a, int32_t gamma2);

void mldsa_polyt1_pack(uint8_t r[MLDSA_POLY_T1_BYTES], const mldsa_poly_t *a);
void mldsa_polyt1_unpack(mldsa_poly_t *r, const uint8_t a[MLDSA_POLY_T1_BYTES]);
void mldsa_polyt0_pack(uint8_t r[MLDSA_POLY_T0_BYTES], const mldsa_poly_t *a);
void mldsa_polyt0_unpack(mldsa_poly_t *r, const uint8_t a[MLDSA_POLY_T0_BYTES]);
void mldsa_polyeta_pack(uint8_t *r, const mldsa_poly_t *a, int eta);
void mldsa_polyeta_unpack(mldsa_poly_t *r, const uint8_t *a, int eta);
void mldsa_polyz_pack(uint8_t *r, const mldsa_poly_t *a, int32_t gamma1);
void mldsa_polyz_unpack(mldsa_poly_t *r, const uint8_t *a, int32_t gamma1);
void mldsa_polyw1_pack(uint8_t *r, const mldsa_poly_t *a, int32_t gamma2);

#endif /* PQC_ENABLE_MLDSA */

#endif /* MLDSA_INTERNAL_H */
