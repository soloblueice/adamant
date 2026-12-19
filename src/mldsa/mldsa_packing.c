#include "mldsa_internal.h"

#if PQC_ENABLE_MLDSA

/*
 * FIPS 204 ML-DSA Rounding, Hints, and Bit-Packing Utilities.
 */

/* FIPS 204 Algorithm 35: Power2Round */
void mldsa_power2round(int32_t *a1, int32_t *a0, int32_t a) {
    a = mldsa_reduce_q(a);
    int32_t r0 = a & ((1 << MLDSA_D) - 1);
    if (r0 > (1 << (MLDSA_D - 1))) {
        r0 -= (1 << MLDSA_D);
    }
    *a0 = r0;
    *a1 = (a - r0) >> MLDSA_D;
}

/* FIPS 204 Algorithm 36: Decompose */
void mldsa_decompose(int32_t *a1, int32_t *a0, int32_t a, int32_t gamma2) {
    int32_t r = mldsa_reduce_q(a);
    int32_t two_g2 = 2 * gamma2;
    int32_t r0 = r % two_g2;
    if (r0 > gamma2) r0 -= two_g2;

    if (r - r0 == MLDSA_Q - 1) {
        *a1 = 0;
        *a0 = r0 - 1;
    } else {
        *a1 = (r - r0) / two_g2;
        *a0 = r0;
    }
}

int32_t mldsa_highbits(int32_t a, int32_t gamma2) {
    int32_t a1, a0;
    mldsa_decompose(&a1, &a0, a, gamma2);
    return a1;
}

int32_t mldsa_lowbits(int32_t a, int32_t gamma2) {
    int32_t a1, a0;
    mldsa_decompose(&a1, &a0, a, gamma2);
    return a0;
}

/* FIPS 204 Algorithm 39: MakeHint */
int mldsa_make_hint(int32_t z, int32_t r, int32_t gamma2) {
    int32_t r1 = mldsa_highbits(r, gamma2);
    int32_t v1 = mldsa_highbits(mldsa_reduce_q((int64_t)r + z), gamma2);
    return (r1 != v1) ? 1 : 0;
}

/* FIPS 204 Algorithm 40: UseHint */
int32_t mldsa_use_hint(int h, int32_t r, int32_t gamma2) {
    int32_t m = (MLDSA_Q - 1) / (2 * gamma2);
    int32_t r1, r0;
    mldsa_decompose(&r1, &r0, r, gamma2);
    if (h == 1) {
        if (r0 > 0) return (r1 + 1) % m;
        return (r1 - 1 + m) % m;
    }
    return r1;
}

/* Pack 256 10-bit unsigned ints (t1) into 320 bytes */
void mldsa_polyt1_pack(uint8_t r[MLDSA_POLY_T1_BYTES], const mldsa_poly_t *a) {
    for (int i = 0; i < MLDSA_N / 4; i++) {
        uint32_t c0 = (uint32_t)a->coeffs[4 * i + 0];
        uint32_t c1 = (uint32_t)a->coeffs[4 * i + 1];
        uint32_t c2 = (uint32_t)a->coeffs[4 * i + 2];
        uint32_t c3 = (uint32_t)a->coeffs[4 * i + 3];
        r[5 * i + 0] = (uint8_t)(c0);
        r[5 * i + 1] = (uint8_t)((c0 >> 8) | (c1 << 2));
        r[5 * i + 2] = (uint8_t)((c1 >> 6) | (c2 << 4));
        r[5 * i + 3] = (uint8_t)((c2 >> 4) | (c3 << 6));
        r[5 * i + 4] = (uint8_t)(c3 >> 2);
    }
}

void mldsa_polyt1_unpack(mldsa_poly_t *r, const uint8_t a[MLDSA_POLY_T1_BYTES]) {
    for (int i = 0; i < MLDSA_N / 4; i++) {
        r->coeffs[4 * i + 0] = (int32_t)((((uint32_t)a[5 * i + 0]) | ((uint32_t)a[5 * i + 1] << 8)) & 0x3FFu);
        r->coeffs[4 * i + 1] = (int32_t)((((uint32_t)a[5 * i + 1] >> 2) | ((uint32_t)a[5 * i + 2] << 6)) & 0x3FFu);
        r->coeffs[4 * i + 2] = (int32_t)((((uint32_t)a[5 * i + 2] >> 4) | ((uint32_t)a[5 * i + 3] << 4)) & 0x3FFu);
        r->coeffs[4 * i + 3] = (int32_t)((((uint32_t)a[5 * i + 3] >> 6) | ((uint32_t)a[5 * i + 4] << 2)) & 0x3FFu);
    }
}

/* Pack 256 13-bit signed ints t0 in [-2^12+1, 2^12] as (2^12 - t0) into 416 bytes */
void mldsa_polyt0_pack(uint8_t r[MLDSA_POLY_T0_BYTES], const mldsa_poly_t *a) {
    for (int i = 0; i < MLDSA_N / 8; i++) {
        uint32_t t[8];
        for (int j = 0; j < 8; j++) {
            t[j] = (uint32_t)((1 << (MLDSA_D - 1)) - a->coeffs[8 * i + j]);
        }
        r[13 * i + 0]  = (uint8_t)(t[0]);
        r[13 * i + 1]  = (uint8_t)((t[0] >> 8) | (t[1] << 5));
        r[13 * i + 2]  = (uint8_t)(t[1] >> 3);
        r[13 * i + 3]  = (uint8_t)((t[1] >> 11) | (t[2] << 2));
        r[13 * i + 4]  = (uint8_t)((t[2] >> 6) | (t[3] << 7));
        r[13 * i + 5]  = (uint8_t)(t[3] >> 1);
        r[13 * i + 6]  = (uint8_t)((t[3] >> 9) | (t[4] << 4));
        r[13 * i + 7]  = (uint8_t)(t[4] >> 4);
        r[13 * i + 8]  = (uint8_t)((t[4] >> 12) | (t[5] << 1));
        r[13 * i + 9]  = (uint8_t)((t[5] >> 7) | (t[6] << 6));
        r[13 * i + 10] = (uint8_t)(t[6] >> 2);
        r[13 * i + 11] = (uint8_t)((t[6] >> 10) | (t[7] << 3));
        r[13 * i + 12] = (uint8_t)(t[7] >> 5);
    }
}

void mldsa_polyt0_unpack(mldsa_poly_t *r, const uint8_t a[MLDSA_POLY_T0_BYTES]) {
    for (int i = 0; i < MLDSA_N / 8; i++) {
        uint32_t t[8];
        t[0] = ((uint32_t)a[13 * i + 0] | ((uint32_t)a[13 * i + 1] << 8)) & 0x1FFFu;
        t[1] = (((uint32_t)a[13 * i + 1] >> 5) | ((uint32_t)a[13 * i + 2] << 3) | ((uint32_t)a[13 * i + 3] << 11)) & 0x1FFFu;
        t[2] = (((uint32_t)a[13 * i + 3] >> 2) | ((uint32_t)a[13 * i + 4] << 6)) & 0x1FFFu;
        t[3] = (((uint32_t)a[13 * i + 4] >> 7) | ((uint32_t)a[13 * i + 5] << 1) | ((uint32_t)a[13 * i + 6] << 9)) & 0x1FFFu;
        t[4] = (((uint32_t)a[13 * i + 6] >> 4) | ((uint32_t)a[13 * i + 7] << 4) | ((uint32_t)a[13 * i + 8] << 12)) & 0x1FFFu;
        t[5] = (((uint32_t)a[13 * i + 8] >> 1) | ((uint32_t)a[13 * i + 9] << 7)) & 0x1FFFu;
        t[6] = (((uint32_t)a[13 * i + 9] >> 6) | ((uint32_t)a[13 * i + 10] << 2) | ((uint32_t)a[13 * i + 11] << 10)) & 0x1FFFu;
        t[7] = (((uint32_t)a[13 * i + 11] >> 3) | ((uint32_t)a[13 * i + 12] << 5)) & 0x1FFFu;
        for (int j = 0; j < 8; j++) {
            r->coeffs[8 * i + j] = (1 << (MLDSA_D - 1)) - (int32_t)t[j];
        }
    }
}

/* Pack polynomial with coeffs in [-eta, eta] (eta=2 -> 3b/96B, eta=4 -> 4b/128B) */
void mldsa_polyeta_pack(uint8_t *r, const mldsa_poly_t *a, int eta) {
    if (eta == 2) {
        for (int i = 0; i < MLDSA_N / 8; i++) {
            uint8_t t[8];
            for (int j = 0; j < 8; j++) {
                t[j] = (uint8_t)(eta - a->coeffs[8 * i + j]);
            }
            r[3 * i + 0] = (uint8_t)((t[0]) | (t[1] << 3) | (t[2] << 6));
            r[3 * i + 1] = (uint8_t)((t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7));
            r[3 * i + 2] = (uint8_t)((t[5] >> 1) | (t[6] << 2) | (t[7] << 5));
        }
    } else {
        for (int i = 0; i < MLDSA_N / 2; i++) {
            uint8_t t0 = (uint8_t)(eta - a->coeffs[2 * i + 0]);
            uint8_t t1 = (uint8_t)(eta - a->coeffs[2 * i + 1]);
            r[i] = (uint8_t)(t0 | (t1 << 4));
        }
    }
}

void mldsa_polyeta_unpack(mldsa_poly_t *r, const uint8_t *a, int eta) {
    if (eta == 2) {
        for (int i = 0; i < MLDSA_N / 8; i++) {
            uint32_t t[8];
            t[0] = (a[3 * i + 0]) & 7u;
            t[1] = (a[3 * i + 0] >> 3) & 7u;
            t[2] = ((a[3 * i + 0] >> 6) | ((uint32_t)a[3 * i + 1] << 2)) & 7u;
            t[3] = (a[3 * i + 1] >> 1) & 7u;
            t[4] = (a[3 * i + 1] >> 4) & 7u;
            t[5] = ((a[3 * i + 1] >> 7) | ((uint32_t)a[3 * i + 2] << 1)) & 7u;
            t[6] = (a[3 * i + 2] >> 2) & 7u;
            t[7] = (a[3 * i + 2] >> 5) & 7u;
            for (int j = 0; j < 8; j++) {
                r->coeffs[8 * i + j] = eta - (int32_t)t[j];
            }
        }
    } else {
        for (int i = 0; i < MLDSA_N / 2; i++) {
            r->coeffs[2 * i + 0] = eta - (int32_t)(a[i] & 0x0Fu);
            r->coeffs[2 * i + 1] = eta - (int32_t)(a[i] >> 4);
        }
    }
}

/* Pack z in [-(gamma1-1), gamma1] as (gamma1 - z) */
void mldsa_polyz_pack(uint8_t *r, const mldsa_poly_t *a, int32_t gamma1) {
    if (gamma1 == (1 << 17)) {
        for (int i = 0; i < MLDSA_N / 4; i++) {
            uint32_t t[4];
            for (int j = 0; j < 4; j++) {
                t[j] = (uint32_t)(gamma1 - a->coeffs[4 * i + j]);
            }
            r[9 * i + 0] = (uint8_t)(t[0]);
            r[9 * i + 1] = (uint8_t)(t[0] >> 8);
            r[9 * i + 2] = (uint8_t)((t[0] >> 16) | (t[1] << 2));
            r[9 * i + 3] = (uint8_t)(t[1] >> 6);
            r[9 * i + 4] = (uint8_t)((t[1] >> 14) | (t[2] << 4));
            r[9 * i + 5] = (uint8_t)(t[2] >> 4);
            r[9 * i + 6] = (uint8_t)((t[2] >> 12) | (t[3] << 6));
            r[9 * i + 7] = (uint8_t)(t[3] >> 2);
            r[9 * i + 8] = (uint8_t)(t[3] >> 10);
        }
    } else {
        for (int i = 0; i < MLDSA_N / 2; i++) {
            uint32_t t0 = (uint32_t)(gamma1 - a->coeffs[2 * i + 0]);
            uint32_t t1 = (uint32_t)(gamma1 - a->coeffs[2 * i + 1]);
            r[5 * i + 0] = (uint8_t)(t0);
            r[5 * i + 1] = (uint8_t)(t0 >> 8);
            r[5 * i + 2] = (uint8_t)((t0 >> 16) | (t1 << 4));
            r[5 * i + 3] = (uint8_t)(t1 >> 4);
            r[5 * i + 4] = (uint8_t)(t1 >> 12);
        }
    }
}

void mldsa_polyz_unpack(mldsa_poly_t *r, const uint8_t *a, int32_t gamma1) {
    if (gamma1 == (1 << 17)) {
        for (int i = 0; i < MLDSA_N / 4; i++) {
            uint32_t t[4];
            t[0] = ((uint32_t)a[9 * i + 0] | ((uint32_t)a[9 * i + 1] << 8) | ((uint32_t)a[9 * i + 2] << 16)) & 0x3FFFFu;
            t[1] = (((uint32_t)a[9 * i + 2] >> 2) | ((uint32_t)a[9 * i + 3] << 6) | ((uint32_t)a[9 * i + 4] << 14)) & 0x3FFFFu;
            t[2] = (((uint32_t)a[9 * i + 4] >> 4) | ((uint32_t)a[9 * i + 5] << 4) | ((uint32_t)a[9 * i + 6] << 12)) & 0x3FFFFu;
            t[3] = (((uint32_t)a[9 * i + 6] >> 6) | ((uint32_t)a[9 * i + 7] << 2) | ((uint32_t)a[9 * i + 8] << 10)) & 0x3FFFFu;
            for (int j = 0; j < 4; j++) {
                r->coeffs[4 * i + j] = gamma1 - (int32_t)t[j];
            }
        }
    } else {
        for (int i = 0; i < MLDSA_N / 2; i++) {
            uint32_t t0 = ((uint32_t)a[5 * i + 0] | ((uint32_t)a[5 * i + 1] << 8) | ((uint32_t)a[5 * i + 2] << 16)) & 0xFFFFFu;
            uint32_t t1 = (((uint32_t)a[5 * i + 2] >> 4) | ((uint32_t)a[5 * i + 3] << 4) | ((uint32_t)a[5 * i + 4] << 12)) & 0xFFFFFu;
            r->coeffs[2 * i + 0] = gamma1 - (int32_t)t0;
            r->coeffs[2 * i + 1] = gamma1 - (int32_t)t1;
        }
    }
}

void mldsa_polyw1_pack(uint8_t *r, const mldsa_poly_t *a, int32_t gamma2) {
    if (gamma2 == (MLDSA_Q - 1) / 88) {
        /* 6 bits per coefficient -> 192 bytes */
        for (int i = 0; i < MLDSA_N / 4; i++) {
            uint8_t c0 = (uint8_t)a->coeffs[4 * i + 0];
            uint8_t c1 = (uint8_t)a->coeffs[4 * i + 1];
            uint8_t c2 = (uint8_t)a->coeffs[4 * i + 2];
            uint8_t c3 = (uint8_t)a->coeffs[4 * i + 3];
            r[3 * i + 0] = (uint8_t)(c0 | (c1 << 6));
            r[3 * i + 1] = (uint8_t)((c1 >> 2) | (c2 << 4));
            r[3 * i + 2] = (uint8_t)((c2 >> 4) | (c3 << 2));
        }
    } else {
        /* 4 bits per coefficient -> 128 bytes */
        for (int i = 0; i < MLDSA_N / 2; i++) {
            r[i] = (uint8_t)(a->coeffs[2 * i + 0] | (a->coeffs[2 * i + 1] << 4));
        }
    }
}

#else
typedef int pqc_mldsa_packing_unused_tu_t;
#endif /* PQC_ENABLE_MLDSA */
