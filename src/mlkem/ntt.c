#include "mlkem_internal.h"

/*
 * FIPS 203 Number Theoretic Transform (NTT) in Z_3329[X] / (X^256 + 1).
 *
 * Precomputed table zetas[k] = 17^(BitRev7(k)) mod 3329 in canonical [0, q-1]
 * form, matching FIPS 203 Algorithms 9, 10, 11, and 12 directly.
 */
static const int16_t ZETAS[128] = {
       1, 1729, 2580, 3289, 2642,  630, 1897,  848,
    1062, 1919,  193,  797, 2786, 3260,  569, 1746,
     296, 2447, 1339, 1476, 3046,   56, 2240, 1333,
    1426, 2094,  535, 2882, 2393, 2879, 1974,  821,
     289,  331, 3253, 1756, 1197, 2304, 2277, 2055,
     650, 1977, 2513,  632, 2865,   33, 1320, 1915,
    2319, 1435,  807,  452, 1438, 2868, 1534, 2402,
    2647, 2617, 1481,  648, 2474, 3110, 1227,  910,
      17, 2761,  583, 2649, 1637,  723, 2288, 1100,
    1409, 2662, 3281,  233,  756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847,  952, 1461, 2687,
     939, 2308, 2437, 2388,  733, 2337,  268,  641,
    1584, 2298, 2037, 3220,  375, 2549, 2090, 1645,
    1063,  319, 2773,  757, 2099,  561, 2466, 2594,
    2804, 1092,  403, 1026, 1143, 2150, 2775,  886,
    1722, 1212, 1874, 1029, 2110, 2935,  885, 2154
};

/* 128^(-1) mod 3329 = 3303 */
#define INV_128_MOD_Q 3303

/* FIPS 203 Algorithm 9: Forward NTT (Cooley-Tukey butterflies) */
void mlkem_ntt(mlkem_poly_t *p) {
    int i = 1;
    for (int len = 128; len >= 2; len >>= 1) {
        for (int start = 0; start < MLKEM_N; start += 2 * len) {
            int16_t zeta = ZETAS[i++];
            for (int j = start; j < start + len; j++) {
                int16_t t = mlkem_mul_modq(zeta, p->coeffs[j + len]);
                p->coeffs[j + len] = mlkem_sub_modq(p->coeffs[j], t);
                p->coeffs[j]       = mlkem_add_modq(p->coeffs[j], t);
            }
        }
    }
}

/* FIPS 203 Algorithm 10: Inverse NTT (Gentleman-Sande butterflies) */
void mlkem_invntt(mlkem_poly_t *p) {
    int i = 127;
    for (int len = 2; len <= 128; len <<= 1) {
        for (int start = 0; start < MLKEM_N; start += 2 * len) {
            int16_t zeta = ZETAS[i--];
            for (int j = start; j < start + len; j++) {
                int16_t t = p->coeffs[j];
                p->coeffs[j]       = mlkem_add_modq(t, p->coeffs[j + len]);
                p->coeffs[j + len] = mlkem_mul_modq(zeta, mlkem_sub_modq(p->coeffs[j + len], t));
            }
        }
    }
    for (int j = 0; j < MLKEM_N; j++) {
        p->coeffs[j] = mlkem_mul_modq(p->coeffs[j], INV_128_MOD_Q);
    }
}

/* FIPS 203 Algorithm 11 & 12: BaseCaseMultiply in NTT domain */
static void basemul_pair(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t gamma) {
    int32_t t0 = (int32_t)a[0] * b[0] + (int32_t)mlkem_mul_modq(a[1], b[1]) * gamma;
    int32_t t1 = (int32_t)a[0] * b[1] + (int32_t)a[1] * b[0];
    r[0] = mlkem_barrett_reduce(t0);
    r[1] = mlkem_barrett_reduce(t1);
}

void mlkem_basemul_acc(mlkem_poly_t *r, const mlkem_poly_t *a, const mlkem_poly_t *b, int acc) {
    for (int k = 0; k < 64; k++) {
        int16_t gamma = ZETAS[64 + k];
        int16_t neg_gamma = (int16_t)(MLKEM_Q - gamma);
        int16_t pair0[2], pair1[2];

        basemul_pair(pair0, &a->coeffs[4 * k],     &b->coeffs[4 * k],     gamma);
        basemul_pair(pair1, &a->coeffs[4 * k + 2], &b->coeffs[4 * k + 2], neg_gamma);

        if (acc) {
            r->coeffs[4 * k]     = mlkem_add_modq(r->coeffs[4 * k],     pair0[0]);
            r->coeffs[4 * k + 1] = mlkem_add_modq(r->coeffs[4 * k + 1], pair0[1]);
            r->coeffs[4 * k + 2] = mlkem_add_modq(r->coeffs[4 * k + 2], pair1[0]);
            r->coeffs[4 * k + 3] = mlkem_add_modq(r->coeffs[4 * k + 3], pair1[1]);
        } else {
            r->coeffs[4 * k]     = pair0[0];
            r->coeffs[4 * k + 1] = pair0[1];
            r->coeffs[4 * k + 2] = pair1[0];
            r->coeffs[4 * k + 3] = pair1[1];
        }
    }
}
