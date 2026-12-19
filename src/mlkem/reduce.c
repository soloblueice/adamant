#include "mlkem_internal.h"

/*
 * Constant-time modular arithmetic modulo q = 3329 for FIPS 203 ML-KEM.
 *
 * Notice why real PQC C implementations avoid the '%' modulo operator:
 * hardware integer division has data-dependent execution latency, which can
 * leak secret coefficients via timing side channels (including AI-assisted SCA).
 */

int16_t mlkem_csubq(int16_t a) {
    a -= MLKEM_Q;
    a += (a >> 15) & MLKEM_Q;
    return a;
}

/* Barrett reduction mapping any a in [-2^24, 2^24] into canonical [0, q-1] */
int16_t mlkem_barrett_reduce(int32_t a) {
    /* floor(2^26 / 3329) = 20158.86 -> use 20159 */
    int64_t t = ((int64_t)a * 20159) >> 26;
    int32_t r = a - (int32_t)(t * MLKEM_Q);
    /* Bring r into [0, MLKEM_Q - 1] in constant time */
    r += (r >> 31) & MLKEM_Q;
    r -= MLKEM_Q;
    r += (r >> 31) & MLKEM_Q;
    return (int16_t)r;
}

int16_t mlkem_add_modq(int16_t a, int16_t b) {
    return mlkem_csubq((int16_t)(a + b));
}

int16_t mlkem_sub_modq(int16_t a, int16_t b) {
    int16_t d = (int16_t)(a - b);
    d += (d >> 15) & MLKEM_Q;
    return d;
}

int16_t mlkem_mul_modq(int16_t a, int16_t b) {
    return mlkem_barrett_reduce((int32_t)a * (int32_t)b);
}
