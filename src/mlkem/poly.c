#include "mlkem_internal.h"
#include <string.h>

/*
 * Polynomial Sampling, Serialization, and Lossy Compression for FIPS 203 ML-KEM.
 */

/* FIPS 203 Algorithm 7: SampleNTT via SHAKE128 rejection sampling */
void mlkem_sample_ntt(mlkem_poly_t *a, const uint8_t rho[32], uint8_t j, uint8_t i) {
    pqc_keccak_state st;
    uint8_t seed_ext[34];
    memcpy(seed_ext, rho, 32);
    seed_ext[32] = j;
    seed_ext[33] = i;

    pqc_shake128_init(&st);
    pqc_shake128_absorb(&st, seed_ext, 34);
    pqc_shake128_finalize(&st);

    uint8_t buf[PQC_SHAKE128_RATE];
    int idx = 0;
    while (idx < MLKEM_N) {
        pqc_shake128_squeezeblocks(buf, 1, &st);
        for (int pos = 0; pos + 3 <= PQC_SHAKE128_RATE && idx < MLKEM_N; pos += 3) {
            uint16_t d1 = (uint16_t)(buf[pos] | ((uint16_t)(buf[pos + 1] & 0x0F) << 8));
            uint16_t d2 = (uint16_t)((buf[pos + 1] >> 4) | ((uint16_t)buf[pos + 2] << 4));
            if (d1 < MLKEM_Q) {
                a->coeffs[idx++] = (int16_t)d1;
            }
            if (d2 < MLKEM_Q && idx < MLKEM_N) {
                a->coeffs[idx++] = (int16_t)d2;
            }
        }
    }
}

/* FIPS 203 Algorithm 8: SamplePolyCBD_eta (Centered Binomial Distribution noise) */
void mlkem_sample_cbd(mlkem_poly_t *r, const uint8_t sigma[32], uint8_t nonce, int eta) {
    uint8_t prf_in[33];
    uint8_t buf[64 * 3]; /* max eta = 3 -> 192 bytes */
    memcpy(prf_in, sigma, 32);
    prf_in[32] = nonce;
    pqc_shake256(buf, (size_t)(64 * eta), prf_in, 33);

    if (eta == 2) {
        for (int i = 0; i < 32; i++) {
            uint32_t t = (uint32_t)buf[4 * i]
                       | ((uint32_t)buf[4 * i + 1] << 8)
                       | ((uint32_t)buf[4 * i + 2] << 16)
                       | ((uint32_t)buf[4 * i + 3] << 24);
            uint32_t d = (t & 0x55555555u) + ((t >> 1) & 0x55555555u);
            for (int j = 0; j < 8; j++) {
                int16_t a = (int16_t)((d >> (4 * j)) & 0x3u);
                int16_t b = (int16_t)((d >> (4 * j + 2)) & 0x3u);
                r->coeffs[8 * i + j] = mlkem_sub_modq(a, b);
            }
        }
    } else { /* eta == 3 */
        for (int i = 0; i < 64; i++) {
            uint32_t t = (uint32_t)buf[3 * i]
                       | ((uint32_t)buf[3 * i + 1] << 8)
                       | ((uint32_t)buf[3 * i + 2] << 16);
            uint32_t d = (t & 0x00249249u)
                       + ((t >> 1) & 0x00249249u)
                       + ((t >> 2) & 0x00249249u);
            for (int j = 0; j < 4; j++) {
                int16_t a = (int16_t)((d >> (6 * j)) & 0x7u);
                int16_t b = (int16_t)((d >> (6 * j + 3)) & 0x7u);
                r->coeffs[4 * i + j] = mlkem_sub_modq(a, b);
            }
        }
    }
    pqc_zeroize(buf, sizeof(buf));
}

/* FIPS 203 ByteEncode_12 */
void mlkem_poly_tobytes(uint8_t r[MLKEM_POLYBYTES], const mlkem_poly_t *a) {
    for (int i = 0; i < MLKEM_N / 2; i++) {
        uint16_t t0 = (uint16_t)mlkem_csubq(a->coeffs[2 * i]);
        uint16_t t1 = (uint16_t)mlkem_csubq(a->coeffs[2 * i + 1]);
        r[3 * i]     = (uint8_t)(t0 & 0xFF);
        r[3 * i + 1] = (uint8_t)((t0 >> 8) | ((t1 & 0x0F) << 4));
        r[3 * i + 2] = (uint8_t)(t1 >> 4);
    }
}

/* FIPS 203 ByteDecode_12 with strict FIPS 203 modulus validation (coeff < q) */
int mlkem_poly_frombytes_checked(mlkem_poly_t *r, const uint8_t a[MLKEM_POLYBYTES]) {
    for (int i = 0; i < MLKEM_N / 2; i++) {
        uint16_t t0 = (uint16_t)(a[3 * i] | ((uint16_t)(a[3 * i + 1] & 0x0F) << 8));
        uint16_t t1 = (uint16_t)((a[3 * i + 1] >> 4) | ((uint16_t)a[3 * i + 2] << 4));
        if (t0 >= MLKEM_Q || t1 >= MLKEM_Q) {
            return PQC_ERR_INVALID_ARG;
        }
        r->coeffs[2 * i]     = (int16_t)t0;
        r->coeffs[2 * i + 1] = (int16_t)t1;
    }
    return PQC_OK;
}

void mlkem_poly_frombytes(mlkem_poly_t *r, const uint8_t a[MLKEM_POLYBYTES]) {
    for (int i = 0; i < MLKEM_N / 2; i++) {
        uint16_t t0 = (uint16_t)(a[3 * i] | ((uint16_t)(a[3 * i + 1] & 0x0F) << 8));
        uint16_t t1 = (uint16_t)((a[3 * i + 1] >> 4) | ((uint16_t)a[3 * i + 2] << 4));
        r->coeffs[2 * i]     = (int16_t)(t0 % MLKEM_Q);
        r->coeffs[2 * i + 1] = (int16_t)(t1 % MLKEM_Q);
    }
}

/* Compress_d(x) = round((2^d / q) * x) mod 2^d */
static inline uint16_t compress_coeff(int16_t x, int d) {
    uint64_t num = ((uint64_t)(uint16_t)x << (d + 1)) + MLKEM_Q;
    return (uint16_t)((num / (2u * MLKEM_Q)) & ((1u << d) - 1u));
}

/* Decompress_d(y) = round((q / 2^d) * y) */
static inline int16_t decompress_coeff(uint16_t y, int d) {
    return (int16_t)(((uint32_t)y * MLKEM_Q + (1u << (d - 1))) >> d);
}

void mlkem_poly_frommsg(mlkem_poly_t *r, const uint8_t msg[32]) {
    for (int i = 0; i < 32; i++) {
        for (int j = 0; j < 8; j++) {
            int16_t mask = (int16_t)-((msg[i] >> j) & 1);
            r->coeffs[8 * i + j] = mask & ((MLKEM_Q + 1) / 2); /* 0 or 1665 */
        }
    }
}

void mlkem_poly_tomsg(uint8_t msg[32], const mlkem_poly_t *a) {
    for (int i = 0; i < 32; i++) {
        uint8_t byte_out = 0;
        for (int j = 0; j < 8; j++) {
            uint16_t bit = compress_coeff(a->coeffs[8 * i + j], 1);
            byte_out |= (uint8_t)(bit << j);
        }
        msg[i] = byte_out;
    }
}

/* Bit-pack compressed polynomial for d in {4, 5, 10, 11} */
void mlkem_poly_compress(uint8_t *r, const mlkem_poly_t *a, int d) {
    size_t bit_pos = 0;
    size_t total_bytes = (size_t)(32 * d);
    memset(r, 0, total_bytes);
    for (int i = 0; i < MLKEM_N; i++) {
        uint16_t c = compress_coeff(a->coeffs[i], d);
        for (int b = 0; b < d; b++) {
            if ((c >> b) & 1u) {
                r[bit_pos >> 3] |= (uint8_t)(1u << (bit_pos & 7u));
            }
            bit_pos++;
        }
    }
}

void mlkem_poly_decompress(mlkem_poly_t *r, const uint8_t *a, int d) {
    size_t bit_pos = 0;
    for (int i = 0; i < MLKEM_N; i++) {
        uint16_t c = 0;
        for (int b = 0; b < d; b++) {
            uint16_t bit = (uint16_t)((a[bit_pos >> 3] >> (bit_pos & 7u)) & 1u);
            c |= (uint16_t)(bit << b);
            bit_pos++;
        }
        r->coeffs[i] = decompress_coeff(c, d);
    }
}

void mlkem_poly_add(mlkem_poly_t *r, const mlkem_poly_t *a, const mlkem_poly_t *b) {
    for (int i = 0; i < MLKEM_N; i++) {
        r->coeffs[i] = mlkem_add_modq(a->coeffs[i], b->coeffs[i]);
    }
}

void mlkem_poly_sub(mlkem_poly_t *r, const mlkem_poly_t *a, const mlkem_poly_t *b) {
    for (int i = 0; i < MLKEM_N; i++) {
        r->coeffs[i] = mlkem_sub_modq(a->coeffs[i], b->coeffs[i]);
    }
}
