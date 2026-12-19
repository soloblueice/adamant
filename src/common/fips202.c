#include "pqc_common.h"
#if PQC_ENABLE_FIPS202
#include <string.h>

/*
 * Pure C11 FIPS 202 (SHA-3 & SHAKE) Implementation based on Keccak-f[1600].
 * Shared hash/XOF backbone for ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA (FIPS 205).
 */

#define NROUNDS 24

static inline uint64_t rol64(uint64_t a, unsigned int offset) {
    return (a << offset) ^ (a >> (64 - offset));
}

static uint64_t load_le64(const uint8_t x[8]) {
    uint64_t r = 0;
    for (int i = 0; i < 8; i++) {
        r |= (uint64_t)x[i] << (8 * i);
    }
    return r;
}

static void store_le64(uint8_t x[8], uint64_t u) {
    for (int i = 0; i < 8; i++) {
        x[i] = (uint8_t)(u >> (8 * i));
    }
}

static const uint64_t KECCAKF_RC[NROUNDS] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL
};

static const unsigned int KECCAKF_ROTC[24] = {
    1,  3,  6, 10, 15, 21, 28, 36, 45, 55,  2, 14,
   27, 41, 56,  8, 25, 43, 62, 18, 39, 61, 20, 44
};

static const unsigned int KECCAKF_PILN[24] = {
   10,  7, 11, 17, 18,  3,  5, 16,  8, 21, 24,  4,
   15, 23, 19, 13, 12,  2, 20, 14, 22,  9,  6,  1
};

static void keccak_f1600(uint64_t st[25]) {
    uint64_t bc[5];
    for (int round = 0; round < NROUNDS; round++) {
        /* Theta */
        for (int i = 0; i < 5; i++) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ rol64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) {
                st[j + i] ^= t;
            }
        }

        /* Rho + Pi */
        uint64_t t = st[1];
        for (int i = 0; i < 24; i++) {
            unsigned int j = KECCAKF_PILN[i];
            bc[0] = st[j];
            st[j] = rol64(t, KECCAKF_ROTC[i]);
            t = bc[0];
        }

        /* Chi */
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) {
                bc[i] = st[j + i];
            }
            for (int i = 0; i < 5; i++) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }

        /* Iota */
        st[0] ^= KECCAKF_RC[round];
    }
}

static void keccak_init(pqc_keccak_state *state) {
    memset(state->s, 0, sizeof(state->s));
    state->pos = 0;
}

static void keccak_absorb(pqc_keccak_state *state, unsigned int r, const uint8_t *in, size_t inlen) {
    unsigned int pos = state->pos;
    while (inlen > 0) {
        if (pos == 0 && inlen >= r) {
            for (unsigned int i = 0; i < r / 8; i++) {
                state->s[i] ^= load_le64(in + 8 * i);
            }
            keccak_f1600(state->s);
            in += r;
            inlen -= r;
        } else {
            uint8_t byte_in = *in++;
            state->s[pos / 8] ^= (uint64_t)byte_in << (8 * (pos % 8));
            pos++;
            inlen--;
            if (pos == r) {
                keccak_f1600(state->s);
                pos = 0;
            }
        }
    }
    state->pos = pos;
}

static void keccak_finalize(pqc_keccak_state *state, unsigned int r, uint8_t domain_sep) {
    state->s[state->pos / 8] ^= (uint64_t)domain_sep << (8 * (state->pos % 8));
    state->s[(r - 1) / 8] ^= (uint64_t)0x80 << (8 * ((r - 1) % 8));
    state->pos = r; /* Trigger permutation on first squeeze */
}

static void keccak_squeeze(uint8_t *out, size_t outlen, pqc_keccak_state *state, unsigned int r) {
    unsigned int pos = state->pos;
    while (outlen > 0) {
        if (pos == r) {
            keccak_f1600(state->s);
            pos = 0;
        }
        if (pos == 0 && outlen >= r) {
            for (unsigned int i = 0; i < r / 8; i++) {
                store_le64(out + 8 * i, state->s[i]);
            }
            out += r;
            outlen -= r;
            pos = r;
        } else {
            *out++ = (uint8_t)(state->s[pos / 8] >> (8 * (pos % 8)));
            pos++;
            outlen--;
        }
    }
    state->pos = pos;
}

void pqc_shake128_init(pqc_keccak_state *state) {
    keccak_init(state);
}

void pqc_shake128_absorb(pqc_keccak_state *state, const uint8_t *in, size_t inlen) {
    keccak_absorb(state, PQC_SHAKE128_RATE, in, inlen);
}

void pqc_shake128_finalize(pqc_keccak_state *state) {
    keccak_finalize(state, PQC_SHAKE128_RATE, 0x1F);
}

void pqc_shake128_squeeze(uint8_t *out, size_t outlen, pqc_keccak_state *state) {
    keccak_squeeze(out, outlen, state, PQC_SHAKE128_RATE);
}

void pqc_shake128_squeezeblocks(uint8_t *out, size_t nblocks, pqc_keccak_state *state) {
    keccak_squeeze(out, nblocks * PQC_SHAKE128_RATE, state, PQC_SHAKE128_RATE);
}

void pqc_shake256_init(pqc_keccak_state *state) {
    keccak_init(state);
}

void pqc_shake256_absorb(pqc_keccak_state *state, const uint8_t *in, size_t inlen) {
    keccak_absorb(state, PQC_SHAKE256_RATE, in, inlen);
}

void pqc_shake256_finalize(pqc_keccak_state *state) {
    keccak_finalize(state, PQC_SHAKE256_RATE, 0x1F);
}

void pqc_shake256_squeeze(uint8_t *out, size_t outlen, pqc_keccak_state *state) {
    keccak_squeeze(out, outlen, state, PQC_SHAKE256_RATE);
}

void pqc_shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    pqc_keccak_state st;
    pqc_shake256_init(&st);
    pqc_shake256_absorb(&st, in, inlen);
    pqc_shake256_finalize(&st);
    pqc_shake256_squeeze(out, outlen, &st);
}

void pqc_sha3_256(uint8_t out[32], const uint8_t *in, size_t inlen) {
    pqc_keccak_state st;
    keccak_init(&st);
    keccak_absorb(&st, PQC_SHA3_256_RATE, in, inlen);
    keccak_finalize(&st, PQC_SHA3_256_RATE, 0x06);
    keccak_squeeze(out, 32, &st, PQC_SHA3_256_RATE);
}

void pqc_sha3_512(uint8_t out[64], const uint8_t *in, size_t inlen) {
    pqc_keccak_state st;
    keccak_init(&st);
    keccak_absorb(&st, PQC_SHA3_512_RATE, in, inlen);
    keccak_finalize(&st, PQC_SHA3_512_RATE, 0x06);
    keccak_squeeze(out, 64, &st, PQC_SHA3_512_RATE);
}
#else
typedef int pqc_fips202_unused_tu_t;
#endif /* PQC_ENABLE_FIPS202 */
