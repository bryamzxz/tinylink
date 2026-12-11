// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)
//
// Keccak-f[1600] and the FIPS 202 sponge (keccak.h). Original code,
// written from FIPS 202 (August 2015): the round constants and the rho
// offsets are the values of §3.2.5 / §3.2.2 (derived with the
// specification's own rc(t) LFSR and (x, y) walk, not copied from an
// implementation). Checked against the NIST CAVP SHA-3 / SHAKE byte
// vectors and Python's hashlib (tools/test/test_keccak.c).

#include "keccak.h"

#include <string.h>

#include "secure_zero.h"

#if !defined(__BYTE_ORDER__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "keccak.c: the byte view of keccak_state_t assumes a little-endian target"
#endif

/* RC[ir], FIPS 202 §3.2.5 (Algorithm 6), ir = 0..23. */
static const uint64_t keccak_rc[24] = {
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
    0x0000000080000001ULL, 0x8000000080008008ULL,
};

/* rho offset of lane x + 5y (FIPS 202 §3.2.2, Table 2). */
static const uint8_t keccak_rho[25] = {
     0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
     3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14,
};

/* pi (FIPS 202 §3.2.3): A'[x, y] = A[(x + 3y) mod 5, x]; entry X + 5Y is
 * the source lane of output lane X + 5Y. */
static const uint8_t keccak_pi_src[25] = {
     0,  6, 12, 18, 24,
     3,  9, 10, 16, 22,
     1,  7, 13, 19, 20,
     4,  5, 11, 17, 23,
     2,  8, 14, 15, 21,
};

static inline uint64_t rol64(uint64_t v, unsigned n)
{
    return n ? (v << n) | (v >> (64 - n)) : v;
}

void keccak_f1600(keccak_state_t *s)
{
    uint64_t *a = s->q;
    uint64_t c[5], b[25];

    for (int ir = 0; ir < 24; ir++) {
        /* theta */
        for (int x = 0; x < 5; x++) {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for (int x = 0; x < 5; x++) {
            const uint64_t d = c[(x + 4) % 5] ^ rol64(c[(x + 1) % 5], 1);
            for (int y = 0; y < 25; y += 5) {
                a[x + y] ^= d;
            }
        }
        /* rho and pi */
        for (int i = 0; i < 25; i++) {
            const unsigned src = keccak_pi_src[i];
            b[i] = rol64(a[src], keccak_rho[src]);
        }
        /* chi */
        for (int y = 0; y < 25; y += 5) {
            for (int x = 0; x < 5; x++) {
                a[x + y] = b[x + y] ^ (~b[(x + 1) % 5 + y] & b[(x + 2) % 5 + y]);
            }
        }
        /* iota */
        a[0] ^= keccak_rc[ir];
    }
    tl_secure_zero(c, sizeof(c));
    tl_secure_zero(b, sizeof(b));
}

void keccak_init(keccak_ctx_t *c, uint32_t rate)
{
    memset(&c->s, 0, sizeof(c->s));
    c->rate = rate;
    c->pos = 0;
}

void keccak_absorb(keccak_ctx_t *c, const uint8_t *in, size_t len)
{
    while (len > 0) {
        size_t n = c->rate - c->pos;
        if (n > len) {
            n = len;
        }
        for (size_t i = 0; i < n; i++) {
            c->s.b[c->pos + i] ^= in[i];
        }
        c->pos += (uint32_t)n;
        in += n;
        len -= n;
        if (c->pos == c->rate) {
            keccak_f1600(&c->s);
            c->pos = 0;
        }
    }
}

void keccak_finalize(keccak_ctx_t *c, uint8_t ds)
{
    /* pad10*1 after the domain bits: ds carries them and the first 1,
     * the last byte of the block the final 1 (both may be the same byte,
     * 0x86 / 0x9f, when pos == rate - 1). */
    c->s.b[c->pos] ^= ds;
    c->s.b[c->rate - 1] ^= 0x80;
    keccak_f1600(&c->s);
    c->pos = 0;
}

void keccak_squeeze(keccak_ctx_t *c, uint8_t *out, size_t len)
{
    while (len > 0) {
        if (c->pos == c->rate) {
            keccak_f1600(&c->s);
            c->pos = 0;
        }
        size_t n = c->rate - c->pos;
        if (n > len) {
            n = len;
        }
        memcpy(out, c->s.b + c->pos, n);
        c->pos += (uint32_t)n;
        out += n;
        len -= n;
    }
}

static void keccak_oneshot(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen,
                           uint32_t rate, uint8_t ds)
{
    keccak_ctx_t c;
    keccak_init(&c, rate);
    keccak_absorb(&c, in, inlen);
    keccak_finalize(&c, ds);
    keccak_squeeze(&c, out, outlen);
    tl_secure_zero(&c, sizeof(c));
}

void sha3_256(uint8_t out[32], const uint8_t *in, size_t len)
{
    keccak_oneshot(out, 32, in, len, SHA3_256_RATE, KECCAK_DS_SHA3);
}

void sha3_512(uint8_t out[64], const uint8_t *in, size_t len)
{
    keccak_oneshot(out, 64, in, len, SHA3_512_RATE, KECCAK_DS_SHA3);
}

void shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
    keccak_oneshot(out, outlen, in, inlen, SHAKE128_RATE, KECCAK_DS_SHAKE);
}

void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
    keccak_oneshot(out, outlen, in, inlen, SHAKE256_RATE, KECCAK_DS_SHAKE);
}
