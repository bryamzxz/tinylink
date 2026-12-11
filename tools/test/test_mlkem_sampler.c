// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)
//
// The fused matrix sampler of crypto/mlkem768.c (stream_mul_acc: SampleNTT
// with the product by b accumulated as the coefficients come out) on XOF
// streams chosen here instead of hashed. Through SHAKE128 the interesting
// states are out of reach: 256 coefficients need more than three blocks
// once in 120 matrix entries, more than four once in 2^105, and a stream
// decides by itself where its groups of eight candidates split. So this
// file includes mlkem768.c and replaces the Keccak functions with a block
// feeder, then drives:
//  - the 256th acceptance at every candidate index from 255 to 2 255:
//    every position inside a group, every carry between groups (0..3
//    accepted candidates left over) at every block boundary, 3 to 21
//    blocks;
//  - random accept / reject patterns from 5 % to 100 % accepted (SHAKE128
//    gives 81.27 %), 3 to 57 blocks;
//  - groups with exactly k of 8 accepted, k cycling through 0..8;
//  with the accepted values and the rejected ones either random or at the
//  edges (0, 1, q-2, q-1 / q, q+1, 4094, 4095).
// Each stream is checked against SampleNTT (FIPS 203 Algorithm 7) and
// BaseCaseMultiply (Algorithm 12) computed with `%`, the accumulator
// against its documented [0, q] step, and the number of permutations
// against the minimum the stream needs: one more would be a wasted
// 14 000 instructions, one fewer a read past the block.
// Host only (the target runs the sampler through the KATs of
// test_mlkem768.c). Written after the 1.4.18 review, from its harness.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../components/tinylink/src/crypto/mlkem768.c"

#define MAXBLK 64
#define CAND_PER_BLK (SHAKE128_RATE * 8 / 12)   /* 112 */
#define NCAND (MAXBLK * CAND_PER_BLK)

static uint8_t stream[MAXBLK * SHAKE128_RATE];
static int blk_next, blocks_used;
static int fails;

/* --- Keccak replaced by a feeder of prepared blocks ------------------- */

void keccak_init(keccak_ctx_t *c, uint32_t rate)
{
    memset(c, 0xEE, sizeof(*c));
    c->rate = rate;
    c->pos = 0;
}

void keccak_absorb(keccak_ctx_t *c, const uint8_t *in, size_t len)
{
    (void)c; (void)in; (void)len;
}

static void feed(keccak_state_t *s)
{
    if (blk_next >= MAXBLK) {
        printf("[sampler ran past a %d-block stream] FAIL\n", MAXBLK);
        exit(1);
    }
    memcpy(s->b, stream + SHAKE128_RATE * blk_next, SHAKE128_RATE);
    /* the capacity is not output: anything read from it shows as a mismatch */
    memset(s->b + SHAKE128_RATE, 0xA5, KECCAK_STATE_BYTES - SHAKE128_RATE);
    blk_next++;
    blocks_used++;
}

void keccak_finalize(keccak_ctx_t *c, uint8_t ds)
{
    (void)ds;
    blk_next = 0;
    blocks_used = 0;
    feed(&c->s);
}

void keccak_f1600(keccak_state_t *s) { feed(s); }

void keccak_squeeze(keccak_ctx_t *c, uint8_t *out, size_t len)
{
    (void)c; (void)out; (void)len;
    abort();   /* the sampler reads the rate in place */
}

/* ---------------------------------------------------------------------- */

static void report(const char *name, long bad)
{
    printf("[%s] %s\n", name, bad ? "FAIL" : "OK");
    fails += bad != 0;
}

static uint64_t rng_s = 88172645463325252ULL;
static uint32_t rnd(void)
{
    rng_s ^= rng_s << 13;
    rng_s ^= rng_s >> 7;
    rng_s ^= rng_s << 17;
    return (uint32_t)(rng_s >> 11);
}

static int64_t modq(int64_t a)
{
    a %= Q;
    return a < 0 ? a + Q : a;
}

static uint16_t cand[NCAND];

/* Two 12-bit candidates per three bytes, as SampleNTT reads them. */
static void pack(void)
{
    for (int i = 0; i < NCAND / 2; i++) {
        const uint16_t a = cand[2 * i], b = cand[2 * i + 1];
        stream[3 * i] = (uint8_t)a;
        stream[3 * i + 1] = (uint8_t)((a >> 8) | (b << 4));
        stream[3 * i + 2] = (uint8_t)(b >> 4);
    }
}

static uint16_t accepted(int edges)
{
    static const uint16_t e[] = { 0, 1, Q - 1, Q - 2, 1664 };
    return edges ? e[rnd() % 5] : (uint16_t)(rnd() % Q);
}

static uint16_t rejected(int edges)
{
    static const uint16_t e[] = { Q, Q + 1, 4095, 4094, 3968 };
    return edges ? e[rnd() % 5] : (uint16_t)(Q + rnd() % (4096 - Q));
}

static int hist[MAXBLK + 1];

/* One stream (cand[]): returns the number of mismatches. */
static int run(void)
{
    pack();

    /* SampleNTT, Algorithm 7, on the stream. */
    int16_t a[MLKEM768_N];
    int j = 0, pos = 0;
    while (j < MLKEM768_N) {
        const uint8_t *c = stream + pos;
        pos += 3;
        const int d1 = c[0] + 256 * (c[1] % 16);
        const int d2 = c[1] / 16 + 16 * c[2];
        if (d1 < Q) a[j++] = (int16_t)d1;
        if (d2 < Q && j < MLKEM768_N) a[j++] = (int16_t)d2;
    }
    const int need = (pos + SHAKE128_RATE - 1) / SHAKE128_RATE;
    hist[need]++;

    int16_t acc[MLKEM768_N], acc0[MLKEM768_N], b[MLKEM768_N];
    for (int i = 0; i < MLKEM768_N; i++) {
        /* the accumulator anywhere in its range before the third product,
         * b anywhere in [0, q] with q itself overrepresented */
        acc0[i] = acc[i] = (int16_t)(rnd() % (3 * Q + 1));
        b[i] = (int16_t)(rnd() % 3 ? rnd() % (Q + 1) : (rnd() & 1) * Q);
    }
    keccak_ctx_t xof;
    const uint8_t rho[32] = { 0 };
    stream_mul_acc(&xof, acc, rho, 1, 2, b);

    int bad = 0;
    for (int i = 0; i < MLKEM768_N / 2; i++) {
        /* BaseCaseMultiply, Algorithm 12, gamma = ±zeta^(2 BitRev7(i) + 1) */
        const int64_t g = modq((int64_t)zetas[64 + i / 2] * ((i & 1) ? -1 : 1));
        const int64_t c0 = modq(a[2 * i] * (int64_t)b[2 * i] +
                                modq((int64_t)a[2 * i + 1] * b[2 * i + 1]) * g);
        const int64_t c1 = modq(a[2 * i] * (int64_t)b[2 * i + 1] +
                                (int64_t)a[2 * i + 1] * b[2 * i]);
        const int d0 = acc[2 * i] - acc0[2 * i];
        const int d1 = acc[2 * i + 1] - acc0[2 * i + 1];
        bad += modq(d0) != c0 || modq(d1) != c1;
        bad += d0 < 0 || d0 > Q || d1 < 0 || d1 > Q;   /* each product adds [0, q] */
    }
    bad += blocks_used != need;
    return bad;
}

int main(void)
{
    long bad, cases = 0;
    char name[200];

    /* R rejected candidates first, then only accepted ones: the 256th
     * coefficient is candidate R + 255. */
    bad = 0;
    for (int r = 0; r <= 2000; r++) {
        for (int v = 0; v < 4; v++) {
            int n = 0;
            for (int i = 0; i < r; i++) cand[n++] = rejected(v & 1);
            while (n < NCAND) cand[n++] = accepted(v >> 1);
            bad += run();
            cases++;
        }
    }
    report("256th acceptance at every candidate index 255..2255 (every group position, "
           "carry and block boundary), random and edge values", bad);

    bad = 0;
    {
        static const unsigned per_million[] = {
            50000, 100000, 300000, 500000, 700000, 812744, 900000, 970000, 1000000,
        };
        for (int t = 0; t < 27000; t++) {
            const unsigned p = per_million[t % 9];
            for (int n = 0; n < NCAND; n++) {
                cand[n] = (rnd() % 1000000) < p ? accepted(t & 1) : rejected((t >> 1) & 1);
            }
            bad += run();
            cases++;
        }
    }
    report("random accept / reject patterns, 5 % to 100 % accepted, 27 000 streams", bad);

    bad = 0;
    for (int t = 0; t < 8000; t++) {
        for (int n = 0; n < NCAND; n += 8) {
            const int k = (int)(rnd() % 9);
            for (int i = 0; i < 8; i++) cand[n + i] = rejected(t & 1);
            for (int i = 0; i < k; i++) cand[n + (rnd() % 8)] = accepted((t >> 1) & 1);
        }
        bad += run();
        cases++;
    }
    report("groups of 8 with 0..8 accepted at random positions, 8 000 streams", bad);

    /* The streams above must have reached what SHAKE128 does not: every
     * block count from the minimum (3) to 21, and far beyond. */
    bad = 0;
    int deepest = 0;
    for (int i = 0; i <= MAXBLK; i++) {
        if (hist[i]) deepest = i;
    }
    bad += hist[0] || hist[1] || hist[2];
    for (int i = 3; i <= 21; i++) bad += hist[i] == 0;
    bad += deepest < 40;
    snprintf(name, sizeof(name), "coverage: %ld streams, every block count 3..21 reached, "
             "deepest %d blocks, never fewer than 3", cases, deepest);
    report(name, bad);

    if (fails == 0) {
        printf("\nALL OK\n");
        return 0;
    }
    printf("\n%d FAILURES\n", fails);
    return 1;
}
