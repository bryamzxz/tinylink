// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)
//
// FIPS 202 for crypto/keccak.c (SHA3-256, SHA3-512, SHAKE128, SHAKE256):
//  - NIST CAVP byte vectors (keccak_kat.h, gen_keccak_vectors.py): ShortMsg
//    at 0..9, 16, 31..33, 64, rate/2, rate-8, rate-1 and rate bytes, two
//    LongMsg each, SHAKE VariableOut across the output lengths, and the
//    first two Monte Carlo checkpoints of all four (1 000 chained calls
//    each; the SHAKE ones with outputs of 16..140 / 2..250 bytes);
//  - hashlib vectors at rate-1, rate, rate+1, 2·rate-1 .. 2·rate+1 and
//    3·rate+7 message bytes, SHAKE outputs of rate-1 .. 4·rate bytes;
//  - every vector again through the incremental API with byte-at-a-time
//    and random absorb / squeeze splits, and random messages split at
//    random against the one-shot functions;
//  - a context copied mid-stream continues identically (no pointers in
//    it), absorbing 0 bytes is a no-op;
//  - every input alignment against every state offset mod 4: the word
//    paths of the absorb (aligned / unaligned input) against its byte path.
//  - keccak_f1600 itself against a plain 64-bit permutation written from
//    FIPS 202 §3.2 (rho offsets and round constants computed, not copied):
//    on the target this is the direct check of the SAR-based rotates.
// The same file runs on the ESP32 in tools/qemu_crypto (main renamed).

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "keccak.h"
#include "keccak_kat.h"

#ifdef ESP_PLATFORM
#define RANDOM_TRIALS 300
#else
#define RANDOM_TRIALS 3000
#endif

static int fails;

static void report(const char *name, int bad)
{
    printf("[%s] %s\n", name, bad ? "FAIL" : "OK");
    fails += bad != 0;
}

static uint64_t rng_s = 0x9e3779b97f4a7c15ULL;
static uint32_t rnd(void)
{
    rng_s ^= rng_s << 13;
    rng_s ^= rng_s >> 7;
    rng_s ^= rng_s << 17;
    return (uint32_t)(rng_s >> 16);
}

static size_t unhex(uint8_t *out, const char *hex)
{
    size_t n = strlen(hex) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned b;
        sscanf(hex + 2 * i, "%2x", &b);
        out[i] = (uint8_t)b;
    }
    return n;
}

static uint32_t alg_rate(enum kat_alg a)
{
    return a == KAT_SHA3_256 ? SHA3_256_RATE : a == KAT_SHA3_512 ? SHA3_512_RATE
         : a == KAT_SHAKE128 ? SHAKE128_RATE : SHAKE256_RATE;
}

static uint8_t alg_ds(enum kat_alg a)
{
    return a == KAT_SHA3_256 || a == KAT_SHA3_512 ? KECCAK_DS_SHA3 : KECCAK_DS_SHAKE;
}

static void oneshot(enum kat_alg a, uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
    switch (a) {
    case KAT_SHA3_256: sha3_256(out, in, inlen); break;
    case KAT_SHA3_512: sha3_512(out, in, inlen); break;
    case KAT_SHAKE128: shake128(out, outlen, in, inlen); break;
    case KAT_SHAKE256: shake256(out, outlen, in, inlen); break;
    }
}

/* split: 0 = whole, 1 = one byte at a time, 2 = random chunks. */
static void incremental(enum kat_alg a, uint8_t *out, size_t outlen,
                        const uint8_t *in, size_t inlen, int split)
{
    keccak_ctx_t c;
    keccak_init(&c, alg_rate(a));
    size_t i = 0;
    while (i < inlen) {
        size_t n = split == 0 ? inlen - i : split == 1 ? 1 : rnd() % (2 * alg_rate(a) + 2);
        if (n > inlen - i) n = inlen - i;
        keccak_absorb(&c, in + i, n);
        if (split == 2 && rnd() % 4 == 0) keccak_absorb(&c, NULL, 0);
        i += n;
    }
    keccak_finalize(&c, alg_ds(a));
    i = 0;
    while (i < outlen) {
        size_t n = split == 0 ? outlen - i : split == 1 ? 1 : rnd() % (2 * alg_rate(a) + 2);
        if (n > outlen - i) n = outlen - i;
        keccak_squeeze(&c, out + i, n);
        i += n;
    }
}

#define MAXBUF 1400

static int check_one(enum kat_alg a, const uint8_t *msg, size_t mlen,
                     const uint8_t *want, size_t olen, const char *what)
{
    static uint8_t got[MAXBUF];
    int bad = 0;
    oneshot(a, got, olen, msg, mlen);
    bad += memcmp(got, want, olen) != 0;
    for (int split = 0; split < 3; split++) {
        for (int rep = 0; rep < (split == 2 ? 8 : 1); rep++) {
            memset(got, 0xaa, olen);
            incremental(a, got, olen, msg, mlen, split);
            bad += memcmp(got, want, olen) != 0;
        }
    }
    if (bad) printf("  mismatch: %s\n", what);
    return bad;
}

static void kat_tests(void)
{
    static uint8_t msg[MAXBUF], want[MAXBUF];
    int bad[4] = { 0 }, n[4] = { 0 };
    for (size_t i = 0; i < sizeof(kat_hashes) / sizeof(kat_hashes[0]); i++) {
        const struct kat_hash *k = &kat_hashes[i];
        const size_t ml = unhex(msg, k->msg), ol = unhex(want, k->out);
        bad[k->alg] += check_one(k->alg, msg, ml, want, ol, k->origin);
        n[k->alg]++;
    }
    char name[96];
    static const char *names[4] = { "SHA3-256", "SHA3-512", "SHAKE128", "SHAKE256" };
    for (int a = 0; a < 4; a++) {
        snprintf(name, sizeof(name), "%s: %d NIST CAVP vectors, one-shot + incremental", names[a], n[a]);
        report(name, bad[a]);
    }

    memset(bad, 0, sizeof(bad));
    memset(n, 0, sizeof(n));
    for (size_t i = 0; i < sizeof(kat_gens) / sizeof(kat_gens[0]); i++) {
        const struct kat_gen *k = &kat_gens[i];
        for (unsigned j = 0; j < k->msglen; j++) msg[j] = (uint8_t)(j * 167 + k->msglen * 13 + 1);
        unhex(want, k->out);
        char what[64];
        snprintf(what, sizeof(what), "gen alg %d msglen %u outlen %u", (int)k->alg, k->msglen, k->outlen);
        bad[k->alg] += check_one(k->alg, msg, k->msglen, want, k->outlen, what);
        n[k->alg]++;
    }
    for (int a = 0; a < 4; a++) {
        snprintf(name, sizeof(name), "%s: %d rate-boundary vectors (hashlib), one-shot + incremental",
                 names[a], n[a]);
        report(name, bad[a]);
    }
}

static void monte_tests(void)
{
    for (size_t i = 0; i < sizeof(kat_montes) / sizeof(kat_montes[0]); i++) {
        const struct kat_monte *m = &kat_montes[i];
        uint8_t cur[256], want[256], in16[16];
        size_t len = unhex(cur, m->seed);
        int bad = 0;
        if (m->alg == KAT_SHA3_256 || m->alg == KAT_SHA3_512) {
            const size_t dl = m->alg == KAT_SHA3_256 ? 32 : 64;
            for (int j = 0; j < 2; j++) {
                for (int it = 0; it < 1000; it++) oneshot(m->alg, cur, dl, cur, dl);
                unhex(want, m->out[j]);
                bad += memcmp(cur, want, dl) != 0;
            }
        } else {
            size_t outlen = m->maxout;
            for (int j = 0; j < 2; j++) {
                for (int it = 0; it < 1000; it++) {
                    memset(in16, 0, sizeof(in16));
                    memcpy(in16, cur, len < 16 ? len : 16);
                    /* alternate the two APIs over the chain */
                    if (it & 1) {
                        incremental(m->alg, cur, outlen, in16, 16, 2);
                    } else {
                        oneshot(m->alg, cur, outlen, in16, 16);
                    }
                    len = outlen;
                    outlen = m->minout + ((cur[len - 2] << 8) | cur[len - 1]) % (m->maxout - m->minout + 1);
                }
                const size_t wl = unhex(want, m->out[j]);
                bad += wl != len || memcmp(cur, want, wl) != 0;
            }
        }
        char name[96];
        snprintf(name, sizeof(name), "%s: CAVP Monte Carlo, checkpoints 0 and 1 (2 000 chained calls)",
                 m->alg == KAT_SHA3_256 ? "SHA3-256" : m->alg == KAT_SHA3_512 ? "SHA3-512"
                 : m->alg == KAT_SHAKE128 ? "SHAKE128" : "SHAKE256");
        report(name, bad);
    }
}

static void random_split_tests(void)
{
    static uint8_t msg[MAXBUF], a1[MAXBUF], a2[MAXBUF];
    int bad = 0;
    for (int t = 0; t < RANDOM_TRIALS; t++) {
        const enum kat_alg a = (enum kat_alg)(t & 3);
        const size_t ml = rnd() % (3 * 168 + 20);
        size_t ol = a == KAT_SHA3_256 ? 32 : a == KAT_SHA3_512 ? 64 : 1 + rnd() % (MAXBUF - 1);
        for (size_t i = 0; i < ml; i++) msg[i] = (uint8_t)rnd();
        oneshot(a, a1, ol, msg, ml);
        incremental(a, a2, ol, msg, ml, 2);
        bad += memcmp(a1, a2, ol) != 0;
    }
    char name[96];
    snprintf(name, sizeof(name), "random messages, random absorb / squeeze splits vs one-shot, %d trials",
             RANDOM_TRIALS);
    report(name, bad);

    /* A copied context continues like the original. */
    bad = 0;
    for (int t = 0; t < 50; t++) {
        keccak_ctx_t c1, c2;
        const size_t ml = rnd() % 400, cut = ml ? rnd() % ml : 0;
        for (size_t i = 0; i < ml; i++) msg[i] = (uint8_t)rnd();
        shake128_init(&c1);
        keccak_absorb(&c1, msg, cut);
        c2 = c1;
        keccak_absorb(&c1, msg + cut, ml - cut);
        keccak_absorb(&c2, msg + cut, ml - cut);
        shake_finalize(&c1);
        shake_finalize(&c2);
        keccak_squeeze(&c1, a1, 300);
        keccak_squeeze(&c2, a2, 170);   /* same stream, in two calls */
        keccak_squeeze(&c2, a2 + 170, 130);
        shake128(msg + 600, 300, msg, ml);
        bad += memcmp(a1, a2, 300) != 0 || memcmp(a1, msg + 600, 300) != 0;
    }
    report("context copied mid-absorb continues identically, 50 trials", bad);
}

/* keccak_absorb XORs whole words from the state's first word boundary,
 * with one load per word when the input is aligned there and byte loads
 * otherwise: absorb a prefix of 0..3 bytes (state offset), then the rest
 * from a copy at input offset 0..3, for lengths around one and two rates;
 * the reference is the same message absorbed one byte at a time. */
static void alignment_tests(void)
{
    static uint8_t msg[MAXBUF], a1[MAXBUF], a2[MAXBUF];
    static _Alignas(4) uint8_t buf[MAXBUF + 4];
    int bad = 0, cases = 0;
    for (unsigned ai = 0; ai < 4; ai++) {
        const enum kat_alg a = (enum kat_alg)ai;
        const size_t rate = alg_rate(a), ol = a == KAT_SHA3_256 ? 32 : 64;
        for (size_t ml = 0; ml <= 2 * rate + 9; ml += ml < 12 || (ml + 8) % rate < 16 ? 1 : 5) {
            for (size_t i = 0; i < ml; i++) msg[i] = (uint8_t)rnd();
            incremental(a, a2, ol, msg, ml, 1);
            for (size_t so = 0; so < 4 && so <= ml; so++) {
                for (size_t ia = 0; ia < 4; ia++) {
                    memcpy(buf + ia, msg + so, ml - so);
                    keccak_ctx_t c;
                    keccak_init(&c, alg_rate(a));
                    keccak_absorb(&c, msg, so);
                    keccak_absorb(&c, buf + ia, ml - so);
                    keccak_finalize(&c, alg_ds(a));
                    keccak_squeeze(&c, a1, ol);
                    bad += memcmp(a1, a2, ol) != 0;
                    cases++;
                }
            }
        }
    }
    char name[112];
    snprintf(name, sizeof(name), "absorb: input alignment x state offset mod 4 vs byte at a time, %d cases",
             cases);
    report(name, bad);
}

/* Keccak-p[1600, 24] written from FIPS 202 §3.2 alone — 64-bit lanes,
 * the rho offsets from the (t + 1)(t + 2)/2 walk of §3.2.2 and the round
 * constants from the rc(t) LFSR of §3.2.5 — so nothing here shares a
 * table, a lane split or a rotate macro with keccak.c. */
static void ref_f1600(uint64_t a[25])
{
    unsigned lfsr = 1;
    for (int round = 0; round < 24; round++) {
        uint64_t c[5], b[25];
        for (int x = 0; x < 5; x++) {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for (int x = 0; x < 5; x++) {
            const uint64_t r = c[(x + 1) % 5];
            const uint64_t d = c[(x + 4) % 5] ^ ((r << 1) | (r >> 63));
            for (int y = 0; y < 25; y += 5) {
                a[x + y] ^= d;
            }
        }
        /* rho and pi together: lane (x, y) rotated lands on (y, 2x + 3y). */
        b[0] = a[0];
        for (int t = 0, x = 1, y = 0; t < 24; t++) {
            const unsigned off = (unsigned)((t + 1) * (t + 2) / 2) % 64;
            const uint64_t v = a[x + 5 * y];
            const int nx = y, ny = (2 * x + 3 * y) % 5;
            b[nx + 5 * ny] = off ? (v << off) | (v >> (64 - off)) : v;
            x = nx;
            y = ny;
        }
        for (int y = 0; y < 25; y += 5) {
            for (int x = 0; x < 5; x++) {
                a[x + y] = b[x + y] ^ (~b[(x + 1) % 5 + y] & b[(x + 2) % 5 + y]);
            }
        }
        for (int j = 0; j < 7; j++) {
            if (lfsr & 1) {
                a[0] ^= 1ULL << ((1u << j) - 1);
            }
            lfsr = (lfsr << 1) ^ ((lfsr & 0x80) ? 0x171 : 0);
        }
    }
}

static void permutation_tests(void)
{
    int bad = 0;
    keccak_state_t st;
    uint64_t ref[25];
    for (int t = 0; t < RANDOM_TRIALS + 4; t++) {
        for (size_t i = 0; i < sizeof(st.b); i++) {
            /* all-zero, all-ones, one bit, a single dense lane, then random */
            st.b[i] = t == 0 ? 0 : t == 1 ? 0xff : t == 2 ? (i == 199) << 7
                    : t == 3 ? (i / 8 == 12 ? 0xff : 0) : (uint8_t)rnd();
        }
        memcpy(ref, st.b, sizeof(ref));
        /* chained: the output of one permutation is the next one's input */
        for (int k = 0; k < 3; k++) {
            keccak_f1600(&st);
            ref_f1600(ref);
            bad += memcmp(ref, st.b, sizeof(ref)) != 0;
        }
    }
    char name[120];
    snprintf(name, sizeof(name), "keccak_f1600 against a 64-bit FIPS 202 permutation "
             "(computed rho offsets and round constants), %d states x 3", RANDOM_TRIALS + 4);
    report(name, bad);
}

int main(void)
{
    permutation_tests();
    kat_tests();
    monte_tests();
    random_split_tests();
    alignment_tests();
    if (fails == 0) {
        printf("\nALL OK\n");
        return 0;
    }
    printf("\n%d FAILURES\n", fails);
    return 1;
}
