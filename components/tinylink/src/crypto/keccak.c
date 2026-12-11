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


/* ---- Keccak-f[1600] on the LX6 -------------------------------------------
 *
 * Lanes stay in the FIPS 202 byte order (lane L is the little-endian u64
 * at bytes 8L, i.e. 32-bit words 2L = low half and 2L + 1 = high half),
 * so the sponge reads and writes the state in place and there is no
 * conversion at absorb / squeeze.
 *
 * Rotations. Xtensa has no rotate instruction; the funnel shift
 * `src ar, as, at` = ((as:at) >> SAR)[31:0] (ISA RM, SRC) does a 64-bit
 * rotate of a (lo, hi) pair as one `ssai` and two `src`: for n < 32,
 * SAR = 32 - n, hi' = src(hi, lo), lo' = src(lo, hi); for n > 32 the same
 * with the halves swapped and SAR = 64 - n. Bit interleaving (the usual
 * 32-bit trick, made for cores whose ALU rotates a 32-bit word for free)
 * would cost 2 instructions per half here, i.e. 4 per lane instead of 3,
 * plus the even/odd conversion on every absorbed and squeezed word, so it
 * is not used. The three instructions are one asm statement that sets
 * SAR itself: GCC never assumes SAR survives between instructions (its
 * own shift patterns set it in the same instruction pattern), so the
 * statement needs no ordering against anything and GCC schedules it
 * freely. GCC's own code for the same rotate is two `ssai`, two `src`
 * and a `mov`.
 *
 * Structure: theta's column parities into c[], D = C[x-1] ^ rol(C[x+1], 1)
 * into d[], then rho, pi, chi and iota one output plane at a time: the
 * five source lanes of the plane (the pi map below) are loaded, XORed
 * with their D and rotated, and the plane's chi is written to the other
 * buffer as soon as its three inputs exist (at most four B lanes live).
 * One round per loop iteration, src -> dst, then the two pointers swap;
 * the column parities are unrolled. Measured (Xtensa GCC 14.2 -O2, QEMU
 * instruction counts, per permutation): 14 121 instructions, 1 688 B of
 * code; with the parities as a 10-trip `loop` 14 842 / 1 460 B; two
 * rounds per iteration (every index constant, looped parities) 14 817 /
 * 2 912 B — 25 instructions for 1.4 KiB, not taken.
 * Xtensa has no and-not, so chi's x ^ (~y & z) costs a NOT; lane
 * complementing (below) leaves one NOT per plane. */

/* n is a constant below 64, never 32: at n = 32 the Xtensa form would
 * load SAR = 0 and return the halves unswapped, silently, while the host
 * form rotates. No rho offset of FIPS 202 is 32; the assert keeps "both
 * forms are the same function" true for any future use. (n = 0 only
 * reaches this macro in LANE's dead branch; used live it would not
 * assemble on the target — `ssai 32`.) */
#define ROL64_N_OK(n) \
    _Static_assert((n) >= 0 && (n) < 64 && (n) != 32, "ROL64: n below 64, not 32")
#if defined(__XTENSA__)
#define ROL64(olo, ohi, lo, hi, n) do {                                       \
        ROL64_N_OK(n);                                                        \
        if ((n) < 32) {                                                       \
            __asm__("ssai %4\n\tsrc %0, %2, %3\n\tsrc %1, %3, %2"            \
                    : "=&a"(olo), "=a"(ohi) : "a"(lo), "a"(hi), "i"(32 - (n) % 32)); \
        } else {                                                              \
            __asm__("ssai %4\n\tsrc %0, %3, %2\n\tsrc %1, %2, %3"            \
                    : "=&a"(olo), "=a"(ohi) : "a"(lo), "a"(hi), "i"((64 - (n)) % 32)); \
        }                                                                     \
    } while (0)
#else
#define ROL64(olo, ohi, lo, hi, n) do {                                       \
        ROL64_N_OK(n);                                                        \
        const uint64_t _v = ((uint64_t)(hi) << 32) | (lo);                    \
        const uint64_t _r = (_v << ((n) & 63)) | (_v >> ((64 - (n)) & 63)); \
        olo = (uint32_t)_r;                                                   \
        ohi = (uint32_t)(_r >> 32);                                           \
    } while (0)
#endif

/* B lane: source lane s of S, XORed with D[s mod 5], rotated by rho[s]. */
#define LANE(bl, bh, S, s, r) do {                                            \
        const uint32_t _l = (S)[2 * (s)] ^ d[2 * ((s) % 5)];                  \
        const uint32_t _h = (S)[2 * (s) + 1] ^ d[2 * ((s) % 5) + 1];         \
        if ((r) == 0) {                                                       \
            bl = _l;                                                          \
            bh = _h;                                                          \
        } else {                                                              \
            ROL64(bl, bh, _l, _h, (r));                                       \
        }                                                                     \
    } while (0)

/* chi with lane complementing: inputs b and output stored XOR-ed with the
 * masks M(f) (f = 1: the lane is held complemented); with constant f the
 * compiler folds the masks into the and / or form below (see the table
 * above ROUND). */
#define M(f) ((f) ? 0xffffffffu : 0u)
#define CHI(x, fx, y, fy, z, fz, g) \
    ((x) ^ M(fx) ^ (~((y) ^ M(fy)) & ((z) ^ M(fz))) ^ M(g))

/* Output plane Y of T from the five source lanes (s_X, rho[s_X]),
 * X = 0..4: s_X = (X + 3Y) mod 5 + 5X (FIPS 202 §3.2.3); f_X: B lane X is
 * held complemented, g_X: output lane X + 5Y is. */
#define PLANE(S, T, Y, s0, r0, s1, r1, s2, r2, s3, r3, s4, r4,               \
              f0, f1, f2, f3, f4, g0, g1, g2, g3, g4, ilo, ihi) do {           \
        uint32_t b0l, b0h, b1l, b1h, b2l, b2h, b3l, b3h, b4l, b4h;            \
        LANE(b0l, b0h, S, s0, r0);                                            \
        LANE(b1l, b1h, S, s1, r1);                                            \
        LANE(b2l, b2h, S, s2, r2);                                            \
        (T)[10 * (Y) + 0] = CHI(b0l, f0, b1l, f1, b2l, f2, g0) ^ (ilo);       \
        (T)[10 * (Y) + 1] = CHI(b0h, f0, b1h, f1, b2h, f2, g0) ^ (ihi);       \
        LANE(b3l, b3h, S, s3, r3);                                            \
        (T)[10 * (Y) + 2] = CHI(b1l, f1, b2l, f2, b3l, f3, g1);               \
        (T)[10 * (Y) + 3] = CHI(b1h, f1, b2h, f2, b3h, f3, g1);               \
        LANE(b4l, b4h, S, s4, r4);                                            \
        (T)[10 * (Y) + 4] = CHI(b2l, f2, b3l, f3, b4l, f4, g2);               \
        (T)[10 * (Y) + 5] = CHI(b2h, f2, b3h, f3, b4h, f4, g2);               \
        (T)[10 * (Y) + 6] = CHI(b3l, f3, b4l, f4, b0l, f0, g3);               \
        (T)[10 * (Y) + 7] = CHI(b3h, f3, b4h, f4, b0h, f0, g3);               \
        (T)[10 * (Y) + 8] = CHI(b4l, f4, b0l, f0, b1l, f1, g4);               \
        (T)[10 * (Y) + 9] = CHI(b4h, f4, b0h, f0, b1h, f1, g4);               \
    } while (0)

/* D[x] = C[x-1] ^ rol(C[x+1], 1), from c[] into d[]. */
#define THETA_D(x) do {                                                       \
        uint32_t _rl, _rh;                                                    \
        ROL64(_rl, _rh, c[2 * (((x) + 1) % 5)], c[2 * (((x) + 1) % 5) + 1], 1); \
        d[2 * (x)] = c[2 * (((x) + 4) % 5)] ^ _rl;                            \
        d[2 * (x) + 1] = c[2 * (((x) + 4) % 5) + 1] ^ _rh;                    \
    } while (0)

#define COL(S, w) ((S)[w] ^ (S)[(w) + 10] ^ (S)[(w) + 20] ^ (S)[(w) + 30] ^ (S)[(w) + 40])

/* One round S -> T with round constant (ilo, ihi); rho offsets are FIPS
 * 202 Table 2, the pi map the sources listed per plane.
 *
 * Lane complementing (the "Bebigokimisa" idea of the Keccak team's
 * implementation overview, derived again for this layout): lanes P =
 * {1, 2, 8, 12, 17, 20} are held complemented during the permutation.
 * The stored column parities are then complemented on columns 0..3 (an
 * odd number of P lanes each), so the stored D is complemented for x = 0
 * and 3, and B lane s is held complemented iff [s in P] xor [s mod 5 in
 * {0, 3}] — the f flags below; g marks the output lanes in P. With those
 * constant masks the chi of four of the five lanes of every plane folds
 * to x ^ (y & z) or x ^ (y | z) (2 instructions, was 3) and one needs a
 * NOT. Checked against the plain round on random states in Python before
 * it was written, and by every KAT of test_keccak. */
#define ROUND(S, T, ilo, ihi) do {                                            \
        _Pragma("GCC unroll 10")                                              \
        for (int _w = 0; _w < 10; _w++) {                                     \
            c[_w] = COL(S, _w);                                               \
        }                                                                     \
        THETA_D(0); THETA_D(1); THETA_D(2); THETA_D(3); THETA_D(4);           \
        PLANE(S, T, 0,  0,  0,  6, 44, 12, 43, 18, 21, 24, 14,               \
              1, 0, 1, 1, 0,  0, 1, 1, 0, 0,  ilo, ihi);                     \
        PLANE(S, T, 1,  3, 28,  9, 20, 10,  3, 16, 45, 22, 61,               \
              1, 0, 1, 0, 0,  0, 0, 0, 1, 0,  0, 0);                         \
        PLANE(S, T, 2,  1,  1,  7,  6, 13, 25, 19,  8, 20, 18,               \
              1, 0, 1, 0, 0,  0, 0, 1, 0, 0,  0, 0);                         \
        PLANE(S, T, 3,  4, 27,  5, 36, 11, 10, 17, 15, 23, 56,               \
              0, 1, 0, 1, 1,  0, 0, 1, 0, 0,  0, 0);                         \
        PLANE(S, T, 4,  2, 62,  8, 55, 14, 39, 15, 41, 21,  2,               \
              1, 0, 0, 1, 0,  1, 0, 0, 0, 0,  0, 0);                         \
    } while (0)

/* Complement the P lanes in place (entry and exit of the permutation). */
static inline void complement_p(uint32_t *w)
{
    static const uint8_t p[6] = { 1, 2, 8, 12, 17, 20 };
    for (int i = 0; i < 6; i++) {
        w[2 * p[i]] = ~w[2 * p[i]];
        w[2 * p[i] + 1] = ~w[2 * p[i] + 1];
    }
}

/* RC[ir] as (low, high) 32-bit halves. */
static const uint32_t keccak_rc32[48] = {
    0x00000001u, 0x00000000u, 0x00008082u, 0x00000000u,   /* RC[0], RC[1] */
    0x0000808au, 0x80000000u, 0x80008000u, 0x80000000u,   /* RC[2], RC[3] */
    0x0000808bu, 0x00000000u, 0x80000001u, 0x00000000u,   /* RC[4], RC[5] */
    0x80008081u, 0x80000000u, 0x00008009u, 0x80000000u,   /* RC[6], RC[7] */
    0x0000008au, 0x00000000u, 0x00000088u, 0x00000000u,   /* RC[8], RC[9] */
    0x80008009u, 0x00000000u, 0x8000000au, 0x00000000u,   /* RC[10], RC[11] */
    0x8000808bu, 0x00000000u, 0x0000008bu, 0x80000000u,   /* RC[12], RC[13] */
    0x00008089u, 0x80000000u, 0x00008003u, 0x80000000u,   /* RC[14], RC[15] */
    0x00008002u, 0x80000000u, 0x00000080u, 0x80000000u,   /* RC[16], RC[17] */
    0x0000800au, 0x00000000u, 0x8000000au, 0x80000000u,   /* RC[18], RC[19] */
    0x80008081u, 0x80000000u, 0x00008080u, 0x80000000u,   /* RC[20], RC[21] */
    0x80000001u, 0x00000000u, 0x80008008u, 0x80000000u,   /* RC[22], RC[23] */
};

#if defined(__XTENSA__)
/* GCC's pre-allocation scheduler hoists the loads of a round ahead of
 * their use and runs out of the 14 windowed registers (REFERENCE.md §3.1:
 * 16 visible ARs, a0 / a1 taken): measured on the two-round form of this
 * function (Xtensa GCC 14.2, -O2), 1 243 static instructions and 422
 * sp-relative loads / stores with it, 1 026 and 188 without. Host GCC
 * keeps its default.
 * A function attribute and not a flag for the whole file: GCC documents
 * `optimize` as not meant for production code, so its effect is pinned
 * instead of assumed — tools/crypto_objcheck.py fails the CI build when
 * this function's frame exceeds the 368 B it has with the attribute
 * (this function as it is, -O2: 368 B, 1 691 B of code, 23 sp-relative
 * loads / stores; without the attribute 384 B, 1 816 B, 64). The flag
 * file-wide gives this function byte for byte the same code and
 * reallocates keccak_absorb's registers, unmeasured: not taken. */
__attribute__((optimize("no-schedule-insns")))
#endif
void keccak_f1600(keccak_state_t *s)
{
    uint32_t e[50], c[10], d[10];
    uint32_t *src = s->w, *dst = e;
    const uint32_t *rc = keccak_rc32;

    complement_p(s->w);

    for (int i = 0; i < 24; i++, rc += 2) {
        /* The state lives in memory: without this barrier GCC promotes
         * the words of both buffers to pseudo-registers across iterations
         * (store motion / SRA) and spills them (an 864-B frame measured). */
        __asm__ volatile("" : "+r"(src), "+r"(dst) : "r"(c), "r"(d) : "memory");
        ROUND(src, dst, rc[0], rc[1]);
        uint32_t *const t = src;
        src = dst;
        dst = t;
    }
    /* 24 rounds: the last one wrote s->w. */
    complement_p(s->w);
    tl_secure_zero(e, sizeof(e));
    tl_secure_zero(c, sizeof(c));
    tl_secure_zero(d, sizeof(d));
}

void keccak_init(keccak_ctx_t *c, uint32_t rate)
{
    memset(&c->s, 0, sizeof(c->s));
    c->rate = rate;
    c->pos = 0;
}

/* state bytes [pos, pos + n) ^= in[0, n), n <= rate - pos. Whole words
 * from the first word boundary of the state on: one l32i per word when the
 * input is word aligned there, four l8ui otherwise (__builtin_memcpy folds
 * to either, as in chacha20.c). The test reads the pointer, not the data. */
static void xor_in(keccak_state_t *s, uint32_t pos, const uint8_t *in, size_t n)
{
    for (; n > 0 && (pos & 3) != 0; n--) {
        s->b[pos++] ^= *in++;
    }
    uint32_t *w = &s->w[pos / 4];
    const size_t nw = n / 4;
    if (((uintptr_t)in & 3) == 0) {
        const uint8_t *a = __builtin_assume_aligned(in, 4);
        for (size_t i = 0; i < nw; i++) {
            uint32_t v;
            __builtin_memcpy(&v, a + 4 * i, 4);
            w[i] ^= v;
        }
    } else {
        for (size_t i = 0; i < nw; i++) {
            uint32_t v;
            __builtin_memcpy(&v, in + 4 * i, 4);
            w[i] ^= v;
        }
    }
    pos += 4 * (uint32_t)nw;
    in += 4 * nw;
    for (n &= 3; n > 0; n--) {
        s->b[pos++] ^= *in++;
    }
}

void keccak_absorb(keccak_ctx_t *c, const uint8_t *in, size_t len)
{
    while (len > 0) {
        size_t n = c->rate - c->pos;
        if (n > len) {
            n = len;
        }
        xor_in(&c->s, c->pos, in, n);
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
