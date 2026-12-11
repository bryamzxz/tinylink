// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)
//
// ML-KEM-768 (FIPS 203): KeyGen_internal, Decaps_internal and (tests /
// benches only) Encaps_internal. Original code written from FIPS 203
// (August 2024, Algorithms 6–18). The modular arithmetic is plain-domain
// Shoup / Barrett multiplication on the LX6's MULSH (below); the layout
// of the in-place NTT loops follows the usual reference structure (the
// pq-crystals Kyber reference implementation, public domain CC0-1.0, no
// code copied). The tables are generated from FIPS 203's definitions
// (zeta = 17, BitRev7), not transcribed.
//
// Layout (mlkem768.h has the contract):
//  - the matrix A-hat is never stored: each entry is sampled from rho with
//    SHAKE128 straight out of the sponge's rate and multiplied into the
//    accumulator row two coefficients at a time (stream_mul_acc);
//  - s-hat (keygen) / y-hat (encrypt) are the only whole vectors kept, in
//    ws->poly; decrypt keeps one u-hat polynomial at a time and reads s-hat
//    from dk's 12-bit encoding on the fly;
//  - the re-encryption in decaps never writes c': every byte is compared
//    with c as it is produced, into one OR-accumulated difference.
//
// Constant time: secret-dependent data only meet additions, multiplies,
// shifts and masks; reduction and compression are multiply-highs, never a
// division by q (the KyberSlash class); the FO comparison is an OR of
// XORs and the key selection a mask. Only rejection sampling of A-hat from
// the public rho branches on data. Checked on the object code: no
// division instruction, and the same QEMU translation-block sequence for
// decaps of valid, tampered and random ciphertexts under one key.
//
// Measured (Xtensa GCC 14.2 with the firmware's -O2 island flags; QEMU
// instruction counts are relative, not chip cycles):
//  - stack per call, Keccak included: static worst chain (-fstack-usage
//    frames, tools/stack_worst.py --entry) keygen 672 B, decaps 704 B; with
//    encaps compiled in (tests, bench) pke_encrypt is not inlined: decaps
//    752 B, encaps 720 B. Deepest byte written below the caller's sp
//    (repainted task stack): keygen 608, decaps 640 (688), encaps 656 B;
//  - sizeof(mlkem768_ws_t) 2 384 B; code and tables reachable from keygen
//    and decaps 8 257 B;
//  - keygen 780 k, decaps 895 k, encaps 818 k instructions, of which
//    keccak_f1600 (13.7 k per permutation, about 43 per call) is 75 % of
//    keygen and 66 % of decaps.

#include "mlkem768.h"

#include <string.h>

#include "keccak.h"
#include "secure_zero.h"

#define Q          3329
#define K          3
#define POLY_BYTES 384                       /* ByteEncode12 of one polynomial */
#define PK_BYTES   (K * POLY_BYTES + 32)     /* 1184: t-hat || rho */
#define C1_BYTES   (K * 320)                 /* du = 10 */
#define C2_BYTES   128                       /* dv = 4 */

#define DK_PKE_OFF 0
#define DK_EK_OFF  (K * POLY_BYTES)          /* 1152 */
#define DK_H_OFF   (DK_EK_OFF + PK_BYTES)    /* 2336 */
#define DK_Z_OFF   (DK_H_OFF + 32)           /* 2368 */

_Static_assert(DK_Z_OFF + 32 == MLKEM768_DK_LEN, "dk layout");
_Static_assert(C1_BYTES + C2_BYTES == MLKEM768_CT_LEN, "ct layout");
_Static_assert(PK_BYTES == MLKEM768_EK_LEN, "ek layout");

/* zeta_i = zeta^BitRev7(i) mod q, centred (FIPS 203 §4.3, zeta = 17), and
 * zeta'_i = round(zeta_i · 2^32 / q) for mulmod. Entries 64..127 double as
 * the base-multiplication gammas: gamma_2k = zeta_64+k and gamma_2k+1 =
 * -zeta_64+k (Algorithm 11's zeta^(2·BitRev7(i)+1); checked when generated). */
static const int16_t zetas[128] = {
        1, -1600,  -749,   -40,  -687,   630, -1432,   848,
     1062, -1410,   193,   797,  -543,   -69,   569, -1583,
      296,  -882,  1339,  1476,  -283,    56, -1089,  1333,
     1426, -1235,   535,  -447,  -936,  -450, -1355,   821,
      289,   331,   -76, -1573,  1197, -1025, -1052, -1274,
      650, -1352,  -816,   632,  -464,    33,  1320, -1414,
    -1010,  1435,   807,   452,  1438,  -461,  1534,  -927,
     -682,  -712,  1481,   648,  -855,  -219,  1227,   910,
       17,  -568,   583,  -680,  1637,   723, -1041,  1100,
     1409,  -667,   -48,   233,   756, -1173,  -314,  -279,
    -1626,  1651,  -540, -1540, -1482,   952,  1461,  -642,
      939, -1021,  -892,  -941,   733,  -992,   268,   641,
     1584, -1031, -1292,  -109,   375,  -780, -1239,  1645,
     1063,   319,  -556,   757, -1230,   561,  -863,  -735,
     -525,  1092,   403,  1026,  1143, -1179,  -554,   886,
    -1607,  1212, -1455,  1029, -1219,  -394,   885, -1175,
};
static const int32_t zetas_q32[128] = {
        1290167, -2064267850,  -966335387,   -51606696,  -886345008,   812805466, -1847519726,  1094061961,
     1370157786, -1819136043,   249002309,  1028263423,  -700560902,   -89021551,   734105254, -2042335004,
      381889552, -1137927652,  1727534157,  1904287092,  -365117376,    72249375, -1404992306,  1719793153,
     1839778722, -1593356747,   690239562,  -576704831, -1207596692,  -580575333, -1748176836,  1059227441,
      372858380,   427045412,   -98052723, -2029433330,  1544330385, -1322421592, -1357256112, -1643673276,
      838608814, -1744306333, -1052776604,   815385801,  -598637677,    42575524,  1703020976, -1824296713,
    -1303069080,  1851390228,  1041165097,   583155668,  1855260730,  -594767174,  1979116801, -1195985186,
     -879894171,  -918599193,  1910737929,   836028479, -1103093132,  -282546662,  1583035408,  1174052340,
       21932846,  -732815087,   752167598,  -877313836,  2112004044,   932791035, -1343064270,  1419184147,
     1817845876,  -860541660,   -61928036,   300609006,   975366559, -1513366368,  -405112566,  -359956706,
    -2097812203,  2130066388,  -696690399, -1986857806, -1912028096,  1228239371,  1884934581,  -828287475,
     1211467195, -1317260922, -1150829327, -1214047529,   945692709, -1279846067,   345764865,   826997308,
     2043625172, -1330162596, -1666896289,  -140628247,   483812777, -1006330577, -1598517417,  2122325384,
     1371447953,   411563403,  -717333078,   976656727, -1586905910,   723783915, -1113414472,  -948273044,
     -677337888,  1408862808,   519937465,  1323711759,  1474661346, -1521107372,  -714752743,  1143088322,
    -2073299022,  1563682897, -1877193576,  1327582261, -1572714068,  -508325958,  1141798155, -1515946703,
};

/* ---- modular arithmetic ------------------------------------------------
 *
 * Plain residues, no Montgomery form. Two primitives, both on the LX6's
 * MULL / MULSH (REFERENCE.md §3.1: MUL32 and MUL32_HIGH present; their
 * latency is not documented — the X25519 field relies on the same
 * instructions):
 *  - mulmod(b, z, z') = b·z - q·floor(b·z' / 2^32) with z' = round(z·2^32/q)
 *    (Shoup / Barrett multiplication by a known constant): mull, mulsh,
 *    mull, sub. In [0, q] for every |b| < 2^15 (the floor is off by at most
 *    the 2^-18 rounding term, below the 1/q step of b·z/q);
 *  - red32(x) = x - q·floor(x·floor(2^37/q) / 2^37): mulsh, srai, mull, sub.
 *    In [0, q] for every |x| <= 2^27 (exhaustive search; the largest value
 *    reduced here is a base-multiplication sum, < 2^24.8).
 * Both are exhaustively checked over those ranges in test_mlkem768.c. The
 * previous Montgomery code compiled to the MAC16 unit (mul.aa.ll /
 * mula.aa.ll / rsr.acclo) with two l32r per butterfly; these are plain
 * 32-bit multiplies with q and the constants in registers. */

static inline int32_t mulmod(int32_t b, int32_t z, int32_t zq)
{
    const int32_t h = (int32_t)(((int64_t)b * zq) >> 32);
    return b * z - h * Q;
}

static inline int32_t red32(int32_t x)
{
    const int32_t h = (int32_t)(((int64_t)x * 41285357) >> 32) >> 5;
    return x - h * Q;
}

/* [0, q] -> [0, q) (ByteEncode12 needs the canonical value). */
static inline int32_t freeze(int32_t x)
{
    const int32_t t = x - Q;
    return t + ((t >> 31) & Q);
}

/* Compress_d(x mod q) = round(2^d · (x mod q) / q) mod 2^d, d in {1, 4,
 * 10}: floor((x·2^d + 1664) / q) mod 2^d, the division done as a signed
 * multiply-high by ceil(2^32 / q) = 1290168. The formula is periodic in x
 * with period q (x + q adds exactly 2^d before the mod), so it needs no
 * reduced input as long as the multiply-high is exact: for x in
 * [-4160, 26632] (d = 1), [-3432, 26632] (d = 4), [-1249, 4578] (d = 10),
 * found by exhaustive search and checked in test_mlkem768.c over [-q, 2q)
 * and [-1249, 4578]. The callers' ranges are inside: [-q, q] (d = 1),
 * [-2, q + 1667] (d = 4), [-2, q + 2] (d = 10). Never `/ q`: a division's
 * latency is operand-dependent (KyberSlash). */
static inline uint32_t compress(int32_t x, unsigned d)
{
    const int32_t n = x * (1 << d) + 1664;
    return (uint32_t)(((int64_t)n * 1290168) >> 32) & ((1u << d) - 1);
}

/* Decompress_d(y) = round(q · y / 2^d). */
static inline int16_t decompress(uint32_t y, unsigned d)
{
    return (int16_t)((y * Q + (1u << (d - 1))) >> d);
}

/* ---- NTT (FIPS 203 Algorithms 9–11) ------------------------------------ */

/* Forward NTT, two layers per pass (lengths 2L and L) on quads
 * (j, j+L, j+2L, j+3L): each coefficient is loaded and stored once per two
 * layers, and one pointer reaches all four with constant offsets (at most
 * 6L = 384 bytes; l16si / s16i take 0..510). Layer of length M uses
 * zetas[128/M + g] for its group g (Algorithm 9's k). */
#define NTT_PASS(L) do {                                                      \
        const unsigned G1 = 128 / (2 * (L));                                  \
        for (unsigned g = 0; g < G1; g++) {                                   \
            const int32_t z1 = zetas[G1 + g], q1 = zetas_q32[G1 + g];         \
            const int32_t z2 = zetas[2 * G1 + 2 * g], q2 = zetas_q32[2 * G1 + 2 * g]; \
            const int32_t z3 = zetas[2 * G1 + 2 * g + 1], q3 = zetas_q32[2 * G1 + 2 * g + 1]; \
            int16_t *p = r + 4 * (L) * g;                                     \
            for (unsigned j = 0; j < (L); j++, p++) {                         \
                int32_t a0 = p[0], a1 = p[L], a2 = p[2 * (L)], a3 = p[3 * (L)]; \
                int32_t t;                                                    \
                t = mulmod(a2, z1, q1); a2 = a0 - t; a0 += t;                 \
                t = mulmod(a3, z1, q1); a3 = a1 - t; a1 += t;                 \
                t = mulmod(a1, z2, q2); a1 = a0 - t; a0 += t;                 \
                t = mulmod(a3, z3, q3); a3 = a2 - t; a2 += t;                 \
                p[0] = (int16_t)a0; p[L] = (int16_t)a1;                       \
                p[2 * (L)] = (int16_t)a2; p[3 * (L)] = (int16_t)a3;           \
            }                                                                 \
        }                                                                     \
    } while (0)

/* In place, input |r| < q, output in [0, q] (bit-reversed order of
 * Algorithm 9). Each layer adds at most q to |r| (mulmod is in [0, q]),
 * so |r| < 7q before the last layer, which reduces. */
static void ntt(int16_t r[MLKEM768_N])
{
    NTT_PASS(64);   /* lengths 128, 64 */
    NTT_PASS(16);   /* 32, 16 */
    NTT_PASS(4);    /* 8, 4 */
    for (unsigned g = 0; g < 64; g++) {   /* length 2, zetas[64..127] */
        const int32_t z = zetas[64 + g], zq = zetas_q32[64 + g];
        int16_t *p = r + 4 * g;
        for (unsigned j = 0; j < 2; j++) {
            const int32_t t = mulmod(p[j + 2], z, zq), a = p[j];
            p[j + 2] = (int16_t)red32(a - t);
            p[j] = (int16_t)red32(a + t);
        }
    }
}

/* Inverse NTT, two layers per pass (lengths L and 2L, Gentleman-Sande):
 * the layer of length M uses zetas[2·128/M - 1 - g] for its group g
 * (Algorithm 10's k, counting down). R1 / R2: reduce that layer's sums. */
#define SUM(x, R) ((R) ? red32(x) : (x))
#define INTT_PASS(L, R1, R2) do {                                             \
        const unsigned G1 = 128 / (L);                                        \
        for (unsigned h = 0; h < G1 / 2; h++) {                               \
            const int32_t za = zetas[2 * G1 - 1 - 2 * h], qa = zetas_q32[2 * G1 - 1 - 2 * h]; \
            const int32_t zb = zetas[2 * G1 - 2 - 2 * h], qb = zetas_q32[2 * G1 - 2 - 2 * h]; \
            const int32_t zc = zetas[G1 - 1 - h], qc = zetas_q32[G1 - 1 - h]; \
            int16_t *p = r + 4 * (L) * h;                                     \
            for (unsigned j = 0; j < (L); j++, p++) {                         \
                int32_t a0 = p[0], a1 = p[L], a2 = p[2 * (L)], a3 = p[3 * (L)]; \
                int32_t s;                                                    \
                s = SUM(a0 + a1, R1); a1 = mulmod(a1 - a0, za, qa); a0 = s;   \
                s = SUM(a2 + a3, R1); a3 = mulmod(a3 - a2, zb, qb); a2 = s;   \
                s = SUM(a0 + a2, R2); a2 = mulmod(a2 - a0, zc, qc); a0 = s;   \
                s = SUM(a1 + a3, R2); a3 = mulmod(a3 - a1, zc, qc); a1 = s;   \
                p[0] = (int16_t)a0; p[L] = (int16_t)a1;                       \
                p[2 * (L)] = (int16_t)a2; p[3 * (L)] = (int16_t)a3;           \
            }                                                                 \
        }                                                                     \
    } while (0)

/* In place, input in [0, 4q], output in [0, q], including the 1/128 of
 * Algorithm 10 (folded into the last layer). The sums double per layer:
 * they are reduced in the layers of length 2 and 16, so they never exceed
 * 8q < 2^15. */
static void invntt(int16_t r[MLKEM768_N])
{
    INTT_PASS(2, 1, 0);    /* lengths 2 (reduced), 4 */
    INTT_PASS(8, 0, 1);    /* 8, 16 (reduced) */
    INTT_PASS(32, 0, 0);   /* 32, 64 */
    /* length 128 with f = 128^-1 = -26 and zeta_1 · f = 1652 (mod q) */
    for (unsigned j = 0; j < 128; j++) {
        const int32_t a = r[j], b = r[j + 128];
        r[j] = (int16_t)mulmod(a + b, -26, -33544353);
        r[j + 128] = (int16_t)mulmod(b - a, 1652, 2131356555);
    }
}

/* (c0, c1) += BaseCaseMultiply(a0, a1, b0, b1, ±zeta) (Algorithm 12),
 * gamma = zeta for neg = 0, -zeta for neg = 1: the products are summed in
 * 32 bits and reduced once each. a < 4096, b in [0, q] (or |b| <= q), so
 * |c| < 2 · 4096 · q < 2^24.8, inside red32's range. Adds <= q to each c. */
static inline void basemul_acc(int16_t c[2], int32_t a0, int32_t a1, int32_t b0, int32_t b1,
                               int32_t z, int32_t zq, int neg)
{
    const int32_t g = mulmod(b1, z, zq);
    const int32_t c0 = neg ? a0 * b0 - a1 * g : a0 * b0 + a1 * g;
    const int32_t c1 = a0 * b1 + a1 * b0;
    c[0] = (int16_t)(c[0] + red32(c0));
    c[1] = (int16_t)(c[1] + red32(c1));
}

/* acc += a ∘ b, a read from its ByteEncode12 form (values < 4096:
 * ByteDecode12's "mod q" is left to the arithmetic, exact for them), b in
 * [0, q]. Two pairs per gamma: 6 bytes, 4 coefficients. */
static void basemul_acc_packed(int16_t acc[MLKEM768_N], const uint8_t a[POLY_BYTES],
                               const int16_t b[MLKEM768_N])
{
    for (unsigned k = 0; k < MLKEM768_N / 4; k++) {
        const uint8_t *p = a + 6 * k;
        const int32_t z = zetas[64 + k], zq = zetas_q32[64 + k];
        const int32_t a0 = (p[0] | (p[1] << 8)) & 0xfff, a1 = (p[1] >> 4) | (p[2] << 4);
        const int32_t a2 = (p[3] | (p[4] << 8)) & 0xfff, a3 = (p[4] >> 4) | (p[5] << 4);
        basemul_acc(acc + 4 * k, a0, a1, b[4 * k], b[4 * k + 1], z, zq, 0);
        basemul_acc(acc + 4 * k + 2, a2, a3, b[4 * k + 2], b[4 * k + 3], z, zq, 1);
    }
}

/* acc += SampleNTT(rho || x || y) ∘ b (Algorithm 7 fused with
 * Algorithm 11). The SHAKE128 output is read in place from the state's
 * aligned words, 12 bytes (4 of Algorithm 7's triples, 8 candidates) at a
 * time: 168 = 14 · 12, so a group never straddles a block, and every
 * candidate is one or two constant extracts. Accepted candidates are
 * appended without a branch (the index advances by d < q) and leave in
 * fours — two base-case pairs sharing zeta_64+k with gamma = +zeta, -zeta
 * — so no sign or table index is computed per pair; up to three carry
 * over to the next group. The matrix entry is never stored. Candidates
 * past the 256th are dropped, as in Algorithm 7. Data-dependent work on
 * the public rho only: the number of blocks (3 with probability 0.9917,
 * 4 with 0.0083, 5 with 2^-105, more with 2^-261 — exact binomial tails)
 * and the quad loop's trip counts. */
static void stream_mul_acc(keccak_ctx_t *xof, int16_t acc[MLKEM768_N],
                           const uint8_t rho[32], uint8_t x, uint8_t y,
                           const int16_t b[MLKEM768_N])
{
    const uint8_t idx[2] = { x, y };
    shake128_init(xof);
    keccak_absorb(xof, rho, 32);
    keccak_absorb(xof, idx, 2);
    shake_finalize(xof);

    const int16_t *zp = zetas + 64;
    const int32_t *zqp = zetas_q32 + 64;
    int16_t *const acc_end = acc + MLKEM768_N;
    int32_t c[11];
    unsigned n = 0;
    for (;;) {
        const uint32_t *w = xof->s.w;
        for (unsigned g = 0; g < SHAKE128_RATE / 12; g++, w += 3) {
            const uint32_t w0 = w[0], w1 = w[1], w2 = w[2];
#define TAKE(v) do { const uint32_t _d = (v); c[n] = (int32_t)_d; n += (_d - Q) >> 31; } while (0)
            TAKE(w0 & 0xfff);
            TAKE((w0 >> 12) & 0xfff);
            TAKE((w0 >> 24) | ((w1 & 0xf) << 8));
            TAKE((w1 >> 4) & 0xfff);
            TAKE((w1 >> 16) & 0xfff);
            TAKE((w1 >> 28) | ((w2 & 0xff) << 4));
            TAKE((w2 >> 8) & 0xfff);
            TAKE(w2 >> 20);
#undef TAKE
            unsigned k = 0;
            for (; k + 4 <= n; k += 4) {
                const int32_t z = *zp++, zq = *zqp++;
                basemul_acc(acc, c[k], c[k + 1], b[0], b[1], z, zq, 0);
                basemul_acc(acc + 2, c[k + 2], c[k + 3], b[2], b[3], z, zq, 1);
                acc += 4;
                b += 4;
                if (acc == acc_end) {
                    return;
                }
            }
            n -= k;
            /* Carry the remainder, n <= 3 after the subtraction. All
             * three slots are copied without a branch on n: those at or
             * past n hold stale candidates or, before the first group
             * accepts three, nothing yet — an unspecified value, not
             * undefined behaviour (elements of an array, C11 6.3.2.1p2),
             * and never read as a candidate: every use is below n, where
             * the next TAKEs write first. Public values either way. */
            c[0] = c[k];
            c[1] = c[k + 1];
            c[2] = c[k + 2];
        }
        keccak_f1600(&xof->s);
    }
}

/* ---- sampling and encodings -------------------------------------------- */

/* PRF_2(key, n) = SHAKE256(key || n, 128) (§4.1): returned in place, the
 * first 128 bytes of the rate, as the state's aligned little-endian words
 * (byte 4i + k of the output is bits 8k..8k+7 of word i). */
static const uint32_t *prf(keccak_ctx_t *xof, const uint8_t key[32], uint8_t n)
{
    shake256_init(xof);
    keccak_absorb(xof, key, 32);
    keccak_absorb(xof, &n, 1);
    shake_finalize(xof);
    return xof->s.w;
}

/* SamplePolyCBD_2 (Algorithm 8, eta = 2): coefficient i is (b[4i] +
 * b[4i+1]) - (b[4i+2] + b[4i+3]), i.e. per nibble of the bit string
 * x - y with x, y the sums of its two low / two high bits. All eight of a
 * word at once: d holds the 2-bit sums, e = (x + 4 - y) per nibble (in
 * [1, 7], so no borrow crosses a nibble), and each coefficient is one
 * constant `extui` minus 4. ADD = 0: r = f, 1: r += f (e1 / e2 straight
 * into the accumulator). Was 14 instructions per coefficient with two
 * SAR shifts by 4j; constant shifts need none. */
#define CBD2_BODY(ADD) do {                                                   \
        for (unsigned i = 0; i < MLKEM768_N / 8; i++) {                       \
            const uint32_t t = w[i];                                          \
            const uint32_t d = (t & 0x55555555u) + ((t >> 1) & 0x55555555u);  \
            const uint32_t e = (d & 0x33333333u) + 0x44444444u                \
                               - ((d >> 2) & 0x33333333u);                    \
            int16_t *o = r + 8 * i;                                           \
            _Pragma("GCC unroll 8")                                           \
            for (unsigned j = 0; j < 8; j++) {                                \
                const int16_t c = (int16_t)(((e >> (4 * j)) & 15) - 4);       \
                o[j] = (int16_t)((ADD) ? o[j] + c : c);                       \
            }                                                                 \
        }                                                                     \
    } while (0)

static void cbd2(int16_t r[MLKEM768_N], const uint32_t w[32])
{
    CBD2_BODY(0);
}

static void cbd2_add(int16_t r[MLKEM768_N], const uint32_t w[32])
{
    CBD2_BODY(1);
}

/* ByteEncode12 of a polynomial in [0, q). */
static void poly_tobytes(uint8_t r[POLY_BYTES], const int16_t a[MLKEM768_N])
{
    for (unsigned i = 0; i < MLKEM768_N / 2; i++) {
        const uint16_t t0 = (uint16_t)a[2 * i], t1 = (uint16_t)a[2 * i + 1];
        r[3 * i + 0] = (uint8_t)t0;
        r[3 * i + 1] = (uint8_t)((t0 >> 8) | (t1 << 4));
        r[3 * i + 2] = (uint8_t)(t1 >> 4);
    }
}

/* |r| <= 2^15 -> canonical [0, q), in place (before ByteEncode12). */
static void poly_canonical(int16_t r[MLKEM768_N])
{
    for (unsigned j = 0; j < MLKEM768_N; j++) {
        r[j] = (int16_t)freeze(red32(r[j]));
    }
}

/* ---- K-PKE ---------------------------------------------------------------- */

/* K-PKE.Encrypt(ek_pke, m, r) (Algorithm 14). With out != NULL the
 * ciphertext is written there; with out == NULL each ciphertext byte is
 * compared with cmp instead and the OR of all differences returned (decaps'
 * re-encryption: c' is never stored). The branch on `out` is per call. */
static uint32_t pke_encrypt(mlkem768_ws_t *ws, uint8_t *out, const uint8_t *cmp,
                            const uint8_t ek[PK_BYTES], const uint8_t m[32], const uint8_t r[32])
{
    const uint8_t *rho = ek + K * POLY_BYTES;
    uint32_t diff = 0;

    /* y-hat = NTT(y), y_j = CBD_2(PRF(r, j)) */
    for (unsigned j = 0; j < K; j++) {
        cbd2(ws->poly[j], prf(&ws->xof, r, (uint8_t)j));
        ntt(ws->poly[j]);   /* -> [0, q] */
    }

    /* u_i = NTT^-1(sum_j A-hat[j][i] ∘ y-hat_j) + e1_i, compressed to 10
     * bits: 4 coefficients -> 5 bytes. A-hat[j][i] = SampleNTT(rho || i || j). */
    for (unsigned i = 0; i < K; i++) {
        int16_t *acc = ws->acc;
        memset(acc, 0, sizeof(ws->acc));
        for (unsigned j = 0; j < K; j++) {
            stream_mul_acc(&ws->xof, acc, rho, (uint8_t)i, (uint8_t)j, ws->poly[j]);
        }
        invntt(acc);   /* [0, 3q] -> [0, q] */
        cbd2_add(acc, prf(&ws->xof, r, (uint8_t)(K + i)));   /* [-2, q + 2] */
        for (unsigned g = 0; g < MLKEM768_N / 4; g++) {
            const uint32_t t0 = compress(acc[4 * g + 0], 10);
            const uint32_t t1 = compress(acc[4 * g + 1], 10);
            const uint32_t t2 = compress(acc[4 * g + 2], 10);
            const uint32_t t3 = compress(acc[4 * g + 3], 10);
            const uint8_t b0 = (uint8_t)t0;
            const uint8_t b1 = (uint8_t)((t0 >> 8) | (t1 << 2));
            const uint8_t b2 = (uint8_t)((t1 >> 6) | (t2 << 4));
            const uint8_t b3 = (uint8_t)((t2 >> 4) | (t3 << 6));
            const uint8_t b4 = (uint8_t)(t3 >> 2);
            const size_t o = 320 * i + 5 * g;
            if (out) {
                out[o] = b0; out[o + 1] = b1; out[o + 2] = b2; out[o + 3] = b3; out[o + 4] = b4;
            } else {
                diff |= (uint32_t)(b0 ^ cmp[o]) | (uint32_t)(b1 ^ cmp[o + 1]) | (uint32_t)(b2 ^ cmp[o + 2])
                      | (uint32_t)(b3 ^ cmp[o + 3]) | (uint32_t)(b4 ^ cmp[o + 4]);
            }
        }
    }

    /* v = NTT^-1(t-hat ∘ y-hat) + e2 + Decompress_1(m), compressed to 4 bits. */
    {
        int16_t *acc = ws->acc;
        memset(acc, 0, sizeof(ws->acc));
        for (unsigned j = 0; j < K; j++) {
            basemul_acc_packed(acc, ek + POLY_BYTES * j, ws->poly[j]);
        }
        invntt(acc);
        cbd2_add(acc, prf(&ws->xof, r, (uint8_t)(2 * K)));   /* [-2, q + 2] */
        /* + Decompress_1(m) (0 or 1665 per bit, masked), compressed to 4
         * bits: one message byte -> 8 coefficients -> 4 bytes. */
        for (unsigned k = 0; k < 32; k++) {
            const uint32_t mb = m[k];
            const int16_t *a = acc + 8 * k;
            for (unsigned t = 0; t < 4; t++) {
                const int32_t x0 = a[2 * t] + (int32_t)((0u - ((mb >> (2 * t)) & 1)) & 1665);
                const int32_t x1 = a[2 * t + 1] + (int32_t)((0u - ((mb >> (2 * t + 1)) & 1)) & 1665);
                const uint8_t b = (uint8_t)(compress(x0, 4) | (compress(x1, 4) << 4));
                const size_t o = C1_BYTES + 4 * k + t;
                if (out) {
                    out[o] = b;
                } else {
                    diff |= (uint32_t)(b ^ cmp[o]);
                }
            }
        }
    }
    return diff;
}

/* K-PKE.Decrypt(dk_pke, c) (Algorithm 15) into ws->m. */
static void pke_decrypt(mlkem768_ws_t *ws, const uint8_t ct[MLKEM768_CT_LEN],
                        const uint8_t dk_pke[K * POLY_BYTES])
{
    int16_t *acc = ws->acc, *u = ws->poly[0];
    memset(acc, 0, sizeof(ws->acc));
    for (unsigned j = 0; j < K; j++) {
        /* u'_j = Decompress_10(ByteDecode_10(c1_j)), 5 bytes -> 4 coefficients */
        const uint8_t *c = ct + 320 * j;
        for (unsigned g = 0; g < MLKEM768_N / 4; g++) {
            /* all five bytes first: a uint8_t load may alias u[], so GCC
             * would reload the shared ones after each store */
            const uint8_t *p = c + 5 * g;
            const uint32_t p0 = p[0], p1 = p[1], p2 = p[2], p3 = p[3], p4 = p[4];
            u[4 * g + 0] = decompress((p0 | (p1 << 8)) & 0x3ff, 10);
            u[4 * g + 1] = decompress(((p1 >> 2) | (p2 << 6)) & 0x3ff, 10);
            u[4 * g + 2] = decompress(((p2 >> 4) | (p3 << 4)) & 0x3ff, 10);
            u[4 * g + 3] = decompress((p3 >> 6) | (p4 << 2), 10);
        }
        ntt(u);   /* -> [0, q] */
        basemul_acc_packed(acc, dk_pke + POLY_BYTES * j, u);
    }
    invntt(acc);   /* [0, 3q] -> [0, q] */
    /* w = v' - NTT^-1(...) in [-q, q); m' = ByteEncode_1(Compress_1(w)),
     * one message byte from 4 bytes of c2 (8 nibbles) at a time. */
    for (unsigned k = 0; k < 32; k++) {
        const uint8_t *v = ct + C1_BYTES + 4 * k;
        const int16_t *a = acc + 8 * k;
        uint32_t byte = 0;
        for (unsigned t = 0; t < 8; t++) {
            const uint32_t nib = ((uint32_t)v[t >> 1] >> (4 * (t & 1))) & 0x0f;
            byte |= compress(decompress(nib, 4) - a[t], 1) << t;
        }
        ws->m[k] = (uint8_t)byte;
    }
}

/* ---- ML-KEM ----------------------------------------------------------------- */

void mlkem768_keygen(mlkem768_ws_t *ws, uint8_t ek[MLKEM768_EK_LEN],
                     uint8_t dk[MLKEM768_DK_LEN], const uint8_t seed[MLKEM768_SEED_LEN])
{
    const uint8_t kbyte = K;
    const uint8_t *rho = ws->kr, *sigma = ws->kr + 32;

    /* (rho, sigma) = G(d || k) (Algorithm 13, step 1) */
    keccak_init(&ws->xof, SHA3_512_RATE);
    keccak_absorb(&ws->xof, seed, 32);
    keccak_absorb(&ws->xof, &kbyte, 1);
    keccak_finalize(&ws->xof, KECCAK_DS_SHA3);
    keccak_squeeze(&ws->xof, ws->kr, 64);

    /* s-hat_i = NTT(CBD_2(PRF(sigma, i))), kept for the matrix product and
     * written to dk_pke. */
    for (unsigned i = 0; i < K; i++) {
        cbd2(ws->poly[i], prf(&ws->xof, sigma, (uint8_t)i));
        ntt(ws->poly[i]);
        poly_canonical(ws->poly[i]);   /* [0, q] -> [0, q) */
        poly_tobytes(dk + DK_PKE_OFF + POLY_BYTES * i, ws->poly[i]);
    }

    /* t-hat_i = sum_j A-hat[i][j] ∘ s-hat_j + e-hat_i, A-hat[i][j] =
     * SampleNTT(rho || j || i): e-hat_i in [0, q] plus three products in
     * [0, q] each. */
    for (unsigned i = 0; i < K; i++) {
        int16_t *acc = ws->acc;
        cbd2(acc, prf(&ws->xof, sigma, (uint8_t)(K + i)));
        ntt(acc);
        for (unsigned j = 0; j < K; j++) {
            stream_mul_acc(&ws->xof, acc, rho, (uint8_t)j, (uint8_t)i, ws->poly[j]);
        }
        poly_canonical(acc);
        poly_tobytes(ek + POLY_BYTES * i, acc);
    }
    memcpy(ek + K * POLY_BYTES, rho, 32);

    /* dk = dk_pke || ek || H(ek) || z (Algorithm 16) */
    memcpy(dk + DK_EK_OFF, ek, PK_BYTES);
    keccak_init(&ws->xof, SHA3_256_RATE);
    keccak_absorb(&ws->xof, ek, PK_BYTES);
    keccak_finalize(&ws->xof, KECCAK_DS_SHA3);
    keccak_squeeze(&ws->xof, dk + DK_H_OFF, 32);
    memcpy(dk + DK_Z_OFF, seed + 32, 32);

    tl_secure_zero(ws, sizeof(*ws));
}

void mlkem768_decaps(mlkem768_ws_t *ws, uint8_t ss[MLKEM768_SS_LEN],
                     const uint8_t ct[MLKEM768_CT_LEN], const uint8_t dk[MLKEM768_DK_LEN])
{
    /* m' = K-PKE.Decrypt(dk_pke, c) */
    pke_decrypt(ws, ct, dk + DK_PKE_OFF);

    /* (K', r') = G(m' || h) */
    keccak_init(&ws->xof, SHA3_512_RATE);
    keccak_absorb(&ws->xof, ws->m, 32);
    keccak_absorb(&ws->xof, dk + DK_H_OFF, 32);
    keccak_finalize(&ws->xof, KECCAK_DS_SHA3);
    keccak_squeeze(&ws->xof, ws->kr, 64);

    /* K-bar = J(z || c) */
    shake256_init(&ws->xof);
    keccak_absorb(&ws->xof, dk + DK_Z_OFF, 32);
    keccak_absorb(&ws->xof, ct, MLKEM768_CT_LEN);
    shake_finalize(&ws->xof);
    keccak_squeeze(&ws->xof, ws->kbar, 32);

    /* c' = K-PKE.Encrypt(ek_pke, m', r'), compared with c on the fly */
    const uint32_t diff = pke_encrypt(ws, NULL, ct, dk + DK_EK_OFF, ws->m, ws->kr + 32);

    /* K = c == c' ? K' : K-bar, by mask. diff < 256, so -diff has its sign
     * bit set iff diff != 0; the empty asm keeps the compiler from turning
     * the mask back into a branch. */
    uint32_t mask = 0u - ((0u - diff) >> 31);
    __asm__ volatile("" : "+r"(mask));
    for (unsigned i = 0; i < MLKEM768_SS_LEN; i++) {
        ss[i] = (uint8_t)(ws->kr[i] ^ (mask & (ws->kr[i] ^ ws->kbar[i])));
    }
    tl_secure_zero(ws, sizeof(*ws));
}

#ifdef MLKEM768_WITH_ENCAPS
int mlkem768_encaps(mlkem768_ws_t *ws, uint8_t ct[MLKEM768_CT_LEN], uint8_t ss[MLKEM768_SS_LEN],
                    const uint8_t ek[MLKEM768_EK_LEN], const uint8_t m[32])
{
    /* §7.2 modulus check: every 12-bit value of t-hat below q (ek is public,
     * so the early return is fine). */
    for (unsigned i = 0; i < K * MLKEM768_N / 2; i++) {
        const uint8_t *p = ek + 3 * i;
        if (((p[0] | (p[1] << 8)) & 0xfff) >= Q || ((p[1] >> 4) | (p[2] << 4)) >= Q) {
            return -1;
        }
    }
    /* (K, r) = G(m || H(ek)) */
    keccak_init(&ws->xof, SHA3_256_RATE);
    keccak_absorb(&ws->xof, ek, PK_BYTES);
    keccak_finalize(&ws->xof, KECCAK_DS_SHA3);
    keccak_squeeze(&ws->xof, ws->kbar, 32);
    keccak_init(&ws->xof, SHA3_512_RATE);
    keccak_absorb(&ws->xof, m, 32);
    keccak_absorb(&ws->xof, ws->kbar, 32);
    keccak_finalize(&ws->xof, KECCAK_DS_SHA3);
    keccak_squeeze(&ws->xof, ws->kr, 64);

    (void)pke_encrypt(ws, ct, NULL, ek, m, ws->kr + 32);
    memcpy(ss, ws->kr, MLKEM768_SS_LEN);
    tl_secure_zero(ws, sizeof(*ws));
    return 0;
}
#endif
