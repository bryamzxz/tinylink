// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)
//
// ML-KEM-768 (FIPS 203): KeyGen_internal, Decaps_internal and (tests /
// benches only) Encaps_internal. Original code written from FIPS 203
// (August 2024, Algorithms 6–18). The arithmetic conventions — signed
// Montgomery reduction with R = 2^16, the zetas kept in Montgomery form,
// Barrett reduction with v = round(2^26 / q), the inverse NTT's final
// factor R^2/128 cancelling the basemul's R^-1 — are the well-known ones
// of the pq-crystals Kyber reference implementation (public domain,
// CC0-1.0); no code was copied from it. The tables are generated from
// FIPS 203's definitions (zeta = 17, BitRev7), not transcribed.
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
// shifts and masks; compression is a multiply-high by ceil(2^32/q), never
// a division by q (the KyberSlash class); the FO comparison is an OR of
// XORs and the key selection a mask. Only rejection sampling of A-hat from
// the public rho branches on data.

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

/* zeta^BitRev7(i) · 2^16 mod q, centred (FIPS 203 §4.3, zeta = 17). */
static const int16_t zetas[128] = {
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
     -171,   622,  1577,   182,   962, -1202, -1474,  1468,
      573, -1325,   264,   383,  -829,  1458, -1602,  -130,
     -681,  1017,   732,   608, -1542,   411,  -205, -1571,
     1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
      516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
     -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
     -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,
      422,   587,   177,  -235,  -291,  -460,  1574,  1653,
     -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
    -1590,   644,  -872,   349,   418,   329,  -156,   -75,
      817,  1097,   603,   610,  1322, -1285, -1465,   384,
    -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
     -108,  -308,   996,   991,   958, -1460,  1522,  1628,
};

/* gamma_i = zeta^(2·BitRev7(i) + 1) · 2^16 mod q, centred (Algorithm 11). */
static const int16_t gammas[128] = {
    -1103,  1103,   430,  -430,   555,  -555,   843,  -843,
    -1251,  1251,   871,  -871,  1550, -1550,   105,  -105,
      422,  -422,   587,  -587,   177,  -177,  -235,   235,
     -291,   291,  -460,   460,  1574, -1574,  1653, -1653,
     -246,   246,   778,  -778,  1159, -1159,  -147,   147,
     -777,   777,  1483, -1483,  -602,   602,  1119, -1119,
    -1590,  1590,   644,  -644,  -872,   872,   349,  -349,
      418,  -418,   329,  -329,  -156,   156,   -75,    75,
      817,  -817,  1097, -1097,   603,  -603,   610,  -610,
     1322, -1322, -1285,  1285, -1465,  1465,   384,  -384,
    -1215,  1215,  -136,   136,  1218, -1218, -1335,  1335,
     -874,   874,   220,  -220, -1187,  1187, -1659,  1659,
    -1185,  1185, -1530,  1530, -1278,  1278,   794,  -794,
    -1510,  1510,  -854,   854,  -870,   870,   478,  -478,
     -108,   108,  -308,   308,   996,  -996,   991,  -991,
      958,  -958, -1460,  1460,  1522, -1522,  1628, -1628,
};

/* ---- modular arithmetic ------------------------------------------------ */

/* a · 2^-16 mod q in (-q, q), for |a| < 2^15 · q. 62209 = q^-1 mod 2^16. */
static inline int16_t montgomery_reduce(int32_t a)
{
    const int16_t t = (int16_t)(uint16_t)((uint32_t)a * 62209u);
    return (int16_t)((a - (int32_t)t * Q) >> 16);
}

static inline int16_t fqmul(int16_t a, int16_t b)
{
    return montgomery_reduce((int32_t)a * b);
}

/* Centred representative of a mod q, in [-(q-1)/2, (q-1)/2], any int16. */
static inline int16_t barrett_reduce(int16_t a)
{
    const int32_t v = 20159;   /* round(2^26 / q) */
    const int16_t t = (int16_t)((v * a + (1 << 25)) >> 26);
    return (int16_t)(a - t * Q);
}

/* (-q, q) -> [0, q). */
static inline int16_t caddq(int16_t a)
{
    return (int16_t)(a + ((a >> 15) & Q));
}

/* Compress_d(x) = round(2^d · x / q) mod 2^d for x in [0, q), d in {1, 4,
 * 10}: floor((x·2^d + 1664) / q) with the division done as a multiply-high
 * by ceil(2^32 / q) = 1290168 (exact for every x < q and these d: checked
 * exhaustively in test_mlkem768.c). Never `/ q`: a division's latency is
 * operand-dependent (KyberSlash). */
static inline uint32_t compress(uint32_t x, unsigned d)
{
    const uint32_t n = (x << d) + 1664;
    return (uint32_t)(((uint64_t)n * 1290168u) >> 32) & ((1u << d) - 1);
}

/* Decompress_d(y) = round(q · y / 2^d). */
static inline int16_t decompress(uint32_t y, unsigned d)
{
    return (int16_t)((y * Q + (1u << (d - 1))) >> d);
}

/* ---- NTT (FIPS 203 Algorithms 9–11) ------------------------------------ */

/* In place, input |r| < q, output |r| < 8q in the bit-reversed order of
 * Algorithm 9. */
static void ntt(int16_t r[MLKEM768_N])
{
    unsigned k = 1;
    for (unsigned len = 128; len >= 2; len >>= 1) {
        for (unsigned start = 0; start < MLKEM768_N; start += 2 * len) {
            const int16_t zeta = zetas[k++];
            for (unsigned j = start; j < start + len; j++) {
                const int16_t t = fqmul(zeta, r[j + len]);
                r[j + len] = (int16_t)(r[j] - t);
                r[j] = (int16_t)(r[j] + t);
            }
        }
    }
}

/* In place, input |r| < q (centred), output |r| < q and multiplied by
 * 2^16 (the final factor is 2^32 / 128 · 2^-16), which cancels the 2^-16
 * the base multiplications leave. */
static void invntt(int16_t r[MLKEM768_N])
{
    const int16_t f = 1441;   /* 2^32 / 128 mod q */
    unsigned k = 127;
    for (unsigned len = 2; len <= 128; len <<= 1) {
        for (unsigned start = 0; start < MLKEM768_N; start += 2 * len) {
            const int16_t zeta = zetas[k--];
            for (unsigned j = start; j < start + len; j++) {
                const int16_t t = r[j];
                r[j] = barrett_reduce((int16_t)(t + r[j + len]));
                r[j + len] = fqmul(zeta, (int16_t)(r[j + len] - t));
            }
        }
    }
    for (unsigned j = 0; j < MLKEM768_N; j++) {
        r[j] = fqmul(r[j], f);
    }
}

static void poly_reduce(int16_t r[MLKEM768_N])
{
    for (unsigned j = 0; j < MLKEM768_N; j++) {
        r[j] = barrett_reduce(r[j]);
    }
}

/* (c0, c1) += BaseCaseMultiply(a0, a1, b0, b1, gamma) · 2^-16 (Algorithm 12),
 * each term < q in magnitude. */
static inline void basemul_acc(int16_t c[2], int16_t a0, int16_t a1,
                               int16_t b0, int16_t b1, int16_t gamma)
{
    c[0] = (int16_t)(c[0] + fqmul(fqmul(a1, b1), gamma) + fqmul(a0, b0));
    c[1] = (int16_t)(c[1] + fqmul(a0, b1) + fqmul(a1, b0));
}

/* acc += a ∘ b · 2^-16, a read from its ByteEncode12 form (values < 4096:
 * ByteDecode12's "mod q" is left to the arithmetic, which is exact for
 * them), |b| < q. */
static void basemul_acc_packed(int16_t acc[MLKEM768_N], const uint8_t a[POLY_BYTES],
                               const int16_t b[MLKEM768_N])
{
    for (unsigned i = 0; i < MLKEM768_N / 2; i++) {
        const uint8_t *p = a + 3 * i;
        const int16_t a0 = (int16_t)((p[0] | ((uint16_t)p[1] << 8)) & 0xfff);
        const int16_t a1 = (int16_t)((p[1] >> 4) | ((uint16_t)p[2] << 4));
        basemul_acc(acc + 2 * i, a0, a1, b[2 * i], b[2 * i + 1], gammas[i]);
    }
}

/* acc += SampleNTT(rho || x || y) ∘ b · 2^-16 (Algorithm 7 fused with
 * Algorithm 11). The SHAKE128 output is read in place, three bytes at a
 * time (168 = 56 · 3, so a triple never straddles a block); the sampled
 * coefficients go into the product as soon as a pair is complete, so the
 * matrix entry is never stored. Branches on the public rho only. */
static void stream_mul_acc(keccak_ctx_t *xof, int16_t acc[MLKEM768_N],
                           const uint8_t rho[32], uint8_t x, uint8_t y,
                           const int16_t b[MLKEM768_N])
{
    const uint8_t idx[2] = { x, y };
    shake128_init(xof);
    keccak_absorb(xof, rho, 32);
    keccak_absorb(xof, idx, 2);
    shake_finalize(xof);

    unsigned pos = 0, i = 0, have = 0;
    int16_t a0 = 0;
    for (;;) {
        if (pos == SHAKE128_RATE) {
            keccak_f1600(&xof->s);
            pos = 0;
        }
        const uint8_t *p = xof->s.b + pos;
        pos += 3;
        const uint16_t d[2] = {
            (uint16_t)(p[0] | ((p[1] & 0x0f) << 8)),
            (uint16_t)((p[1] >> 4) | (p[2] << 4)),
        };
        for (unsigned t = 0; t < 2; t++) {
            if (d[t] < Q) {
                if (!have) {
                    a0 = (int16_t)d[t];
                    have = 1;
                } else {
                    basemul_acc(acc + 2 * i, a0, (int16_t)d[t], b[2 * i], b[2 * i + 1], gammas[i]);
                    have = 0;
                    if (++i == MLKEM768_N / 2) {
                        return;
                    }
                }
            }
        }
    }
}

/* ---- sampling and encodings -------------------------------------------- */

/* PRF_2(key, n) = SHAKE256(key || n, 128) (§4.1): returned in place, the
 * first 128 bytes of the rate. */
static const uint8_t *prf(keccak_ctx_t *xof, const uint8_t key[32], uint8_t n)
{
    shake256_init(xof);
    keccak_absorb(xof, key, 32);
    keccak_absorb(xof, &n, 1);
    shake_finalize(xof);
    return xof->s.b;
}

static inline uint32_t load32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* SamplePolyCBD_2 (Algorithm 8, eta = 2): coefficient i is
 * (b[4i] + b[4i+1]) - (b[4i+2] + b[4i+3]). add = 0: r = f, else r += f. */
static void cbd2(int16_t r[MLKEM768_N], const uint8_t buf[128], int add)
{
    for (unsigned i = 0; i < MLKEM768_N / 8; i++) {
        const uint32_t t = load32_le(buf + 4 * i);
        const uint32_t d = (t & 0x55555555u) + ((t >> 1) & 0x55555555u);
        for (unsigned j = 0; j < 8; j++) {
            const int16_t a = (int16_t)((d >> (4 * j)) & 3);
            const int16_t b = (int16_t)((d >> (4 * j + 2)) & 3);
            r[8 * i + j] = (int16_t)((add ? r[8 * i + j] : 0) + a - b);
        }
    }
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

/* Centred / (-q, q) -> canonical [0, q), in place. */
static void poly_canonical(int16_t r[MLKEM768_N])
{
    for (unsigned j = 0; j < MLKEM768_N; j++) {
        r[j] = caddq(barrett_reduce(r[j]));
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
        cbd2(ws->poly[j], prf(&ws->xof, r, (uint8_t)j), 0);
        ntt(ws->poly[j]);
        poly_reduce(ws->poly[j]);
    }

    /* u_i = NTT^-1(sum_j A-hat[j][i] ∘ y-hat_j) + e1_i, compressed to 10
     * bits: 4 coefficients -> 5 bytes. A-hat[j][i] = SampleNTT(rho || i || j). */
    for (unsigned i = 0; i < K; i++) {
        int16_t *acc = ws->acc;
        memset(acc, 0, sizeof(ws->acc));
        for (unsigned j = 0; j < K; j++) {
            stream_mul_acc(&ws->xof, acc, rho, (uint8_t)i, (uint8_t)j, ws->poly[j]);
        }
        poly_reduce(acc);
        invntt(acc);
        cbd2(acc, prf(&ws->xof, r, (uint8_t)(K + i)), 1);
        poly_canonical(acc);
        for (unsigned g = 0; g < MLKEM768_N / 4; g++) {
            const uint32_t t0 = compress((uint32_t)acc[4 * g + 0], 10);
            const uint32_t t1 = compress((uint32_t)acc[4 * g + 1], 10);
            const uint32_t t2 = compress((uint32_t)acc[4 * g + 2], 10);
            const uint32_t t3 = compress((uint32_t)acc[4 * g + 3], 10);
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
        poly_reduce(acc);
        invntt(acc);
        cbd2(acc, prf(&ws->xof, r, (uint8_t)(2 * K)), 1);
        for (unsigned i = 0; i < MLKEM768_N; i++) {
            const int16_t mu = (int16_t)(-(int16_t)((m[i >> 3] >> (i & 7)) & 1) & 1665);
            acc[i] = (int16_t)(acc[i] + mu);
        }
        poly_canonical(acc);
        for (unsigned i = 0; i < MLKEM768_N / 2; i++) {
            const uint8_t b = (uint8_t)(compress((uint32_t)acc[2 * i], 4)
                                        | (compress((uint32_t)acc[2 * i + 1], 4) << 4));
            const size_t o = C1_BYTES + i;
            if (out) {
                out[o] = b;
            } else {
                diff |= (uint32_t)(b ^ cmp[o]);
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
            const uint8_t *p = c + 5 * g;
            u[4 * g + 0] = decompress(((uint32_t)p[0] | ((uint32_t)p[1] << 8)) & 0x3ff, 10);
            u[4 * g + 1] = decompress(((uint32_t)(p[1] >> 2) | ((uint32_t)p[2] << 6)) & 0x3ff, 10);
            u[4 * g + 2] = decompress(((uint32_t)(p[2] >> 4) | ((uint32_t)p[3] << 4)) & 0x3ff, 10);
            u[4 * g + 3] = decompress(((uint32_t)(p[3] >> 6) | ((uint32_t)p[4] << 2)) & 0x3ff, 10);
        }
        ntt(u);
        poly_reduce(u);
        basemul_acc_packed(acc, dk_pke + POLY_BYTES * j, u);
    }
    poly_reduce(acc);
    invntt(acc);
    /* w = v' - NTT^-1(...); m' = ByteEncode_1(Compress_1(w)) */
    memset(ws->m, 0, sizeof(ws->m));
    for (unsigned i = 0; i < MLKEM768_N; i++) {
        const uint32_t nib = (ct[C1_BYTES + (i >> 1)] >> (4 * (i & 1))) & 0x0f;
        int16_t w = (int16_t)(decompress(nib, 4) - acc[i]);
        w = caddq(barrett_reduce(w));
        ws->m[i >> 3] |= (uint8_t)(compress((uint32_t)w, 1) << (i & 7));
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
        cbd2(ws->poly[i], prf(&ws->xof, sigma, (uint8_t)i), 0);
        ntt(ws->poly[i]);
        poly_canonical(ws->poly[i]);
        poly_tobytes(dk + DK_PKE_OFF + POLY_BYTES * i, ws->poly[i]);
    }

    /* t-hat_i = sum_j A-hat[i][j] ∘ s-hat_j + e-hat_i, A-hat[i][j] =
     * SampleNTT(rho || j || i). e-hat_i is scaled by 2^-16 first so that the
     * whole row carries the basemul's 2^-16, removed by one multiplication
     * by 2^32 mod q (1353) at the end. */
    for (unsigned i = 0; i < K; i++) {
        int16_t *acc = ws->acc;
        cbd2(acc, prf(&ws->xof, sigma, (uint8_t)(K + i)), 0);
        ntt(acc);
        for (unsigned j = 0; j < MLKEM768_N; j++) {
            acc[j] = montgomery_reduce(acc[j]);
        }
        for (unsigned j = 0; j < K; j++) {
            stream_mul_acc(&ws->xof, acc, rho, (uint8_t)j, (uint8_t)i, ws->poly[j]);
        }
        for (unsigned j = 0; j < MLKEM768_N; j++) {
            acc[j] = fqmul(acc[j], 1353);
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
