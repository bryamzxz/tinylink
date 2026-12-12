// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)
//
// ML-KEM-768 (crypto/mlkem768.c, FIPS 203). This file includes the .c, so
// the static arithmetic is reachable:
//  - internals against independent definitions: Compress_d (unreduced
//    inputs, see mlkem768.c) / Decompress_d exhaustively for d = 1, 4, 10
//    (exact rationals), red32 / freeze /
//    mulmod over their whole input ranges, the NTT against the O(n^2) sums
//    of FIPS 203 (4.8)-(4.9) and its inverse (also at its 4q bound), ring products
//    through NTT ∘ basemul ∘ NTT^-1 against schoolbook multiplication mod
//    X^256 + 1, SamplePolyCBD_2 bit by bit (Algorithm 8), and the fused
//    stream sampler against SampleNTT (Algorithm 7) through the sponge API;
//  - NIST ACVP (mlkem768_kat.h, gen_mlkem768_vectors.py): 25 keyGen,
//    4 encapsulation, 3 valid + 3 modified-ciphertext decapsulations,
//    encapsulation-key and decapsulation-key checks;
//  - Go's crypto/mlkem TestAccumulated: 10 000 (100 on the target) chained
//    keygen / encaps / decaps / random-ciphertext decaps, compared with the
//    SHAKE128 digests in go/src/crypto/mlkem/mlkem_test.go (fetched from
//    the Go repository, not from memory);
//  - edge cases: all-zero / all-0xFF seeds and ciphertexts, single-bit
//    tampering anywhere in c (implicit rejection = J(z || c)), dk with
//    12-bit values >= q (FIPS 203's ByteDecode12 is mod q), ek with values
//    >= q (encaps refuses), unaligned buffers, ss written over ct / dk,
//    a dirty workspace in, a zeroed workspace out.
// The same file runs on the ESP32 in tools/qemu_crypto (main renamed).

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MLKEM768_WITH_ENCAPS
#include "../../components/tinylink/src/crypto/mlkem768.c"

#include "mlkem768_kat.h"

#ifdef ESP_PLATFORM   /* ~4 M instructions per iteration in QEMU */
#define ACCUMULATED_N 100
#define ACCUMULATED_DIGEST "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415"
#define RANDOM_N 20
#else
#define ACCUMULATED_N 10000
#define ACCUMULATED_DIGEST "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc"
#define RANDOM_N 200
#endif

static int fails;

static void report(const char *name, int bad)
{
    printf("[%s] %s\n", name, bad ? "FAIL" : "OK");
    fails += bad != 0;
}

static uint64_t rng_s = 0x2545f4914f6cdd1dULL;
static uint32_t rnd(void)
{
    rng_s ^= rng_s << 13;
    rng_s ^= rng_s >> 7;
    rng_s ^= rng_s << 17;
    return (uint32_t)(rng_s >> 16);
}

static void rnd_bytes(uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)rnd();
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

static int is_zero(const void *p, size_t n)
{
    const uint8_t *b = p;
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= b[i];
    return acc == 0;
}

static mlkem768_ws_t ws;

/* ---- internals ------------------------------------------------------------ */

static int64_t modq(int64_t a)
{
    a %= Q;
    return a < 0 ? a + Q : a;
}

static int64_t powq(int64_t b, unsigned e)
{
    int64_t r = 1;
    b = modq(b);
    while (e) {
        if (e & 1) r = r * b % Q;
        b = b * b % Q;
        e >>= 1;
    }
    return r;
}

static unsigned br7(unsigned i)
{
    unsigned r = 0;
    for (int b = 0; b < 7; b++) r |= ((i >> b) & 1) << (6 - b);
    return r;
}

/* FIPS 203 (4.8)-(4.9): f-hat_{2i(+1)} = sum_j f_{2j(+1)} zeta^((2 BitRev7(i) + 1) j). */
static void ntt_naive(int64_t out[256], const int16_t f[256])
{
    for (unsigned i = 0; i < 128; i++) {
        const int64_t z = powq(17, 2 * br7(i) + 1);
        int64_t s0 = 0, s1 = 0, zj = 1;
        for (unsigned j = 0; j < 128; j++) {
            s0 = (s0 + f[2 * j] * zj) % Q;
            s1 = (s1 + f[2 * j + 1] * zj) % Q;
            zj = zj * z % Q;
        }
        out[2 * i] = modq(s0);
        out[2 * i + 1] = modq(s1);
    }
}

static void internal_tests(void)
{
    int bad = 0;
    for (unsigned d = 1; d <= 10; d++) {
        if (d != 1 && d != 4 && d != 10) continue;
        /* compress is periodic in x: unreduced inputs over the ranges its
         * comment states, [-q, 2q) for d = 1, 4 and [-1249, 4578] for 10 */
        const int32_t lo = d == 10 ? -1249 : -Q, hi = d == 10 ? 4578 : 2 * Q - 1;
        for (int32_t x = lo; x <= hi; x++) {
            const uint32_t xm = (uint32_t)(((x % Q) + Q) % Q);
            const uint32_t want = (uint32_t)(((uint64_t)xm * (2u << d) + Q) / (2 * Q)) & ((1u << d) - 1);
            bad += compress(x, d) != want;
        }
        for (uint32_t y = 0; y < (1u << d); y++) {
            const uint32_t want = (uint32_t)((2ull * Q * y + (1u << d)) / (2u << d));
            bad += (uint32_t)decompress(y, d) != want;
        }
    }
    report("Compress_d on unreduced inputs ([-q, 2q), d = 10 [-1249, 4578]) / Decompress_d exhaustive, d = 1, 4, 10, vs exact rounding", bad);

#ifdef ESP_PLATFORM
    const int32_t red_lim = 1 << 25;   /* above every value reduced; QEMU time */
#else
    const int32_t red_lim = 1 << 27;
#endif
    bad = 0;
    for (int32_t x = -red_lim; x <= red_lim; x++) {
        const int32_t r = red32(x);
        bad += r < 0 || r > Q || modq((int64_t)x - r) != 0;
        if (x >= 0 && x <= Q) {
            const int32_t f = freeze(x);
            bad += f < 0 || f >= Q || modq(f - x) != 0;
        }
    }
    report("red32 in [0, q] and congruent for every |x| <= 2^27 (2^25 on the target); freeze [0, q] -> [0, q)", bad);

    bad = 0;
    {
        /* every zeta pair of the table and the two constants of invntt's
         * last layer, against every b in [-2^15, 2^15) */
        int32_t zs[130], zqs[130];
        for (int i = 0; i < 128; i++) { zs[i] = zetas[i]; zqs[i] = zetas_q32[i]; }
        zs[128] = -26;  zqs[128] = -33544353;
        zs[129] = 1652; zqs[129] = 2131356555;
        for (int i = 0; i < 130; i++) {
            /* z' = round(z 2^32 / q) exactly: |z 2^32 - z' q| <= q / 2
             * (q is odd, so the nearest integer is unique). */
            const int64_t err = zs[i] * 4294967296LL - (int64_t)zqs[i] * Q;
            bad += 2 * err > Q || 2 * err < -Q;
            for (int32_t b = -32768; b < 32768; b++) {
                const int32_t r = mulmod(b, zs[i], zqs[i]);
                bad += r < 0 || r > Q || modq((int64_t)b * zs[i] - r) != 0;
            }
        }
        bad += modq(-26 * 128) != 1 || modq(1652 - (int64_t)zetas[1] * -26) != 0;
    }
    report("mulmod(b, zeta, zeta') in [0, q] and = b zeta mod q, every |b| < 2^15, all 128 zetas + 1/128 constants", bad);

    /* NTT / inverse vs the definition */
    int16_t f[256], g[256], h[256];
    int64_t want[256];
    bad = 0;
    for (int t = 0; t < RANDOM_N; t++) {
        for (int i = 0; i < 256; i++) f[i] = (int16_t)((int)(rnd() % (2 * Q - 1)) - (Q - 1));
        if (t == 0) for (int i = 0; i < 256; i++) f[i] = Q - 1;
        if (t == 1) for (int i = 0; i < 256; i++) f[i] = -(Q - 1);
        ntt_naive(want, f);
        memcpy(g, f, sizeof(g));
        ntt(g);
        for (int i = 0; i < 256; i++) bad += modq(g[i]) != want[i] || g[i] < 0 || g[i] > Q;
        invntt(g);
        for (int i = 0; i < 256; i++) bad += modq(g[i]) != modq(f[i]) || g[i] < 0 || g[i] > Q;
    }
    report("ntt vs FIPS 203 (4.8)-(4.9) sums, output in [0, q]; invntt(ntt(f)) = f", bad);

    /* invntt at its input bound: [0, 4q] (three products + e-hat) */
    bad = 0;
    for (int t = 0; t < RANDOM_N; t++) {
        int64_t tmp[256];
        for (int i = 0; i < 256; i++) f[i] = t == 0 ? 4 * Q : t == 1 ? 0 : (int16_t)(rnd() % (4 * Q + 1));
        memcpy(g, f, sizeof(g));
        invntt(g);
        ntt_naive(tmp, g);   /* forward of the result must give back f mod q */
        for (int i = 0; i < 256; i++) bad += tmp[i] != modq(f[i]) || g[i] < 0 || g[i] > Q;
    }
    report("invntt on inputs in [0, 4q] (all 4q, all 0, random): exact inverse, output in [0, q]", bad);

    /* a*b mod (X^256 + 1) through the NTT domain */
    bad = 0;
    for (int t = 0; t < RANDOM_N / 4 + 2; t++) {
        int64_t prod[256] = { 0 };
        for (int i = 0; i < 256; i++) {
            f[i] = (int16_t)(rnd() % Q);
            g[i] = (int16_t)(rnd() % Q);
        }
        for (int i = 0; i < 256; i++) {
            for (int j = 0; j < 256; j++) {
                const int64_t p = (int64_t)f[i] * g[j] % Q;
                if (i + j < 256) prod[i + j] += p; else prod[i + j - 256] -= p;
            }
        }
        ntt(f);
        ntt(g);
        memset(h, 0, sizeof(h));
        for (int i = 0; i < 128; i++) {
            basemul_acc(h + 2 * i, f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1],
                        zetas[64 + i / 2], zetas_q32[64 + i / 2], i & 1);
        }
        invntt(h);
        for (int i = 0; i < 256; i++) bad += modq(h[i]) != modq(prod[i]);
    }
    report("ring product via ntt / basemul / invntt = schoolbook mod X^256 + 1", bad);

    /* SamplePolyCBD_2, Algorithm 8 bit by bit */
    bad = 0;
    for (int t = 0; t < RANDOM_N; t++) {
        uint8_t buf[128];
        uint32_t w[32];
        rnd_bytes(buf, sizeof(buf));
        if (t == 0) memset(buf, 0xff, sizeof(buf));
        if (t == 1) memset(buf, 0x00, sizeof(buf));
        if (t == 2) memset(buf, 0x33, sizeof(buf));   /* every coefficient +2 */
        if (t == 3) memset(buf, 0xcc, sizeof(buf));   /* every coefficient -2 */
        memcpy(w, buf, sizeof(w));   /* the state's word view (little-endian) */
        cbd2(f, w);
        memcpy(g, f, sizeof(g));
        cbd2_add(g, w);
        for (int i = 0; i < 256; i++) {
            int x = 0, y = 0;
            for (int j = 0; j < 2; j++) {
                x += (buf[(4 * i + j) / 8] >> ((4 * i + j) % 8)) & 1;
                y += (buf[(4 * i + 2 + j) / 8] >> ((4 * i + 2 + j) % 8)) & 1;
            }
            bad += f[i] != x - y || g[i] != 2 * (x - y);
        }
    }
    report("SamplePolyCBD_2 vs Algorithm 8 bit by bit (set and accumulate)", bad);

    /* stream_mul_acc = SampleNTT (Algorithm 7, through the sponge API) ∘ b */
    bad = 0;
    for (int t = 0; t < RANDOM_N; t++) {
        uint8_t rho[34];
        rnd_bytes(rho, sizeof(rho));
        keccak_ctx_t x;
        shake128_init(&x);
        keccak_absorb(&x, rho, 34);
        shake_finalize(&x);
        int16_t a[256];
        for (int j = 0; j < 256;) {
            uint8_t c[3];
            keccak_squeeze(&x, c, 3);
            const int d1 = c[0] + 256 * (c[1] % 16), d2 = c[1] / 16 + 16 * c[2];
            if (d1 < Q) a[j++] = (int16_t)d1;
            if (d2 < Q && j < 256) a[j++] = (int16_t)d2;
        }
        for (int i = 0; i < 256; i++) g[i] = (int16_t)(rnd() % (Q + 1));
        memset(h, 0, sizeof(h));
        for (int i = 0; i < 128; i++) {
            basemul_acc(h + 2 * i, a[2 * i], a[2 * i + 1], g[2 * i], g[2 * i + 1],
                        zetas[64 + i / 2], zetas_q32[64 + i / 2], i & 1);
        }
        memset(f, 0, sizeof(f));
        stream_mul_acc(&ws.xof, f, rho, rho[32], rho[33], g);
        bad += memcmp(f, h, sizeof(f)) != 0;
    }
    report("stream sampler = SampleNTT (Algorithm 7) through the sponge API, then basemul", bad);
}

/* ---- ACVP --------------------------------------------------------------------- */

static uint8_t ek[MLKEM768_EK_LEN], dk[MLKEM768_DK_LEN], ct[MLKEM768_CT_LEN];
static uint8_t ek2[MLKEM768_EK_LEN + 3], dk2[MLKEM768_DK_LEN + 3], ct2[MLKEM768_CT_LEN + 3];

static void acvp_tests(void)
{
    uint8_t seed[64], h[32], k[32], ss[32], m[32];
    int bad = 0, dirty = 0;
    for (size_t i = 0; i < sizeof(acvp_keygens) / sizeof(acvp_keygens[0]); i++) {
        const struct acvp_keygen *t = &acvp_keygens[i];
        unhex(seed, t->d);
        unhex(seed + 32, t->z);
        memset(&ws, 0x5a, sizeof(ws));
        mlkem768_keygen(&ws, ek, dk, seed);
        dirty += !is_zero(&ws, sizeof(ws));
        uint8_t w[32];
        sha3_256(h, ek, sizeof(ek));
        unhex(w, t->ek_sha3);
        bad += memcmp(h, w, 32) != 0;
        sha3_256(h, dk, sizeof(dk));
        unhex(w, t->dk_sha3);
        bad += memcmp(h, w, 32) != 0;
        if (bad) printf("  keyGen tcId %d mismatch\n", t->tc);
    }
    report("ACVP ML-KEM-768 keyGen, 25 AFT cases (ek, dk digests)", bad);

    bad = 0;
    for (size_t i = 0; i < sizeof(acvp_encaps) / sizeof(acvp_encaps[0]); i++) {
        const struct acvp_encap *t = &acvp_encaps[i];
        uint8_t w[32];
        unhex(ek, t->ek);
        unhex(m, t->m);
        const int rc = mlkem768_encaps(&ws, ct, ss, ek, m);
        dirty += !is_zero(&ws, sizeof(ws));
        sha3_256(h, ct, sizeof(ct));
        unhex(w, t->c_sha3);
        unhex(k, t->k);
        bad += rc != 0 || memcmp(h, w, 32) != 0 || memcmp(ss, k, 32) != 0;
    }
    report("ACVP ML-KEM-768 encapsulation, 4 AFT cases (c digest, K)", bad);

    int bad_ok = 0, bad_rej = 0;
    for (size_t i = 0; i < sizeof(acvp_decaps) / sizeof(acvp_decaps[0]); i++) {
        const struct acvp_decap *t = &acvp_decaps[i];
        unhex(dk, t->dk);
        unhex(ct, t->c);
        unhex(k, t->k);
        memset(&ws, 0xa5, sizeof(ws));
        mlkem768_decaps(&ws, ss, ct, dk);
        dirty += !is_zero(&ws, sizeof(ws));
        const int b = memcmp(ss, k, 32) != 0;
        if (t->valid) bad_ok += b; else bad_rej += b;
        /* implicit rejection is J(z || c) */
        if (!t->valid) {
            keccak_ctx_t x;
            shake256_init(&x);
            keccak_absorb(&x, dk + DK_Z_OFF, 32);
            keccak_absorb(&x, ct, sizeof(ct));
            shake_finalize(&x);
            keccak_squeeze(&x, h, 32);
            bad_rej += memcmp(h, k, 32) != 0;
        }
    }
    report("ACVP ML-KEM-768 decapsulation, 3 valid cases", bad_ok);
    report("ACVP ML-KEM-768 decapsulation, 3 modified-ciphertext cases (implicit rejection = J(z || c))", bad_rej);

    bad = 0;
    for (size_t i = 0; i < sizeof(acvp_ekchecks) / sizeof(acvp_ekchecks[0]); i++) {
        const struct acvp_ekcheck *t = &acvp_ekchecks[i];
        unhex(ek, t->ek);
        rnd_bytes(m, 32);
        const int rc = mlkem768_encaps(&ws, ct, ss, ek, m);
        bad += (rc == 0) != t->valid;
    }
    report("ACVP ML-KEM-768 encapsulationKeyCheck, 2 valid + 2 values >= q (encaps returns -1)", bad);

    bad = 0;
    for (size_t i = 0; i < sizeof(acvp_dkchecks) / sizeof(acvp_dkchecks[0]); i++) {
        const struct acvp_dkcheck *t = &acvp_dkchecks[i];
        unhex(dk, t->dk);
        sha3_256(h, dk + DK_EK_OFF, MLKEM768_EK_LEN);
        bad += (memcmp(h, dk + DK_H_OFF, 32) == 0) != t->valid;
    }
    report("ACVP ML-KEM-768 decapsulationKeyCheck, 1 valid + 1 modified H (H(ek) == h via sha3_256)", bad);
    report("workspace all zero after every call (dirty workspace in)", dirty);
}

/* ---- Go's TestAccumulated ------------------------------------------------------ */

static void accumulated_test(void)
{
    keccak_ctx_t s, o;
    uint8_t seed[64], msg[32], k[32], kk[32], k1[32], out[32], want[32];
    int bad = 0;
    shake128_init(&s);
    shake_finalize(&s);
    shake128_init(&o);
    for (int i = 0; i < ACCUMULATED_N; i++) {
        keccak_squeeze(&s, seed, sizeof(seed));
        mlkem768_keygen(&ws, ek, dk, seed);
        keccak_absorb(&o, ek, sizeof(ek));
        keccak_squeeze(&s, msg, sizeof(msg));
        bad += mlkem768_encaps(&ws, ct, k, ek, msg) != 0;
        keccak_absorb(&o, ct, sizeof(ct));
        keccak_absorb(&o, k, sizeof(k));
        mlkem768_decaps(&ws, kk, ct, dk);
        bad += memcmp(kk, k, 32) != 0;
        keccak_squeeze(&s, ct, sizeof(ct));
        mlkem768_decaps(&ws, k1, ct, dk);
        keccak_absorb(&o, k1, sizeof(k1));
    }
    shake_finalize(&o);
    keccak_squeeze(&o, out, sizeof(out));
    unhex(want, ACCUMULATED_DIGEST);
    bad += memcmp(out, want, 32) != 0;
    char name[128];
    snprintf(name, sizeof(name), "Go crypto/mlkem TestAccumulated, %d iterations (SHAKE128 digest)", ACCUMULATED_N);
    report(name, bad);
}

/* ---- edge cases -------------------------------------------------------------- */

static void rejection_key(uint8_t out[32], const uint8_t *dkp, const uint8_t *c)
{
    keccak_ctx_t x;
    shake256_init(&x);
    keccak_absorb(&x, dkp + DK_Z_OFF, 32);
    keccak_absorb(&x, c, MLKEM768_CT_LEN);
    shake_finalize(&x);
    keccak_squeeze(&x, out, 32);
}

static void edge_tests(void)
{
    uint8_t seed[64], m[32], k[32], ss[32], j[32], ss2[32];
    int bad = 0;

    /* all-zero / all-0xFF seeds and messages round-trip */
    for (int v = 0; v < 2; v++) {
        memset(seed, v ? 0xff : 0x00, sizeof(seed));
        memset(m, v ? 0xff : 0x00, sizeof(m));
        mlkem768_keygen(&ws, ek, dk, seed);
        bad += mlkem768_encaps(&ws, ct, k, ek, m) != 0;
        mlkem768_decaps(&ws, ss, ct, dk);
        bad += memcmp(ss, k, 32) != 0;
        /* all-zero / all-0xFF ciphertexts: implicit rejection */
        for (int c = 0; c < 2; c++) {
            memset(ct, c ? 0xff : 0x00, sizeof(ct));
            mlkem768_decaps(&ws, ss, ct, dk);
            rejection_key(j, dk, ct);
            bad += memcmp(ss, j, 32) != 0;
        }
    }
    report("all-zero / all-0xFF seed and m round-trip; all-zero / all-0xFF c rejected to J(z || c)", bad);

    /* single-bit tampering anywhere in c */
    bad = 0;
    for (int t = 0; t < RANDOM_N; t++) {
        rnd_bytes(seed, 64);
        rnd_bytes(m, 32);
        mlkem768_keygen(&ws, ek, dk, seed);
        mlkem768_encaps(&ws, ct, k, ek, m);
        const size_t pos = t == 0 ? 0 : t == 1 ? C1_BYTES - 1 : t == 2 ? C1_BYTES
                         : t == 3 ? MLKEM768_CT_LEN - 1 : rnd() % MLKEM768_CT_LEN;
        ct[pos] ^= (uint8_t)(1u << (rnd() % 8));
        mlkem768_decaps(&ws, ss, ct, dk);
        rejection_key(j, dk, ct);
        bad += memcmp(ss, j, 32) != 0 || memcmp(ss, k, 32) == 0;
    }
    report("one flipped bit anywhere in c (first / last of c1, c2, random) -> J(z || c)", bad);

    /* dk with 12-bit values >= q in dk_pke and in its copy of t-hat:
     * ByteDecode12 is mod q, so decaps must not change. */
    bad = 0;
    for (int t = 0; t < RANDOM_N / 2 + 1; t++) {
        rnd_bytes(seed, 64);
        rnd_bytes(m, 32);
        mlkem768_keygen(&ws, ek, dk, seed);
        mlkem768_encaps(&ws, ct, k, ek, m);
        memcpy(dk2, dk, sizeof(dk));
        int changed = 0;
        for (unsigned i = 0; i < 2 * K * MLKEM768_N / 2; i++) {
            uint8_t *p = dk2 + 3 * i;
            uint16_t a0 = (uint16_t)((p[0] | (p[1] << 8)) & 0xfff), a1 = (uint16_t)((p[1] >> 4) | (p[2] << 4));
            if (a0 + Q < 4096 && (rnd() & 1)) { a0 += Q; changed++; }
            if (a1 + Q < 4096 && (rnd() & 1)) { a1 += Q; changed++; }
            p[0] = (uint8_t)a0;
            p[1] = (uint8_t)((a0 >> 8) | (a1 << 4));
            p[2] = (uint8_t)(a1 >> 4);
        }
        mlkem768_decaps(&ws, ss, ct, dk2);
        bad += changed == 0 || memcmp(ss, k, 32) != 0;
        ct[rnd() % sizeof(ct)] ^= 1;
        mlkem768_decaps(&ws, ss, ct, dk);
        mlkem768_decaps(&ws, ss2, ct, dk2);
        bad += memcmp(ss, ss2, 32) != 0;
    }
    report("dk with 12-bit values >= q (ByteDecode12 mod q): same K, same rejection key", bad);

    /* ek with a value >= q anywhere: encaps refuses; q - 1 passes */
    bad = 0;
    rnd_bytes(seed, 64);
    mlkem768_keygen(&ws, ek, dk, seed);
    for (int t = 0; t < 8; t++) {
        memcpy(ek2, ek, sizeof(ek));
        const unsigned i = t == 0 ? 0 : t == 1 ? K * MLKEM768_N / 2 - 1 : rnd() % (K * MLKEM768_N / 2);
        const uint16_t v = t & 1 ? 4095 : (t & 2 ? Q : Q - 1);
        uint8_t *p = ek2 + 3 * i;
        if (t & 4) {   /* high coefficient of the pair */
            p[1] = (uint8_t)((p[1] & 0x0f) | (v << 4));
            p[2] = (uint8_t)(v >> 4);
        } else {
            p[0] = (uint8_t)v;
            p[1] = (uint8_t)((p[1] & 0xf0) | (v >> 8));
        }
        const int rc = mlkem768_encaps(&ws, ct, k, ek2, m);
        bad += rc != (v >= Q ? -1 : 0);
    }
    report("ek with 4095 / q at the first, last and random coefficients refused; q - 1 accepted", bad);

    /* unaligned buffers, ss over ct / dk, dirty workspace */
    bad = 0;
    for (int t = 0; t < 4; t++) {
        rnd_bytes(seed, 64);
        rnd_bytes(m, 32);
        uint8_t *uek = ek2 + 1 + (t % 3), *udk = dk2 + 3 - (t % 3);
        memset(&ws, t * 0x33, sizeof(ws));
        mlkem768_keygen(&ws, uek, udk, seed);
        mlkem768_keygen(&ws, ek, dk, seed);
        bad += memcmp(uek, ek, sizeof(ek)) != 0 || memcmp(udk, dk, sizeof(dk)) != 0;
        uint8_t *uct = ct2 + (t % 3) + 1;
        mlkem768_encaps(&ws, uct, k, uek, m);
        mlkem768_decaps(&ws, ss, uct, udk);
        bad += memcmp(ss, k, 32) != 0;
        /* ss over the first bytes of ct, then over dk */
        mlkem768_decaps(&ws, uct, uct, udk);
        bad += memcmp(uct, k, 32) != 0;
        mlkem768_encaps(&ws, uct, k, uek, m);
        mlkem768_decaps(&ws, udk + 100, uct, udk);
        bad += memcmp(udk + 100, k, 32) != 0;
    }
    report("unaligned ek / dk / ct, ss written over ct or dk, dirty workspace", bad);
}

int main(void)
{
    printf("mlkem768_ws_t: %u bytes\n", (unsigned)sizeof(mlkem768_ws_t));
    internal_tests();
    acvp_tests();
    accumulated_test();
    edge_tests();
    if (fails == 0) {
        printf("\nALL OK\n");
        return 0;
    }
    printf("\n%d FAILURES\n", fails);
    return 1;
}
