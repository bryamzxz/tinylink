// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)

#include "tinylink_bench.h"

#if CONFIG_TINYLINK_BENCH_AEAD

#include <stdint.h>
#include <string.h>

#include "esp_cpu.h"
#include "esp_log.h"
#include "esp_timer.h"

#include "crypto/chacha20.h"
#include "crypto/chacha20poly1305.h"
#include "crypto/curve25519.h"

static const char *TAG = "bench-aead";

/* 4-byte aligned so a future aligned-load optimization isn't penalized
 * by stack/BSS chance alignment when reading these. The current
 * implementation does byte-by-byte loads regardless, so this is
 * forward-looking only. */
static uint8_t __attribute__((aligned(4))) s_key[CHACHA20POLY1305_KEY_LEN];
static uint8_t __attribute__((aligned(4))) s_nonce[CHACHA20POLY1305_NONCE_LEN];
static uint8_t __attribute__((aligned(4))) s_aad[16];

/* Largest payload + tag. 1500 = WG-typical MTU minus headers; we
 * intentionally bench at the carrier MTU rather than 1280 because that
 * matches the worst case the data path has to sustain. */
#define BENCH_MAX_PT 1500
static uint8_t __attribute__((aligned(4))) s_pt [BENCH_MAX_PT];
static uint8_t __attribute__((aligned(4))) s_ct [BENCH_MAX_PT + CHACHA20POLY1305_TAG_LEN];
static uint8_t __attribute__((aligned(4))) s_dec[BENCH_MAX_PT];

static void bench_one(const char *label, size_t mlen, uint32_t iters)
{
    /* Encrypt loop. Keep nonce constant across iterations: we're
     * measuring AEAD throughput, not key-schedule churn. */
    int64_t t0 = esp_timer_get_time();
    for (uint32_t i = 0; i < iters; ++i) {
        chacha20poly1305_encrypt(s_ct, s_pt, mlen,
                                 s_aad, sizeof(s_aad),
                                 s_key, s_nonce);
    }
    int64_t t1 = esp_timer_get_time();

    /* Decrypt loop on the ciphertext we just produced. Same iterations
     * so the two numbers are directly comparable. */
    int rc = 0;
    int64_t t2 = esp_timer_get_time();
    for (uint32_t i = 0; i < iters; ++i) {
        rc |= chacha20poly1305_decrypt(s_dec, s_ct, mlen + CHACHA20POLY1305_TAG_LEN,
                                       s_aad, sizeof(s_aad),
                                       s_key, s_nonce);
    }
    int64_t t3 = esp_timer_get_time();

    int64_t enc_us = t1 - t0;
    int64_t dec_us = t3 - t2;

    /* µs per call with one decimal — printed as integer.fraction so we
     * don't drag in printf %f. */
    uint32_t enc_ns_per_call = (uint32_t)((enc_us * 1000) / iters);
    uint32_t dec_ns_per_call = (uint32_t)((dec_us * 1000) / iters);
    uint32_t enc_ns_per_byte = (uint32_t)((enc_us * 1000) / iters / mlen);
    uint32_t dec_ns_per_byte = (uint32_t)((dec_us * 1000) / iters / mlen);
    /* MB/s = bytes / µs. (mlen * iters) / total_us = bytes/µs = MB/s. */
    uint32_t enc_mbps = (uint32_t)((uint64_t)mlen * iters / (uint64_t)enc_us);
    uint32_t dec_mbps = (uint32_t)((uint64_t)mlen * iters / (uint64_t)dec_us);

    /* enc_us / dec_us are int64_t per esp_timer_get_time(); for benches
     * with iters ≤ 10_000 and per-call cost ≲ 1 ms the totals stay well
     * under 2^31 µs (~36 min), so a long cast is safe and avoids %lld. */
    ESP_LOGI(TAG,
             "%-7s mlen=%4u iters=%4u | enc %ld us total, %u ns/call, %u ns/B, %u MB/s | dec %ld us total, %u ns/call, %u ns/B, %u MB/s | dec_rc=%d",
             label, (unsigned)mlen, (unsigned)iters,
             (long)enc_us, (unsigned)enc_ns_per_call, (unsigned)enc_ns_per_byte, (unsigned)enc_mbps,
             (long)dec_us, (unsigned)dec_ns_per_call, (unsigned)dec_ns_per_byte, (unsigned)dec_mbps,
             rc);
}

/* Cold-cache variant (2026-09): between timed calls, read 64 KiB of the
 * app's flash-mapped text through the cache (the ESP32 has a 32 KiB
 * flash cache per core, so this evicts everything), then time ONE
 * encrypt / decrypt. This is what a WG packet costs after TLS / WiFi
 * code has run in between — the case CONFIG_TINYLINK_CRYPTO_IN_IRAM
 * targets; the hot loop above cannot show it. */
#define BENCH_EVICT_BYTES (64 * 1024)
static uint32_t evict_flash_cache(void)
{
    /* 0x400D0000 is the IROM (flash text) mapping base on the ESP32;
     * the app text is ≥ 600 KiB, so 64 KiB from the base is always
     * mapped. Volatile so the reads are not folded away. */
    const volatile uint32_t *p = (const volatile uint32_t *)0x400D0000;
    uint32_t sink = 0;
    for (size_t i = 0; i < BENCH_EVICT_BYTES / 4; i += 8) {   /* one word per 32-B line */
        sink += p[i];
    }
    return sink;
}

static void bench_cold(const char *label, size_t mlen, uint32_t iters)
{
    int64_t enc_us = 0, dec_us = 0;
    uint32_t sink = 0;
    int rc = 0;
    for (uint32_t i = 0; i < iters; ++i) {
        sink += evict_flash_cache();
        int64_t t0 = esp_timer_get_time();
        chacha20poly1305_encrypt(s_ct, s_pt, mlen, s_aad, sizeof(s_aad), s_key, s_nonce);
        enc_us += esp_timer_get_time() - t0;
        sink += evict_flash_cache();
        t0 = esp_timer_get_time();
        rc |= chacha20poly1305_decrypt(s_dec, s_ct, mlen + CHACHA20POLY1305_TAG_LEN,
                                       s_aad, sizeof(s_aad), s_key, s_nonce);
        dec_us += esp_timer_get_time() - t0;
    }
    ESP_LOGI(TAG, "%-7s mlen=%4u iters=%4u COLD | enc %u us/call | dec %u us/call | dec_rc=%d sink=%u",
             label, (unsigned)mlen, (unsigned)iters,
             (unsigned)(enc_us / iters), (unsigned)(dec_us / iters), rc, (unsigned)sink);
}

/* The keystream half of the MTU number alone (round 1.3.3, C4), so the
 * ChaCha20 and Poly1305 shares can be told apart across builds. */
static void bench_chacha20(size_t mlen, uint32_t iters)
{
    struct chacha20_ctx ctx;
    int64_t t0 = esp_timer_get_time();
    for (uint32_t i = 0; i < iters; ++i) {
        chacha20_init(&ctx, s_key, i);
        chacha20(&ctx, s_ct, s_pt, (uint32_t)mlen);
    }
    int64_t us = esp_timer_get_time() - t0;
    ESP_LOGI(TAG, "chacha20 mlen=%4u iters=%4u | %u ns/call, %u ns/B",
             (unsigned)mlen, (unsigned)iters,
             (unsigned)((us * 1000) / iters), (unsigned)((us * 1000) / iters / mlen));
}

esp_err_t tinylink_bench_aead(void)
{
    /* Fixed inputs: we want bit-identical work across builds so two
     * runs differ only by code, not by entropy. */
    for (int i = 0; i < (int)sizeof(s_key);   ++i) s_key[i]   = (uint8_t)i;
    for (int i = 0; i < (int)sizeof(s_nonce); ++i) s_nonce[i] = (uint8_t)(0xa0 + i);
    for (int i = 0; i < (int)sizeof(s_aad);   ++i) s_aad[i]   = (uint8_t)(0xc0 + i);
    for (int i = 0; i < BENCH_MAX_PT;         ++i) s_pt[i]    = (uint8_t)(i & 0xff);

    /* Round-trip sanity on the largest size before timing — a regression
     * that breaks correctness must not be reported as "faster". */
    chacha20poly1305_encrypt(s_ct, s_pt, BENCH_MAX_PT,
                             s_aad, sizeof(s_aad),
                             s_key, s_nonce);
    int rc = chacha20poly1305_decrypt(s_dec, s_ct, BENCH_MAX_PT + CHACHA20POLY1305_TAG_LEN,
                                      s_aad, sizeof(s_aad),
                                      s_key, s_nonce);
    if (rc != 0 || memcmp(s_dec, s_pt, BENCH_MAX_PT) != 0) {
        ESP_LOGE(TAG, "round-trip mismatch — bench aborted");
        return ESP_FAIL;
    }

    /* RFC 8439 §2.8.2 known answer (2026-09): the Xtensa build uses inline
     * SAR/SRC asm in ChaCha20 and Poly1305 that the host KATs cannot
     * exercise; this is the on-device oracle for it. */
    {
        static const uint8_t k[32] = {
            0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
            0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f };
        static const uint8_t n12[12] = { 0x07,0,0,0,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47 };
        static const uint8_t ad[12]  = { 0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7 };
        static const char    pt[]    = "Ladies and Gentlemen of the class of '99: If I could offer you "
                                       "only one tip for the future, sunscreen would be it.";
        static const uint8_t ct_head[16] = { 0xd3,0x1a,0x8d,0x34,0x64,0x8e,0x60,0xdb,0x7b,0x86,0xaf,0xbc,0x53,0xef,0x7e,0xc2 };
        static const uint8_t tag[16] = { 0x1a,0xe1,0x0b,0x59,0x4f,0x09,0xe2,0x6a,0x7e,0x90,0x2e,0xcb,0xd0,0x60,0x06,0x91 };
        uint8_t out[114 + 16];
        chacha20poly1305_encrypt(out, (const uint8_t *)pt, 114, ad, sizeof(ad), k, n12);
        bool ok = memcmp(out, ct_head, 16) == 0 && memcmp(out + 114, tag, 16) == 0;
        /* Both ChaCha20 paths (round 1.3.3, C4): word-aligned buffers take
         * the fused block → XOR loop for every full block, others the
         * keystream + byte-assembly one; the tag covers every ciphertext
         * byte. The 1500-B round trip above cannot tell: it decrypts with
         * the same keystream it encrypted with. */
        memcpy(s_pt, pt, 114);
        chacha20poly1305_encrypt(s_ct, s_pt, 114, ad, sizeof(ad), k, n12);
        const bool ok_al = memcmp(s_ct, ct_head, 16) == 0 && memcmp(s_ct + 114, tag, 16) == 0;
        memmove(s_pt + 1, s_pt, 114);
        chacha20poly1305_encrypt(s_ct + 3, s_pt + 1, 114, ad, sizeof(ad), k, n12);
        const bool ok_un = memcmp(s_ct + 3, ct_head, 16) == 0 && memcmp(s_ct + 3 + 114, tag, 16) == 0;
        ESP_LOGI(TAG, "RFC 8439 2.8.2 KAT: %s (aligned %s, unaligned %s)", ok ? "OK" : "MISMATCH",
                 ok_al ? "OK" : "MISMATCH", ok_un ? "OK" : "MISMATCH");
        ok = ok && ok_al && ok_un;
        for (int i = 0; i < BENCH_MAX_PT; ++i) s_pt[i] = (uint8_t)(i & 0xff);
        if (!ok) return ESP_FAIL;
    }

    ESP_LOGI(TAG, "round-trip OK; starting timed loops");

    /* Iteration counts chosen so each phase runs ~250-500 ms on the
     * existing baseline (~1.5 MB/s order of magnitude on ESP32 LX6
     * for software ChaCha20-Poly1305). Tune if the numbers come back
     * outside that band. */
    bench_one("small",   64,  4000);
    bench_one("mtu",   1500,   500);
    bench_cold("cold", 64, 50);
    bench_cold("cold", 1500, 50);
    bench_chacha20(1500, 500);

    return ESP_OK;
}

/* X25519 (round 1.3.3, C6). RFC 7748 §5.2 vector 1 through the shim
 * first: on the device it is the only oracle for the Xtensa asm in the
 * field multiplication (mull / muluh / src with SAR = 28), which the host
 * KATs never compile. Then the time per scalarmult, and a timing probe:
 * CCOUNT cycles for eight scalar/point pairs, 3 runs each. The field code
 * has no secret-dependent branch or address (round 1.3.3 notes); what
 * this probes is the rest — the multiplier's latency is not documented
 * as constant (REFERENCE.md, "Multiplier timing is unspecified"). The
 * runs are not interrupt-free (the 100 Hz FreeRTOS tick lands once or
 * twice per scalarmult, Wi-Fi may), so the spread across inputs (of the
 * per-input minimum) is reported next to the jitter of one input against
 * itself; an operand-dependent multiplier would show as a spread well
 * above that jitter. Run the same build twice to see the noise floor. */
esp_err_t tinylink_bench_x25519(void)
{
    static const char *TAG_X = "bench-x25519";
    static const uint8_t k[32] = {
        0xa5,0x46,0xe3,0x6b,0xf0,0x52,0x7c,0x9d,0x3b,0x16,0x15,0x4b,0x82,0x46,0x5e,0xdd,
        0x62,0x14,0x4c,0x0a,0xc1,0xfc,0x5a,0x18,0x50,0x6a,0x22,0x44,0xba,0x44,0x9a,0xc4 };
    static const uint8_t u[32] = {
        0xe6,0xdb,0x68,0x67,0x58,0x30,0x30,0xdb,0x35,0x94,0xc1,0xa4,0x24,0xb1,0x5f,0x7c,
        0x72,0x66,0x24,0xec,0x26,0xb3,0x35,0x3b,0x10,0xa9,0x03,0xa6,0xd0,0xab,0x1c,0x4c };
    static const uint8_t want[32] = {
        0xc3,0xda,0x55,0x37,0x9d,0xe9,0xc6,0x90,0x8e,0x94,0xea,0x4d,0xf2,0x8d,0x08,0x4f,
        0x32,0xec,0xcf,0x03,0x49,0x1c,0x71,0xf7,0x54,0xb4,0x07,0x55,0x77,0xa2,0x85,0x52 };
    uint8_t q[32], sk[32], pt[32];

    int rc = curve25519_scalarmult(q, k, u);
    const bool ok = rc == 0 && memcmp(q, want, 32) == 0;
    ESP_LOGI(TAG_X, "RFC 7748 5.2 KAT: %s", ok ? "OK" : "MISMATCH");
    if (!ok) return ESP_FAIL;

    const uint32_t iters = 10;
    int64_t t0 = esp_timer_get_time();
    for (uint32_t i = 0; i < iters; ++i) {
        rc |= curve25519_scalarmult(q, k, u);
    }
    const int64_t us = esp_timer_get_time() - t0;
    ESP_LOGI(TAG_X, "scalarmult iters=%u | %u us/call rc=%d",
             (unsigned)iters, (unsigned)(us / iters), rc);

    /* Inputs: zero / all-ones / alternating scalars (clamped inside),
     * the base point, the RFC point, an all-ones (non-canonical) u. */
    uint32_t cmin = UINT32_MAX, cmax = 0, jitter = 0;
    for (int v = 0; v < 8; ++v) {
        for (int i = 0; i < 32; ++i) {
            sk[i] = v == 0 ? 0x00 : v == 1 ? 0xff : v == 2 ? 0x55 : (uint8_t)(k[i] * (v + 1) + i);
            pt[i] = v == 3 ? (i == 0 ? 9 : 0) : v == 4 ? 0xff : (uint8_t)(u[i] ^ (uint8_t)(v * 37));
        }
        pt[31] &= v == 4 ? 0xff : 0x7f;
        uint32_t best = UINT32_MAX, worst = 0;
        for (int r = 0; r < 3; ++r) {
            const uint32_t c0 = esp_cpu_get_cycle_count();
            (void)curve25519_scalarmult(q, sk, pt);
            const uint32_t c = esp_cpu_get_cycle_count() - c0;
            if (c < best) best = c;
            if (c > worst) worst = c;
        }
        if (best < cmin) cmin = best;
        if (best > cmax) cmax = best;
        if (worst - best > jitter) jitter = worst - best;
        ESP_LOGI(TAG_X, "input %d: %u..%u cycles", v, (unsigned)best, (unsigned)worst);
    }
    ESP_LOGI(TAG_X, "timing probe: per-input minimum %u..%u, spread %u cycles over 8 inputs; "
             "same-input jitter up to %u cycles",
             (unsigned)cmin, (unsigned)cmax, (unsigned)(cmax - cmin), (unsigned)jitter);
    return ESP_OK;
}

#endif /* CONFIG_TINYLINK_BENCH_AEAD */

#if CONFIG_TINYLINK_BENCH_MLKEM

/* ML-KEM-768 (crypto/mlkem768.c, CONFIG_TINYLINK_BENCH_MLKEM). Lines, in
 * order (tag bench-mlkem):
 *   ws <n> B
 *   KAT keygen ACVP tcId 26 (SHA3-256 of ek, dk): OK
 *   KAT Go TestAccumulated x100 (keygen, encaps, decaps, rejection): OK
 *   <op> cycles min..max over N, <us> us     (keygen, encaps, decaps
 *                                             valid / invalid)
 *   stack <op> <n> B                          (below the caller's sp)
 *   decaps input <i>: <min>..<max> cycles     (8 ciphertexts, 3 runs)
 *   decaps timing probe: per-input minimum a..b, spread s; jitter j
 *   done in <ms> ms
 * Each timed call runs with this core's interrupts masked (a few ms per
 * call; nothing else is up yet), so a cycle count is the call's own; flash
 * cache misses still differ between runs, hence the min..max. The stack
 * depth comes from a fresh task whose stack below its sp is repainted
 * before the call and scanned after it (interrupts masked again), so it
 * is the call's frames and register spills only: a task budget adds the
 * per-task overhead tools/stack_worst.py states (368 B). The probe: the
 * same dk, eight ciphertexts (two valid, single-bit / single-byte
 * tampered, all-0, all-1, pseudo-random); decaps has no data-dependent
 * branch or index, so the per-input minima should agree to within the
 * same-input jitter. Encaps is compiled in for this (CMakeLists.txt:
 * MLKEM768_WITH_ENCAPS on mlkem768.c and this file). */

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "esp_cpu.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "crypto/keccak.h"
#include "crypto/mlkem768.h"

#ifndef MLKEM768_WITH_ENCAPS
#error "CONFIG_TINYLINK_BENCH_MLKEM: build mlkem768.c and this file with MLKEM768_WITH_ENCAPS"
#endif

static const char *TAG_K = "bench-mlkem";

static mlkem768_ws_t s_ws;
static uint8_t s_ek[MLKEM768_EK_LEN], s_dk[MLKEM768_DK_LEN];
static uint8_t s_ct[MLKEM768_CT_LEN], s_ct2[MLKEM768_CT_LEN];
static uint8_t s_ss[MLKEM768_SS_LEN], s_ss2[MLKEM768_SS_LEN];

/* NIST ACVP-Server ML-KEM-keyGen-FIPS203 internalProjection.json, tcId 26
 * (the first ML-KEM-768 case): d || z, and SHA3-256 of its ek and dk —
 * the same values as tools/test/mlkem768_kat.h. */
static const uint8_t k_seed[64] = {
    0x66,0x2f,0x99,0x1d,0x44,0xc8,0x4d,0x25,0x80,0xdd,0x89,0x39,0x39,0x68,0xec,0x2d,
    0xdd,0x33,0xb9,0x05,0x19,0x5c,0x35,0x96,0xec,0x52,0x93,0xcd,0x71,0x4f,0x78,0xcb,
    0xc8,0x43,0xf5,0x58,0x3d,0x31,0xb7,0x59,0x3c,0x28,0x85,0x9d,0xa3,0xa1,0x27,0x76,
    0x4d,0x12,0x43,0x52,0xb6,0xa7,0xcc,0x5b,0x87,0xd7,0x4f,0xfc,0x22,0x89,0x4e,0x05 };
static const uint8_t k_ek_sha3[32] = {
    0xfc,0x9c,0xb4,0x0f,0x71,0xa8,0xc3,0xd4,0x22,0x87,0x01,0x2f,0xa2,0x24,0xbb,0xa2,
    0x34,0xce,0x4c,0xa6,0x19,0xb7,0x2a,0x9a,0x56,0x41,0xe6,0x10,0xeb,0xb8,0x71,0xe5 };
static const uint8_t k_dk_sha3[32] = {
    0x9a,0x9a,0xd7,0xb1,0xd3,0x49,0xae,0xbd,0x64,0x27,0x2a,0x4a,0x9a,0x7d,0xec,0xa3,
    0x0d,0x83,0xb4,0xbe,0x65,0xce,0x04,0x68,0xf8,0x72,0x95,0x02,0x5b,0xfb,0x4d,0xef };
/* Go crypto/mlkem TestAccumulated (mlkem_test.go), 100 iterations: the
 * SHAKE128 digest of every ek, ct, K and rejection K (test_mlkem768.c). */
static const uint8_t k_acc100[32] = {
    0x11,0x14,0xb1,0xb6,0x69,0x9e,0xd1,0x91,0x73,0x4f,0xa3,0x39,0x37,0x6a,0xfa,0x7e,
    0x28,0x5c,0x9e,0x6a,0xcf,0x6f,0xf0,0x17,0x7d,0x34,0x66,0x96,0xce,0x56,0x44,0x15 };

static bool kat_accumulated(void)
{
    keccak_ctx_t s, o;
    uint8_t seed[64], msg[32], out[32];
    bool ok = true;
    shake128_init(&s);
    shake_finalize(&s);
    shake128_init(&o);
    for (int i = 0; i < 100; i++) {
        keccak_squeeze(&s, seed, sizeof(seed));
        mlkem768_keygen(&s_ws, s_ek, s_dk, seed);
        keccak_absorb(&o, s_ek, sizeof(s_ek));
        keccak_squeeze(&s, msg, sizeof(msg));
        ok &= mlkem768_encaps(&s_ws, s_ct, s_ss, s_ek, msg) == 0;
        keccak_absorb(&o, s_ct, sizeof(s_ct));
        keccak_absorb(&o, s_ss, sizeof(s_ss));
        mlkem768_decaps(&s_ws, s_ss2, s_ct, s_dk);
        ok &= memcmp(s_ss, s_ss2, 32) == 0;
        keccak_squeeze(&s, s_ct, sizeof(s_ct));
        mlkem768_decaps(&s_ws, s_ss2, s_ct, s_dk);
        keccak_absorb(&o, s_ss2, sizeof(s_ss2));
    }
    shake_finalize(&o);
    keccak_squeeze(&o, out, sizeof(out));
    return ok && memcmp(out, k_acc100, 32) == 0;
}

enum { OP_EMPTY, OP_KEYGEN, OP_ENCAPS, OP_DECAPS, OP_DECAPS_BAD, OP_COUNT };
static const char *const k_op_name[OP_COUNT] = {
    "empty", "keygen", "encaps", "decaps valid", "decaps invalid" };
static const uint8_t k_msg[32] = { 0x6d, 0x6c, 0x6b, 0x65, 0x6d };

static void __attribute__((noinline)) run_op(int op)
{
    switch (op) {
    case OP_KEYGEN: mlkem768_keygen(&s_ws, s_ek, s_dk, k_seed); break;
    case OP_ENCAPS: (void)mlkem768_encaps(&s_ws, s_ct, s_ss, s_ek, k_msg); break;
    case OP_DECAPS: mlkem768_decaps(&s_ws, s_ss2, s_ct, s_dk); break;
    case OP_DECAPS_BAD: mlkem768_decaps(&s_ws, s_ss2, s_ct2, s_dk); break;
    default: __asm__ volatile("" ::: "memory"); break;
    }
}

static uint32_t timed_op(int op, int64_t *us)
{
    portDISABLE_INTERRUPTS();
    const int64_t t0 = esp_timer_get_time();
    const uint32_t c0 = esp_cpu_get_cycle_count();
    run_op(op);
    const uint32_t c = esp_cpu_get_cycle_count() - c0;
    *us = esp_timer_get_time() - t0;
    portENABLE_INTERRUPTS();
    return c;
}

static volatile int s_stk_op, s_stk_done;
static volatile uint32_t s_stk_depth;

static void stack_task(void *arg)
{
    (void)arg;
    uint32_t sp;
    __asm__ volatile("mov %0, a1" : "=r"(sp));
    portDISABLE_INTERRUPTS();
    /* Repaint below sp (the task's initial context frame left bytes
     * there). Inline, no call: a callee's frame would be below sp. */
    volatile uint32_t *const base = (volatile uint32_t *)pxTaskGetStackStart(NULL);
    for (volatile uint32_t *w = base; (uint32_t)(uintptr_t)w < sp; w++) {
        *w = 0xa5a5a5a5u;
    }
    run_op(s_stk_op);
    const volatile uint32_t *w = base;
    while (*w == 0xa5a5a5a5u) {
        w++;
    }
    portENABLE_INTERRUPTS();
    s_stk_depth = sp - (uint32_t)(uintptr_t)w;
    s_stk_done = 1;
    vTaskDelete(NULL);
}

static uint32_t stack_of(int op)
{
    s_stk_op = op;
    s_stk_done = 0;
    if (xTaskCreatePinnedToCore(stack_task, "mlkem_stk", 4096, NULL, uxTaskPriorityGet(NULL) + 1,
                                NULL, xPortGetCoreID()) != pdPASS) {
        return 0;
    }
    while (!s_stk_done) {
        vTaskDelay(1);
    }
    return s_stk_depth;
}

esp_err_t tinylink_bench_mlkem(void)
{
    const int64_t t_start = esp_timer_get_time();
    uint8_t h[32];
    ESP_LOGI(TAG_K, "ws %u B", (unsigned)sizeof(s_ws));

    mlkem768_keygen(&s_ws, s_ek, s_dk, k_seed);
    sha3_256(h, s_ek, sizeof(s_ek));
    bool ok = memcmp(h, k_ek_sha3, 32) == 0;
    sha3_256(h, s_dk, sizeof(s_dk));
    ok = ok && memcmp(h, k_dk_sha3, 32) == 0;
    ESP_LOGI(TAG_K, "KAT keygen ACVP tcId 26 (SHA3-256 of ek, dk): %s", ok ? "OK" : "MISMATCH");
    const bool ok_acc = kat_accumulated();
    ESP_LOGI(TAG_K, "KAT Go TestAccumulated x100 (keygen, encaps, decaps, rejection): %s",
             ok_acc ? "OK" : "MISMATCH");
    if (!ok || !ok_acc) {
        return ESP_FAIL;
    }

    /* the timed key pair, a valid ciphertext and a tampered one */
    run_op(OP_KEYGEN);
    run_op(OP_ENCAPS);
    memcpy(s_ct2, s_ct, sizeof(s_ct2));
    s_ct2[MLKEM768_CT_LEN / 2] ^= 0x10;
    run_op(OP_DECAPS);
    if (memcmp(s_ss, s_ss2, 32) != 0) {
        ESP_LOGE(TAG_K, "decaps(encaps) mismatch — bench aborted");
        return ESP_FAIL;
    }

    for (int op = OP_KEYGEN; op < OP_COUNT; op++) {
        const int runs = 6;
        uint32_t cmin = UINT32_MAX, cmax = 0;
        int64_t us_at_min = 0;
        for (int r = 0; r < runs; r++) {
            int64_t us;
            const uint32_t c = timed_op(op, &us);
            if (c < cmin) {
                cmin = c;
                us_at_min = us;
            }
            if (c > cmax) cmax = c;
        }
        ESP_LOGI(TAG_K, "%-14s %u..%u cycles over %d, %ld us", k_op_name[op], (unsigned)cmin,
                 (unsigned)cmax, runs, (long)us_at_min);
    }

    for (int op = OP_EMPTY; op < OP_COUNT; op++) {
        ESP_LOGI(TAG_K, "stack %-14s %u B", k_op_name[op], (unsigned)stack_of(op));
    }

    /* timing probe over ciphertexts, same dk (s_ct is valid for s_ss) */
    uint32_t pmin = UINT32_MAX, pmax = 0, jitter = 0;
    bool ok_probe = true;
    for (int v = 0; v < 8; v++) {
        if (v == 1) {
            static const uint8_t m1[32] = { 0xff, 0x00, 0x5a };
            (void)mlkem768_encaps(&s_ws, s_ct2, s_ss, s_ek, m1);
        } else if (v != 0) {
            memcpy(s_ct2, s_ct, sizeof(s_ct2));
            for (int i = 0; i < MLKEM768_CT_LEN; i++) {
                switch (v) {
                case 2: s_ct2[i] ^= (uint8_t)(i == 0); break;
                case 3: s_ct2[i] ^= (uint8_t)(i == MLKEM768_CT_LEN - 1 ? 0x80 : 0); break;
                case 4: s_ct2[i] = (uint8_t)(s_ct2[i] + (i == 700)); break;
                case 5: s_ct2[i] = 0x00; break;
                case 6: s_ct2[i] = 0xff; break;
                default: s_ct2[i] = (uint8_t)(i * 167 + 13); break;
                }
            }
        } else {
            memcpy(s_ct2, s_ct, sizeof(s_ct2));
        }
        uint32_t best = UINT32_MAX, worst = 0;
        for (int r = 0; r < 3; r++) {
            int64_t us;
            const uint32_t c = timed_op(OP_DECAPS_BAD, &us);
            if (c < best) best = c;
            if (c > worst) worst = c;
        }
        if (v <= 1) {
            ok_probe &= memcmp(s_ss, s_ss2, 32) == 0;   /* the two valid ones */
        }
        if (best < pmin) pmin = best;
        if (best > pmax) pmax = best;
        if (worst - best > jitter) jitter = worst - best;
        ESP_LOGI(TAG_K, "decaps input %d: %u..%u cycles", v, (unsigned)best, (unsigned)worst);
    }
    ESP_LOGI(TAG_K, "decaps timing probe: per-input minimum %u..%u, spread %u cycles over 8 "
             "ciphertexts; same-input jitter up to %u cycles%s",
             (unsigned)pmin, (unsigned)pmax, (unsigned)(pmax - pmin), (unsigned)jitter,
             ok_probe ? "" : " (a valid ciphertext MISMATCHED)");
    ESP_LOGI(TAG_K, "done in %ld ms", (long)((esp_timer_get_time() - t_start) / 1000));
    return ok_probe ? ESP_OK : ESP_FAIL;
}

#endif /* CONFIG_TINYLINK_BENCH_MLKEM */
