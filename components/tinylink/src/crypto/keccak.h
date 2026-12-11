// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)
//
// Keccak-f[1600] and the FIPS 202 functions ML-KEM-768 needs: SHA3-256,
// SHA3-512, SHAKE128 and SHAKE256, one-shot and incremental (absorb any
// number of times, finalize once, squeeze any number of times). Written
// in-tree on purpose: SHA-3 is compiled out of the IDF's mbedTLS (it
// stays out) and the ESP32's SHA accelerator has no SHA-3.
//
// The state is the 200-byte FIPS 202 state string: byte i is bit 8i..8i+7
// of S (FIPS 202 §3.1.2), i.e. lane x + 5y is the little-endian u64 at
// bytes 8(x + 5y). Both build targets (x86-64 / AArch64 hosts, the
// Xtensa LX6) are little-endian, so the byte, word and lane views of the
// union are the same string; keccak.c refuses to build otherwise. Callers
// that sample straight out of the rate (mlkem768.c) read `s.b` directly.
//
// Not thread-safe per context; contexts hold no pointers and may be
// copied. Every function zeroes its named stack temporaries
// (tl_secure_zero); a context's state is the caller's to scrub. What the
// compiler spills is not scrubbed, as for the rest of crypto/
// (docs/SECURITY-MODEL.md): after a permutation keccak_f1600's frame
// still holds five words — copies of column parities of the last round's
// input, 160 bits of a function of the state — and keccak_absorb's
// unaligned-input path the last input word it copied (no caller in the
// firmware absorbs a secret from an unaligned address).

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KECCAK_STATE_BYTES  200

/* Rates (bytes) = 200 - 2·(security strength / 8), FIPS 202 §5.2, §6. */
#define SHA3_256_RATE       136
#define SHA3_512_RATE        72
#define SHAKE128_RATE       168
#define SHAKE256_RATE       136

/* Domain separation + the first bit of pad10*1, as one byte (FIPS 202
 * §6.1 / §6.2: SHA3 appends 01, SHAKE appends 1111, both LSB first). */
#define KECCAK_DS_SHA3     0x06
#define KECCAK_DS_SHAKE    0x1f

typedef union keccak_state {
    uint64_t q[25];
    uint32_t w[50];
    uint8_t  b[KECCAK_STATE_BYTES];
} keccak_state_t;

typedef struct keccak_ctx {
    keccak_state_t s;
    uint32_t rate;   /* bytes per block */
    uint32_t pos;    /* absorbing: bytes XORed into the current block;
                      * squeezing: bytes of the current block handed out */
} keccak_ctx_t;

/* Keccak-f[1600] (Keccak-p[1600, 24], FIPS 202 §3.3–3.4) in place. */
void keccak_f1600(keccak_state_t *s);

/* Sponge over Keccak-f[1600]. rate: one of the *_RATE values above (any
 * multiple of 8 below 200 works). */
void keccak_init(keccak_ctx_t *c, uint32_t rate);
void keccak_absorb(keccak_ctx_t *c, const uint8_t *in, size_t len);
/* Pads with ds (KECCAK_DS_*) ... 0x80 and permutes; from here on only
 * keccak_squeeze may be called (until keccak_init). */
void keccak_finalize(keccak_ctx_t *c, uint8_t ds);
void keccak_squeeze(keccak_ctx_t *c, uint8_t *out, size_t len);

static inline void shake128_init(keccak_ctx_t *c) { keccak_init(c, SHAKE128_RATE); }
static inline void shake256_init(keccak_ctx_t *c) { keccak_init(c, SHAKE256_RATE); }
static inline void shake_finalize(keccak_ctx_t *c) { keccak_finalize(c, KECCAK_DS_SHAKE); }

/* One-shot functions (context on the stack, scrubbed before return). */
void sha3_256(uint8_t out[32], const uint8_t *in, size_t len);
void sha3_512(uint8_t out[64], const uint8_t *in, size_t len);
void shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);
void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

#ifdef __cplusplus
}
#endif
