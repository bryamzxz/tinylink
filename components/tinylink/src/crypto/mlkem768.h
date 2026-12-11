// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)
//
// ML-KEM-768 (FIPS 203, August 2024): key generation and decapsulation
// for the initiator side of Tailscale's hybrid WireGuard handshake (Noise
// IKhfs + ML-KEM-768), plus encapsulation for tests and benches.
//
// Memory: no heap, no VLAs, no recursion. Everything bigger than a few
// words lives in the caller's mlkem768_ws_t (its size is visible here so
// it can be static or embedded); the peak stack of each call, Keccak
// included, is bounded at 1 KiB (measured numbers in mlkem768.c). Each
// call leaves the workspace and every named stack temporary that held a
// secret zeroed (tl_secure_zero; the sampler's candidates and matrix
// indices are public and stay). Compiler spills below the caller's stack
// pointer are not scrubbed (docs/SECURITY-MODEL.md, as for X25519):
// measured after a call, a few words of Keccak column parities and of
// noise coefficients, no chunk of d, z, the secret vector, m', the
// re-encryption coins or the shared secret.
//
// Concurrency: one call at a time per workspace (the caller's lock);
// calls on distinct workspaces are independent. No global state.
//
// Buffers: byte arrays of any alignment. Outputs must not overlap any
// input, each other or the workspace (ek / dk / seed / *ws in keygen;
// ss / ct / dk / *ws in decaps), and no input may lie in the workspace.
// Nothing checks it and the failures are silent: a shared secret inside
// the workspace comes back all-zero (the final scrub), a seed over dk
// replaces z — the implicit-rejection secret — with key-encoding bytes.
// The caller provides the randomness (esp_fill_random) in seed / m.
//
// Constant time: no branch, memory index or variable-latency instruction
// (no division) depends on d, z, s, the decrypted message, the validity of
// the ciphertext or the shared secret. The matrix A is sampled from the
// public rho by rejection, in variable time (FIPS 203 §4.2.2).

#pragma once

#include <stdint.h>

#include "keccak.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MLKEM768_EK_LEN    1184   /* encapsulation key (FIPS 203 encoding) */
#define MLKEM768_DK_LEN    2400   /* decapsulation key (FIPS 203 encoding) */
#define MLKEM768_CT_LEN    1088
#define MLKEM768_SS_LEN      32
#define MLKEM768_SEED_LEN    64   /* d || z */

#define MLKEM768_N          256

/* Caller-owned scratch. Contents are private to mlkem768.c. */
typedef struct mlkem768_ws {
    keccak_ctx_t xof;                 /* G, H, J, PRF and the matrix XOF */
    int16_t acc[MLKEM768_N];          /* one row of A·s, A^T·y, t^T·y */
    int16_t poly[3][MLKEM768_N];      /* y-hat (encrypt), u-hat (decrypt), s/e */
    uint8_t m[32];                    /* message / decrypted m' */
    uint8_t kr[64];                   /* G output: K' || r' (rho || sigma) */
    uint8_t kbar[32];                 /* implicit-rejection key J(z || c) */
} mlkem768_ws_t;

/* ML-KEM.KeyGen_internal(d, z): deterministic from seed = d || z. */
void mlkem768_keygen(mlkem768_ws_t *ws, uint8_t ek[MLKEM768_EK_LEN],
                     uint8_t dk[MLKEM768_DK_LEN], const uint8_t seed[MLKEM768_SEED_LEN]);

/* ML-KEM.Decaps_internal(dk, c): implicit rejection, constant time w.r.t. dk,
 * c validity and the shared secret. */
void mlkem768_decaps(mlkem768_ws_t *ws, uint8_t ss[MLKEM768_SS_LEN],
                     const uint8_t ct[MLKEM768_CT_LEN], const uint8_t dk[MLKEM768_DK_LEN]);

#ifdef MLKEM768_WITH_ENCAPS   /* host tests / QEMU / bench only; not in the firmware image */
/* ML-KEM.Encaps_internal(ek, m). Returns -1 (and writes nothing useful) if ek
 * fails the FIPS 203 §7.2 modulus check. */
int mlkem768_encaps(mlkem768_ws_t *ws, uint8_t ct[MLKEM768_CT_LEN], uint8_t ss[MLKEM768_SS_LEN],
                    const uint8_t ek[MLKEM768_EK_LEN], const uint8_t m[32]);
#endif

#ifdef __cplusplus
}
#endif
