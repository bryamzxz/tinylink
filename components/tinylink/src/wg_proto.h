// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)
//
// WireGuard wire-format constants, message layouts and protocol-level
// helpers used by the handshake and transport layers. This is the
// "what's on the wire" file; the actual handshake state machine lives
// in wg_handshake.{c,h} and transport encryption in wg_transport.{c,h}.
//
// Reference: WireGuard whitepaper (Donenfeld 2017), §5.4 "Handshake
// and Data Messages".

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- Sizes ----------------------------------------------------------- */

#define WG_KEY_LEN          32   /* X25519 public/private + symmetric keys */
#define WG_HASH_LEN         32   /* BLAKE2s digest used everywhere */
#define WG_TAI64N_LEN       12   /* 8 B big-endian secs + 4 B big-endian ns */
#define WG_TAG_LEN          16   /* AEAD tag */
#define WG_MAC_LEN          16   /* mac1 / mac2 */
#define WG_INDEX_LEN         4   /* sender / receiver index */
#define WG_KEM_EK_LEN     1184   /* ML-KEM-768 encapsulation key (FIPS 203) */
#define WG_KEM_CT_LEN     1088   /* ML-KEM-768 ciphertext */

/* --- Message types --------------------------------------------------- */

#define WG_MSG_INITIATION    1
#define WG_MSG_RESPONSE      2
#define WG_MSG_COOKIE_REPLY  3
#define WG_MSG_TRANSPORT     4

/* Handshake retry flag (Tailscale, wireguard-go 370747cf8): bit 31 of the
 * little-endian type word, i.e. bit 7 of reserved[2]. Set only on hybrid
 * handshake messages: on an INIT that retries an unanswered one, and
 * echoed by the responder in its answer, which tailscaled then also
 * sends through DERP (the larger messages may not fit a direct path's
 * MTU). Covered by mac1, not by the handshake hash: a routing hint with
 * no cryptographic meaning. Receivers mask it before reading the type. */
#define WG_HS_RETRY_FLAG     0x80

/* --- Protocol constants (Noise IKpsk2 + WireGuard) ------------------- */

/* "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s" — exactly 37 bytes. */
extern const uint8_t WG_CONSTRUCTION[37];
/* "Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s" — exactly 50
 * bytes. The hybrid post-quantum handshake of Tailscale v1.106 (capver
 * 152): IKpsk2 with the Noise HFS extension, an ephemeral ML-KEM-768
 * key agreement next to the ephemeral X25519 one. */
extern const uint8_t WG_CONSTRUCTION_HYBRID[50];
/* "WireGuard v1 zx2c4 Jason@zx2c4.com" — exactly 34 bytes. */
extern const uint8_t WG_IDENTIFIER[34];
/* "mac1----" — 8 bytes. */
extern const uint8_t WG_LABEL_MAC1[8];
/* "cookie--" — 8 bytes. */
extern const uint8_t WG_LABEL_COOKIE[8];

/* --- Wire-format messages -------------------------------------------- */

/* MessageInitiation, 148 bytes, all integers little-endian. */
struct __attribute__((packed)) wg_msg_initiation {
    uint8_t  message_type;        /* WG_MSG_INITIATION = 1 */
    uint8_t  reserved[3];         /* zero */
    uint32_t sender_index;        /* random; we choose */
    uint8_t  ephemeral[WG_KEY_LEN];
    uint8_t  encrypted_static[WG_KEY_LEN + WG_TAG_LEN];
    uint8_t  encrypted_timestamp[WG_TAI64N_LEN + WG_TAG_LEN];
    uint8_t  mac1[WG_MAC_LEN];
    uint8_t  mac2[WG_MAC_LEN];
};
_Static_assert(sizeof(struct wg_msg_initiation) == 148,
               "wg_msg_initiation must be 148 bytes");

/* MessageResponse, 92 bytes. */
struct __attribute__((packed)) wg_msg_response {
    uint8_t  message_type;        /* WG_MSG_RESPONSE = 2 */
    uint8_t  reserved[3];
    uint32_t sender_index;        /* responder's index */
    uint32_t receiver_index;      /* echoes our sender_index */
    uint8_t  ephemeral[WG_KEY_LEN];
    uint8_t  encrypted_nothing[0 + WG_TAG_LEN];  /* empty payload, just tag */
    uint8_t  mac1[WG_MAC_LEN];
    uint8_t  mac2[WG_MAC_LEN];
};
_Static_assert(sizeof(struct wg_msg_response) == 92,
               "wg_msg_response must be 92 bytes");

/* Hybrid MessageInitiation, 1 348 bytes: the classical layout with the
 * initiator's ephemeral ML-KEM-768 encapsulation key, sealed, between
 * the ephemeral and the static. */
struct __attribute__((packed)) wg_msg_initiation_hybrid {
    uint8_t  message_type;        /* WG_MSG_INITIATION = 1 */
    uint8_t  reserved[3];         /* zero; reserved[2] may carry WG_HS_RETRY_FLAG */
    uint32_t sender_index;
    uint8_t  ephemeral[WG_KEY_LEN];
    uint8_t  encrypted_kem[WG_KEM_EK_LEN + WG_TAG_LEN];
    uint8_t  encrypted_static[WG_KEY_LEN + WG_TAG_LEN];
    uint8_t  encrypted_timestamp[WG_TAI64N_LEN + WG_TAG_LEN];
    uint8_t  mac1[WG_MAC_LEN];
    uint8_t  mac2[WG_MAC_LEN];
};
_Static_assert(sizeof(struct wg_msg_initiation_hybrid) == 1348,
               "wg_msg_initiation_hybrid must be 1348 bytes");

/* Hybrid MessageResponse, 1 196 bytes: the sealed ML-KEM-768 ciphertext
 * between the ephemeral and the empty payload. */
struct __attribute__((packed)) wg_msg_response_hybrid {
    uint8_t  message_type;        /* WG_MSG_RESPONSE = 2 */
    uint8_t  reserved[3];         /* reserved[2] may carry WG_HS_RETRY_FLAG */
    uint32_t sender_index;
    uint32_t receiver_index;
    uint8_t  ephemeral[WG_KEY_LEN];
    uint8_t  encrypted_kem[WG_KEM_CT_LEN + WG_TAG_LEN];
    uint8_t  encrypted_nothing[0 + WG_TAG_LEN];
    uint8_t  mac1[WG_MAC_LEN];
    uint8_t  mac2[WG_MAC_LEN];
};
_Static_assert(sizeof(struct wg_msg_response_hybrid) == 1196,
               "wg_msg_response_hybrid must be 1196 bytes");

#define WG_MSG_INIT_LEN          sizeof(struct wg_msg_initiation)
#define WG_MSG_INIT_HYBRID_LEN   sizeof(struct wg_msg_initiation_hybrid)
#define WG_MSG_RESP_LEN          sizeof(struct wg_msg_response)
#define WG_MSG_RESP_HYBRID_LEN   sizeof(struct wg_msg_response_hybrid)

/* --- Initial constants (lazy-initialized at first call) -------------- */

/* INITIAL_CHAIN_KEY = BLAKE2s(WG_CONSTRUCTION).
 * INITIAL_HASH      = BLAKE2s(INITIAL_CHAIN_KEY || WG_IDENTIFIER).
 * Both are deterministic 32-byte values; we compute them once and
 * cache. Use wg_proto_init_constants() lazily via wg_*_chain_key/hash. */
const uint8_t *wg_initial_chain_key(void);
const uint8_t *wg_initial_hash(void);
/* The same two values for WG_CONSTRUCTION_HYBRID. */
const uint8_t *wg_initial_chain_key_hybrid(void);
const uint8_t *wg_initial_hash_hybrid(void);

/* --- Protocol helpers ------------------------------------------------- */

/* Noise/WG mix-hash:  H ← BLAKE2s(H || data). In place on h. */
void wg_mix_hash(uint8_t h[WG_HASH_LEN],
                 const uint8_t *data, size_t data_len);

/* Noise/WG mix-key:  (C, k) ← KDF2(C, x). C in place on ck, k written
 * to *out_key. */
void wg_mix_key(uint8_t ck[WG_HASH_LEN],
                const uint8_t *x, size_t x_len,
                uint8_t out_key[WG_KEY_LEN]);

/* WG KDF1 wrapper:  C ← KDF1(C, x). In place on ck. */
void wg_mix_chain_only(uint8_t ck[WG_HASH_LEN],
                       const uint8_t *x, size_t x_len);

/* mac1 key derivation: K = BLAKE2s(LABEL_MAC1 || responder_static_pub).
 * The result can be cached per peer. */
void wg_mac1_key(uint8_t out_key[WG_HASH_LEN],
                 const uint8_t responder_static_pub[WG_KEY_LEN]);

/* Keyed BLAKE2s-128 over `data` with the given 32-byte key, producing
 * a 16-byte MAC. Used for mac1 and mac2 fields. */
void wg_keyed_mac16(uint8_t out_mac[WG_MAC_LEN],
                    const uint8_t key[WG_HASH_LEN],
                    const uint8_t *data, size_t data_len);

/* TAI64N "now". Falls back to seconds-since-boot if the wall clock
 * has not been synced (no SNTP yet). The WG responder accepts any
 * monotonically-increasing value from the same peer; without
 * persistence, a reboot rewinds monotonic_seconds to 0 and the
 * responder rejects the next handshake as out-of-order against the
 * peer that knew us pre-reboot. Call wg_tai64n_init() once at boot
 * to install a persisted floor and a callback that writes future
 * reservations to non-volatile storage. */
void wg_tai64n_now(uint8_t out[WG_TAI64N_LEN]);

/* How far ahead of the current high-water wg_tai64n_now reserves on
 * each NVS write. 1 day in seconds — trades worst-case "TAI64N space
 * burned per reboot" for NVS write frequency. Exported so the boot-
 * time orchestration uses the same chunk size as the inline extend. */
#define WG_TAI64N_RESERVE_CHUNK_SECS  86400ULL

/* Persist callback. Called from wg_tai64n_now when the in-RAM
 * reservation needs to grow past the previously-persisted floor. The
 * callback should write `reservation_secs` to non-volatile storage so
 * a subsequent reboot reads it back as the new floor.
 *
 * Returns 0 on success, non-zero on failure. On failure wg_tai64n_now
 * still emits the requested timestamp (best-effort) but the reservation
 * stays at its old value, so the next call may try to persist again. */
typedef int (*wg_tai64n_persist_fn)(uint64_t reservation_secs);

/* Initialize the TAI64N floor + reservation from a persisted value.
 * Call once at boot, before any handshake fires. The caller has
 * already loaded `persisted_floor_secs` from NVS (0 on first ever
 * boot) and persisted `reservation_secs ==
 * persisted_floor_secs + WG_TAI64N_RESERVE_CHUNK_SECS` so the next
 * reboot reads it back. `persist_fn` may be NULL (host tests) — in
 * that case wg_tai64n_now skips the inline extend and behaves like a
 * pure in-RAM floor. */
void wg_tai64n_init(uint64_t persisted_floor_secs,
                    uint64_t reservation_secs,
                    wg_tai64n_persist_fn persist_fn);

/* The highest seconds-value wg_tai64n_now has emitted in this boot.
 * Diagnostic use only; not load-bearing for correctness. */
uint64_t wg_tai64n_high_water_secs(void);

#ifdef __cplusplus
}
#endif
