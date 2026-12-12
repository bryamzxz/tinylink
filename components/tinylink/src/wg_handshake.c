// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)

#include "wg_handshake.h"

#include <stddef.h>
#include <string.h>

#include "crypto/chacha20poly1305.h"
#include "crypto/curve25519.h"
#include "crypto/hkdf_blake2s.h"
#include "crypto/mlkem768.h"
#include "crypto/secure_zero.h"
#include "wg_proto.h"

#ifdef ESP_PLATFORM
#include "esp_random.h"
#else
extern void esp_fill_random(void *buf, size_t len);
#endif

/* Build the 12-byte AEAD nonce used during handshake. WG handshake
 * payloads always use counter=0; the 12-byte nonce is then 4 zero
 * bytes followed by the 8-byte LE counter. Counter=0 → all zeros. */
static void zero_nonce(uint8_t out[CHACHA20POLY1305_NONCE_LEN])
{
    memset(out, 0, CHACHA20POLY1305_NONCE_LEN);
}

/* Byte difference accumulator: 0 iff a == b. No early exit — one of the
 * operands is our static private key. */
static uint8_t diff_bytes(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d;
}

/* True when *st already holds this exact identity and its derivations. */
static int identity_cached(const struct wg_handshake_state *st,
                           const uint8_t local_static_priv[WG_KEY_LEN],
                           const uint8_t local_static_pub[WG_KEY_LEN],
                           const uint8_t peer_static_pub[WG_KEY_LEN],
                           const uint8_t preshared_key[WG_KEY_LEN])
{
    static const uint8_t no_psk[WG_KEY_LEN] = {0};
    if (!st->identity_valid) return 0;
    uint8_t d = diff_bytes(st->local_static_priv, local_static_priv, WG_KEY_LEN);
    d |= diff_bytes(st->local_static_pub, local_static_pub, WG_KEY_LEN);
    d |= diff_bytes(st->peer_static_pub,  peer_static_pub,  WG_KEY_LEN);
    d |= diff_bytes(st->preshared_key, preshared_key ? preshared_key : no_psk,
                    WG_KEY_LEN);
    return d == 0;
}

int wg_handshake_init(struct wg_handshake_state *st,
                      const uint8_t local_static_priv[WG_KEY_LEN],
                      const uint8_t local_static_pub[WG_KEY_LEN],
                      const uint8_t peer_static_pub[WG_KEY_LEN],
                      const uint8_t preshared_key[WG_KEY_LEN])
{
    /* Same identity as the cached one (every retry and rekey towards the
     * same peer): reuse mac1 keys + static-static DH, ~20 ms of X25519
     * saved per INIT. Anything else recomputes from scratch below. */
    if (identity_cached(st, local_static_priv, local_static_pub,
                        peer_static_pub, preshared_key)) {
        wg_handshake_scrub_live(st);
        return 0;
    }

    memset(st, 0, sizeof(*st));

    memcpy(st->local_static_priv, local_static_priv, WG_KEY_LEN);
    memcpy(st->local_static_pub,  local_static_pub,  WG_KEY_LEN);
    memcpy(st->peer_static_pub,   peer_static_pub,   WG_KEY_LEN);
    if (preshared_key) {
        memcpy(st->preshared_key, preshared_key, WG_KEY_LEN);
    }

    /* mac1 key: BLAKE2s(LABEL_MAC1 || peer_static_pub). */
    wg_mac1_key(st->mac1_key, peer_static_pub);
    /* The responder keys the response's mac1 with OUR static public
     * (wireguard-go cookieChecker.Init(pk)) — constant for the identity. */
    wg_mac1_key(st->mac1_key_self, local_static_pub);

    /* Long-term static-static DH, computed once and reused per
     * handshake attempt (per WG whitepaper §5.4.3). */
    if (curve25519_dh(st->static_static_dh,
                      st->local_static_priv,
                      st->peer_static_pub) != 0) {
        memset(st, 0, sizeof(*st));
        return -1;
    }
    st->identity_valid = 1;
    return 0;
}

/* Both INIT layouts through one builder. The hybrid message is the
 * classical one with the sealed ML-KEM-768 encapsulation key inserted
 * after the ephemeral, so every later field sits kem_len bytes further
 * (the _Static_asserts below pin that to the packed structs). */
_Static_assert(offsetof(struct wg_msg_initiation_hybrid, encrypted_kem) ==
               offsetof(struct wg_msg_initiation, encrypted_static),
               "the sealed KEM key starts where the classical static does");
_Static_assert(offsetof(struct wg_msg_initiation_hybrid, encrypted_static) ==
               offsetof(struct wg_msg_initiation, encrypted_static) +
               WG_KEM_EK_LEN + WG_TAG_LEN, "hybrid INIT tail offset");
_Static_assert(offsetof(struct wg_msg_response_hybrid, encrypted_kem) ==
               offsetof(struct wg_msg_response, encrypted_nothing),
               "the sealed KEM ciphertext starts where the classical tag does");
_Static_assert(MLKEM768_EK_LEN == WG_KEM_EK_LEN && MLKEM768_CT_LEN == WG_KEM_CT_LEN &&
               MLKEM768_SS_LEN == WG_KEY_LEN, "ML-KEM-768 sizes");

static int create_init(struct wg_handshake_state *st, uint32_t local_index,
                       int hybrid, int retry, uint8_t *out)
{
    const size_t kem_len = hybrid ? WG_KEM_EK_LEN + WG_TAG_LEN : 0;
    uint8_t *const eph        = out + offsetof(struct wg_msg_initiation, ephemeral);
    uint8_t *const enc_kem    = eph + WG_KEY_LEN;
    uint8_t *const enc_static = enc_kem + kem_len;
    uint8_t *const enc_ts     = enc_static + WG_KEY_LEN + WG_TAG_LEN;
    uint8_t *const mac1       = enc_ts + WG_TAI64N_LEN + WG_TAG_LEN;

    uint8_t key[WG_KEY_LEN];
    uint8_t dh_e_s[WG_KEY_LEN];
    uint8_t timestamp[WG_TAI64N_LEN];
    uint8_t nonce[CHACHA20POLY1305_NONCE_LEN];
    int rc = -1;

    memset(out, 0, WG_MSG_INIT_LEN + kem_len);
    zero_nonce(nonce);
    st->hybrid = hybrid ? 1 : 0;

    /* Ci = H(Construction) — cached. */
    memcpy(st->chain_key, hybrid ? wg_initial_chain_key_hybrid()
                                 : wg_initial_chain_key(), WG_HASH_LEN);
    /* Hi = H(Ci || Identifier) — cached. */
    memcpy(st->hash, hybrid ? wg_initial_hash_hybrid()
                            : wg_initial_hash(), WG_HASH_LEN);

    /* Hi = H(Hi || S_pub_responder). */
    wg_mix_hash(st->hash, st->peer_static_pub, WG_KEY_LEN);

    if (hybrid) {
        /* (E1_dk, E1_ek) = ML-KEM-768.KeyGen(). The encapsulation key is
         * written where it is sealed below, in place: no 1 184-B copy. */
        uint8_t seed[MLKEM768_SEED_LEN];
        esp_fill_random(seed, sizeof(seed));
        mlkem768_keygen(&st->kem.ws, enc_kem, st->kem.dk, seed);
        tl_secure_zero(seed, sizeof(seed));
    }

    /* (E_priv, E_pub) = DH-Generate(). */
    if (curve25519_keypair(st->ephemeral_priv, st->ephemeral_pub) != 0) {
        goto out_scrub;
    }
    memcpy(eph, st->ephemeral_pub, WG_KEY_LEN);

    /* Ci = KDF1(Ci, E_pub).
     * Hi = H(Hi || E_pub). */
    wg_mix_chain_only(st->chain_key, eph, WG_KEY_LEN);
    wg_mix_hash(st->hash, eph, WG_KEY_LEN);

    /* DH(E_priv, S_pub_responder). */
    if (curve25519_dh(dh_e_s, st->ephemeral_priv, st->peer_static_pub) != 0) {
        /* Low-order peer pub. We never have a recovery for this; the
         * caller should have validated peer_pub at registration time. */
        goto out_scrub;
    }
    /* (Ci, k) = KDF2(Ci, DH(E_priv, S_pub_resp)). */
    wg_mix_key(st->chain_key, dh_e_s, WG_KEY_LEN, key);

    if (hybrid) {
        /* msg.encrypted_kem = AEAD(k, 0, E1_ek, Hi).
         * Hi = H(Hi || msg.encrypted_kem).
         * The static then goes under the same k at nonce 1. */
        chacha20poly1305_encrypt(enc_kem, enc_kem, WG_KEM_EK_LEN,
                                 st->hash, WG_HASH_LEN, key, nonce);
        wg_mix_hash(st->hash, enc_kem, kem_len);
        nonce[4] = 1;
    }

    /* msg.encrypted_static = AEAD(k, 0 | 1, S_pub_initiator, Hi). */
    chacha20poly1305_encrypt(enc_static,
                             st->local_static_pub, WG_KEY_LEN,
                             st->hash, WG_HASH_LEN,
                             key, nonce);
    nonce[4] = 0;
    /* Hi = H(Hi || msg.encrypted_static). */
    wg_mix_hash(st->hash, enc_static, WG_KEY_LEN + WG_TAG_LEN);

    /* (Ci, k) = KDF2(Ci, DH(S_priv_initiator, S_pub_responder))
     * — using the cached static_static_dh. */
    wg_mix_key(st->chain_key, st->static_static_dh, WG_KEY_LEN, key);

    /* msg.encrypted_timestamp = AEAD(k, 0, TAI64N(now), Hi). */
    wg_tai64n_now(timestamp);
    chacha20poly1305_encrypt(enc_ts,
                             timestamp, WG_TAI64N_LEN,
                             st->hash, WG_HASH_LEN,
                             key, nonce);
    /* Hi = H(Hi || msg.encrypted_timestamp). */
    wg_mix_hash(st->hash, enc_ts, WG_TAI64N_LEN + WG_TAG_LEN);

    /* Header bytes (reserved are zero from the memset). The retry flag
     * exists on hybrid messages only (wireguard-go 370747cf8: "to remain
     * compatible with existing handshakes"). */
    out[0] = WG_MSG_INITIATION;
    if (hybrid && retry) out[3] = WG_HS_RETRY_FLAG;
    memcpy(out + offsetof(struct wg_msg_initiation, sender_index),
           &local_index, sizeof(local_index));   /* native LE on ESP32 + x86 hosts */
    st->local_index    = local_index;
    st->armed          = 1;

    /* mac1 covers everything before the mac1 field, i.e. everything
     * except mac1 (16 B) + mac2 (16 B) — the retry flag included.
     * mac2 stays zero. We never have a fresh cookie because we are
     * outbound-only; there's nobody to rate-limit us. */
    wg_keyed_mac16(mac1, st->mac1_key, out, (size_t)(mac1 - out));

    rc = 0;

out_scrub:
    tl_secure_zero(key,        sizeof(key));
    tl_secure_zero(dh_e_s,     sizeof(dh_e_s));
    memset(timestamp,  0, sizeof(timestamp));
    memset(nonce,      0, sizeof(nonce));
    if (rc != 0 && hybrid) {
        tl_secure_zero(st->kem.dk, sizeof(st->kem.dk));
        st->hybrid = 0;
    }
    return rc;
}

int wg_handshake_create_initiation(struct wg_handshake_state *st,
                                   uint32_t local_index,
                                   struct wg_msg_initiation *msg)
{
    return create_init(st, local_index, 0, 0, (uint8_t *)msg);
}

int wg_handshake_create_initiation_hybrid(struct wg_handshake_state *st,
                                          uint32_t local_index, int retry,
                                          struct wg_msg_initiation_hybrid *msg)
{
    return create_init(st, local_index, 1, retry, (uint8_t *)msg);
}

static int process_resp(struct wg_handshake_state *st, const uint8_t *buf,
                        int hybrid,
                        uint8_t send_key[WG_KEY_LEN],
                        uint8_t recv_key[WG_KEY_LEN],
                        uint32_t *out_remote_index)
{
    const size_t kem_len = hybrid ? WG_KEM_CT_LEN + WG_TAG_LEN : 0;
    const uint8_t *const eph         = buf + offsetof(struct wg_msg_response, ephemeral);
    const uint8_t *const enc_kem     = eph + WG_KEY_LEN;
    const uint8_t *const enc_nothing = enc_kem + kem_len;
    const uint8_t *const mac1        = enc_nothing + WG_TAG_LEN;

    uint8_t key[WG_KEY_LEN];
    uint8_t dh_e_e[WG_KEY_LEN];
    uint8_t dh_e_s[WG_KEY_LEN];
    uint8_t tau[WG_HASH_LEN];
    uint8_t plaintext_zero[1];   /* dummy; AEAD payload is empty */
    uint8_t nonce[CHACHA20POLY1305_NONCE_LEN];
    uint32_t sender_index, receiver_index;
    int rc = -1;

    uint8_t ck[WG_HASH_LEN];         /* working copies: a response that   */
    uint8_t h[WG_HASH_LEN];          /* fails to authenticate leaves st   */
    uint8_t mac[WG_MAC_LEN];         /* untouched (see below)             */

    memset(nonce, 0, sizeof(nonce));
    memcpy(ck, st->chain_key, WG_HASH_LEN);
    memcpy(h,  st->hash,      WG_HASH_LEN);
    memcpy(&sender_index, buf + offsetof(struct wg_msg_response, sender_index),
           sizeof(sender_index));
    memcpy(&receiver_index, buf + offsetof(struct wg_msg_response, receiver_index),
           sizeof(receiver_index));

    /* Validate message header before doing any crypto. Reserved bytes
     * must be zero per WireGuard whitepaper §5.4.2; wg_transport_decrypt
     * already enforces this on data frames, so mirror the check here.
     * A hybrid response may carry the retry flag in the top bit of the
     * type word (wireguard-go parseTypeField masks it; nothing to do
     * with it here: it only tells tailscaled which paths to send on). */
    /* No INIT in flight (never built, or already answered and scrubbed):
     * the zeroed chain would let anyone forge an "accepted" response. */
    if (!st->armed) goto out_scrub;
    /* The kind is fixed by the INIT in flight (ConsumeMessageResponse:
     * msg.HasKEM != expectingKEM → drop). */
    if ((st->hybrid != 0) != (hybrid != 0)) goto out_scrub;
    if (buf[0] != WG_MSG_RESPONSE) goto out_scrub;
    if (buf[1] | buf[2] |
        (hybrid ? (uint8_t)(buf[3] & (uint8_t)~WG_HS_RETRY_FLAG) : buf[3])) {
        goto out_scrub;
    }
    if (receiver_index != st->local_index) goto out_scrub;

    /* mac1 = MAC(HASH(LABEL_MAC1 || S_pub_initiator), msg[..mac1]) — the
     * responder keys it with OUR static public key. wireguard-go checks it
     * on every handshake message before any DH; so do we now: one keyed
     * BLAKE2s (key cached by wg_handshake_init) instead of two X25519 for
     * junk aimed at our receiver index. */
    {
        wg_keyed_mac16(mac, st->mac1_key_self, buf, (size_t)(mac1 - buf));
        uint8_t diff = 0;
        for (size_t i = 0; i < WG_MAC_LEN; i++) diff |= (uint8_t)(mac[i] ^ mac1[i]);
        if (diff != 0) goto out_scrub;
    }

    /* Everything below runs on the copies ck / h. Until round 1.3.0 it
     * mixed straight into st->chain_key / st->hash BEFORE the AEAD tag
     * was checked, so one forged response carrying our receiver index
     * (visible in our INIT on the wire) corrupted the in-flight
     * handshake and the genuine response that followed failed — a
     * repeatable 5-s (REKEY_TIMEOUT) stall per attempt. */

    /* Ci = KDF1(Ci, E_pub_responder).
     * Hi = H(Hi || E_pub_responder). */
    wg_mix_chain_only(ck, eph, WG_KEY_LEN);
    wg_mix_hash(h, eph, WG_KEY_LEN);

    if (curve25519_dh(dh_e_e, st->ephemeral_priv, eph) != 0) {
        goto out_scrub;
    }
    if (hybrid) {
        /* (Ci, k) = KDF2(Ci, DH(E_priv_initiator, E_pub_responder)).
         * E1_ct = AEAD-open(k, 0, msg.encrypted_kem, Hi) — the key hangs
         * on es, ss and ee, so only the peer can get a ciphertext past
         * this tag; anything else stops here, before the decapsulation,
         * and leaves st (kem.ct included: a failed open writes nothing)
         * as it was.
         * Hi = H(Hi || msg.encrypted_kem).
         * Ci = KDF1(Ci, ML-KEM-768.Decaps(E1_dk, E1_ct)). */
        uint8_t kem_ss[MLKEM768_SS_LEN];
        wg_mix_key(ck, dh_e_e, WG_KEY_LEN, key);
        if (chacha20poly1305_decrypt(st->kem.ct, enc_kem, kem_len,
                                     h, WG_HASH_LEN, key, nonce) != 0) {
            goto out_scrub;
        }
        wg_mix_hash(h, enc_kem, kem_len);
        mlkem768_decaps(&st->kem.ws, kem_ss, st->kem.ct, st->kem.dk);
        wg_mix_chain_only(ck, kem_ss, sizeof(kem_ss));
        tl_secure_zero(kem_ss, sizeof(kem_ss));
    } else {
        /* Ci = KDF1(Ci, DH(E_priv_initiator, E_pub_responder)). */
        wg_mix_chain_only(ck, dh_e_e, WG_KEY_LEN);
    }

    /* Ci = KDF1(Ci, DH(S_priv_initiator, E_pub_responder)). */
    if (curve25519_dh(dh_e_s, st->local_static_priv, eph) != 0) {
        goto out_scrub;
    }
    wg_mix_chain_only(ck, dh_e_s, WG_KEY_LEN);

    /* PSK mix: (Ci, Tau, K) = KDF3(Ci, PSK).
     *           Hi = H(Hi || Tau).
     * If no PSK was set, st->preshared_key is all zeros — Noise spec
     * still mandates the KDF3 step regardless. */
    {
        uint8_t new_ck[WG_HASH_LEN];
        noise_hkdf3(ck, st->preshared_key, WG_KEY_LEN,
                    new_ck, tau, key);
        memcpy(ck, new_ck, WG_HASH_LEN);
        tl_secure_zero(new_ck, sizeof(new_ck));
    }
    wg_mix_hash(h, tau, WG_HASH_LEN);

    /* AEAD-decrypt the empty payload. The on-wire ciphertext is just
     * the 16-byte tag; mlen = 0 after subtracting TAG_LEN. The tag
     * verification IS the handshake authentication. */
    if (chacha20poly1305_decrypt(plaintext_zero,
                                 enc_nothing, WG_TAG_LEN,
                                 h, WG_HASH_LEN,
                                 key, nonce) != 0) {
        goto out_scrub;
    }

    /* Transport keys: (T_init→resp, T_resp→init) = KDF2(C_final, "").
     * From the initiator's perspective:
     *   send_key = T_init→resp = first slot
     *   recv_key = T_resp→init = second slot. The final
     * Hi = H(Hi || encrypted_nothing) is never used by an initiator (the
     * caller scrubs st once the keys are installed), so it is not mixed. */
    if (noise_hkdf2(ck, NULL, 0, send_key, recv_key) != 0) {
        goto out_scrub;
    }

    *out_remote_index = sender_index;
    rc = 0;

out_scrub:
    tl_secure_zero(ck,              sizeof(ck));
    tl_secure_zero(h,               sizeof(h));
    tl_secure_zero(key,             sizeof(key));
    tl_secure_zero(dh_e_e,          sizeof(dh_e_e));
    tl_secure_zero(dh_e_s,          sizeof(dh_e_s));
    tl_secure_zero(tau,             sizeof(tau));
    memset(plaintext_zero,  0, sizeof(plaintext_zero));
    memset(nonce,           0, sizeof(nonce));
    if (rc != 0) {
        /* On failure, scrub any transport keys we may have partially
         * written so the caller doesn't leak them. */
        tl_secure_zero(send_key, WG_KEY_LEN);
        tl_secure_zero(recv_key, WG_KEY_LEN);
    }
    return rc;
}

int wg_handshake_process_response(struct wg_handshake_state *st,
                                  const struct wg_msg_response *msg,
                                  uint8_t send_key[WG_KEY_LEN],
                                  uint8_t recv_key[WG_KEY_LEN],
                                  uint32_t *out_remote_index)
{
    return process_resp(st, (const uint8_t *)msg, 0,
                        send_key, recv_key, out_remote_index);
}

int wg_handshake_process_response_hybrid(struct wg_handshake_state *st,
                                         const struct wg_msg_response_hybrid *msg,
                                         uint8_t send_key[WG_KEY_LEN],
                                         uint8_t recv_key[WG_KEY_LEN],
                                         uint32_t *out_remote_index)
{
    return process_resp(st, (const uint8_t *)msg, 1,
                        send_key, recv_key, out_remote_index);
}

void wg_handshake_scrub_live(struct wg_handshake_state *st)
{
    tl_secure_zero(st->chain_key,      sizeof(st->chain_key));
    tl_secure_zero(st->hash,           sizeof(st->hash));
    tl_secure_zero(st->ephemeral_priv, sizeof(st->ephemeral_priv));
    tl_secure_zero(st->ephemeral_pub,  sizeof(st->ephemeral_pub));
    if (st->hybrid) {
        /* The decapsulation key of the INIT that was in flight. kem.ct is
         * a ciphertext (public) and kem.ws is left scrubbed by the
         * primitive after every call. */
        tl_secure_zero(st->kem.dk, sizeof(st->kem.dk));
    }
    st->local_index = 0;
    st->armed       = 0;
    st->hybrid      = 0;
}

void wg_handshake_scrub(struct wg_handshake_state *st)
{
    tl_secure_zero(st, sizeof(*st));
}
