/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Bryam (bryamzxz)
 *
 * Host test for the hybrid post-quantum WireGuard handshake (Tailscale
 * v1.106, capver 152): Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s,
 * initiator side (wg_handshake.c create_initiation_hybrid /
 * process_response_hybrid).
 *
 *   1. Constants: the hybrid construction's initial chain key and hash.
 *   2. Upstream transcripts (wg_hybrid_vectors.h): INITs this initiator
 *      built and the unmodified tailscale/wireguard-go responder accepted
 *      and answered. Rebuilt here from the same RNG seed; the recorded
 *      response must yield upstream's transport keys.
 *   3. A responder written here from wireguard-go's
 *      ConsumeMessageInitiation / CreateMessageResponse (independent of
 *      wg_handshake.c; checked against the recorded INITs in 2), for
 *      fresh round trips and the rejects: the other kind, every tampered
 *      field, the reserved bits, the retry flag, a forged response before
 *      the genuine one, a wrong PSK, a ciphertext that is not one, replay.
 */

#include <stddef.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "wg_proto.h"
#include "wg_handshake.h"

#include "crypto/blake2s.h"
#include "crypto/chacha20poly1305.h"
#include "crypto/curve25519.h"
#include "crypto/hkdf_blake2s.h"
#include "crypto/mlkem768.h"

#include "wg_hybrid_vectors.h"

/* Deterministic esp_fill_random (see test_wg_handshake.c). */
static uint64_t s_rng_state = 0x9E3779B97F4A7C15ULL;
void esp_fill_random(void *buf, size_t len)
{
    uint8_t *out = (uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        s_rng_state ^= s_rng_state << 13;
        s_rng_state ^= s_rng_state >> 7;
        s_rng_state ^= s_rng_state << 17;
        out[i] = (uint8_t)s_rng_state;
    }
}

static int fails = 0;

static void ok(const char *name, int cond)
{
    printf("[%s] %s\n", name, cond ? "OK" : "FAIL");
    fails += !cond;
}

static void okf(const char *a, const char *b, int cond)
{
    char tag[128];
    snprintf(tag, sizeof(tag), "%s/%s", a, b);
    ok(tag, cond);
}

static size_t unhex(const char *s, uint8_t *out, size_t max)
{
    size_t n = 0;
    for (; s[0] && s[1]; s += 2) {
        unsigned v = 0;
        if (n >= max || sscanf(s, "%2x", &v) != 1) { fails++; return 0; }
        out[n++] = (uint8_t)v;
    }
    return n;
}

static int all_zero(const uint8_t *b, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= b[i];
    return acc == 0;
}

/* --- Message field offsets, spelled out (not taken from wg_handshake.c). */

#define HI_EPH      8
#define HI_KEM      40                    /* 1184 + 16 */
#define HI_STATIC   1240                  /* 32 + 16   */
#define HI_TS       1288                  /* 12 + 16   */
#define HI_MAC1     1316
#define HI_LEN      1348
#define CI_STATIC   40
#define CI_TS       88
#define CI_MAC1     116
#define CI_LEN      148
#define HR_EPH      12
#define HR_KEM      44                    /* 1088 + 16 */
#define HR_EMPTY    1148
#define HR_MAC1     1164
#define HR_LEN      1196
#define CR_EMPTY    44
#define CR_MAC1     60
#define CR_LEN      92

/* --- The responder, after wireguard-go noise-protocol.go ---------------- */

struct sim {
    uint8_t  static_priv[32], static_pub[32], psk[32];
    /* From the INIT. */
    uint8_t  init_static[32], init_eph[32], timestamp[WG_TAI64N_LEN];
    uint8_t  init_ek[MLKEM768_EK_LEN];
    uint8_t  hash_after_init[32];
    uint32_t init_index;
    int      init_retry;
    /* Running Noise state and the result. */
    uint8_t  ck[32], h[32];
    uint8_t  send_key[32], recv_key[32];   /* the responder's */
    /* Faults for the reject tests. */
    int      garbage_ct;                   /* seal random bytes as the ciphertext */
};

static void kdf1(uint8_t ck[32], const uint8_t *x, size_t n)
{
    uint8_t t[32];
    noise_hkdf1(ck, x, n, t);
    memcpy(ck, t, 32);
}

static void kdf2(uint8_t ck[32], const uint8_t *x, size_t n, uint8_t key[32])
{
    uint8_t t[32];
    noise_hkdf2(ck, x, n, t, key);
    memcpy(ck, t, 32);
}

static void mac1_of(uint8_t out[16], const uint8_t static_pub[32],
                    const uint8_t *msg, size_t upto)
{
    uint8_t mk[32];
    wg_mac1_key(mk, static_pub);
    wg_keyed_mac16(out, mk, msg, upto);
}

/* ConsumeMessageInitiation. 0, or the negative step that refused. */
static int sim_consume(struct sim *r, const uint8_t *m, size_t len)
{
    const int hybrid = (len == HI_LEN);
    if (!hybrid && len != CI_LEN) return -1;
    const size_t o_static = hybrid ? HI_STATIC : CI_STATIC;
    const size_t o_ts     = hybrid ? HI_TS : CI_TS;
    const size_t o_mac1   = hybrid ? HI_MAC1 : CI_MAC1;
    uint8_t key[32], dh[32], mac[16];
    uint8_t n0[12] = {0}, n1[12] = {0};
    n1[4] = 1;

    /* parseTypeField: the type is the word without bit 31. */
    if (m[0] != WG_MSG_INITIATION || m[1] || m[2] || (m[3] & 0x7f)) return -2;
    r->init_retry = (m[3] & 0x80) != 0;
    mac1_of(mac, r->static_pub, m, o_mac1);              /* CheckMAC1 */
    if (memcmp(mac, m + o_mac1, 16) != 0) return -3;
    if (!all_zero(m + o_mac1 + 16, 16)) return -4;       /* we send no mac2 */

    memcpy(r->h,  hybrid ? wg_initial_hash_hybrid() : wg_initial_hash(), 32);
    memcpy(r->ck, hybrid ? wg_initial_chain_key_hybrid() : wg_initial_chain_key(), 32);
    wg_mix_hash(r->h, r->static_pub, 32);
    kdf1(r->ck, m + HI_EPH, 32);
    wg_mix_hash(r->h, m + HI_EPH, 32);
    memcpy(r->init_eph, m + HI_EPH, 32);

    if (curve25519_dh(dh, r->static_priv, r->init_eph) != 0) return -5;
    kdf2(r->ck, dh, 32, key);
    if (hybrid) {
        if (chacha20poly1305_decrypt(r->init_ek, m + HI_KEM, MLKEM768_EK_LEN + 16,
                                     r->h, 32, key, n0) != 0) return -6;
        wg_mix_hash(r->h, m + HI_KEM, MLKEM768_EK_LEN + 16);
        if (chacha20poly1305_decrypt(r->init_static, m + o_static, 48,
                                     r->h, 32, key, n1) != 0) return -7;
    } else {
        if (chacha20poly1305_decrypt(r->init_static, m + o_static, 48,
                                     r->h, 32, key, n0) != 0) return -7;
    }
    wg_mix_hash(r->h, m + o_static, 48);

    if (curve25519_dh(dh, r->static_priv, r->init_static) != 0) return -8;
    kdf2(r->ck, dh, 32, key);
    if (chacha20poly1305_decrypt(r->timestamp, m + o_ts, 28,
                                 r->h, 32, key, n0) != 0) return -9;
    wg_mix_hash(r->h, m + o_ts, 28);
    memcpy(r->hash_after_init, r->h, 32);
    memcpy(&r->init_index, m + 4, 4);
    return 0;
}

/* CreateMessageResponse + AddMacs + the keys of BeginSymmetricSession.
 * `echo_retry`: SendHandshakeResponse(isRetry). Returns the length. */
static size_t sim_respond(struct sim *r, int hybrid, uint32_t sender_index,
                          int echo_retry, uint8_t *out)
{
    const size_t len    = hybrid ? HR_LEN : CR_LEN;
    const size_t o_empty = hybrid ? HR_EMPTY : CR_EMPTY;
    const size_t o_mac1  = hybrid ? HR_MAC1 : CR_MAC1;
    uint8_t e_priv[32], e_pub[32], dh[32], key[32], tau[32], t[32];
    uint8_t n0[12] = {0};

    memset(out, 0, len);
    out[0] = WG_MSG_RESPONSE;
    if (hybrid && echo_retry) out[3] = 0x80;
    memcpy(out + 4, &sender_index, 4);
    memcpy(out + 8, &r->init_index, 4);

    curve25519_keypair(e_priv, e_pub);
    memcpy(out + HR_EPH, e_pub, 32);
    wg_mix_hash(r->h, e_pub, 32);
    kdf1(r->ck, e_pub, 32);

    curve25519_dh(dh, e_priv, r->init_eph);
    if (hybrid) {
        static mlkem768_ws_t ws;
        uint8_t ct[MLKEM768_CT_LEN], kss[32], m[32];
        kdf2(r->ck, dh, 32, key);
        esp_fill_random(m, sizeof(m));
        if (r->garbage_ct) {
            esp_fill_random(ct, sizeof(ct));
            esp_fill_random(kss, sizeof(kss));
        } else if (mlkem768_encaps(&ws, ct, kss, r->init_ek, m) != 0) {
            fails++;
            printf("[sim/encaps] FAIL (encapsulation key refused)\n");
        }
        chacha20poly1305_encrypt(out + HR_KEM, ct, sizeof(ct), r->h, 32, key, n0);
        wg_mix_hash(r->h, out + HR_KEM, MLKEM768_CT_LEN + 16);
        kdf1(r->ck, kss, 32);
    } else {
        kdf1(r->ck, dh, 32);
    }
    curve25519_dh(dh, e_priv, r->init_static);
    kdf1(r->ck, dh, 32);

    noise_hkdf3(r->ck, r->psk, 32, t, tau, key);
    memcpy(r->ck, t, 32);
    wg_mix_hash(r->h, tau, 32);
    chacha20poly1305_encrypt(out + o_empty, NULL, 0, r->h, 32, key, n0);

    mac1_of(out + o_mac1, r->init_static, out, o_mac1);
    /* Responder: receives with the first key, sends with the second. */
    noise_hkdf2(r->ck, NULL, 0, r->recv_key, r->send_key);
    return len;
}

/* --- Initiator helpers --------------------------------------------------- */

static int create(struct wg_handshake_state *st, int hybrid, int retry,
                  uint32_t idx, uint8_t *out)
{
    return hybrid
        ? wg_handshake_create_initiation_hybrid(st, idx, retry,
              (struct wg_msg_initiation_hybrid *)out)
        : wg_handshake_create_initiation(st, idx, (struct wg_msg_initiation *)out);
}

static int process(struct wg_handshake_state *st, int hybrid, const uint8_t *resp,
                   uint8_t sk[32], uint8_t rk[32], uint32_t *ridx)
{
    return hybrid
        ? wg_handshake_process_response_hybrid(st,
              (const struct wg_msg_response_hybrid *)resp, sk, rk, ridx)
        : wg_handshake_process_response(st,
              (const struct wg_msg_response *)resp, sk, rk, ridx);
}

/* --- 1. Constants -------------------------------------------------------- */

static void test_constants(void)
{
    static const char name[] = "Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s";
    static const char ident[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
    uint8_t ck[32], h[32];
    blake2s_state b;
    blake2s_init(&b, 32);
    blake2s_update(&b, (const uint8_t *)name, sizeof(name) - 1);
    blake2s_final(&b, ck, 32);
    blake2s_init(&b, 32);
    blake2s_update(&b, ck, 32);
    blake2s_update(&b, (const uint8_t *)ident, sizeof(ident) - 1);
    blake2s_final(&b, h, 32);
    ok("const/construction-name",
       sizeof(WG_CONSTRUCTION_HYBRID) == sizeof(name) - 1 &&
       memcmp(WG_CONSTRUCTION_HYBRID, name, sizeof(name) - 1) == 0);
    ok("const/initial-chain-key", memcmp(ck, wg_initial_chain_key_hybrid(), 32) == 0);
    ok("const/initial-hash", memcmp(h, wg_initial_hash_hybrid(), 32) == 0);
    ok("const/differs-from-classical",
       memcmp(wg_initial_chain_key(), wg_initial_chain_key_hybrid(), 32) != 0 &&
       memcmp(wg_initial_hash(), wg_initial_hash_hybrid(), 32) != 0);
    ok("const/sizes",
       sizeof(struct wg_msg_initiation_hybrid) == HI_LEN &&
       sizeof(struct wg_msg_response_hybrid) == HR_LEN &&
       offsetof(struct wg_msg_initiation_hybrid, encrypted_kem) == HI_KEM &&
       offsetof(struct wg_msg_initiation_hybrid, encrypted_static) == HI_STATIC &&
       offsetof(struct wg_msg_initiation_hybrid, encrypted_timestamp) == HI_TS &&
       offsetof(struct wg_msg_initiation_hybrid, mac1) == HI_MAC1 &&
       offsetof(struct wg_msg_response_hybrid, encrypted_kem) == HR_KEM &&
       offsetof(struct wg_msg_response_hybrid, encrypted_nothing) == HR_EMPTY &&
       offsetof(struct wg_msg_response_hybrid, mac1) == HR_MAC1);
}

/* --- 2. Upstream transcripts --------------------------------------------- */

static void test_upstream(const struct up_vec *v)
{
    static struct wg_handshake_state st;
    static struct sim r;
    uint8_t ipriv[32], ipub[32], rpriv[32], rpub[32], psk[32] = {0};
    uint8_t rec_init[HI_LEN], rec_resp[HR_LEN], got[HI_LEN];
    uint8_t want_h[32], want_ck[32], want_sk[32], want_rk[32];
    uint8_t sk[32], rk[32];
    uint32_t ridx = 0;
    const size_t ilen = v->hybrid ? HI_LEN : CI_LEN;
    const size_t rlen = v->hybrid ? HR_LEN : CR_LEN;
    const size_t o_ts = v->hybrid ? HI_TS : CI_TS;

    unhex(UP_INIT_PRIV, ipriv, 32); unhex(UP_INIT_PUB, ipub, 32);
    unhex(UP_RESP_PRIV, rpriv, 32); unhex(UP_RESP_PUB, rpub, 32);
    if (v->has_psk) unhex(UP_PSK, psk, 32);
    okf(v->name, "vector-lengths",
        unhex(v->init, rec_init, sizeof(rec_init)) == ilen &&
        unhex(v->resp, rec_resp, sizeof(rec_resp)) == rlen &&
        unhex(v->hash_after_init, want_h, 32) == 32 &&
        unhex(v->chain_after_init, want_ck, 32) == 32 &&
        unhex(v->send_key, want_sk, 32) == 32 &&
        unhex(v->recv_key, want_rk, 32) == 32);

    /* The same INIT again: everything before the timestamp is a function
     * of the keys and the RNG. */
    memset(&st, 0, sizeof(st));
    okf(v->name, "init", wg_handshake_init(&st, ipriv, ipub, rpub,
                                           v->has_psk ? psk : NULL) == 0);
    s_rng_state = v->rng_seed;
    okf(v->name, "create", create(&st, v->hybrid, v->retry, v->local_index, got) == 0);
    okf(v->name, "init-bytes-before-timestamp", memcmp(got, rec_init, o_ts) == 0);
    okf(v->name, "retry-flag", got[3] == (v->retry ? 0x80 : 0) && got[3] == rec_init[3]);
    okf(v->name, "chain-key-after-init", memcmp(st.chain_key, want_ck, 32) == 0);

    /* The recorded INIT under the responder written here: it opens, names
     * our static key, and leaves the hash the initiator had. */
    memset(&r, 0, sizeof(r));
    memcpy(r.static_priv, rpriv, 32); memcpy(r.static_pub, rpub, 32);
    memcpy(r.psk, psk, 32);
    okf(v->name, "recorded-init-opens", sim_consume(&r, rec_init, ilen) == 0);
    okf(v->name, "recorded-init-static", memcmp(r.init_static, ipub, 32) == 0);
    okf(v->name, "recorded-init-hash", memcmp(r.hash_after_init, want_h, 32) == 0);
    okf(v->name, "recorded-init-retry", r.init_retry == v->retry);
    /* And today's INIT too (its own timestamp). */
    okf(v->name, "rebuilt-init-opens",
        sim_consume(&r, got, ilen) == 0 && memcmp(r.hash_after_init, st.hash, 32) == 0);

    /* Continue as the run that recorded the transcript. */
    memcpy(st.hash, want_h, 32);

    /* One flipped bit anywhere in upstream's response: refused, and the
     * state still takes the genuine one afterwards. */
    {
        int refused = 1;
        /* ...up to mac2: an initiator does not check it (wireguard-go
         * does only under load, with the cookie it handed out). */
        for (size_t i = 0; i < rlen - 16; i += 37) {
            uint8_t bad[HR_LEN];
            memcpy(bad, rec_resp, rlen);
            bad[i] ^= 0x04;
            refused &= process(&st, v->hybrid, bad, sk, rk, &ridx) != 0 &&
                       all_zero(sk, 32) && all_zero(rk, 32);
        }
        okf(v->name, "bit-flips-refused", refused);
    }
    okf(v->name, "upstream-response-accepted",
        process(&st, v->hybrid, rec_resp, sk, rk, &ridx) == 0);
    okf(v->name, "send-key", memcmp(sk, want_sk, 32) == 0);
    okf(v->name, "recv-key", memcmp(rk, want_rk, 32) == 0);
    okf(v->name, "remote-index", ridx == v->remote_index);
    if (v->hybrid) {
        okf(v->name, "retry-echoed-by-upstream",
            ((rec_resp[3] & 0x80) != 0) == (v->retry != 0));
    }
    wg_handshake_scrub(&st);
}

/* --- 3. Round trips and rejects against the responder above -------------- */

struct pair {
    uint8_t ipriv[32], ipub[32], rpriv[32], rpub[32], psk[32];
};

static void pair_new(struct pair *p, int with_psk)
{
    curve25519_keypair(p->ipriv, p->ipub);
    curve25519_keypair(p->rpriv, p->rpub);
    memset(p->psk, 0, 32);
    if (with_psk) esp_fill_random(p->psk, 32);
}

static void sim_new(struct sim *r, const struct pair *p)
{
    memset(r, 0, sizeof(*r));
    memcpy(r->static_priv, p->rpriv, 32);
    memcpy(r->static_pub,  p->rpub,  32);
    memcpy(r->psk, p->psk, 32);
}

static void test_shape(void)
{
    static struct wg_handshake_state st;
    struct pair p;
    uint8_t a[HI_LEN], b[HI_LEN], mac[16];
    pair_new(&p, 0);
    memset(&st, 0, sizeof(st));
    wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, NULL);
    ok("shape/create", create(&st, 1, 0, 0x11223344u, a) == 0);
    uint32_t idx;
    memcpy(&idx, a + 4, 4);
    ok("shape/header", a[0] == 1 && a[1] == 0 && a[2] == 0 && a[3] == 0 && idx == 0x11223344u);
    ok("shape/ephemeral", memcmp(a + HI_EPH, st.ephemeral_pub, 32) == 0);
    ok("shape/mac2-zero", all_zero(a + HI_MAC1 + 16, 16));
    ok("shape/state", st.armed == 1 && st.hybrid == 1 && st.local_index == 0x11223344u &&
                      !all_zero(st.kem.dk, sizeof(st.kem.dk)));
    mac1_of(mac, p.rpub, a, HI_MAC1);
    ok("shape/mac1", memcmp(mac, a + HI_MAC1, 16) == 0);
    /* The sealed key is not the key: the 1 184 bytes on the wire differ
     * from the encapsulation key inside the decapsulation key
     * (FIPS 203: dk = dk_pke || ek || H(ek) || z). */
    ok("shape/kem-key-sealed", memcmp(a + HI_KEM, st.kem.dk + 1152, MLKEM768_EK_LEN) != 0);

    /* A second attempt: fresh ephemeral, fresh ML-KEM pair. */
    wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, NULL);
    ok("shape/second-create", create(&st, 1, 1, 0x11223345u, b) == 0);
    ok("shape/fresh-ephemeral", memcmp(a + HI_EPH, b + HI_EPH, 32) != 0);
    ok("shape/fresh-kem", memcmp(a + HI_KEM, b + HI_KEM, 64) != 0);
    ok("shape/retry-flag-set", b[0] == 1 && b[1] == 0 && b[2] == 0 && b[3] == 0x80);
    /* The flag is under mac1: a middlebox cannot set or clear it. */
    mac1_of(mac, p.rpub, b, HI_MAC1);
    int covered = memcmp(mac, b + HI_MAC1, 16) == 0;
    b[3] = 0;
    mac1_of(mac, p.rpub, b, HI_MAC1);
    ok("shape/retry-flag-under-mac1", covered && memcmp(mac, b + HI_MAC1, 16) != 0);

    /* The classical INIT never carries it, and is still 148 bytes of the
     * classical construction (its own suite pins the bytes). */
    wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, NULL);
    create(&st, 0, 0, 7, a);
    ok("shape/classical-untouched", a[3] == 0 && st.hybrid == 0 && st.armed == 1);

    wg_handshake_scrub_live(&st);
    ok("shape/scrub-live", st.armed == 0 && st.hybrid == 0 && all_zero(st.kem.dk, sizeof(st.kem.dk)) &&
                           all_zero(st.ephemeral_priv, 32) && st.identity_valid == 1);
    wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, NULL);
    create(&st, 1, 0, 9, a);
    wg_handshake_scrub_live(&st);
    ok("shape/scrub-live-hybrid", all_zero(st.kem.dk, sizeof(st.kem.dk)) && st.hybrid == 0);
    wg_handshake_scrub(&st);
    ok("shape/scrub-all", all_zero((const uint8_t *)&st, sizeof(st)));
}

static void test_roundtrip(int with_psk, int retry, const char *name)
{
    static struct wg_handshake_state st;
    static struct sim r;
    struct pair p;
    uint8_t init[HI_LEN], resp[HR_LEN], sk[32], rk[32];
    uint32_t ridx = 0;
    pair_new(&p, with_psk);
    sim_new(&r, &p);
    memset(&st, 0, sizeof(st));
    wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, with_psk ? p.psk : NULL);
    okf(name, "create", create(&st, 1, retry, 0xC0FFEE00u + (uint32_t)retry, init) == 0);
    okf(name, "responder-opens", sim_consume(&r, init, HI_LEN) == 0);
    okf(name, "responder-sees", memcmp(r.init_static, p.ipub, 32) == 0 &&
                               r.init_retry == retry &&
                               memcmp(r.init_ek, st.kem.dk + 1152, MLKEM768_EK_LEN) == 0 &&
                               memcmp(r.hash_after_init, st.hash, 32) == 0 &&
                               memcmp(r.ck, st.chain_key, 32) == 0);
    sim_respond(&r, 1, 0xABCD0001u, r.init_retry, resp);
    okf(name, "accepted", process(&st, 1, resp, sk, rk, &ridx) == 0);
    okf(name, "keys", memcmp(sk, r.recv_key, 32) == 0 && memcmp(rk, r.send_key, 32) == 0 &&
                      memcmp(sk, rk, 32) != 0 && ridx == 0xABCD0001u);
    /* The state stays armed until the caller scrubs it; once it has, the
     * same response is refused (no INIT in flight). */
    wg_handshake_scrub_live(&st);
    okf(name, "replay-after-scrub-refused", process(&st, 1, resp, sk, rk, &ridx) != 0);
    wg_handshake_scrub(&st);
}

/* Run one reject: `mutate` edits a genuine response, `remac` recomputes
 * mac1 so that the check under test is the one that refuses. Afterwards
 * the untouched state must still accept the genuine response. */
static void reject_case(const char *name, void (*mutate)(uint8_t *resp),
                        int remac)
{
    static struct wg_handshake_state st, before;
    static struct sim r;
    struct pair p;
    uint8_t init[HI_LEN], resp[HR_LEN], bad[HR_LEN], sk[32], rk[32];
    uint32_t ridx = 0;
    pair_new(&p, 1);
    sim_new(&r, &p);
    memset(&st, 0, sizeof(st));
    wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, p.psk);
    create(&st, 1, 0, 0x51515151u, init);
    sim_consume(&r, init, HI_LEN);
    sim_respond(&r, 1, 0x77u, 0, resp);
    memcpy(bad, resp, HR_LEN);
    mutate(bad);
    if (remac) mac1_of(bad + HR_MAC1, p.ipub, bad, HR_MAC1);
    memcpy(&before, &st, sizeof(st));
    memset(sk, 0xAA, 32); memset(rk, 0xAA, 32);
    const int refused = process(&st, 1, bad, sk, rk, &ridx) != 0;
    /* Nothing of the handshake moved: Noise state, keys, the ML-KEM
     * pair. kem.ct and kem.ws are scratch (a ciphertext, and the
     * primitive's workspace, which it leaves scrubbed). */
    const int intact =
        memcmp(st.chain_key, before.chain_key, 32) == 0 &&
        memcmp(st.hash, before.hash, 32) == 0 &&
        memcmp(st.ephemeral_priv, before.ephemeral_priv, 32) == 0 &&
        memcmp(st.kem.dk, before.kem.dk, sizeof(st.kem.dk)) == 0 &&
        st.armed == 1 && st.hybrid == 1 && st.local_index == before.local_index;
    okf(name, "refused", refused && all_zero(sk, 32) && all_zero(rk, 32));
    okf(name, "state-intact", intact);
    okf(name, "genuine-still-accepted",
        process(&st, 1, resp, sk, rk, &ridx) == 0 &&
        memcmp(sk, r.recv_key, 32) == 0 && memcmp(rk, r.send_key, 32) == 0);
    wg_handshake_scrub(&st);
}

static void m_type(uint8_t *x)        { x[0] = WG_MSG_INITIATION; }
static void m_res1(uint8_t *x)        { x[1] = 1; }
static void m_res2(uint8_t *x)        { x[2] = 0x80; }
static void m_res3(uint8_t *x)        { x[3] = 0x40; }
static void m_res3b(uint8_t *x)       { x[3] = 0x81; }
static void m_index(uint8_t *x)       { x[8] ^= 1; }
static void m_eph(uint8_t *x)         { x[HR_EPH + 5] ^= 0x10; }
static void m_ct_first(uint8_t *x)    { x[HR_KEM] ^= 1; }
static void m_ct_last(uint8_t *x)     { x[HR_KEM + MLKEM768_CT_LEN - 1] ^= 0x80; }
static void m_ct_tag(uint8_t *x)      { x[HR_KEM + MLKEM768_CT_LEN + 7] ^= 2; }
static void m_empty_tag(uint8_t *x)   { x[HR_EMPTY + 3] ^= 8; }
static void m_mac1(uint8_t *x)        { x[HR_MAC1 + 15] ^= 1; }
static void m_eph_zero(uint8_t *x)    { memset(x + HR_EPH, 0, 32); }   /* low order */

static void test_rejects(void)
{
    reject_case("reject/type", m_type, 1);
    reject_case("reject/reserved-1", m_res1, 1);
    reject_case("reject/reserved-2", m_res2, 1);
    reject_case("reject/reserved-3-bit6", m_res3, 1);
    reject_case("reject/reserved-3-retry-plus-bit0", m_res3b, 1);
    reject_case("reject/receiver-index", m_index, 1);
    reject_case("reject/mac1", m_mac1, 0);
    reject_case("reject/retry-flag-set-in-transit", m_res3, 0);
    reject_case("reject/ephemeral", m_eph, 1);
    reject_case("reject/ephemeral-low-order", m_eph_zero, 1);
    reject_case("reject/kem-ciphertext-first-byte", m_ct_first, 1);
    reject_case("reject/kem-ciphertext-last-byte", m_ct_last, 1);
    reject_case("reject/kem-ciphertext-tag", m_ct_tag, 1);
    reject_case("reject/empty-tag", m_empty_tag, 1);
}

static void test_kinds_and_faults(void)
{
    static struct wg_handshake_state st;
    static struct sim r;
    struct pair p;
    uint8_t init[HI_LEN], resp[HR_LEN], cresp[CR_LEN], sk[32], rk[32];
    uint32_t ridx = 0;
    pair_new(&p, 1);

    /* The retry flag on a response is accepted (the responder echoes
     * ours) — when it is under the response's mac1. */
    sim_new(&r, &p);
    memset(&st, 0, sizeof(st));
    wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, p.psk);
    create(&st, 1, 1, 0x61u, init);
    sim_consume(&r, init, HI_LEN);
    sim_respond(&r, 1, 0x62u, 1, resp);
    ok("kind/response-with-retry-flag", resp[3] == 0x80 &&
       process(&st, 1, resp, sk, rk, &ridx) == 0 && memcmp(sk, r.recv_key, 32) == 0);

    /* A hybrid INIT in flight: a classical response (a genuine one, to a
     * classical INIT from the same keys and index) is refused, and the
     * other way round. */
    sim_new(&r, &p);
    wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, p.psk);
    create(&st, 0, 0, 0x4242u, init);
    sim_consume(&r, init, CI_LEN);
    sim_respond(&r, 0, 0x63u, 0, cresp);
    wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, p.psk);
    create(&st, 1, 0, 0x4242u, init);
    ok("kind/classical-response-to-hybrid-init",
       process(&st, 0, cresp, sk, rk, &ridx) != 0 && st.armed == 1 && st.hybrid == 1);
    sim_new(&r, &p);
    sim_consume(&r, init, HI_LEN);
    sim_respond(&r, 1, 0x64u, 0, resp);
    ok("kind/hybrid-init-still-answered", process(&st, 1, resp, sk, rk, &ridx) == 0);
    wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, p.psk);
    create(&st, 0, 0, 0x4242u, init);
    ok("kind/hybrid-response-to-classical-init",
       process(&st, 1, resp, sk, rk, &ridx) != 0 && st.armed == 1 && st.hybrid == 0);

    /* The responder holds another PSK: the ciphertext opens and
     * decapsulates, the final tag does not verify. */
    sim_new(&r, &p);
    r.psk[0] ^= 1;
    wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, p.psk);
    create(&st, 1, 0, 0x65u, init);
    sim_consume(&r, init, HI_LEN);
    sim_respond(&r, 1, 0x66u, 0, resp);
    ok("fault/wrong-psk", process(&st, 1, resp, sk, rk, &ridx) != 0 &&
                          all_zero(sk, 32) && st.armed == 1);

    /* The peer seals 1 088 random bytes: ML-KEM's implicit rejection
     * gives a secret nobody else has, so the final tag fails; nothing
     * crashes, and the right response is still accepted. */
    sim_new(&r, &p);
    wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, p.psk);
    create(&st, 1, 0, 0x67u, init);
    static struct sim r2;
    sim_consume(&r, init, HI_LEN);
    memcpy(&r2, &r, sizeof(r));
    r.garbage_ct = 1;
    sim_respond(&r, 1, 0x68u, 0, resp);
    ok("fault/not-a-ciphertext", process(&st, 1, resp, sk, rk, &ridx) != 0 && st.armed == 1);
    sim_respond(&r2, 1, 0x69u, 0, resp);
    ok("fault/then-genuine", process(&st, 1, resp, sk, rk, &ridx) == 0 &&
                             memcmp(sk, r2.recv_key, 32) == 0 && ridx == 0x69u);

    /* A response to the INIT a newer one replaced: its ML-KEM pair is
     * gone with it. */
    sim_new(&r, &p);
    wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, p.psk);
    create(&st, 1, 0, 0x70u, init);
    sim_consume(&r, init, HI_LEN);
    sim_respond(&r, 1, 0x71u, 0, resp);
    wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, p.psk);
    create(&st, 1, 1, 0x72u, init);
    ok("fault/response-to-replaced-init", process(&st, 1, resp, sk, rk, &ridx) != 0);
    /* ...not even with the index rewritten to the new one. */
    uint32_t n = 0x72u;
    memcpy(resp + 8, &n, 4);
    mac1_of(resp + HR_MAC1, p.ipub, resp, HR_MAC1);
    ok("fault/response-to-replaced-init-reindexed",
       process(&st, 1, resp, sk, rk, &ridx) != 0 && st.armed == 1);

    /* Many handshakes in a row on one state (rekeys): every one agrees. */
    int agree = 1;
    for (int i = 0; i < 25; i++) {
        sim_new(&r, &p);
        agree &= wg_handshake_init(&st, p.ipriv, p.ipub, p.rpub, p.psk) == 0;
        agree &= create(&st, 1, i & 1, 0x1000u + (uint32_t)i, init) == 0;
        agree &= sim_consume(&r, init, HI_LEN) == 0;
        sim_respond(&r, 1, 0x2000u + (uint32_t)i, i & 1, resp);
        agree &= process(&st, 1, resp, sk, rk, &ridx) == 0 &&
                 memcmp(sk, r.recv_key, 32) == 0 && memcmp(rk, r.send_key, 32) == 0;
        wg_handshake_scrub_live(&st);
    }
    ok("rekeys/25-in-a-row", agree);
    wg_handshake_scrub(&st);
}

int main(void)
{
    test_constants();
    for (size_t i = 0; i < sizeof(UP_VECS) / sizeof(UP_VECS[0]); i++) {
        test_upstream(&UP_VECS[i]);
    }
    test_shape();
    test_roundtrip(0, 0, "roundtrip/no-psk");
    test_roundtrip(1, 0, "roundtrip/psk");
    test_roundtrip(1, 1, "roundtrip/psk-retry");
    test_rejects();
    test_kinds_and_faults();
    if (fails == 0) printf("\nALL OK\n");
    return fails ? 1 : 0;
}
