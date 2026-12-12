// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)
#pragma once

#include <stdint.h>
#include <string.h>

#include "crypto/blake2s.h"
#include "crypto/secure_zero.h"

/* The DISCO key the node advertises, derived from the one in NVS and the
 * capver the build advertises (1.4.21). Pure, host-tested
 * (tools/test/test_keys_disco.c).
 *
 * Why. A capver is a promise to the peers (tinylink.h, 152: a peer picks
 * the handshake kind from the Cap ITS netmap holds for us), and control
 * hands a peer our new Cap only when something makes it send that peer a
 * full node. Measured on the sensor against Tailscale's control
 * (2026-12-10/11): a capver change alone reaches a peer at its next
 * general refresh — 275 s, 989 s, 291 s, two hours, six hours; a new
 * Hostinfo field (Services) not at all; a new DiscoKey takes the whole
 * node — Cap, endpoints, key — to every peer in 2.8–4.1 s, four times
 * out of four. tailscaled gets that for free: it makes a new DiscoKey at
 * every start, so a peer always hears of an upgraded node at once.
 * tinylink keeps its DiscoKey in NVS (a restart is not a new node; no
 * peer has to re-learn anything), so a firmware change of capver went
 * unannounced.
 *
 * Hence the key is a function of both: the same firmware always shows
 * the same DiscoKey (a reboot costs the peers nothing, as before), a
 * firmware with another capver shows another one, in either direction —
 * an image older than 1.4.21 uses the NVS key as it is, so a rollback to
 * one of those is announced too. Nothing is written: NVS keeps the one
 * key it always had.
 *
 *   priv = BLAKE2s-256(key = NVS key, "tinylink disco v1" || capver LE32)
 *
 * keyed BLAKE2s as a PRF: without the NVS key a derived key says nothing
 * about the others or about the NVS key. The result is clamped (RFC 7748
 * §5) like curve25519_keypair's, so every user sees a well-formed scalar. */
#define KEYS_DISCO_LABEL      "tinylink disco v1"
#define KEYS_DISCO_LABEL_LEN  (sizeof(KEYS_DISCO_LABEL) - 1)
#define KEYS_DISCO_KEY_LEN    32

/* `out` may be `stored` (derive in place). Returns 0, or -1 if the hash
 * refuses its arguments (it cannot with these sizes; checked anyway — a
 * key must never be left half-made). */
static inline int keys_disco_derive(uint8_t out[KEYS_DISCO_KEY_LEN],
                                    const uint8_t stored[KEYS_DISCO_KEY_LEN],
                                    uint32_t capver)
{
    uint8_t msg[KEYS_DISCO_LABEL_LEN + 4];
    uint8_t d[KEYS_DISCO_KEY_LEN];
    memcpy(msg, KEYS_DISCO_LABEL, KEYS_DISCO_LABEL_LEN);
    msg[KEYS_DISCO_LABEL_LEN + 0] = (uint8_t)(capver);
    msg[KEYS_DISCO_LABEL_LEN + 1] = (uint8_t)(capver >> 8);
    msg[KEYS_DISCO_LABEL_LEN + 2] = (uint8_t)(capver >> 16);
    msg[KEYS_DISCO_LABEL_LEN + 3] = (uint8_t)(capver >> 24);
    const int rc = blake2s(d, sizeof(d), msg, sizeof(msg),
                           stored, KEYS_DISCO_KEY_LEN);
    if (rc == 0) {
        d[0]  &= 0xF8;
        d[31] &= 0x7F;
        d[31] |= 0x40;
        memcpy(out, d, sizeof(d));
    }
    tl_secure_zero(d, sizeof(d));
    return rc == 0 ? 0 : -1;
}
