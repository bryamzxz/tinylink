/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Bryam (bryamzxz)
 *
 * Host KAT for the UDP datagram classifier. Validates each routing
 * key, edge cases on size, and the DISCO-vs-Initiation collision
 * (both start with 0x01).
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "wg_demux.h"

static int fails = 0;

static int check(const char *name, wg_demux_kind_t got, wg_demux_kind_t want) {
    if (got == want) { printf("[%s] OK\n", name); return 0; }
    printf("[%s] FAIL: got %d want %d\n", name, (int)got, (int)want);
    return 1;
}

int main(void) {
    /* MessageInitiation (148 bytes, first byte = 0x01). */
    {
        uint8_t buf[148] = {0};
        buf[0] = 0x01;
        fails += check("init/exact-148", wg_demux_classify(buf, 148),
                       WG_DEMUX_HANDSHAKE_INIT);
        fails += check("init/too-short-147", wg_demux_classify(buf, 147),
                       WG_DEMUX_DISCARD);
        fails += check("init/too-long-149", wg_demux_classify(buf, 149),
                       WG_DEMUX_DISCARD);
    }

    /* MessageResponse (92 bytes, 0x02). */
    {
        uint8_t buf[92] = {0};
        buf[0] = 0x02;
        fails += check("resp/exact-92", wg_demux_classify(buf, 92),
                       WG_DEMUX_HANDSHAKE_RESP);
        fails += check("resp/91", wg_demux_classify(buf, 91),
                       WG_DEMUX_DISCARD);
    }

    /* The hybrid handshake's two messages (Tailscale v1.106): 1 348 and
     * 1 196 bytes, the same type bytes; with the retry flag in the last
     * reserved byte too. Nothing in between passes for a handshake. */
    {
        static uint8_t buf[1400];
        memset(buf, 0, sizeof(buf));
        buf[0] = 0x01;
        fails += check("init/hybrid-1348", wg_demux_classify(buf, 1348),
                       WG_DEMUX_HANDSHAKE_INIT);
        fails += check("init/hybrid-1347", wg_demux_classify(buf, 1347),
                       WG_DEMUX_DISCARD);
        fails += check("init/hybrid-1349", wg_demux_classify(buf, 1349),
                       WG_DEMUX_DISCARD);
        fails += check("init/1196-is-the-response-size", wg_demux_classify(buf, 1196),
                       WG_DEMUX_DISCARD);
        buf[0] = 0x02;
        fails += check("resp/hybrid-1196", wg_demux_classify(buf, 1196),
                       WG_DEMUX_HANDSHAKE_RESP);
        fails += check("resp/hybrid-1195", wg_demux_classify(buf, 1195),
                       WG_DEMUX_DISCARD);
        fails += check("resp/hybrid-1197", wg_demux_classify(buf, 1197),
                       WG_DEMUX_DISCARD);
        fails += check("resp/1348-is-the-init-size", wg_demux_classify(buf, 1348),
                       WG_DEMUX_DISCARD);
        buf[3] = 0x80;
        fails += check("resp/hybrid-retry-flag", wg_demux_classify(buf, 1196),
                       WG_DEMUX_HANDSHAKE_RESP);
        /* A STUN magic at offset 4 of a response is its sender index. */
        buf[3] = 0;
        buf[4] = 0x21; buf[5] = 0x12; buf[6] = 0xa4; buf[7] = 0x42;
        fails += check("resp/hybrid-index-looks-stun", wg_demux_classify(buf, 1196),
                       WG_DEMUX_HANDSHAKE_RESP);
    }

    /* MessageCookieReply (64 bytes, 0x03). */
    {
        uint8_t buf[64] = {0};
        buf[0] = 0x03;
        fails += check("cookie/exact-64", wg_demux_classify(buf, 64),
                       WG_DEMUX_HANDSHAKE_COOKIE);
    }

    /* MessageTransport (≥32 bytes, 0x04). */
    {
        uint8_t buf[256] = {0};
        buf[0] = 0x04;
        fails += check("xport/min-32", wg_demux_classify(buf, 32),
                       WG_DEMUX_TRANSPORT);
        fails += check("xport/big-256", wg_demux_classify(buf, 256),
                       WG_DEMUX_TRANSPORT);
        fails += check("xport/short-31", wg_demux_classify(buf, 31),
                       WG_DEMUX_DISCARD);
    }

    /* STUN classification keys off the magic cookie (RFC 5389 §6) at
     * offset 4 — that catches both binding requests (msg_type 0x0001)
     * and binding responses (0x0101). */
    {
        uint8_t buf[20] = {0};
        const uint8_t magic[4] = {0x21, 0x12, 0xa4, 0x42};
        memcpy(buf + 4, magic, 4);
        /* Binding request: byte 0 = 0x00, byte 1 = 0x01. */
        buf[0] = 0x00; buf[1] = 0x01;
        fails += check("stun/binding-req", wg_demux_classify(buf, 20),
                       WG_DEMUX_STUN);
        /* Binding success response: byte 0 = 0x01, byte 1 = 0x01.
         * Without the magic-cookie check this would land in the WG
         * MSG_RESPONSE arm, fail the 92-byte size, and get discarded.
         * The fix this test guards: a real STUN response *must* be
         * routed to the STUN handler. */
        buf[0] = 0x01; buf[1] = 0x01;
        fails += check("stun/binding-resp", wg_demux_classify(buf, 20),
                       WG_DEMUX_STUN);
        /* Same shape but no magic cookie: not STUN. */
        memset(buf + 4, 0, 4);
        buf[0] = 0x00; buf[1] = 0x01;
        fails += check("stun/no-magic-cookie", wg_demux_classify(buf, 20),
                       WG_DEMUX_DISCARD);
        /* Magic cookie present but length below 20-byte header: junk. */
        memcpy(buf + 4, magic, 4);
        fails += check("stun/short-19", wg_demux_classify(buf, 19),
                       WG_DEMUX_DISCARD);
    }

    /* DISCO v1: magic = "TS💬" = 54 53 f0 9f 92 ac, plus
     * senderPub(32) + nonce(24) + tag(16) + type+ver(2) = 80 bytes
     * minimum for a packet that could possibly parse. */
    {
        const uint8_t magic[6] = {0x54,0x53,0xf0,0x9f,0x92,0xac};
        uint8_t buf[80] = {0};
        memcpy(buf, magic, 6);
        fails += check("disco/min-80", wg_demux_classify(buf, 80),
                       WG_DEMUX_DISCO);
        /* 79 bytes — one byte short of the parseable minimum. */
        fails += check("disco/short-79", wg_demux_classify(buf, 79),
                       WG_DEMUX_DISCARD);
        /* Just the magic alone is way too short. */
        fails += check("disco/magic-only", wg_demux_classify(buf, 6),
                       WG_DEMUX_DISCARD);
    }

    /* Anti-spoof: a 148-byte buffer whose first byte is 0x54 (the
     * DISCO magic's first byte) but whose magic doesn't fully match
     * is NOT DISCO — and isn't a WG type either, so it's discard.
     * Confirms we don't latch onto partial magic. */
    {
        uint8_t buf[148] = {0};
        buf[0] = 0x54;  /* matches DISCO byte 0 */
        buf[1] = 0xFF;  /* differs from DISCO byte 1 = 0x53 */
        fails += check("disco/partial-magic-discard",
                       wg_demux_classify(buf, 148),
                       WG_DEMUX_DISCARD);
    }

    /* Empty / NULL input. */
    fails += check("edge/empty", wg_demux_classify(NULL, 0), WG_DEMUX_DISCARD);
    fails += check("edge/zerolen", wg_demux_classify((const uint8_t *)"x", 0),
                   WG_DEMUX_DISCARD);

    /* Unknown first byte. */
    {
        uint8_t buf[64] = {0};
        buf[0] = 0xFF;
        fails += check("unknown/first-byte", wg_demux_classify(buf, 64),
                       WG_DEMUX_DISCARD);
    }

    /* First-byte switch (round 1.3.2, B21): the STUN magic only counts
     * behind a STUN first byte (0x00 / 0x01). A WG datagram whose index
     * field at offset 4 happens to read 21 12 a4 42 keeps its WG kind —
     * until 1.3.1 it was routed to the STUN handler (for transport: our
     * own random receiver index, the whole session). */
    {
        const uint8_t magic[4] = {0x21, 0x12, 0xa4, 0x42};
        uint8_t buf[148] = {0};
        memcpy(buf + 4, magic, 4);
        buf[0] = 0x04;
        fails += check("switch/transport-index-looks-stun",
                       wg_demux_classify(buf, 64), WG_DEMUX_TRANSPORT);
        buf[0] = 0x02;
        fails += check("switch/response-index-looks-stun",
                       wg_demux_classify(buf, 92), WG_DEMUX_HANDSHAKE_RESP);
        buf[0] = 0x03;
        fails += check("switch/cookie-index-looks-stun",
                       wg_demux_classify(buf, 64), WG_DEMUX_HANDSHAKE_COOKIE);
        buf[0] = 0x02;
        fails += check("switch/stun-magic-wrong-first-byte",
                       wg_demux_classify(buf, 20), WG_DEMUX_DISCARD);
        /* Still STUN: error response (0x0111) and indication (0x0011). */
        buf[0] = 0x01; buf[1] = 0x11;
        fails += check("switch/stun-error-resp",
                       wg_demux_classify(buf, 20), WG_DEMUX_STUN);
        buf[0] = 0x00; buf[1] = 0x11;
        fails += check("switch/stun-indication",
                       wg_demux_classify(buf, 20), WG_DEMUX_STUN);
        /* 0x01 + magic beats the INIT size (as before): STUN. */
        buf[0] = 0x01; buf[1] = 0x01;
        fails += check("switch/stun-before-init",
                       wg_demux_classify(buf, 148), WG_DEMUX_STUN);
        /* DISCO magic owns 0x54 outright, STUN-looking offset 4 or not. */
        const uint8_t dmagic[6] = {0x54,0x53,0xf0,0x9f,0x92,0xac};
        uint8_t d[80] = {0};
        memcpy(d, dmagic, 6);
        fails += check("switch/disco-unaffected", wg_demux_classify(d, 80),
                       WG_DEMUX_DISCO);
    }

    if (fails == 0) printf("\nALL OK\n");
    return fails ? 1 : 0;
}
