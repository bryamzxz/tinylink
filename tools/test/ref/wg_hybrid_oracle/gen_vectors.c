// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)
//
// Generator of tools/test/wg_hybrid_vectors.h (run.sh builds and runs it):
// builds INITs with tinylink's initiator, has the upstream wireguard-go
// responder answer them (tl_oracle_test.go, TestTLOracle), checks that
// tinylink derives the same transport keys from each response, and prints
// the transcript as a C header on stdout. Exits non-zero if upstream
// refuses an INIT, tinylink refuses a response, or the keys differ.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "wg_proto.h"
#include "wg_handshake.h"
#include "crypto/curve25519.h"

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
static void hex(FILE *f, const uint8_t *b, size_t n) { for (size_t i = 0; i < n; i++) fprintf(f, "%02x", b[i]); }
static void carr(FILE *f, const char *name, const uint8_t *b, size_t n)
{
    fprintf(f, "    .%s =", name);
    for (size_t i = 0; i < n; i++) {
        if (i % 48 == 0) fprintf(f, "%s\n        \"", i ? "\"" : "");
        fprintf(f, "%02x", b[i]);
    }
    fprintf(f, "\",\n");
}
static int unhex(const char *s, uint8_t *out, size_t max)
{
    size_t n = 0;
    while (s[0] && s[1] && s[0] != '"') {
        unsigned v; if (sscanf(s, "%2x", &v) != 1 || n >= max) return -1;
        out[n++] = (uint8_t)v; s += 2;
    }
    return (int)n;
}
struct tc { const char *name; int hybrid, retry, psk; uint64_t seed; uint32_t idx; };
static const struct tc cases[] = {
    { "hybrid",        1, 0, 0, 0x1111111111111111ULL, 0x01020304u },
    { "hybrid_psk",    1, 0, 1, 0x2222222222222222ULL, 0xA1B2C3D4u },
    { "hybrid_retry",  1, 1, 1, 0x3333333333333333ULL, 0x0BADF00Du },
    { "classical_psk", 0, 0, 1, 0x4444444444444444ULL, 0xCAFEBABEu },
};
#define NC (sizeof(cases)/sizeof(cases[0]))
static const char HEADER_TOP[] =
    "// SPDX-License-Identifier: MIT\n"
    "// Copyright (c) 2026 Bryam (bryamzxz)\n"
    "//\n"
    "// Upstream-derived transcripts for test_wg_hybrid: tinylink's initiator\n"
    "// built each INIT (fixed keys, the xorshift RNG at rng_seed), and the\n"
    "// unmodified responder of tailscale/wireguard-go 5d2f71d36889 (the\n"
    "// revision Tailscale v1.106.4 pins) consumed it and answered —\n"
    "// ConsumeMessageInitiation, CreateMessageResponse, AddMacs, and the two\n"
    "// transport keys from its chaining key as BeginSymmetricSession derives\n"
    "// them. Regenerate with tools/test/ref/wg_hybrid_oracle/ (needs Go).\n"
    "//\n"
    "// hash_after_init / chain_after_init are the initiator's Noise state once\n"
    "// `init` was built: the timestamp inside `init` is the wall clock of the\n"
    "// run that recorded it, so a test rebuilds everything up to it from\n"
    "// rng_seed, checks those bytes, and continues from hash_after_init.\n"
    "\n"
    "#pragma once\n"
    "\n"
    "#include <stdint.h>\n"
    "\n"
;
static const char HEADER_MID[] =
    "\n"
    "struct up_vec {\n"
    "    const char *name;\n"
    "    int         hybrid, retry, has_psk;\n"
    "    uint64_t    rng_seed;\n"
    "    uint32_t    local_index, remote_index;\n"
    "    const char *hash_after_init, *chain_after_init;\n"
    "    const char *init, *resp;\n"
    "    const char *send_key, *recv_key;   /* the initiator's */\n"
    "};\n"
    "\n"
    "static const struct up_vec UP_VECS[] = {\n"
;

static struct wg_handshake_state st[NC];
static uint8_t init_buf[NC][WG_MSG_INIT_HYBRID_LEN];
static uint8_t ipriv[32], ipub[32], rpriv[32], rpub[32], psk[32], zero[32];

int main(int argc, char **argv)
{
    const char *oracle_cmd = argv[1];
    s_rng_state = 0x0123456789ABCDEFULL;
    curve25519_keypair(ipriv, ipub);
    curve25519_keypair(rpriv, rpub);
    esp_fill_random(psk, 32);
    wg_tai64n_init(0x7FFFFFF0ULL, 0x7FFFFFF0ULL + 86400, NULL);

    FILE *in = fopen("in.json", "w");
    fprintf(in, "[\n");
    for (size_t i = 0; i < NC; i++) {
        const struct tc *c = &cases[i];
        if (wg_handshake_init(&st[i], ipriv, ipub, rpub, c->psk ? psk : NULL) != 0) return 2;
        s_rng_state = c->seed;
        int rc = c->hybrid
            ? wg_handshake_create_initiation_hybrid(&st[i], c->idx, c->retry, (struct wg_msg_initiation_hybrid *)init_buf[i])
            : wg_handshake_create_initiation(&st[i], c->idx, (struct wg_msg_initiation *)init_buf[i]);
        if (rc != 0) return 3;
        fprintf(in, " {\"resp_priv\":\""); hex(in, rpriv, 32);
        fprintf(in, "\",\"init_pub\":\""); hex(in, ipub, 32);
        fprintf(in, "\",\"psk\":\""); hex(in, c->psk ? psk : zero, 32);
        fprintf(in, "\",\"hybrid\":%s,\"init\":\"", c->hybrid ? "true" : "false");
        hex(in, init_buf[i], c->hybrid ? WG_MSG_INIT_HYBRID_LEN : WG_MSG_INIT_LEN);
        fprintf(in, "\"}%s\n", i + 1 < NC ? "," : "");
    }
    fprintf(in, "]\n");
    fclose(in);
    if (system(oracle_cmd) != 0) { fprintf(stderr, "oracle failed\n"); return 4; }

    FILE *o = fopen("out.json", "r");
    static char js[65536]; size_t n = fread(js, 1, sizeof(js) - 1, o); js[n] = 0; fclose(o);
    FILE *h = stdout;
    fputs(HEADER_TOP, h);
    #define K(nm, b) fprintf(h, "static const char %s[] =\n    \"", nm); for (int j = 0; j < 32; j++) fprintf(h, "%02x", b[j]); fprintf(h, "\";\n");
    K("UP_INIT_PRIV", ipriv) K("UP_INIT_PUB", ipub) K("UP_RESP_PRIV", rpriv) K("UP_RESP_PUB", rpub) K("UP_PSK", psk)
    fputs(HEADER_MID, h);
    const char *p = js;
    for (size_t i = 0; i < NC; i++) {
        const struct tc *c = &cases[i];
        const char *acc = strstr(p, "\"accepted\": true");
        const char *r = strstr(p, "\"response\": \""), *k1 = strstr(p, "\"key1\": \""), *k2 = strstr(p, "\"key2\": \"");
        const char *rt = k2 ? strstr(k2, "\"retry\": ") : NULL;
        if (!acc || !r || !k1 || !k2 || !rt) { fprintf(stderr, "case %s: upstream REJECTED\n%s\n", c->name, js); return 5; }
        static uint8_t resp[WG_MSG_RESP_HYBRID_LEN]; uint8_t key1[32], key2[32];
        int rl = unhex(r + 13, resp, sizeof(resp));
        unhex(k1 + 9, key1, 32); unhex(k2 + 9, key2, 32);
        int up_retry = strncmp(rt + 9, "true", 4) == 0;
        if (rl != (int)(c->hybrid ? WG_MSG_RESP_HYBRID_LEN : WG_MSG_RESP_LEN)) { fprintf(stderr, "resp len %d\n", rl); return 6; }
        if (up_retry != c->retry) { fprintf(stderr, "retry flag: upstream saw %d\n", up_retry); return 6; }
        if (c->hybrid && ((resp[3] & 0x80) != 0) != (c->retry != 0)) { fprintf(stderr, "retry echo wrong\n"); return 6; }
        uint8_t hash_after_init[32], ck_after_init[32];
        memcpy(hash_after_init, st[i].hash, 32); memcpy(ck_after_init, st[i].chain_key, 32);
        uint8_t sk[32], rk[32]; uint32_t ridx = 0;
        int rc = c->hybrid
            ? wg_handshake_process_response_hybrid(&st[i], (const struct wg_msg_response_hybrid *)resp, sk, rk, &ridx)
            : wg_handshake_process_response(&st[i], (const struct wg_msg_response *)resp, sk, rk, &ridx);
        if (rc != 0) { fprintf(stderr, "case %s: tinylink REJECTED the upstream response\n", c->name); return 7; }
        if (memcmp(sk, key1, 32) || memcmp(rk, key2, 32)) { fprintf(stderr, "case %s: KEY MISMATCH\n", c->name); return 8; }
        fprintf(stderr, "case %-14s upstream accepted INIT (%d B), tinylink accepted response (%d B), keys match, ridx=0x%08x\n",
                c->name, (int)(c->hybrid ? WG_MSG_INIT_HYBRID_LEN : WG_MSG_INIT_LEN), rl, ridx);
        fprintf(h, "{\n    .name = \"%s\", .hybrid = %d, .retry = %d, .has_psk = %d,\n    .rng_seed = 0x%016llxULL, .local_index = 0x%08xu, .remote_index = 0x%08xu,\n",
                c->name, c->hybrid, c->retry, c->psk, (unsigned long long)c->seed, c->idx, ridx);
        carr(h, "hash_after_init", hash_after_init, 32);
        carr(h, "chain_after_init", ck_after_init, 32);
                carr(h, "init", init_buf[i], c->hybrid ? WG_MSG_INIT_HYBRID_LEN : WG_MSG_INIT_LEN);
                carr(h, "resp", resp, (size_t)rl);
        carr(h, "send_key", key1, 32);
        carr(h, "recv_key", key2, 32);
        fprintf(h, "},\n");
        p = k2 + 9;
    }
    fputs("};\n", h);
    return 0;
}
