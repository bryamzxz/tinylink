/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Bryam (bryamzxz)
 *
 * Host test for keys_disco.h — the DISCO key the node advertises, derived
 * from the NVS key and the capver the build advertises (1.4.21).
 *
 * The known answers come from an independent implementation (Python:
 * hashlib.blake2s(b"tinylink disco v1" + capver.to_bytes(4, "little"),
 * key=bytes(range(32)), digest_size=32), clamped; the public halves from
 * `cryptography`'s X25519), not from this code. What the rest guards:
 * the same firmware always shows the same key, another capver another
 * key, no derived key is the NVS key, and the result is a clamped scalar.
 */

#include <stdio.h>
#include <string.h>

#include "crypto/curve25519.h"
#include "keys_disco.h"

/* curve25519.c references esp_fill_random() for keypair generation; not
 * exercised here. */
void esp_fill_random(void *buf, size_t len) { memset(buf, 0, len); }

static int fails = 0;

static void ok(const char *name, int condition)
{
    if (condition) { printf("[%s] OK\n", name); return; }
    printf("[%s] FAIL\n", name);
    fails++;
}

static int unhex(uint8_t *out, const char *hex)
{
    for (int i = 0; i < 32; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static const struct {
    const char *name;
    uint32_t    capver;
    const char *priv;
    const char *pub;       /* NULL: not computed independently */
} KAT[] = {
    { "kat-capver-152", 152u,
      "e06d17503efe2317d4a0f80a36872fa33b998e5f009f6b180f962123825af770",
      "f71915bba2b74631048d31ec5a15ad3f50e9fbdde2486b8562ebffa77d5f3c64" },
    { "kat-capver-148", 148u,
      "1088aa0a1d2ebfc29531a1c77f468853c1e04cbaaf3e1709e755fbe8c59a3b57",
      "1569036478a19c13f6d6811e4739e58d0cab0dc903f372f96b587582707a0d5e" },
    { "kat-capver-0", 0u,
      "882d173cf04092504d5b63b8d2b792c9fc6eb1e879aa805a651c6d5c8f416854", NULL },
    { "kat-capver-max", 0xffffffffu,
      "40d6234212bc2a09b7438a5328f6c6274c0434aba585980b5b14d4027b7b0f49", NULL },
};

int main(void)
{
    uint8_t stored[32];
    for (int i = 0; i < 32; i++) stored[i] = (uint8_t)i;

    for (size_t i = 0; i < sizeof(KAT) / sizeof(KAT[0]); i++) {
        uint8_t want[32], got[32], pub[32], want_pub[32];
        char name[48];
        memset(got, 0xAA, sizeof(got));
        ok(KAT[i].name,
           unhex(want, KAT[i].priv) == 0 &&
           keys_disco_derive(got, stored, KAT[i].capver) == 0 &&
           memcmp(got, want, 32) == 0);
        if (KAT[i].pub != NULL) {
            snprintf(name, sizeof(name), "%s-pub", KAT[i].name);
            ok(name,
               unhex(want_pub, KAT[i].pub) == 0 &&
               curve25519_derive_pub(pub, got) == 0 &&
               memcmp(pub, want_pub, 32) == 0);
        }
    }

    /* In place (how keys.c calls it) = out of place. */
    {
        uint8_t a[32], b[32];
        memcpy(b, stored, 32);
        ok("in-place",
           keys_disco_derive(a, stored, 152u) == 0 &&
           keys_disco_derive(b, b, 152u) == 0 &&
           memcmp(a, b, 32) == 0);
    }

    /* The input is not touched when the output is elsewhere. */
    {
        uint8_t a[32], s2[32];
        memcpy(s2, stored, 32);
        keys_disco_derive(a, s2, 152u);
        ok("input-kept", memcmp(s2, stored, 32) == 0);
    }

    /* Same firmware, same key: every call, every boot. */
    {
        uint8_t a[32], b[32];
        keys_disco_derive(a, stored, 152u);
        keys_disco_derive(b, stored, 152u);
        ok("deterministic", memcmp(a, b, 32) == 0);
    }

    /* Every capver from 100 to 255 gives its own key, none the NVS key,
     * all clamped (RFC 7748 §5). */
    {
        static uint8_t k[156][32];
        int distinct = 1, not_stored = 1, clamped = 1;
        for (uint32_t c = 100; c < 256; c++) {
            uint8_t *d = k[c - 100];
            if (keys_disco_derive(d, stored, c) != 0) distinct = 0;
            if (memcmp(d, stored, 32) == 0) not_stored = 0;
            if ((d[0] & 0x07) != 0 || (d[31] & 0x80) != 0 || (d[31] & 0x40) == 0) clamped = 0;
            for (uint32_t e = 100; e < c; e++) {
                if (memcmp(d, k[e - 100], 32) == 0) distinct = 0;
            }
        }
        ok("capver-distinct", distinct);
        ok("never-the-nvs-key", not_stored);
        ok("clamped", clamped);
    }

    /* Another NVS key, another derived key at the same capver; one bit is
     * enough. */
    {
        uint8_t a[32], b[32], s2[32];
        memcpy(s2, stored, 32);
        s2[17] ^= 0x10;
        keys_disco_derive(a, stored, 152u);
        keys_disco_derive(b, s2, 152u);
        ok("nvs-key-distinct", memcmp(a, b, 32) != 0);
    }

    /* The capver goes in as 32 bits: 152 and 152 + 2^8 / 2^16 / 2^24
     * differ. */
    {
        uint8_t a[32], b[32];
        int all = 1;
        keys_disco_derive(a, stored, 152u);
        for (int sh = 8; sh < 32; sh += 8) {
            keys_disco_derive(b, stored, 152u + (1u << sh));
            if (memcmp(a, b, 32) == 0) all = 0;
        }
        ok("capver-32-bit", all);
    }

    if (fails == 0) { printf("\n[PASS] all keys_disco assertions passed\n"); return 0; }
    printf("\n[FAIL] %d keys_disco assertion(s) failed\n", fails);
    return 1;
}
