/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Bryam (bryamzxz)
 *
 * Host test for keys.c itself — keys_load_or_generate against an
 * in-memory NVS with fault injection (host_include/nvs.h). From the
 * independent review of 1.4.21: test_keys_disco pins the derivation, but
 * three things live only in keys.c and a reorder there would pass it —
 *   - NVS holds the key that was generated, never the derived one;
 *   - what the node shows (disco_priv / disco_pub) is the key derived
 *     from the NVS one for this build's capver, with its public half;
 *   - a failed load leaves *out all zero (no half-made identity).
 * Also: the machine/node pair regenerates as a unit and leaves the disco
 * key alone (keys_regen.h, here through the real function), and a load
 * of a complete store writes nothing.
 */

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "nvs.h"

#include "crypto/curve25519.h"
#include "keys.h"
#include "keys_disco.h"

/* ---- in-memory NVS: three blobs, written at once like IDF's (its
 * nvs_commit has nothing left to do) ---- */

struct ent { const char *key; uint8_t v[64]; size_t len; bool present; };
static struct ent s_ent[3] = { { .key = "machine" }, { .key = "node" }, { .key = "disco" } };
static const char *s_fail_get;      /* this key: hard read error */
static const char *s_fail_set;      /* this key: write refused */
static bool        s_fail_commit;
static bool        s_fail_open;
static int         s_sets;
static uint8_t     s_rng = 1;

void esp_fill_random(void *buf, size_t len)
{
    uint8_t *p = buf;
    for (size_t i = 0; i < len; i++) p[i] = s_rng++;
}

static struct ent *find(const char *key)
{
    for (int i = 0; i < 3; i++) {
        if (strcmp(s_ent[i].key, key) == 0) return &s_ent[i];
    }
    return NULL;
}

esp_err_t nvs_open(const char *ns, nvs_open_mode_t mode, nvs_handle_t *out)
{
    if (s_fail_open || strcmp(ns, "tl_keys") != 0 || mode != NVS_READWRITE) return ESP_FAIL;
    *out = 1;
    return ESP_OK;
}

void nvs_close(nvs_handle_t h) { (void)h; }

esp_err_t nvs_get_blob(nvs_handle_t h, const char *key, void *out, size_t *len)
{
    struct ent *e = find(key);
    if (e == NULL) return ESP_ERR_NVS_NOT_FOUND;
    if (s_fail_get != NULL && strcmp(s_fail_get, key) == 0) return ESP_FAIL;
    if (!e->present) return ESP_ERR_NVS_NOT_FOUND;
    if (*len < e->len) { *len = e->len; return ESP_ERR_NVS_INVALID_LENGTH; }
    memcpy(out, e->v, e->len);
    *len = e->len;
    return ESP_OK;
}

esp_err_t nvs_set_blob(nvs_handle_t h, const char *key, const void *v, size_t len)
{
    struct ent *e = find(key);
    if (e == NULL || len > sizeof(e->v)) return ESP_FAIL;
    if (s_fail_set != NULL && strcmp(s_fail_set, key) == 0) return ESP_ERR_NVS_NOT_ENOUGH_SPACE;
    memcpy(e->v, v, len);
    e->len = len;
    e->present = true;
    s_sets++;
    return ESP_OK;
}

esp_err_t nvs_commit(nvs_handle_t h) { return s_fail_commit ? ESP_FAIL : ESP_OK; }

/* ---- checks ---- */

static int fails = 0;

static void ok(const char *name, int condition)
{
    if (condition) { printf("[%s] OK\n", name); return; }
    printf("[%s] FAIL\n", name);
    fails++;
}

static bool all_zero(const void *p, size_t n)
{
    const uint8_t *b = p;
    for (size_t i = 0; i < n; i++) if (b[i] != 0) return false;
    return true;
}

static void wipe_store(void)
{
    for (int i = 0; i < 3; i++) { s_ent[i].present = false; s_ent[i].len = 0; }
    s_fail_get = s_fail_set = NULL;
    s_fail_commit = s_fail_open = false;
    s_sets = 0;
}

/* *k is exactly what the store says it must be: machine and node as
 * stored, the disco key the one derived from the stored one for this
 * build's capver (computed here from the store, not taken from keys.c),
 * every public half matching its private one. */
static bool matches_store(const tinylink_keys_t *k)
{
    const struct ent *m = find("machine"), *n = find("node"), *d = find("disco");
    uint8_t want[32], pub[32];
    if (!m->present || !n->present || !d->present ||
        m->len != 32 || n->len != 32 || d->len != 32) return false;
    if (memcmp(k->machine_priv, m->v, 32) != 0 || memcmp(k->node_priv, n->v, 32) != 0) return false;
    curve25519_derive_pub(pub, m->v);
    if (memcmp(k->machine_pub, pub, 32) != 0) return false;
    curve25519_derive_pub(pub, n->v);
    if (memcmp(k->node_pub, pub, 32) != 0) return false;
    if (keys_disco_derive(want, d->v, TINYLINK_CAPVER) != 0) return false;
    curve25519_derive_pub(pub, want);
    return memcmp(k->disco_priv, want, 32) == 0 && memcmp(k->disco_pub, pub, 32) == 0 &&
           memcmp(k->disco_priv, d->v, 32) != 0;
}

int main(void)
{
    tinylink_keys_t k, k2;
    uint8_t nvs_disco[32], nvs_machine[32], nvs_node[32];

    /* First boot: three keys made and stored; the disco key in NVS is the
     * generated one, the one shown is derived from it. */
    wipe_store();
    ok("first-boot", keys_load_or_generate(&k) == ESP_OK && s_sets == 3 && matches_store(&k));
    memcpy(nvs_disco, find("disco")->v, 32);
    memcpy(nvs_machine, find("machine")->v, 32);
    memcpy(nvs_node, find("node")->v, 32);
    ok("nvs-keeps-the-generated-key", memcmp(nvs_disco, k.disco_priv, 32) != 0);

    /* Every later boot: the same identity, nothing written. This is also
     * the second call of a boot (tinylink_preload failed, tinylink_init
     * loads again): the derivation is not applied twice. */
    memset(&k2, 0xAA, sizeof(k2));
    ok("reboot-same-keys", keys_load_or_generate(&k2) == ESP_OK &&
       memcmp(&k, &k2, sizeof(k)) == 0);
    ok("reboot-writes-nothing", s_sets == 3 &&
       memcmp(find("disco")->v, nvs_disco, 32) == 0 &&
       memcmp(find("machine")->v, nvs_machine, 32) == 0 &&
       memcmp(find("node")->v, nvs_node, 32) == 0);
    ok("third-load-same-keys", keys_load_or_generate(&k2) == ESP_OK &&
       memcmp(&k, &k2, sizeof(k)) == 0 && s_sets == 3);

    /* The disco key alone is gone: a new one, stored as generated; the
     * machine/node identity is not touched. */
    find("disco")->present = false;
    s_sets = 0;
    ok("disco-missing", keys_load_or_generate(&k2) == ESP_OK && s_sets == 1 &&
       matches_store(&k2) &&
       memcmp(k2.machine_priv, k.machine_priv, 32) == 0 &&
       memcmp(k2.node_priv, k.node_priv, 32) == 0 &&
       memcmp(k2.disco_priv, k.disco_priv, 32) != 0);

    /* A short blob is a corrupt key: regenerated the same way. */
    find("disco")->len = 16;
    s_sets = 0;
    ok("disco-short", keys_load_or_generate(&k2) == ESP_OK && s_sets == 1 && matches_store(&k2));

    /* The node key gone: machine + node regenerate as a unit, the disco
     * key (stored and shown) stays. */
    memcpy(find("disco")->v, nvs_disco, 32);
    find("disco")->len = 32;
    find("node")->present = false;
    s_sets = 0;
    ok("node-missing", keys_load_or_generate(&k2) == ESP_OK && s_sets == 2 &&
       matches_store(&k2) &&
       memcmp(k2.disco_priv, k.disco_priv, 32) == 0 &&
       memcmp(k2.disco_pub, k.disco_pub, 32) == 0 &&
       memcmp(k2.machine_priv, k.machine_priv, 32) != 0 &&
       memcmp(k2.node_priv, k.node_priv, 32) != 0);

    /* Failures: nothing regenerated over a read error, *out all zero —
     * the NVS disco key in particular never leaves as the shown one. */
    s_fail_get = "disco";
    s_sets = 0;
    memset(&k2, 0xAA, sizeof(k2));
    ok("read-error-zeroed", keys_load_or_generate(&k2) != ESP_OK &&
       all_zero(&k2, sizeof(k2)) && s_sets == 0);
    s_fail_get = "machine";
    memset(&k2, 0xAA, sizeof(k2));
    ok("read-error-machine-zeroed", keys_load_or_generate(&k2) != ESP_OK &&
       all_zero(&k2, sizeof(k2)) && s_sets == 0);
    s_fail_get = NULL;

    find("disco")->present = false;
    s_fail_set = "disco";
    memset(&k2, 0xAA, sizeof(k2));
    ok("write-refused-zeroed", keys_load_or_generate(&k2) != ESP_OK &&
       all_zero(&k2, sizeof(k2)) && !find("disco")->present);
    s_fail_set = NULL;

    s_fail_commit = true;
    memset(&k2, 0xAA, sizeof(k2));
    ok("commit-failed-zeroed", keys_load_or_generate(&k2) != ESP_OK &&
       all_zero(&k2, sizeof(k2)));
    s_fail_commit = false;
    s_sets = 0;
    ok("load-after-commit-failure", keys_load_or_generate(&k2) == ESP_OK &&
       s_sets == 0 && matches_store(&k2));

    s_fail_open = true;
    memset(&k2, 0xAA, sizeof(k2));
    ok("open-failed-zeroed", keys_load_or_generate(&k2) != ESP_OK && all_zero(&k2, sizeof(k2)));
    s_fail_open = false;

    ok("null-arg", keys_load_or_generate(NULL) == ESP_ERR_INVALID_ARG);

    if (fails == 0) { printf("\n[PASS] all keys_load assertions passed\n"); return 0; }
    printf("\n[FAIL] %d keys_load assertion(s) failed\n", fails);
    return 1;
}
