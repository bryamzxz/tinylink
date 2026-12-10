// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)
//
// Capver 152 (round M18): the node fields the WireGuard handshake kind is
// chosen from (netmap.h, TL_HYBRID_MIN_CAPVER), read out of one
// jsmn-tokenized peer Node or PeerChange object — `Cap`, the node's
// tailcfg.CapabilityVersion, and whether its `CapMap` holds
// nodecap.DisableHybridHandshakes. Peers only, as upstream: the self
// node's CapMap is skipped unread like every field mapreq.c does not
// consume (it also carries the capver-151 LogUploadAuth token, a secret).
// mapreq.c's
// element parsers call these; so does the test oracle
// (tools/test/ref/mapresp_133.c), at marked places, so the differential
// tests keep comparing the splitters and not two copies of this. Include
// after jsmn.h (JSMN_STATIC) and jsmn_skip.h.
//
// The CapMap is not copied anywhere. It is part of the element mapreq.c
// already holds (one Node at a time in the 8-KiB element buffer, at most
// SUB_MAX_TOKENS tokens: a CapMap that pushes its Node past either is
// skipped with the Node and logged, as any oversized element), and only its
// member KEYS are compared: one pass over the object's top level, every
// value skipped by jsmn_skip (depth-bounded, on a tree jsmn_tree_ok
// accepted) without being read: a value of any shape or size costs its
// tokens and nothing else. Keys are compared as
// raw bytes, escapes intact, like every key in this parser: Go's encoder
// writes this one verbatim (no '<', '>' or '&' to escape).
//
// Semantics are encoding/json's into tailcfg.Node, member by member, so a
// repeated member does what it does there: a CapMap object merges into the
// map decoded so far (Go reuses a non-nil map), `null` resets it to nil,
// the last valid Cap wins. Presence of the key is all upstream reads
// (NodeCapMap.Contains): `null`, `[]`, `[...]` or any other value count.
//
// Malformed — a Cap that is not a non-negative JSON integer, a CapMap that
// is neither an object nor null — would make Go's decoder refuse the whole
// MapResponse. Here the member is left out (the caller logs it at WARN),
// which for a peer Node means Cap 0 / no disable flag → classical (Cap 0)
// or, with a valid Cap ≥ 152 and a malformed CapMap, hybrid; in a
// PeerChange it changes nothing (the last state that read stays). Hybrid is the
// right default for a map that cannot be read: the disable key is a
// temporary panic switch (nodecap.go, 2026-11-03) and absent in every
// normal tailnet, so "absent" is by far the likelier truth, and a parse
// error must not quietly downgrade the handshake to the non-post-quantum
// kind. A wrong guess costs failed handshakes until control sends a map
// that reads (each side's responder drops the other kind), as any
// mismatch does; it is never a security failure.

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "netmap.h"

#ifdef __cplusplus
extern "C" {
#endif

/* tl_nodecap_* results. */
enum { TL_NODECAP_NONE = 0, TL_NODECAP_OK, TL_NODECAP_BAD };

static inline bool tl_nodecap_eq(const char *js, const jsmntok_t *t, const char *s)
{
    const size_t n = strlen(s);
    const int tl = t->end - t->start;
    return tl >= 0 && (size_t)tl == n && memcmp(js + t->start, s, n) == 0;
}

/* `Cap`: digits only — no sign, fraction, exponent or leading zero (a JSON
 * integer Go decodes into CapabilityVersion without complaint, negatives
 * aside, which mean nothing here) — saturated at UINT16_MAX: a capver that
 * large is newer than every threshold. */
static inline bool tl_cap_parse(const char *s, size_t n, uint16_t *out)
{
    if (n == 0 || (n > 1 && s[0] == '0')) return false;
    uint32_t v = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        if (v < UINT16_MAX) v = v * 10u + (uint32_t)(s[i] - '0');
    }
    *out = v > UINT16_MAX ? UINT16_MAX : (uint16_t)v;
    return true;
}

/* Cap value at toks[i]: TL_NODECAP_OK with *out; TL_NODECAP_NONE for null
 * (no effect on a Go int, no error either); else TL_NODECAP_BAD. */
static inline int tl_nodecap_cap(const char *js, const jsmntok_t *toks, int i, uint16_t *out)
{
    const jsmntok_t *t = &toks[i];
    if (t->type != JSMN_PRIMITIVE) return TL_NODECAP_BAD;
    if (tl_nodecap_eq(js, t, "null")) return TL_NODECAP_NONE;
    return tl_cap_parse(js + t->start, (size_t)(t->end - t->start), out) ? TL_NODECAP_OK
                                                                          : TL_NODECAP_BAD;
}

/* A CapMap value at toks[i]. An object: TL_NODECAP_OK, *has = one of its
 * keys is `cap`. null (Go's nil map): TL_NODECAP_NONE, *has = false.
 * Anything else: TL_NODECAP_BAD, *has = false. */
static inline int tl_capmap_has(const char *js, const jsmntok_t *toks, int i, const char *cap,
                                bool *has)
{
    const jsmntok_t *t = &toks[i];
    *has = false;
    if (t->type == JSMN_OBJECT) {
        int next = i + 1;
        for (int k = 0; k < t->size; k++) {
            if (tl_nodecap_eq(js, &toks[next], cap)) *has = true;
            next = jsmn_skip(toks, next + 1);   /* the value, unread */
        }
        return TL_NODECAP_OK;
    }
    if (t->type == JSMN_PRIMITIVE && tl_nodecap_eq(js, t, "null")) return TL_NODECAP_NONE;
    return TL_NODECAP_BAD;
}

/* One member of a peer Node object (key at toks[k], value at toks[k + 1]):
 * `Cap` / `CapMap` into *p (memset to 0 before the first member).
 * TL_NODECAP_NONE: another key, untouched. TL_NODECAP_BAD: malformed, left
 * out — the caller logs it. */
static inline int tl_nodecap_peer(const char *js, const jsmntok_t *toks, int k, tl_peer_t *p)
{
    const int v = k + 1;
    if (tl_nodecap_eq(js, &toks[k], "Cap")) {
        uint16_t c;
        const int r = tl_nodecap_cap(js, toks, v, &c);
        if (r == TL_NODECAP_BAD) return TL_NODECAP_BAD;
        if (r == TL_NODECAP_OK) p->cap = c;
        return TL_NODECAP_OK;
    }
    if (tl_nodecap_eq(js, &toks[k], "CapMap")) {
        bool has;
        const int r = tl_capmap_has(js, toks, v, TL_CAP_DISABLE_HYBRID, &has);
        if (r == TL_NODECAP_BAD) return TL_NODECAP_BAD;
        p->no_hybrid = (r == TL_NODECAP_OK) && (p->no_hybrid || has);   /* merge / null resets */
        return TL_NODECAP_OK;
    }
    return TL_NODECAP_NONE;
}

/* One member of a PeerChange object (PeersChangedPatch entry): `Cap` /
 * `CapMap` into *pc (memset to 0 first) with netmap.h's patch semantics —
 * Cap 0 or null: unchanged; CapMap null: unchanged (Go's nil map), an
 * object: replaces, has_cap_map. Malformed: TL_NODECAP_BAD, left out —
 * unchanged, the last state that read stays. */
static inline int tl_nodecap_patch(const char *js, const jsmntok_t *toks, int k,
                                   tl_peer_patch_t *pc)
{
    const int v = k + 1;
    if (tl_nodecap_eq(js, &toks[k], "Cap")) {
        uint16_t c;
        const int r = tl_nodecap_cap(js, toks, v, &c);
        if (r == TL_NODECAP_BAD) return TL_NODECAP_BAD;
        if (r == TL_NODECAP_OK) pc->cap = c;
        return TL_NODECAP_OK;
    }
    if (tl_nodecap_eq(js, &toks[k], "CapMap")) {
        bool has;
        const int r = tl_capmap_has(js, toks, v, TL_CAP_DISABLE_HYBRID, &has);
        if (r == TL_NODECAP_BAD) return TL_NODECAP_BAD;
        pc->no_hybrid   = (r == TL_NODECAP_OK) && (pc->no_hybrid || has);   /* merge / null resets */
        pc->has_cap_map = (r == TL_NODECAP_OK);
        return TL_NODECAP_OK;
    }
    return TL_NODECAP_NONE;
}

/* An entry that changes a handshake input: kept by the parser like one
 * changing a key, an endpoint or the home DERP. */
static inline bool tl_nodecap_patch_kept(const tl_peer_patch_t *pc)
{
    return pc->cap != 0 || pc->has_cap_map;
}

/* Same NodeID twice in one frame: the later entry's Cap / CapMap win, as
 * applying both in order would. */
static inline void tl_nodecap_patch_fold(tl_peer_patch_t *d, const tl_peer_patch_t *pc)
{
    if (pc->cap != 0) d->cap = pc->cap;
    if (pc->has_cap_map) {
        d->has_cap_map = true;
        d->no_hybrid   = pc->no_hybrid;
    }
}

#ifdef __cplusplus
}
#endif
