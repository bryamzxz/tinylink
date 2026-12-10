// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)
//
// In-memory state extracted from a single tailcfg.MapResponse. tinylink
// keeps only the fields the data plane actually consumes — the live
// Tailscale Go client retains hundreds of fields, most of them ACL or
// MagicDNS metadata we deliberately do not enforce on-device (see
// docs/SECURITY-MODEL.md non-goals).
//
// Sizing rationale: 4 peers covers the M1/M2 sensor → home topology.
// Of the DERPMap only the PreferredDERP region is stored (1.3.2), picked
// by RegionID at parse time (mapreq.c::derp_region_wanted). The 2026-05
// cap=4 build kept "the first N" regions and silently lost mia/region
// 16, leaving every peer in this tailnet unreachable; the 1.3.0 fix
// stored all 28 (~6 KiB). Selecting by ID needs neither.

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Avoid pulling in tinylink.h (and therefore esp_err.h) so this header
 * stays compilable on the host for the parser KAT. The key length is
 * fixed at 32 bytes by Curve25519. */
#ifndef TINYLINK_KEY_LEN
#define TINYLINK_KEY_LEN 32
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define TL_MAX_PEERS            4
/* Per-frame caps for the delta lists. Overflowing either one sets the
 * matching *_overflow flag and the streaming caller recycles the stream
 * for a full netmap instead of applying a partial delta. headscale folds
 * one batching tick into a single frame (a5d5e838, 7a2335dc), so these
 * can be exceeded by mass changes — rare, and the full map is correct. */
#define TL_MAX_PEERS_REMOVED    8
#define TL_MAX_PEER_PATCHES     4
#define TL_MAX_PEER_ENDPOINTS   4
#define TL_MAX_PEER_ADDRESSES   2
/* DERP regions kept from a DERPMap: only the one whose RegionID is
 * CONFIG_TINYLINK_PREFERRED_DERP (mia/region 16 here), the region the
 * DERP supervisor dials; the others (Tailscale ships 28) are skipped at
 * parse time. n_derp_regions = 0 with have_derp_map set means the map
 * no longer has that region. Max nodes per region observed in prod = 5;
 * the supervisor dials nodes[0], 3 leave room for a node failover.
 * BSS cost: 236 B (was ~6 KiB for 28; +12 B for IPv4 / STUNPort, round
 * 1.3.5). */
#define TL_MAX_DERP_REGIONS     1
#define TL_MAX_DERP_NODES       3

/* "ip:port" form for an IPv4 endpoint. ESP32 lwIP build is v4-only at the
 * netif layer, so v6 endpoints announced by the control plane are dropped
 * during parsing. 21 = "255.255.255.255:65535\0" + slack. */
#define TL_ENDPOINT_STRLEN      32

/* "100.x.y.z/32" form. Same v4-only constraint. */
#define TL_CIDR_STRLEN          24

/* DERP region hostname (e.g. "derp1.tailscale.com"). 64 covers everything
 * Tailscale ships today + headroom. */
#define TL_DERP_HOSTNAME_LEN    64

typedef struct {
    char     str[TL_ENDPOINT_STRLEN];
} tl_endpoint_t;

typedef struct {
    char     str[TL_CIDR_STRLEN];
} tl_cidr_t;

/* Hybrid post-quantum WireGuard handshakes (capver 152, Tailscale v1.106).
 * The kind of handshake a peer takes is never negotiated on the wire: both
 * ends derive it from the netmap, and a responder silently drops an INIT
 * of the other kind. Upstream's rule (ipn/ipnlocal/node_backend.go
 * peerUsesHybridHandshakes, v1.106.4) is per peer:
 *     peer.Cap >= 152 && !peer.CapMap.Contains(nodecap.DisableHybridHandshakes)
 * — presence of the key, whatever its value (NodeCapMap.Contains). The peer
 * applies the same rule to us with OUR Cap, i.e. the capver we advertise,
 * which is why tl_peer_wants_hybrid() also takes it (a firmware with the
 * hybrid code but an older TINYLINK_CAPVER must stay classical).
 *
 * Only the peer's CapMap is read, as upstream does; the self node's CapMap
 * is skipped unread. A check of our own would be wrong: the peer decides
 * from our node as IT sees it, and headscale puts a nodeAttr in the self
 * CapMap only — its peer CapMaps never carry this key
 * (hscontrol/policy/v2/tailnet_state_caps.go PeerCapMap) — so we would
 * initiate classical while every peer expects hybrid from us. */
#define TL_HYBRID_MIN_CAPVER    152u
#define TL_CAP_DISABLE_HYBRID   "https://tailscale.com/cap/disable-hybrid-handshakes"

typedef struct {
    uint64_t      id;                              /* tailcfg.NodeID */
    uint8_t       node_pub[TINYLINK_KEY_LEN];      /* unhexed key.NodePublic */
    uint8_t       disco_pub[TINYLINK_KEY_LEN];
    bool          has_disco_pub;
    /* Capver 152 (see TL_HYBRID_MIN_CAPVER). `no_hybrid`: the peer's
     * CapMap holds TL_CAP_DISABLE_HYBRID. `cap`: its Cap (capver), 0 when
     * absent or malformed, saturated at UINT16_MAX. Both sit in the
     * padding after has_disco_pub: tl_peer_t does not grow. */
    bool          no_hybrid;
    uint16_t      cap;
    int           home_derp;                       /* DERP region ID, 0 = unknown */
    size_t        n_endpoints;
    tl_endpoint_t endpoints[TL_MAX_PEER_ENDPOINTS];
    size_t        n_addresses;
    tl_cidr_t     addresses[TL_MAX_PEER_ADDRESSES];
} tl_peer_t;

/* One tailcfg.PeerChange (PeersChangedPatch entry), reduced to the
 * fields the data plane consumes. Applied by NodeID to a peer already in
 * the caller's table (upstream map.go updatePeersStateFromResponse);
 * a patch for an unknown NodeID is ignored, like upstream. headscale
 * sends peer endpoint/DERP changes (59f3ff12) and peer re-logins /
 * tailscaled restarts (Key / DiscoKey, NodeKeyRotated) this way.
 *
 * Cap / CapMap (capver 152) as upstream applies them (control/controlclient
 * map.go, v1.106.4): `Cap` "if non-zero, the capability version has
 * changed" → cap 0 = unchanged; `CapMap` "if non-nil, the capability map
 * has changed" → replaced whole. Absent or null is Go's nil map: unchanged
 * (has_cap_map false). An object, `{}` included, replaces it: has_cap_map,
 * and no_hybrid = the new map holds TL_CAP_DISABLE_HYBRID — so `{}` or a
 * map without the key clears a flag the peer had. (Go servers never send
 * `{}` here, omitempty drops it; a CapMap emptied for good comes as a whole
 * node.) Both new fields sit in padding: the struct does not grow. */
typedef struct {
    uint64_t      id;                              /* NodeID */
    bool          has_key;
    uint8_t       node_pub[TINYLINK_KEY_LEN];
    bool          has_disco;
    uint8_t       disco_pub[TINYLINK_KEY_LEN];
    bool          has_endpoints;                   /* Endpoints present → replace */
    bool          has_cap_map;                     /* CapMap present → replace */
    size_t        n_endpoints;
    tl_endpoint_t endpoints[TL_MAX_PEER_ENDPOINTS];
    int           derp_region;                     /* 0 = unchanged */
    uint16_t      cap;                             /* 0 = unchanged */
    bool          no_hybrid;                       /* meaningful with has_cap_map */
} tl_peer_patch_t;

/* tailcfg.DERPNode. ipv4 / stun_port (round 1.3.5) let the boot reach the
 * node without DNS (tl_addr.h): IPv4 "forces an IPv4 address to use,
 * instead of using DNS" upstream; Tailscale's map sets it on every node.
 * An absent, "none" or malformed IPv4 is 0.0.0.0 (resolve HostName, as
 * before). stun_port is the port to send STUN to: STUNPort 0 / absent =
 * 3478, any other value in 1..65535 as given, and 0 here when STUNPort
 * disables STUN on the node (-1) or is not a valid port. */
typedef struct {
    int      region_id;
    char     hostname[TL_DERP_HOSTNAME_LEN];
    uint16_t port;                                 /* 0 → use default 443 */
    uint16_t stun_port;                            /* 0 = STUN off */
    uint8_t  ipv4[4];                              /* 0.0.0.0 = none */
} tl_derp_node_t;

typedef struct {
    int            region_id;
    size_t         n_nodes;
    tl_derp_node_t nodes[TL_MAX_DERP_NODES];
} tl_derp_region_t;

typedef struct {
    /* Self */
    uint64_t  self_id;
    size_t    n_self_addresses;
    tl_cidr_t self_addresses[TL_MAX_PEER_ADDRESSES];
    /* Self node expiry. `self_expired` = explicit "Expired":true;
     * `self_key_expiry` = KeyExpiry as Unix seconds, 0 when absent or the
     * Go zero time (= never expires). headscale ≥0.29.4 answers the map
     * stream of a deleted node with HTTP 200 and a single self node
     * {"Key","KeyExpiry":"1970-01-01T00:00:01Z","Expired":true}
     * (noise.go, juanfont/headscale#3410) instead of a 404, and keeps an
     * expired node's stream open with Expired set; upstream clients go to
     * NeedsLogin on either (capver 53: respects Expired, derives it from
     * KeyExpiry). The streaming caller re-registers. */
    bool      self_expired;
    int64_t   self_key_expiry;

    /* Peers. `peers_is_delta` = the array came from PeersChanged (an
     * upsert into the caller's peer table) rather than Peers (a full
     * replacement). `removed_ids` = PeersRemoved NodeIDs to delete from
     * that table. Merge semantics live in tinylink.c (M16, 2026-09);
     * before that every frame replaced the table and a delta carrying
     * only another peer wiped the WG peer's cached endpoints. */
    size_t    n_peers;
    tl_peer_t peers[TL_MAX_PEERS];
    bool      peers_is_delta;
    size_t    n_removed;
    uint64_t  removed_ids[TL_MAX_PEERS_REMOVED];
    bool      removed_overflow;
    size_t          n_patches;
    tl_peer_patch_t patches[TL_MAX_PEER_PATCHES];
    bool            patches_overflow;

    /* DERP map (M5): the PreferredDERP region only, see TL_MAX_DERP_REGIONS */
    size_t           n_derp_regions;
    tl_derp_region_t derp_regions[TL_MAX_DERP_REGIONS];

    /* Bookkeeping for the streaming caller. */
    bool    have_self;
    bool    have_derp_map;
} tl_netmap_t;

void tl_netmap_clear(tl_netmap_t *nm);

/* The peer's half of upstream's rule: control says this peer takes hybrid
 * handshakes. */
static inline bool tl_peer_hybrid_capable(const tl_peer_t *p)
{
    return p->cap >= TL_HYBRID_MIN_CAPVER && !p->no_hybrid;
}

/* Initiate with `p` as hybrid (true) or classical. `self_capver`: the capver
 * we advertise (TINYLINK_CAPVER) — the one the peer applies the rule to us
 * with. */
static inline bool tl_peer_wants_hybrid(const tl_peer_t *p, uint32_t self_capver)
{
    return self_capver >= TL_HYBRID_MIN_CAPVER && tl_peer_hybrid_capable(p);
}

/* A PeersChangedPatch entry's Cap / CapMap applied to the peer it names
 * (upstream map.go: `if pc.Cap != 0`, `if pc.CapMap != nil`), for
 * tinylink.c merge_peers next to Key / DiscoKey / Endpoints / DERPRegion.
 * True when either moved — "the table changed". What kind that implies is
 * tl_peer_wants_hybrid's; upstream applies a kind change to the next
 * handshake (SyncDevicePeer → SetHybridHandshake), a running session
 * stays. */
static inline bool tl_peer_patch_cap(tl_peer_t *p, const tl_peer_patch_t *pc)
{
    bool changed = false;
    if (pc->cap != 0 && p->cap != pc->cap) {
        p->cap = pc->cap;
        changed = true;
    }
    if (pc->has_cap_map && p->no_hybrid != pc->no_hybrid) {
        p->no_hybrid = pc->no_hybrid;
        changed = true;
    }
    return changed;
}

#ifdef __cplusplus
}
#endif
