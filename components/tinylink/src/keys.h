// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Bryam (bryamzxz)

#pragma once

#include "esp_err.h"

#include "tinylink.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Load the three Curve25519 identities from NVS namespace "tl_keys".
 * On first boot (no entry found) generate fresh keypairs and persist
 * them ("persisted node identity").
 *
 * The machine and node keys are the stored ones. The disco key handed
 * out is NOT the stored one: it is derived from it and the capver this
 * build advertises (keys_disco.h, 1.4.21) — the same firmware always
 * shows the same DiscoKey, a firmware with another capver another one,
 * and NVS keeps the one key it always had.
 *
 * On any error *out is all zero: no caller can take a half-made
 * identity, or the stored disco key, for the node's. */
esp_err_t keys_load_or_generate(tinylink_keys_t *out);

#ifdef __cplusplus
}
#endif
