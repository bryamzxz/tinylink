<div align="center">

# tinylink

**A clean-room, single-peer Tailscale-compatible node for the bare ESP32 — no PSRAM, ~741 KiB of flash, pure C.**

[![CI](https://github.com/bryamzxz/tinylink/actions/workflows/build.yml/badge.svg)](https://github.com/bryamzxz/tinylink/actions/workflows/build.yml)
[![Firmware](https://img.shields.io/badge/firmware-1.4.21-green)](CHANGELOG.md)
[![Target](https://img.shields.io/badge/target-ESP32--WROOM%20(no%20PSRAM)-orange)](#hardware)
[![Framework](https://img.shields.io/badge/ESP--IDF-v5.5-e7352c)](docs/BUILDING.md)
[![Host tests](https://img.shields.io/badge/host%20KATs-546%20%C2%B7%200%20fail-brightgreen)](#testing)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[Highlights](#highlights) · [Status](#status) ·
[Architecture](#architecture) · [Quick start](#quick-start) ·
[Testing](#testing) · [Docs](#repository-layout--documentation) ·
[Known limitations](#known-limitations)

</div>

> **Not affiliated with Tailscale Inc.** The Tailscale name and logo are
> trademarks of Tailscale Inc.; this project is a clean-room
> reimplementation of the documented wire protocols.

tinylink registers with the Tailscale control plane over **ts2021**
(Noise IK inside TLS), brings up a **WireGuard** data plane on a single
UDP socket, NAT-punches to a **direct path** with DISCO + STUN, falls
back to **DERP** when it must, and ships TMP117 sensor telemetry over
the tunnel — 24/7, on a 4 MB module with 520 KiB of SRAM.

## Highlights

- **Full control-plane client** — ts2021 Noise IK over TLS-Upgrade,
  HTTP/2 inside the Noise channel (in-tree client since 1.3.4; nghttp2
  before), `/machine/register`, streaming `/machine/map` long-poll with
  KeepAlives, capability version 152 (= Tailscale v1.106) governed from
  a single macro.
- **Real WireGuard, from scratch** — `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`
  handshake, transport with RFC 6479 replay windows, make-before-break
  rekey, persistent keepalive, cross-reboot TAI64N monotonicity.
- **Post-quantum key exchange** — Tailscale v1.106's hybrid handshake
  (`Noise_IKhfs+psk2_25519+MLKEM768`) with every peer that speaks it:
  in-tree ML-KEM-768 (FIPS 203) and SHA-3 / SHAKE (FIPS 202), constant
  time, no heap, 8.5 ms of CPU per handshake on the chip. A recorded
  tunnel stays closed to a future quantum computer.
- **NAT traversal that actually goes direct** — STUN on the WG socket,
  DISCO ping/pong/CallMeMaybe (direct *and* DERP-relayed), outbound
  prober with txid binding, endpoint roaming, DERP TX fallback during
  path outages.
- **Self-healing by design** — bounded stream silence (mirrors upstream
  `watchdogTimeout`), exponential reconnect ladders at every layer,
  in-place re-register on server-side node loss, `esp_restart()` wedge
  last-resort. A control-plane change is a blip, not a brick.
- **Audited, tested, measured** — three security-audit rounds closed,
  3 099 host checks (known-answer vectors lifted from upstream and NIST,
  interop against nghttp2 / Go HTTP/2 and the unmodified wireguard-go
  responder, simulations of the data-plane timers),
  multi-hour hardware soaks behind every riskier change, per-PR
  CHANGELOG with flash/RAM deltas.
- **Tiny footprint** — ~752 KiB app image (51 % of the partition free),
  static-first memory design tuned for a PSRAM-less ESP32.

## Why

The official Tailscale client is ~23 MB (~4.5 MB with `extra-small` +
UPX), which does not fit a 4 MiB flash budget. MicroLink is the closest
existing reference (~950 KiB flash, **requires PSRAM** in any realistic
configuration). tinylink targets the gap below MicroLink: a bare ESP32
with **no PSRAM** and 520 KiB of internal SRAM, made possible by
cutting scope to a single peer.

|                    | `tailscaled`            | MicroLink            | **tinylink**             |
|--------------------|-------------------------|----------------------|--------------------------|
| Footprint          | ~23 MB (~4.5 MB small)  | ~950 KiB             | **~752 KiB**             |
| RAM requirement    | tens of MB              | PSRAM                | **no PSRAM (520 KiB SRAM)** |
| Language / runtime | Go                      | —                    | **pure C, ESP-IDF v5.5** |
| Scope              | full Tailscale          | reduced              | **single-peer sensor node** |

## Status

**Production-ready — stable within the single-peer scope.** The
firmware runs 24/7 in its intended sensor-→-collector deployment;
milestones **M1–M16** are done — about **95 % of the declared scope**
by the maintainer's estimate (`docs/ROADMAP.md` § "Completion
estimate"); the remaining 5 % is an owner checklist (router-side drop
tests, a multi-hour soak, two authorizations) that no code change can
substitute. The three 2026-09 rounds also gave M13 its first hardware
runs. Static DRAM is at 59 %, every application task is under the task
watchdog, certificate dates are validated once NTP syncs, `/stats` is a
UDP query away, and the firmware reports `1.2.0-tinylink`. Per-milestone
breakdown in
[`docs/ROADMAP.md`](docs/ROADMAP.md), per-PR history in
[`CHANGELOG.md`](CHANGELOG.md).

What works today, verified on real hardware:

- A peer running upstream `tailscaled` runs `tailscale ping sensor-cali`
  and gets pongs `via 190.x.x.x:<port>` (direct UDP, no DERP relay).
- The same peer runs `ping -c 10 100.67.60.92` (sensor-cali's tailnet
  IP) and gets `0% packet loss, ~93ms RTT` over the WireGuard tunnel —
  ICMP encapsulated, encrypted, decrypted, replied, end-to-end.
- TMP117 telemetry frames flow out over the same tunnel every 5 s.
- The Tailscale admin panel shows `Endpoints: 190.x.x.x:<port>` and
  `Client connectivity → UDP: Yes`.

| #  | Milestone                                      | Status |
|----|------------------------------------------------|--------|
| 1  | ts2021 control plane                           | done |
| 2  | MapRequest + WireGuard data plane              | done |
| 3  | DISCO P2P discovery + TMP117 telemetry         | done |
| 4  | STUN minimal binding                           | done |
| 5  | DERP relay fallback + direct-UDP NAT traversal | done |
| 6  | ICMP-over-WG end-to-end                        | done |
| 7  | Production hardening                           | done — within scope |
| 8  | Perf + power round (2026-05-10, #61–#65)       | done — constant-time crypto, light-sleep PM, QIO@80, -O2 |
| 9  | Protocol + crypto follow-ups (#85–#87)         | done |
| 10 | Perf-trim + footprint round (#88–#104)         | done — net −68.1 KiB flash, largest-contig heap 6656 → 9216 B |
| 11 | Security round (#105)                          | done — WGN-1 nonce-reuse race closed + 4 hardenings |
| 12 | Audit-fix round (2026-06-10, #106)             | done — capver 138 at the Noise layer, WG rx-path lock + relayed-DISCO peer gate, atomic key regen, depth-bounded MapResponse skip, secure_zero sweep |
| 13 | Control-plane reconnect hardening (2026-07-16, #109) | done — stream idle budget (mirrors upstream `watchdogTimeout`), `PeersChangedPatch` identity refetch, in-place re-register on map 4xx, wedge `esp_restart` last resort. Boot smoke + 20-min stream check passed 2026-09-04 |
| 14 | Audit + optimization round (2026-09-04) | done — endpoint-push stack overflow fixed (task removed, −12.6 KiB BSS), headscale `/key` capver gate, TSMP proto-99 drop, DERP close race, Xtensa-tuned ChaCha20/Poly1305 (XOR 19 → 7 instr/word), backoff consolidation, provisioning contract fixed, ASan CI |
| 15 | Road-to-100 round (2026-09-04, part 2) | done — netmap parsed one value at a time (−30 KiB BSS, no tailnet-size ceiling), task WDT for app tasks, capver 142, connect-path stack diet, DERP live relay switch, IP-change recycle + WiFi backoff, conn kept after register, flash trims, 3 new KAT suites, firmware 1.2.0 (even minor = Tailscale "stable" track) |
| 16 | To-95 round (2026-09-04, part 3) | done — NTP-synced certificate date validation, `PeersRemoved` + delta merge, WG handshake lock + roam on authenticated packets, `/stats` over UDP, AEAD placement measured cold. Declared scope ≈ 95 %; the last 5 % is the owner checklist in `docs/ROADMAP.md` |
| 17 | Upstream sync 1.3.0 (2026-10-28) | done — smoke + 30-min soak clean on the sensor; capver 148 (TSMP disco-key advert, upstream's exact Retry-After), headscale delta frames (expired/deleted node re-registers, peer key rotation applied, patches by NodeID), ESP-IDF v5.5.6, `docs/esp32/` vendor reference, firmware 1.3.0 (work line toward 1.4.0) |
| 18 | Optimization round A 1.3.1 (2026-10-28) | done — smoke clean on the sensor, boot to WG 16.6 → 13.6 s; Kconfig set: global -Os + -O2 hot-path islands, common-CA bundle, Log V2, DHCP ARP probe really off, no FreeRTOS timer task, brown-out L6, 500 kbaud console, Wi-Fi awake until the WG session is up; image −132 KB (−13.8 %) |
| 19 | Optimization round B 1.3.2 (2026-10-28) | done — smoke clean on the sensor, WG up 1.9 s after the netmap (was 5.3), heap +14 KB; no esp_http_client / cJSON / float printf, Noise + NaCl on the in-tree AEAD (TLS now AES-GCM), first WG INIT no longer lost, cached DISCO / handshake keys, one shared control buffer, 1 DERP region; image −64 KB (−20.5 % since 1.3.0) |
| 20 | Optimization round 1.3.3 (2026-10-29) | done — on the sensor: heap +18 KB (94.9 KB free), AEAD −15 % (326 µs / packet), constant-time X25519 −37 % (12.6 ms), known node registers without Auth (no auth key on the wire after the first registration), RX / TX crypto on both cores, decrypt straight into lwIP, stacks −17.5 KiB from a static worst-case analyzer, crypto asm checked on Espressif QEMU in CI |
| 21 | Optimization round D 1.3.4 (2026-10-29) | done — in-tree HTTP/2 client instead of nghttp2, MapResponse split on the stream (32 → 8 KiB), records decrypted in place, jsmn table in IRAM; heap 95 → 159 KB free; image −56 KB (−26 % since 1.3.0) |
| 22 | Optimization round 1.3.5 (2026-10-29) | done — 6-h soak clean; ts2021 over plain HTTP :80 (Noise IK authenticates), TLS session tickets, STUN off the boot path, DERP at boot, servers at their last-known address (no DNS), one-shot request deadlines |
| 23 | Optimization round 1.3.6 (2026-10-29) | done — 3.5-h soak; data-plane path selection by proof (doubt / silent / undelivered), DERP re-send ring, no endpoint flapping (149 → 1 roam) |
| 24 | Optimization round 1.3.7 (2026-10-30) | done — reset → WG up median 9.3 → 7.1 s: Wi-Fi channel hint, immediate retry after the AP's 4-way timeout, DHCP INIT-REBOOT, 18 instead of 33 X25519 per boot; MAX_MODEM at listen interval 3 (light sleep 81 → 90 % of the time) |
| 25 | Optimization round 1.3.8 (2026-10-30) | 161-min soak clean (0 resets, 0 RX-stale) — TLS handshake CPU 1.18 s → 66 ms on the chip (RSA chains first, in-tree X25519), PMK on the second core, WG-silence recovery 30 → ~13 s (doubt handshake), stalled-poll deadline, `Ts-Lb` hint |
| 26 | Optimization round 1.3.9 → **release 1.4.0** (2026-10-30) | 6-h soak clean (0 resets), through the collector's ISP failover — warm start (WireGuard before the netmap: got-ip → session median 1.55 s, was 2.2), the netmap body timed per boot and SACK on (36-boot A/B), DERP write lock vs the task WDT, the boot's first telemetry sample kept, neutral Kconfig defaults + a private `sdkconfig.local`; the last release of this line — what is left is in `docs/BACKLOG.md` |

Two further 2026-05-12 rounds — sdkconfig perf-trim (#76–#80) and DERP
outbound (#82–#83: supervisor spawn + lossless relay fallback during
peer NAT flap) — are documented in the CHANGELOG.

## Architecture

End-state component layout. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full call
graphs, threading model, and the control-plane reconnect ladder.

```
control plane (one Noise+HTTP/2 channel reused for everything):
  ts2021_client.c  Noise IK over TLS Upgrade → controlplane.tailscale.com
   ├── register.c       POST /machine/register (boot + in-place recovery)
   ├── mapreq.c         POST /machine/map  (Stream=false lite push, then Stream=true poll)
   └── (long-poll task lives in tinylink.c::long_poll_task)

data plane (single UDP socket, demuxed):
  wg_netif.c       UDP socket + handshake + transport state machine
   ├── wg_demux.c       classify first byte: WG / DISCO / STUN
   ├── wg_handshake.c   Noise IKpsk2, or IKhfs + ML-KEM-768 (per peer)
   ├── wg_transport.c   ChaCha20-Poly1305 + counter
   └── handle_disco_direct  inbound DISCO ping → sealed pong via same socket

  wg_lwip.c        lwIP integration (custom no-op netstack with init_fn
                   that installs raw-IP output/linkoutput; AUTOUP flag
                   instead of IS_PPP — see "WG netif as raw-IP carrier"
                   in ARCHITECTURE.md). REQUIRES idf-patches/ applied to
                   ESP-IDF — see BUILDING.md.

  stun_probe.c     RFC 5389 binding probe; runs ON the wg_netif socket
                   so the public AddrPort matches the WG NAT mapping

  derp_client.c    Long-lived TLS upgrade to PreferredDERP region
   tinylink.c::derp_supervised_task
   ├── handle_disco_relayed       relayed DISCO via DERP
   │    └── send_disco_pings_to_cmm_endpoints  CallMeMaybe → outbound
   │                                            DISCO ping (NAT punch)
   └── wg_netif_inject_packet     relayed WG transport → demux + handler

application:
  tmp117.c         I²C driver (continuous mode, ~1 s conversion)
  telemetry.c      JSON datagram → CONFIG_TINYLINK_TELEMETRY_DEST
                   (routed through wg_netif, so the dest is a tailnet IP)
```

Three properties that are non-obvious from a casual read of the code:

1. **One UDP socket carries everything**: WG transport, DISCO direct,
   STUN. The RX task classifies the first byte and dispatches; STUN
   piggy-backs on the WG socket at boot so the public AddrPort the
   control plane advertises lines up with the NAT mapping that WG
   keepalives keep pinned.

2. **The WG netif is a raw-IP carrier with no PPP/Ethernet baggage.**
   The IDF-v5.5 `dhcpc_cb` panic that historically forced an
   `ESP_NETIF_FLAG_IS_PPP` workaround is now patched at the source —
   the firmware ships two minimal patches in [`idf-patches/`](idf-patches/)
   (a DHCP_CLIENT whitelist in `esp_netif_lwip.c` plus a NULL-guard in
   `dhcp_state.c`). With those applied, the netif uses
   `ESP_NETIF_FLAG_AUTOUP` and a custom no-op netstack whose `init_fn`
   installs WG-aware `output`/`linkoutput` directly into the lwIP
   netif. End result: raw IP both directions, no PPP allocations, no
   LCP retry storm at boot, ~4.4 KiB more heap free. See
   [`docs/BUILDING.md`](docs/BUILDING.md) for the patch-apply step.

3. **Endpoints are pushed via a "lite" MapRequest** (Stream=false +
   OmitPeers=true), the only shape modern Tailscale.com persists at
   CapVer ≥ 68. The long-poll Stream=true is read-only — it streams
   netmap updates but ignores any Hostinfo/Endpoints in the request.
   The advertised CapabilityVersion is `TINYLINK_CAPVER = 152`
   (= Tailscale v1.106, an even-minor stable release), set once in
   `components/tinylink/include/tinylink.h` and derived into the Noise
   prologue, RegisterRequest, MapRequest and `GET /key?v=`. Every step
   143–152 is honoured — notably 144 (a TSMP disco-key advertisement
   after every WireGuard handshake), 147 (upstream's exact Retry-After
   rules) and 152 (the hybrid post-quantum WireGuard handshake, which a
   v1.106 peer then *requires* from us). It clears headscale's earlyNoise
   `MinSupportedCapabilityVersion` floor (123 = Tailscale v1.86 as of
   2026-12; it tracks the latest ten minor releases), which the server
   enforces before any JSON is read and on the legacy `GET /key?v=`
   TOFU fetch. 152 since 1.4.19 (148 from round 1.3.0, 142 from
   round 15).

## Quick start

Full walkthrough (prerequisites, flash, monitor, serial capture) in
[`docs/BUILDING.md`](docs/BUILDING.md). TL;DR:

```bash
source "$VENV/bin/activate"     # the python venv ESP-IDF was installed into
. "$IDF_PATH/export.sh"         # ESP-IDF v5.5.6 checkout
idf.py set-target esp32
idf.py build
```

**Before the first flash**: apply the two **required** ESP-IDF patches
in [`idf-patches/`](idf-patches/) (see
[`docs/BUILDING.md`](docs/BUILDING.md#required-apply-idf-patches)).
Without them the firmware compiles cleanly but panics with
`LoadProhibited` at `dhcp_state.c:52` the first time the WG netif comes
up.

Then provision credentials (WiFi + Tailscale auth key) into NVS —
Curve25519 node identities are generated on first boot and persisted
automatically. **NVS is a plaintext partition by deliberate decision**
— `CONFIG_SECURE_FLASH_ENC_ENABLED` is not set and eFuse-backed
encryption is declined (irreversible burns + third-party control-plane
recovery don't mix; see *Known limitations*). See
[`docs/PROVISIONING.md`](docs/PROVISIONING.md).

## Testing

Host-side codec + crypto + state-machine tests — stock gcc, no ESP-IDF
needed:

```bash
cd tools/test
make test          # 20 binaries · 546 assertions, all should report PASS
make asan          # same suite under ASan + UBSan
```

CI ([`.github/workflows/build.yml`](.github/workflows/build.yml)) runs
the host suite **and** builds the firmware against the pinned ESP-IDF
v5.5.6 on every push/PR.

On-device AEAD micro-bench: opt-in via `CONFIG_TINYLINK_BENCH_AEAD=y`
(off by default — see
[`docs/BUILDING.md`](docs/BUILDING.md#benchmarking-aead)). The
pre-perf-round baseline on the ESP32 LX6 was ~660 µs/encrypt and
~654 µs/decrypt at 1500 B; re-measure on your build if you need hard
numbers.

## Scope (what tinylink IS)

- Single-peer Tailscale client targeted at sensor telemetry use cases.
- ESP32-WROOM-32E target. No PSRAM required.
- USB-powered, always-on devices (no deep-sleep workloads).
- Pure C, ESP-IDF native (no Arduino, no ESPHome, no C++).

## Non-goals (what tinylink is NOT)

- Multi-peer mesh.
- MagicDNS, Tailnet Lock, ACL/PacketFilter enforcement on-device.
- Subnet routing or exit nodes.
- Taildrop, Funnel, Serve, Services.
- Tailscale SSH.
- IPv6 (v4-only at the netif layer).
- Battery-powered deep-sleep workloads.
- A drop-in replacement for `tailscaled`.

## Hardware

- Freenove ESP32-WROOM-32E DevKit (CH340 USB-UART).
- TMP117 high-accuracy temperature sensor on I²C. Default wiring per the
  Freenove DevKit pinout: SDA=GPIO21, SCL=GPIO22, ADD0 tied to GND for
  I²C address `0x48`. All three are overridable in `idf.py menuconfig` →
  *tinylink application* → *Telemetry*.

## Repository layout & documentation

```
components/tinylink/   protocol implementation: control plane, data plane, vendored crypto
main/                  app entry: WiFi bring-up, tinylink start, telemetry app
docs/                  the documents indexed below
idf-patches/           two REQUIRED patches to ESP-IDF v5.5 (see Quick start)
tools/                 NVS provisioning + serial-capture helpers
tools/test/            host-side test suite (make test)
examples/              minimal register-only example
```

| Document | Contents |
|----------|----------|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Component call graphs, task model, WG-netif raw-IP design, reconnect ladder |
| [`docs/PROTOCOL.md`](docs/PROTOCOL.md) | Clean-room wire-protocol map (ts2021, MapRequest, WG, DISCO, DERP, STUN) with upstream citations |
| [`docs/BUILDING.md`](docs/BUILDING.md) | Environment setup, required IDF patches, build/flash/monitor, AEAD bench |
| [`docs/PROVISIONING.md`](docs/PROVISIONING.md) | NVS credential provisioning (WiFi + auth key) |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | Per-milestone breakdown M1–M26, future directions |
| [`docs/BACKLOG.md`](docs/BACKLOG.md) | What is left after 1.4.0, the last release of this line |
| [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) | Threat model + audit history |
| [`CHANGELOG.md`](CHANGELOG.md) | Per-PR history of every round |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contribution guidelines |
| [`SECURITY.md`](SECURITY.md) | Disclosure policy |

## Known limitations

None of these block the current sensor-→-collector path:

- **Single-peer only** — the netmap `PeersChanged`/`PeersRemoved`
  delta-merge is stubbed pending a multi-peer tailnet to validate
  against. Since round 13, `PeersChangedPatch` frames carrying a peer
  `Key`/`DiscoKey` rotation force a full-netmap refetch, so the gap is
  efficiency, not correctness, for single-peer.
- **Task watchdog validated only on short runs** — since round 15 every
  application task (`wg_rx`, `wg_tx`, telemetry, DERP supervisor,
  long-poll) is subscribed to the task WDT (90 s, panic → reboot); the
  multi-hour soak the stack-trim lesson calls for has not been run yet.
- **NVS private keys are stored in PLAINTEXT** — there is no
  `CONFIG_SECURE_FLASH_ENC_ENABLED` and `keys.c` uses the default plain
  partition. At-rest/eFuse key encryption is **deliberately declined**
  (owner decision — irreversible eFuse burns paired with a third-party
  control plane are a worse failure mode than the out-of-scope
  physical-access risk; rationale in
  [`docs/ROADMAP.md` § Execution queue](docs/ROADMAP.md)).
- **Certificate dates are enforced only after the first NTP sync** —
  until then (the first handshakes of a boot, or an offline boot) they
  are tolerated, with the clock floored to the build / last-synced
  time. See `tl_time.h`.
- **CapabilityVersion has a shelf life against headscale** — its
  `MinSupportedCapabilityVersion` tracks the latest ten minor releases
  (113 in 2026-07, 115 in 2026-09, 116 in 2026-10, 123 in 2026-12) and
  rejects both `/key` and `/ts2021` below it. tinylink advertises 152
  (= v1.106) since 1.4.19, upstream's current value; each bump needs a
  hardware A/B smoke (it changes the Noise prologue). Peers learn a new
  capver from control late — 35 minutes and counting on the day of the
  152 bump — and answer only the handshake kind their netmap names, so
  the initiator probes the other kind until its own is confirmed
  (`docs/PROTOCOL.md`); headscale before 0.29.8 gets every peer's `Cap`
  wrong and is covered by the same probe. Since 1.4.21 the node's
  DiscoKey is derived from the one in NVS and the capver: a firmware
  with another capver shows a new DiscoKey, and control passes a node
  with a new DiscoKey on to the peers in about 3 s (measured), upgrade
  or rollback.
- **The 32 KiB MapResponse body buffer is the last big static object**
  (static DRAM 59 %). The token table went 40 → 10 KiB in round 15 by
  parsing one value at a time; the body buffer needs a streaming
  parser to go the same way.
- **DERP relay TX path validated only dormant** — the PR-D1 relay
  fallback is in place but has not yet fired under a real forced flap;
  that soak needs peer-side (Servidor1) access. (`/stats` reports
  `relayed_stale` so the next flap will be visible without a cable.)

## Possible future directions

Not commitments — bigger-than-QoL extensions, none blocking the current
sensor-→-collector use case. Rationale and effort sketches in
[`docs/ROADMAP.md` § "Future directions"](docs/ROADMAP.md#future-directions).

- **Streaming JSON parser** — eliminate the 32 KiB MapResponse area of
  the shared control buffer (`ctrl_buf.h`); lifts the BSS ceiling behind
  `TL_MAX_PEERS = 4`.
- **Multi-peer support** — peer table in `wg_netif.c`, per-peer RFC 6479
  replay windows, netmap-driven peer add/remove.
- **PSRAM support** — move lwIP pools, mbedTLS transients, and the WG
  demux scratch out of internal DRAM.
- **OTA over the tailnet** — signed image fetch from a tailnet peer;
  also gives auth-key rotation the trigger mechanism it lacks.
- **Deep-sleep with WG state preservation** — session checkpoint to NVS
  so the device wakes into an established tunnel (the TAI64N
  persistence from PR #51 is the foundation).
- **Other sensor families** — an I²C/SPI driver framework beyond TMP117
  (BME280, SCD30, ADS1115, …).
- **Mesh of devices** — sensor↔sensor store-and-forward once multi-peer
  lands.
- **Diagnostics web endpoint** — tiny HTTP `/stats` on the WG netif
  (heap, rekey count, RX-stale events, endpoint roams).

## Examples

- [`examples/milestone1_register/`](examples/milestone1_register/) —
  register the device with the Tailscale control plane and watch it
  appear in the admin panel.

## Security

See [`SECURITY.md`](SECURITY.md) for the disclosure policy and
[`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) for the threat model.

## License

MIT — see [LICENSE](LICENSE).
