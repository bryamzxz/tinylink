# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### The 1.4.x work line — toward 1.6.0: the post-quantum handshake of Tailscale v1.106

On 2026-12-02 the NSA advised owners, operators and vendors of US
National Security Systems to "immediately accelerate the transition to
post-quantum cryptography": frontier AI companies (Tailscale's reading
of the release: "frontier AI labs") had disclosed to the US government
"recent discoveries that impact the security of some cryptographic
systems currently in use" — which ones was not said — on top of the standing
concern that "adversaries are already collecting encrypted information
to decrypt once the capabilities become available". Its actions:
inventory the public-key dependencies, firmware validation included;
put quantum-resistant firmware signatures and hardware roots of trust
first; require CNSA 2.0; keep processing power and memory in reserve
for algorithm changes ("cryptographic agility").

The same day Tailscale shipped **v1.106** (capability version 152):
WireGuard handshakes between two v1.106 nodes add an ephemeral
ML-KEM-768 key agreement to the X25519 one, a Noise IKhfs hybrid, so a
recorded session stays closed unless both are broken. Which handshake a
pair uses comes from the netmap (the peer's capver ≥ 152 and no
`disable-hybrid-handshakes` node capability), a responder drops the
kind it does not expect, and control's Noise IK and TLS are unchanged.

tinylink 1.4.0 advertises capver 148 and keeps the classical handshake
with every peer: nothing broke, and the sensor's tunnel is what a
"harvest now, decrypt later" recording would open first. This line
brings the device to capver 152, one step per version (1.4.1, 1.4.2,
…), each measured; the release after it is **1.6.0**. Every version
below says what ran on the host, in QEMU and on the sensor.

<!-- 1.4.x entries: newest first -->

#### 1.4.21 — the DiscoKey follows the capver, so the peers hear of a firmware change at once

- **The problem** (1.4.19, 1.4.20): a capver is a promise to the peers —
  a peer picks the handshake kind from the `Cap` *its* netmap holds for
  us — and Tailscale's control handed the sensor's new capver to a peer
  only when that peer reopened its own map stream: over two hours for
  a workstation, six for the collector. The probe of 1.4.19 held the
  tunnel on the classical handshake meanwhile. The other direction had
  no cover at all: an image without the probe (anything before 1.4.19,
  capver 148) flashed over 1.4.20 would send classical INITs to a peer
  still told 152, which answers none, until control's next refresh of
  that peer — minutes to hours.
- **What makes control tell the peers**, tried on the sensor with
  scratch images while a v1.106 workstation logged its own IPN bus
  (2026-12-11, `~/tinylink-backups` `capprop_*`; table in
  `docs/PROTOCOL.md`): a capver change alone arrived inside a general
  refresh 275, 989 and 291 s later; a new `Hostinfo.Services` entry
  never (5 min watched); **a new DiscoKey took the whole node — `Cap`,
  endpoints, key — to the peer in 2.8, 2.9, 3.1 and about 4 s**, four
  boots of four, within half a second of the device's first MapRequest. tailscaled gets this for free: it makes a new DiscoKey at
  every start. tinylink keeps one in NVS, so that a reboot is not a new
  node to anybody.
- **The change** (`keys_disco.h`, `keys.c`): the DiscoKey the node uses
  and advertises is derived at boot from the NVS key and the capver the
  build advertises,
  `BLAKE2s-256(key = NVS key, "tinylink disco v1" || capver LE32)`,
  clamped. The same firmware shows the same DiscoKey at every boot (a
  reboot costs the peers nothing, as before); a firmware with another
  capver shows another one; an image older than 1.4.21 shows the NVS
  key itself, so a rollback to one is announced too. Nothing is written:
  NVS keeps the key it always had, and the derivation takes the place
  of nothing — the boot still does one X25519 for the disco key (the
  NVS key's public half is no longer computed).
- **What the peer does with a new DiscoKey**, read in upstream v1.106.4
  (`nodeBackend.discoChanged` → `MarkDevicePeerForHandshake` →
  wireguard-go's `ScheduleHandshakeOnUserSend`): it keeps the session
  and sends an INIT of its own with its next packet. An initiator-only
  node never answers it; the peer's retries cancel its keepalives, the
  12-s answer window lapses and the doubt's test handshake replaces the
  session. On the sensor, each of the four boots that showed a new
  DiscoKey and got a session had one `doubt test`, 25–31 s after the
  reset, answered in 50–100 ms; none of the seven boots that kept their
  DiscoKey had one in their first 50 s. The note of 2026-12-11 that the collector "stopped
  answering on the new session" and telemetry was lost was a reading of
  that doubt line, not a measurement: by upstream's code the session
  carries data throughout. Not counted on the collector's side
  (`docs/BACKLOG.md`).
- **On the sensor** (2026-12-12, `~/tinylink-backups` `disco_20261212_*`;
  seconds from the reset, got-ip 1.6 s after it):

  | step | the peer had the new node | first INIT | session up |
  |------|---------------------------|------------|------------|
  | 1.4.20 → 1.4.21, capver 152 both (DiscoKey NVS → derived) | 2.9 s | answered | 2.5 s, hybrid |
  | 1.4.21 again, two boots | no change, as intended | answered | 0.89 and 0.81 s after got-ip, hybrid |
  | 1.4.21 → a 1.4.17 image, capver 152 → 148 (no probe, retry at 5 s) | 2.9 s | unanswered | 7.9 s, classical (second INIT) |
  | that image → 1.4.21, capver 148 → 152 | 2.9 s | unanswered | 4.5 s, hybrid (the 2-s retry; no probe) |

  The same step up on 2026-12-10, without a DiscoKey change, had no
  hybrid session for six hours; the step down, to an image without the
  probe, would have had no session until control's next refresh.
  1.4.20 the same night, three boots: session 1.12, 0.84 and 1.03 s
  after got-ip. The collector restarted several times during the night
  for reasons of its own (the owner was repairing it); a second and a
  third reboot of the candidate fell into one of those outages and are
  not in the table.
- **Independent review** of the diff (code only): **no blocker.** Every
  path of `keys_load_or_generate` traced and run over an in-memory NVS
  with fault injection, under ASan / UBSan: NVS always keeps the
  generated key, the node always shows the derived one with its public
  half, a failed load returns all zeroes, the derivation cannot run
  twice (both callers in `tinylink.c` checked), no consumer caches
  anything made from the device's own disco key across a boot (warm
  record, RTC records, shared-key caches). The known answers were
  recomputed with Python's `blake2s` and a separate X25519. Taken from
  it: that harness, now `test_keys_load` (it fails on a build without
  the derivation, 7 checks, and on one that does not zero on failure,
  5); the key block of a keyed BLAKE2s is now erased, as the reference
  implementation does (`blake2s_init_key` — until now its keys were
  mac1's, public). Two defects it found in `keys.c` are older than this
  change and are in `docs/BACKLOG.md`: a stored key longer than 32 B
  stops every boot, and a half-regenerated machine / node pair can
  stay.
- **Measured**: image 770 832 B (+272), no RAM; `keys_load_or_generate`
  112 B of stack (+48; the BLAKE2s chain under it, 480 B, is shallower
  than the X25519 one that was already there, 1 040 B; the main task's
  high-water mark on the sensor is unchanged, 5 112 B free of 8 192). Host suite 3 104 checks locally, 3 099
  on CI (+29: `test_keys_disco` 14 — known answers for capver 152, 148,
  0 and 2³²−1 and two public halves, in place = out of place, one key
  per capver over 100–255, every one clamped; `test_keys_load` 15); CI
  floor 3 099.
- **Not changed**: the probe (it covers a control that delays or
  withholds the update, and headscale before 0.29.8), the machine and
  node keys, NVS.

#### 1.4.20 — a relay connection that dies no longer keeps its send queue

- **Found in the 1.4.19 soak** (2026-12-10, sensor, 4 h 22 min, no panic
  or reset, 127 rekeys): the relay went silent twice, 21 min apart. Each
  time the supervisor closed the connection and logged in again, and
  each time 9.4–9.5 KB of heap did not come back with the close: 147.3
  → 137.7 → 128.4 KB free. The two blocks returned by themselves 66 and
  77 min after their closes.
- **Cause, reproduced**: frames the relay never acknowledged are still
  in lwIP's send queue when the connection is closed, and a plain close
  keeps the PCB retransmitting them until `TCP_MAXRTX`. On Espressif's
  QEMU (open_eth, the firmware's lwIP options, every frame dropped at
  the netif to make the blackhole) a socket closed with a full send
  buffer, 5 760 B, held 8.0–8.2 KB for as long as the link stayed dead;
  left alone it was let go between 1 140 and 1 170 s — the 12
  retransmissions at lwIP's 1.5-s RTO floor (767 × RTO). The sensor's
  66 and 77 min are the same count from the RTO a degrading link had
  left behind.
- **Fix** (`derp_client.c` `set_abort_on_close`, `CONFIG_LWIP_SO_LINGER`):
  the relay socket gets `SO_LINGER {1, 0}` right after the TLS
  handshake. Closed with data still unsent or unacknowledged, lwIP
  aborts the PCB — the queue is freed before the call returns, the
  relay gets an RST. Closed with everything acknowledged it still ends
  with a FIN: esp-tls sends no close_notify, so a healthy close has
  nothing in flight unless a frame was written within the last round
  trip (a deliberate relay switch can lose that one frame, as any
  packet).
- **A/B on the sensor**, two scratch images that drop everything to and
  from the relay's address for 260 s (the relay was declared dead 119
  and 120 s in; `~/tinylink-backups` `bhtestA_*`, `bhtestB_*`):

  | free heap                           | old close | `SO_LINGER {1, 0}` |
  |-------------------------------------|-----------|--------------------|
  | before the close                    | 129.8 KB  | 131.4 KB           |
  | after it (TLS context gone)         | 135.8 KB  | 150.1 KB           |
  | rest of the outage, between retries | 136.0–136.2 KB | 150.1–150.5 KB |
  | 5 s after the link came back        | 150.3 KB  | 150.3 KB           |

  14.2 KB held by the dead connection before, nothing after. The tunnel
  was back 14 and 24 s after the link (relay login backoff, then the
  handshake).
- **Independent review** of the change against lwIP's source (ESP-IDF
  v5.5.6: `api_msg.c`, `sockets.c`, `tcp.c`), esp-tls and the mbedTLS
  port: **no high or medium finding.** The abort is taken only with
  data left, after the netconn has detached its callbacks; close never
  blocks or fails with linger 0; a writer blocked on another task is
  completed with an error before the abort (run on QEMU: `send` returns
  ENOTCONN within 1 ms, with and without the option); every relay
  close already was a shutdown followed by a close (`mbedtls_net_free`).
  What still lingers, by design: a connection that dies with nothing
  queued keeps its PCB and FIN, a TLS handshake that dies its last
  flight — a segment each.
- **Not changed**: the control connection. It mostly receives; a dead
  one leaves a FIN or one request behind (`docs/BACKLOG.md`).
- **Measured**: image 770 560 B (+400), no RAM. Host suite 3 075 checks
  locally, 3 070 on CI (+9: every relay connect asks for the option
  once, `{1, 0}`, before the first byte of the login is read, and a
  reconnect asks again); CI floor 3 070. A build tree whose `sdkconfig`
  predates this release keeps the old close and says so with a warning
  at every relay connect: delete the `sdkconfig` or set
  `CONFIG_LWIP_SO_LINGER=y`.
- **Also seen in that soak**: a v1.106 workstation on the tailnet read
  `Cap: 152` for the sensor at the first poll after its own tailscaled
  reopened the map stream (12 min of control timeouts, a new stream at
  22:12:24, more than two hours after the sensor began advertising
  152). The
  collector, whose stream had stayed up, still answered only the
  classical handshake 4 h in. While the two netmaps disagree, the probe
  costs a recovery 6–20 s once the relay is back (the classical INIT is
  the third of a burst).
- **First `[hybrid-pq]` session on the sensor**, 46 min into this
  version's soak (2026-12-11 02:06, six hours after the sensor began
  advertising 152): the collector went silent for its nightly restart,
  the device kept alternating the two kinds every 5 s (11 INITs, 55 s),
  and the first hybrid INIT after the collector was back was answered
  in 0.44 s through the relay. From there the kind is confirmed: the
  next four rekeys were hybrid on the first INIT, answered in 50–70 ms
  on the direct path (the 1 348-B INIT and 1 196-B response as single
  UDP datagrams), with no probe line. So control hands a peer the new
  capver when that peer reopens its own map stream — the workstation's
  reconnect and the collector's restart — and not before.

#### 1.4.19 — capver 152: the device asks for the hybrid handshake, and probes when the netmaps disagree

- **`TINYLINK_CAPVER` 148 → 152** (= Tailscale v1.106). Steps 149–151
  shown inert (149 a sentinel for the cache-network-maps attribute, in
  our own skipped CapMap; 150 app connectors; 151 authenticated log
  upload), 152 is the hybrid handshake of 1.4.5–1.4.18. headscale's
  floor is now 123 (v1.86), its table maps v1.106 → 152.
- **Hardware A/B on the sensor, against Tailscale's control and a
  v1.106 collector** (owner rule for every capver bump):
  - A, 1.4.17 at 148, three boots: classical, got-ip → session
    +0.90 / +0.84 / +1.12 s, one INIT each.
  - B, 152 with upstream's rule alone: **no session** — 63 hybrid INITs
    in 200 s, none answered. Control accepted 152 everywhere (`/key`
    not needed, Noise prologue, register, lite update and map stream
    all HTTP 200) and kept telling the peers `Cap: 148` for the device,
    so the collector expected the classical handshake and dropped the
    rest, as wireguard-go does (`msg.HasKEM != handshake.hybridHandshake`).
    Rolled back after 7 minutes without a tunnel.
  - An experiment image (152 advertised, classical kept) held the
    tunnel while a tailnet workstation polled what peers are told: still
    148 after 22 minutes, 35 by the time of this commit — while the
    workstation's own session with the same collector is `hybrid-pq`.
- **The fix is the initiator's, not a workaround for one server**
  (`wg_path.h` `wg_init_kind_hybrid`): each side applies the rule to its
  own netmap and an initiator-only node cannot see the peer's. Until a
  handshake of the kind its netmap names has completed, a cold burst
  sends that kind twice (0 and 2 s) and the other kind from the third
  INIT on, every second attempt; a rekey asks for the netmap's kind
  first and the other 5 s later, on the old keys. Once confirmed, the
  rule alone decides, as upstream. The responder remains the judge: a
  session is always of a kind *its* control data names for us, and an
  attacker who drops our hybrid INITs gets a classical INIT the peer
  drops (`docs/PROTOCOL.md`, `docs/SECURITY-MODEL.md`). The same probe
  makes headscale < 0.29.8 (every peer's `Cap` wrong) work.
  - On the sensor with it, peer still told 148: session up 8.0 s after
    got-ip through the classical probe (`the peer answered the classical
    handshake, the netmap names the hybrid one`), every rekey completes
    5 s late and asks for hybrid first. The pair turns hybrid at the
    first rekey after the collector is told; that moment had not come
    when this was committed and is what the soak is watching.
- **Found on the way:** the first wait of `wg_rx` was the 5-s cap, so
  the 2-s quick retry of a cold handshake fired at 5 s on boots where no
  datagram arrived in between (5 010 ms in both warm boots that needed
  it). It now plans its first wait like every other.
- **Independent review of the probe** before it was flashed: no
  correctness or security bug; its findings are in this commit — the
  quick retry kept for the netmap's kind, a rekey that gives up no
  longer makes the cold burst probe (bad-path recovery keeps all 12
  attempts on the kind known to work), a kind change no longer replaces
  an INIT that already speaks the new kind, the claim's scope stated
  exactly (whoever delays control's updates to the peer stretches the
  classical window; control itself can).
- **Measured:** image 770 160 B (+544 over 1.4.18), `.dram0.bss`
  51 744 B and IRAM unchanged, heap 147 KB free in steady state
  (147 448 at 1.4.17), largest block 110 592 B, static worst-case stack
  of every task unchanged. Host suite +19 cases (the schedule, over a
  whole budget, both kinds within three cold or two rekey attempts, the
  counters after a kind change); CI floor 3 061.

#### 1.4.18 — ML-KEM-768 / Keccak: independent review, its findings, three new guards

- **Review** of `crypto/mlkem768.c` and `crypto/keccak.c` by a second
  pair of eyes that did not write them, before the device speaks the
  hybrid handshake: **no high or medium finding.** Checked on its own
  terms, not by rerunning the suite: every range comment by interval
  analysis over the loop structure (largest stored coefficient 6q + 2,
  largest transient 8q, every `int16_t` conversion instrumented — no
  overflow); CBD over all 2^32 words, Compress / Decompress / reductions
  exhaustively; 1 440 decapsulations with out-of-range and aliased keys
  against a plain FIPS 203 reference written with `%`; the permutation
  and 680 key generations / decapsulations of the *firmware's own
  objects* on QEMU against the host and the reference; the object code
  for constant time (no division, no secret-indexed table, every branch
  on a counter, a length or the public matrix seed; the FO comparison
  and select branch-free).
- **Findings, all low, fixed here.** `keccak.h` claimed every function
  scrubs its frame: the named temporaries are, the compiler's spills are
  not (project policy, `SECURITY-MODEL.md`) — measured after a
  decapsulation, five words of column parities of the last permutation
  and a few noise coefficients remain below the stack pointer, no chunk
  of any key, seed, message or shared secret; the headers now say
  exactly that. A table check in `test_mlkem768` could never fail (it
  now checks `z' = round(z·2^32 / q)` exactly, and fails on an
  off-by-one constant). `ROL64` at a count of 32 would be silently wrong
  on the target and right on the host: unreachable (no rho offset is
  32), now a `_Static_assert`. `mlkem768.h` states the no-overlap rule
  for the workspace and what breaking it does.
- **Three guards that outlive this review:**
  - `test_mlkem_sampler`: the fused matrix sampler on 43 004 chosen XOF
    streams — the 256th acceptance at every candidate index, every carry
    at every block boundary, 3 to 57 blocks — against SampleNTT +
    BaseCaseMultiply. SHAKE128 itself needs a fifth block once in 2^105.
  - `test_keccak`: `keccak_f1600` against a 64-bit permutation written
    from FIPS 202 §3.2 with computed rho offsets and round constants —
    on the host and, in CI's QEMU job, on the LX6 code with its
    SAR-based rotates.
  - `tools/crypto_objcheck.py`, in the CI firmware build: the two
    objects contain no division instruction, reference nothing but
    Keccak, `memcpy`, `memset` and `tl_secure_zero` (no libgcc helper),
    and keep the reviewed stack frames. KyberSlash is a compiler choice,
    not a source line; a toolchain bump that makes it fails the build.
- **Looked at and not taken:** `-fno-schedule-insns` for the whole of
  `keccak.c` instead of the function attribute GCC calls "not for
  production": the permutation comes out byte for byte the same, but
  `keccak_absorb`'s registers move, unmeasured. The attribute stays and
  its effect is pinned by the guard (368-B frame with it, 384 B and 41
  more stack accesses without).
- The firmware's crypto object code is identical to 1.4.17's
  (disassembly compared); image 769 616 B. Host suite +5 cases, CI
  floor 3 042.
- Not checked by anyone: whether the multiplier's latency depends on its
  operands on LX6 silicon (the on-chip spread over eight ciphertexts was
  0 cycles, 1.4.15), electromagnetic side channels, and what an
  interrupt frame leaves on the task stack.

#### 1.4.17 — WireGuard: the hybrid handshake wired into the data plane

- **Selection per peer, upstream's rule** (`peerUsesHybridHandshakes`):
  `wg_dataplane.c` asks `tl_peer_wants_hybrid(peer, TINYLINK_CAPVER)` at
  start and on every netmap update, and `wg_netif.c` builds the INIT of
  that kind and accepts only the response of that kind (92 or 1 196 B;
  `wg_demux.c` classifies both sizes of each type). At
  `TINYLINK_CAPVER = 148` the answer is "classical" for every peer, so
  this version still sends what 1.4.0 sends; the capver step is the next
  commit, with its hardware A/B.
- **A change of kind** (`wg_netif_set_peer_hybrid`) applies from the
  next INIT, as upstream's `SetHybridHandshake`; a live session keeps its
  keys until its rekey. One shortcut: an INIT in flight — the warm
  start's, sent from the NVS record before the netmap arrived — is of the
  kind the peer now drops and is replaced at once instead of 5 s later,
  paced like every other re-send (500 ms) so a control plane that flips
  the kind per frame cannot buy handshakes. When the same update also
  carries a new NodeKey, only the INIT towards the new key is built.
- **Retry flag as wireguard-go sets it** (`wg_init_is_retry`, pure,
  tested): on an INIT sent because an attempt of the same handshake was
  already counted — not on the first of a handshake, of a new burst after
  its give-up, or towards a new peer key. A flagged hybrid INIT travels
  over DERP as well as direct, like tailscaled's (`ee54083f3`); that is
  also the recovery when a direct path fragments the 1 196-byte response
  (the device does not reassemble IP fragments).
- The log says which kind came up: `session up … [hybrid-pq]`,
  `session rekeyed … [hybrid-pq]`, and `peer handshake kind: …` on a
  change.
- **Measured** (ESP-IDF v5.5.6, sensor configuration): image 769 616 B
  (+1 120 over 1.4.16); `.dram0.bss` 51 744 B (+1 224: the INIT in
  flight is kept for re-sends and is now 1 348 B; +7 160 over 1.4.15 for
  the whole hybrid handshake — ML-KEM decapsulation key, ciphertext,
  workspace, INIT); IRAM unchanged; **no heap, and the static worst-case
  stack of every task is what it was** (`tools/stack_worst.py`:
  tinylink_lp 5 232, tinylink_derp 5 248, wg_rx 5 728, wg_tx 3 440 B).
- Independent review of the integration (locks, buffers, transcript,
  scrubbing of secrets): no high or medium finding; its low ones are in
  this commit (retry-flag rule, paced kind change, `hs_lock` contract,
  a wrong sentence in `PROTOCOL.md`).
- Host suite: +17 cases (`test_wg_demux` both hybrid sizes and their
  neighbours, `test_wg_path` retry rule); CI floor 3 037.

#### 1.4.16 — WireGuard: the hybrid post-quantum handshake, initiator side

- `wg_handshake.c` builds and answers both kinds through one builder
  each: `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` as before (the classical
  path is byte for byte what 1.4.0 sends — its suite is untouched and
  passes) and `Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s`, the
  handshake of Tailscale v1.106 (wireguard-go `9d8961514`). The hybrid
  INIT is 1 348 B: an ML-KEM-768 pair is generated per INIT and its
  encapsulation key sealed with the `es` key at nonce 0, the static
  follows at nonce 1. The hybrid response is 1 196 B: `ee` is mixed with
  KDF2, its key opens the sealed ciphertext, and the decapsulated secret
  is mixed next. Wire format and transcript: `docs/PROTOCOL.md`.
- **Order of work for junk aimed at our receiver index**: the keyed
  mac1, then one X25519 and the AEAD over the ciphertext; only a
  response from the holder of the peer's static key reaches the
  decapsulation. A refused response of either kind leaves the Noise
  state, the keys and the ML-KEM pair as they were (tested per field).
- **Retry flag** (wireguard-go `370747cf8`): bit 31 of the type word,
  set on a hybrid INIT that replaces an unanswered one and accepted on a
  hybrid response; under mac1, outside the handshake hash. A classical
  message never carries it and a classical response with it is still
  refused.
- **Deterministic memory**: the decapsulation key (2 400 B), the opened
  ciphertext (1 088 B) and the primitive's workspace (2 384 B) are
  static, inside `struct wg_handshake_state` (364 → 6 240 B): no heap,
  and neither `wg_rx` nor the long-poll task pays for ML-KEM on its
  stack. The encapsulation key is generated straight into the message
  and sealed in place. The decapsulation key is scrubbed with the rest
  of the live Noise material.
- **Validated against the real responder**: `test_wg_hybrid` replays
  transcripts in which the unmodified responder of
  tailscale/wireguard-go `5d2f71d36889` (the revision v1.106.4 pins)
  accepted INITs built by this code and answered them — three hybrid
  (no PSK, PSK, retry flag) and one classical; its responses must yield
  its transport keys. The generator is in the tree
  (`tools/test/ref/wg_hybrid_oracle/`). The same transcripts recorded
  with OpenSSL 4.1's ML-KEM in place of ours carry byte-identical INITs
  up to the timestamp. Plus a responder written in the test from
  `noise-protocol.go`, and the rejects: the other kind, every tampered
  field, each reserved bit, a wrong PSK, 1 088 sealed random bytes
  (implicit rejection), a response to a replaced INIT, 25 rekeys.
- Nothing sends a hybrid INIT yet (1.4.17 wires it; the capver is still
  148). Host: CI floor 2 862 → **3 020** (`test_wg_hybrid`, 158 cases),
  ASan + UBSan clean.

#### 1.4.15 — bench: ML-KEM-768 on the chip (opt-in)

- `CONFIG_TINYLINK_BENCH_MLKEM` (default n; log tag `bench-mlkem:`):
  early in the bring-up it runs the key generation and decapsulation
  known-answer tests on the chip, times both (and encapsulation) with
  interrupts masked, reports the stack each call used, and the spread
  of the decapsulation time over valid and invalid ciphertexts. The
  default image does not contain it.
- In QEMU: both KATs pass; keygen 187 255 and decaps 215 177 `CCOUNT`
  ticks (relative), decapsulation spread 1 tick over 8 ciphertexts.
- **Measured on the chip** (the sensor, ESP32-D0WD-V3 rev 3.1 at
  240 MHz, 1.4.15 `0824f51` + the bench option, 2026-12-10; interrupts
  masked per call, 6 runs each):

  | | CPU cycles | time | stack |
  |---|---:|---:|---:|
  | key generation | 954 166 – 954 189 | **3.98 ms** | 640 B |
  | decapsulation, valid ciphertext | 1 081 213 – 1 081 789 | **4.51 ms** | 720 B |
  | decapsulation, invalid ciphertext | 1 081 219 – 1 081 807 | 4.51 ms | 720 B |
  | encapsulation (bench only) | 996 716 – 997 282 | 4.15 ms | 688 B |

  Constant time on the chip: over eight ciphertexts under one key
  (valid, tampered, random) the per-input minimum is the same
  1 081 219 cycles, spread 0; the same input repeats within 585 cycles.
  Both known-answer tests pass on the chip (ACVP keyGen, 100 rounds of
  Go's accumulated test). One hybrid handshake therefore costs about
  **8.5 ms** of ML-KEM on top of the four X25519 at 12.6 ms each
  (1.22 cycles per QEMU-counted instruction). The stack figures are
  with encapsulation compiled in; the firmware's own (no
  encapsulation) are 672 / 704 B static. The sensor then came up as
  usual (session up, classical).
- Verified at this commit in a clean worktree: host suite and ASan +
  UBSan 0 FAIL / 0 reports, `tools/qemu_crypto` 11 suites / 0 failed,
  firmware 0 warnings, image 759 424 B (unchanged: nothing calls the
  primitive yet).

#### 1.4.14 — ML-KEM: compression on unreduced inputs

- `Compress_d` is periodic in x with period q, so it needs no reduced
  input as long as the multiply-high is exact: the exact ranges were
  found by exhaustive search and are checked in `test_mlkem768`; the
  callers' ranges are inside. The message bits and v are packed byte by
  byte.
- **Measured (QEMU, relative):** decaps 906 663 → **895 483**; flash
  8 401 → **8 257 B**.
- **Where the primitive stands** (QEMU, relative, against the 1.4.6
  baseline): keygen 2 816 383 → **780 025** instructions (3.61×),
  decaps 3 136 317 → **895 483** (3.50×), identical for valid, tampered
  and random ciphertexts (the same 18 073 translation blocks). Keccak
  is 75 % of keygen and 66 % of decaps, about 43 permutations per call.
  Stack per call, Keccak included — static worst chain keygen **672 B**,
  decaps **704 B**; deepest byte written on a repainted stack 608 /
  640 B. Workspace 2 384 B. Flash reachable from keygen + decaps
  8 257 B (7 291 text, 966 rodata).
- Measured and not taken: `-Os` for these files (−705 B, keygen +10.3 %,
  decaps +12.4 %); forced unrolling of the serialization loops (decaps
  893 017 for +596 B).
- **Not measured yet: the chip.** Timings in µs, the flash cache and
  IRAM effects need the sensor; the bench of 1.4.15 is for that.

#### 1.4.13 — Keccak: absorb word by word

- `keccak_absorb` XORs whole 32-bit words into the state from the first
  word boundary on (bytes before and after it as before).
- **Measured (QEMU, relative):** keygen 786 700 → 780 025; decaps
  913 271 → 906 663; flash 8 208 → 8 401 B. `test_keccak` gains the
  absorb at every alignment and split; CI floor **2 862**.

#### 1.4.12 — ML-KEM: NTT and inverse NTT two layers per pass

- Two layers are merged into one pass over quads (j, j+L, j+2L, j+3L)
  with three ζ pairs in registers: each coefficient is loaded and
  stored once per two layers, and one pointer reaches all four with
  constant `l16si` / `s16i` offsets.
- **Measured (QEMU, relative):** keygen 813 346 → 786 700; decaps
  986 079 → **913 271**; stack unchanged; flash 7 106 → 8 208 B. One
  function with a run-time pass length cost +427 B instead of +1 102 B
  but measured 965 013 for decaps — not taken.

#### 1.4.11 — ML-KEM: the matrix sampler four coefficients at a time

- The fused SampleNTT × base-multiplication loop spent ~93 instructions
  per coefficient pair outside Keccak. Each 12-byte group of the
  SHAKE128 rate is now three aligned state words (168 = 14 · 12, never
  across a block), its 8 candidates are constant extracts, accepted
  ones are appended without a branch and leave four at a time — two
  base-case pairs sharing ζ with γ = +ζ, −ζ, so no sign or table index
  is computed per pair. Same candidates in the same order as
  Algorithm 7.
- **Measured (QEMU, relative):** one matrix entry 52 913 → 50 246;
  keygen 837 325 → 813 346; decaps 1 010 054 → 986 079; stack 436 /
  456 → 484 / 504 B (the candidate window, public data); flash 6 962 →
  7 106 B. A pair version with a run-time sign measured 51 196.

#### 1.4.10 — ML-KEM: CBD₂ from the sponge's words

- `SamplePolyCBD_2` took 14 instructions per coefficient (bytes
  re-assembled into words, two variable shifts through `SAR` each). The
  PRF output is now read as the Keccak state's aligned words, the eight
  x − y of a word are formed at once with a +4 bias per nibble (no
  borrow crosses a nibble) and each coefficient is one constant `extui`
  minus 4. Constant time as before.
- **Measured (QEMU, relative):** CBD₂ 4 304 → 1 233 instructions;
  keygen 855 763 → 837 325; decaps 1 028 375 → 1 010 054; stack
  unchanged; flash 6 738 → 6 962 B.

#### 1.4.9 — ML-KEM arithmetic on `MULSH`, plain residues

- The baseline's Montgomery multiplication compiled to the MAC16 unit
  with two `l32r` per butterfly, and the inverse NTT reduced every sum.
  Now every value is a plain residue and there are two primitives on
  `MULL` / `MULSH` (`docs/esp32/REFERENCE.md` §3.1): `mulmod(b, z, z′)`
  = b·z − q·⌊b·z′/2³²⌋ with z′ = round(z·2³²/q) — 4 instructions, in
  [0, q] for every |b| < 2¹⁵; and `red32(x)` — 4 instructions, in
  [0, q] for every |x| ≤ 2²⁷. Both ranges are checked exhaustively in
  `test_mlkem768` (the exhaustive check is what showed that ⌈2³²/q⌉
  without the extra shift is only good to |x| ≈ 2²¹). The inverse NTT
  reduces in two of its layers only and has the 1/128 folded into the
  last; base multiplications sum both products in 32 bits and reduce
  once. No division anywhere (objdump).
- **Measured (QEMU, relative):** NTT 17 738 → 15 650; inverse 31 929 →
  21 079; keygen 917 242 → 855 763; decaps 1 193 013 → **1 028 375**;
  stack 468 / 488 → 436 / 456 B; flash 6 796 → 6 738 B. CI floor
  **2 861**.

#### 1.4.8 — Keccak: lane complementing

- Xtensa has no and-not, so χ's `x ^ (~y & z)` cost a NOT on each of
  the 50 words of a round. Holding lanes {1, 2, 8, 12, 17, 20}
  complemented during the permutation turns four of the five outputs of
  each plane into `x ^ (y & z)` or `x ^ (y | z)`; one NOT per plane
  half remains (the five outputs of a row form an odd cycle). The masks
  were re-derived for the plane-at-a-time layout and checked against
  the plain round on random states. The state the sponge sees is
  unchanged.
- **Measured (QEMU, relative):** Keccak-f[1600] 14 121 → **13 667**;
  keygen 936 808 → 917 242; decaps 1 213 033 → 1 193 013; stack +16 B;
  flash 6 783 → 6 796 B.

#### 1.4.7 — Keccak-f[1600] on 32-bit halves with `SRC` rotates

- Keccak was ~83 % of ML-KEM-768 on the baseline. The permutation now
  works on the 32-bit halves of each lane in the FIPS 202 byte order (no
  conversion at absorb / squeeze), one round per iteration between two
  buffers. A 64-bit rotate is one asm statement, `ssai; src; src` — the
  Xtensa funnel shift (GCC's own: `ssai, src, ssai, src, mov`); χ is
  written per output plane as soon as its inputs exist. A barrier at
  the loop head and `no-schedule-insns` keep GCC inside the 14 windowed
  registers. C fallback on the host.
- **Measured (QEMU, relative):** Keccak-f[1600] 57 833 → **14 121**
  instructions (−75.6 %); keygen 2 816 383 → 936 808; decaps
  3 136 317 → 1 213 033; stack 404 / 424 → 452 / 472 B; flash 5 699 →
  6 783 B.
- Measured and not taken: column parities as a 10-trip `loop` (14 842 /
  −228 B), two rounds per iteration (14 817 / +1.2 KiB). Bit
  interleaving not used (Est.: 4 instructions per lane rotate instead
  of 3 on this core, plus a conversion on every absorbed and squeezed
  lane).

#### 1.4.6 — crypto: ML-KEM-768 key generation and decapsulation (FIPS 203)

- `crypto/mlkem768.{c,h}`: `ML-KEM.KeyGen_internal` and
  `Decaps_internal`, what an initiator of the hybrid handshake needs
  (mbedTLS 3.6 has no ML-KEM). Original code from FIPS 203; tables
  generated from ζ = 17 / BitRev7. Encapsulation is compiled only with
  `MLKEM768_WITH_ENCAPS` (tests, QEMU, the bench), not into the image.
- **Deterministic memory**: no heap, no VLA, no recursion. Everything
  larger than a few words is in the caller's `mlkem768_ws_t`
  (**2 384 B**): the matrix Â is never stored — each entry is sampled
  out of the SHAKE128 rate and multiplied into the row as it comes;
  decryption keeps one û at a time and reads ŝ from the key's encoding;
  the re-encryption compares c′ with c byte by byte as it is produced
  (c′ never exists). The workspace is zeroed at the end of every call.
- **Constant time**: compression is a multiply-high by ⌈2³²/q⌉, never a
  division by q (the KyberSlash class); the FO comparison is an OR of
  XORs and the key selection a mask. The only data-dependent loop is
  the rejection sampling of Â from the public ρ (3 SHAKE128 blocks per
  entry with p = 0.9917, 4 with 0.0083, 5 with 2⁻¹⁰⁵).
- Baseline, **Measured in Espressif QEMU** (`-icount shift=0`, single
  core, interrupts masked, the firmware's `-Os` + `-O2` island flags;
  instruction counts are relative, not chip time): Keccak-f[1600]
  57 833; keygen 2.82 M; decaps 3.14 M, identical for valid, tampered
  and random ciphertexts. Stack watermark keygen 404 B, decaps 424 B.
  Flash reachable from keygen + decaps 5 699 B. The optimization steps
  1.4.7–1.4.14 start from these.
- Host: `test_mlkem768` (internals against independent definitions,
  NIST ACVP keyGen × 25, encapsulation × 4, decapsulation 3 valid + 3
  modified, the ek / dk key checks, Go's 10 000-round `TestAccumulated`
  digest, rejection / out-of-range / alignment edges) and the optional
  `test_mlkem768_openssl` (OpenSSL ≥ 3.5: the same keys from 300 seeds,
  encapsulation both ways, tampered ciphertexts; skipped with a notice
  otherwise). CI floor 2 840 → **2 860**, ASan + UBSan clean.
  `tools/qemu_crypto` runs both suites as compiled LX6 code. The image
  is unchanged (nothing calls it yet).

#### 1.4.5 — crypto: Keccak-f[1600], SHA3-256/512, SHAKE128/256 in-tree

- ML-KEM-768 (FIPS 203) runs on SHA3-256, SHA3-512, SHAKE128 and
  SHAKE256. SHA-3 is compiled out of the IDF's mbedTLS and stays out,
  and the ESP32's SHA accelerator has none, so the sponge is written
  from FIPS 202 in `crypto/keccak.{c,h}`: constants derived with the
  specification's own `rc(t)` LFSR and rho walk, one-shot functions and
  an incremental absorb / finalize / squeeze API whose 200-byte state is
  the FIPS 202 state string (the ML-KEM sampler reads the rate in
  place). This is the lean baseline — 64-bit lanes, a loop per step;
  the LX6 permutation is 1.4.7.
- Host: `test_keccak` (NIST CAVP ShortMsg around each rate, LongMsg,
  SHAKE VariableOut, the first Monte Carlo checkpoints, `hashlib`
  vectors at rate ± 1, everything again through the incremental API at
  byte and random splits); CI floor 2 826 → **2 840**, ASan + UBSan
  clean. Nothing calls it yet: the firmware image is unchanged.

#### 1.4.4 — MapResponse parser: `jsmn_skip` inline again

- With the `CapMap` scan calling it too, `-O2` outlined the one-line
  `jsmn_skip` wrapper (`jsmn_skip.constprop`, a 32-B frame on every
  value skip, the deepest parse path included). `always_inline` restores
  the direct `jsmn_skip_d` calls.
- **Measured** against 1.4.0 with the three netmap steps in: every
  task's static worst-case stack is byte-identical (`tools/stack_worst.py`:
  long-poll 5 232 B, DERP 5 248 B, `wg_rx` 5 728 B); `.dram0.bss`,
  `.dram0.data` and IRAM unchanged; `.flash.text` +772 B,
  `.flash.rodata` +240 B; 0 warnings; the IRAM access check passes.
- **Hardware (`06d8fd5` on the sensor, 2026-12-10; still capver 148,
  classical handshake):** image 758 336 (1.4.0) → **759 424 B**. Three
  boots. First boot after the flash: the warm INIT from the 1.4.0
  record, session up 0.92 s after got-ip (via DERP), then `netmap
  differs: peer handshake kind — updated` — the collector reports
  capver ≥ 152 — and one `warm start: record stored` at 64 s, the single
  NVS write the upgrade predicts. Boots 2 and 3: `netmap confirms the
  warm start`, no record write, session up 0.86 / 1.06 s after got-ip;
  telemetry from `seq=0` 80 ms after the session; no malformed-`Cap` /
  `CapMap` line, 0 E lines; heap free 154 556 / 154 368 B at 60 s
  (1.4.0 the same day: 154 540 B), largest block 110 592 B. The
  collector's direct path was dead in this window for 1.4.0 too (DERP
  only). Rollback image read back before the flash
  (`sensor-cali_ota0_pre141_*`).

#### 1.4.3 — warm start: the record keeps the peer's handshake kind

- The warm start (1.3.9) sends the session's first INIT from the NVS
  record, before the netmap. A v1.106 peer drops an INIT of the wrong
  kind, so the record says which one the peer takes: flags bit 1 =
  `tl_peer_hybrid_capable` (the peer's half of the rule; the data plane
  adds ours, the advertised capver). The peer's `Cap` itself is not
  kept — a peer moving from 152 to 160 rewrites nothing.
- The version byte stays 1: every record written by 1.4.0, and every
  classical one after it, is the same bytes in both layouts. **NVS
  writes on an upgrade from 1.4.0: none if the session's peer is
  classical, one (the kind bit) if it reports capver ≥ 152 without the
  disable key.** A 1.4.0 image flashed back over a hybrid record refuses
  the unknown flag (strict decode), boots cold once and writes once — a
  rollback never sends a classical INIT from a hybrid record.
- A kind change is written at the next 60-s housekeeping, not held back
  an hour like an endpoint change, and is not a restart: the warm
  session confirms in place and the netmap's table goes to
  `wg_dataplane_update_peers`, as upstream applies a kind change to the
  next handshake.
- Host: 2 809 → **2 826 OK** (`test_warm`: a frozen 1.4.0 blob reads
  classical and re-encodes byte for byte; the write count across the
  upgrade; the in-place confirm; two boots in a row), ASan + UBSan
  clean. Hardware: see 1.4.4.

#### 1.4.2 — netmap: `PeersChangedPatch` moves a peer's handshake kind

- A peer upgrades tailscaled to v1.106, or control flips the
  disable-hybrid switch, while tinylink runs: tailscale.com reports both
  as `PeersChangedPatch` entries, which the parser dropped as carrying
  nothing for the data plane. `tl_peer_patch_t` gains `cap`,
  `has_cap_map` and `no_hybrid` (padding, no growth) with upstream's
  semantics (`control/controlclient/map.go`): `Cap` 0 or `null` is
  unchanged; a `CapMap` object, `{}` included, replaces the map whole;
  `null` or absent is Go's nil map, unchanged. Malformed: unchanged,
  logged.
- Such entries are kept like Key / Endpoints ones, fold per NodeID
  (later wins) and count toward the 4-per-frame cap (over it the stream
  is recycled for a full netmap, as before). `merge_peers` applies them
  with `tl_peer_patch_cap()`.
- `"Cap": null` in a full node is no longer reported as malformed (Go
  ignores `null` for an int).
- Host: 2 790 → **2 809 OK**, ASan + UBSan clean. Hardware: see 1.4.4.

#### 1.4.1 — netmap: each peer's capver and its disable-hybrid capability

- `tl_peer_t` gains `cap` (the peer's `Cap`, its CapabilityVersion,
  saturating at 65 535) and `no_hybrid` (its `CapMap` holds
  `https://tailscale.com/cap/disable-hybrid-handshakes`), both in
  existing padding: the struct does not grow. `tl_peer_wants_hybrid()`
  is upstream's rule (`peerUsesHybridHandshakes`,
  `ipn/ipnlocal/node_backend.go`, v1.106.4) with one more input, the
  capver *we* advertise — the peer applies the rule to us with it, so a
  build that advertises less than 152 stays classical.
- Only the peer's `CapMap` is read, as upstream does. The self node's
  stays skipped unread (it carries the capver-151 log-upload token). A
  check of our own map would be wrong: the peer decides from our node as
  it sees it, and headscale delivers a `nodeAttr` to the self `CapMap`
  only (`hscontrol/policy/v2/tailnet_state_caps.go`).
- The `CapMap` is never copied: `tl_nodecap.h` compares the top-level
  keys of the map inside the one Node element the streaming parser
  already holds and skips every value with the depth-bounded
  `jsmn_skip`. Semantics are `encoding/json`'s member by member (a
  repeated `CapMap` merges, `null` resets, the last valid `Cap` wins).
  A malformed `Cap` / `CapMap` is left out and logged at WARN: no
  disable flag, so hybrid when the `Cap` allows — the flag is a
  temporary panic switch, and a parse error must not downgrade the
  handshake silently.
- Nothing uses the two fields yet; the firmware still advertises 148.
- Host: 2 733 → **2 790 OK** (`test_mapresp` with v1.106 / v1.104 peers
  and a disabled one in the real-shaped fixtures; the whole-body oracle
  calls the same helpers at marked places), ASan + UBSan clean.
  Hardware: not flashed on its own — see 1.4.4.

## [1.4.0] - 2026-10-30

Tagged `v1.4.0`, the last release of this work line; what is left is in
`docs/BACKLOG.md`. It covers the 1.3.x optimization rounds (1.3.0–1.3.9)
below; the entries after them are the history before, of which only
`v1.2.0` (2026-09-04, M14 + M15) was tagged.

### Optimization round 1.3.9 — ships as 1.4.0 (branch `feat/opt-1.3.9`)

The last round of the 1.3.x line: the firmware reports **1.4.0**, the
last release of this work line. What is left is in `docs/BACKLOG.md`.
Image 745 840 (1.3.8) → **758 336 B**; host suite 2 318 → **2 733 OK**
(CI floor 2 733, `make -O`), ASan + UBSan clean, 0 warnings. Two
independent reviews of the warm start (no high; one medium each, fixed).

#### Hardware (1.4.0 candidate `a030d5c`)

- **TCP receive A/B** (36 boots, before the warm start): in the boot
  section below — SACK adopted, the window kept.
- **Interim `d953f55`** (no warm start, 45 min): 0 resets, 0 E lines,
  0 RX-stale, 24 rekeys; `tx seq=0` 10 ms after `session up`, no boot
  `sendto failed` (the telemetry hold).
- **First boot after the flash** (cold): `warm start: no cached netmap`,
  netmap at 3.80 s (body 968 ms, no stall), session up 3.99 s, `tx
  seq=0` 90 ms later; `warm start: record stored for the next boot` at
  60 s.
- **Warm boots** (7): the warm start fired 60–220 ms after the register
  every time and the netmap confirmed it every time (no `netmap
  differs`, no restart). got-ip → session up median **1.55 s**, mean
  2.34 s (cold, 18 boots of the A/B: median 2.17–2.20 s, mean
  2.49–2.74 s). In 4 of 7 the peer answered the early INIT in
  100–590 ms (session up 0.96–1.55 s after got-ip); in 3 of 7 only
  3.4–4.4 s after our endpoint push, together with its call-me-maybe —
  the peer's side, the window a cold INIT (after the netmap) hits in
  2 of 36 boots; there the held first sample timed out (`sendto failed`
  after 2 s). The fixed local UDP port in `docs/BACKLOG.md` targets it.
  Heap at the warm start 160 416 → 149 944 B free, largest block
  110 592 B unchanged.
- **Soak (`a030d5c`, 6 h 05 min):** 0 resets / panics / WDT /
  brown-outs; the 3 E lines are a boot-connection FIN from tailscale.com
  at 40 s (reconnected over :443, netmap 3.4 s later). The collector went
  through its ISP failover and back during the run, its backup link at
  26 ms–4.9 s RTT (pong median 499 ms, p90 4.0 s): 10 endpoint roams,
  each following one of its endpoint changes (191.89.x:9201 →
  181.61.x:41641 / 41642 / 1031 → 191.89.x:60523 at ~290 min), 59
  lapses, 18 dead / 3 undelivered verdicts and 27 DERP re-sends of
  unproven frames. Over the failover's worst stretch (57–66 min) the
  collector answered DISCO but none of ~70 INITs for 9 min 15 s (105
  samples lost, the session up again by itself; `docs/BACKLOG.md`).
  Outside the failover window: 194 rekeys, 7 rekey retries, 3 RX-stale,
  0 lost samples. The home NAT remapped the sensor's port once (STUN
  re-probe → endpoint push → reconnect, netmap in 3.2 s). 4 279
  telemetry samples sent. heap_free min **148 848 B**, largest block
  110 592 B; stack lows (B free) `tinylink_lp` 3 952 of 7 168,
  `tinylink_derp` 4 724 of 8 192, `wg_rx` 3 880 of 8 192, `wg_tx` 2 588
  of 5 120, `tinylink_tlm` 2 516 of 4 608, `esp_timer` 3 024 of 4 608.
  Firmware sources after `a030d5c` changed only for the neutral defaults
  (the sensor's `sdkconfig.local` gives the same `sdkconfig`).

#### Warm start: WireGuard up before the netmap (`feat/r139-warm`)

The 1.3.8 sensor's boot, ms since reset: got-ip 1 620, control conn up
2 040, DERP login 2 180, `/machine/register` 200 at 2 230, endpoint push
200 at 2 430, map stream headers at 2 620, netmap (initial) complete at
3 600–7 740 (its ~26 KB body alone 0.7–6.2 s), then `wg_dataplane_start`
and `session up` ~100–200 ms later: WireGuard waited for the whole
control path. What it takes from the netmap is small and was in the
previous boot's: our tailnet address(es) and the one target peer —
NodeID, NodeKey, DiscoKey, endpoints, tailnet addresses (our keys,
DiscoKey included, are in NVS). Image 746 848 → **756 272 B (+9 424**,
of which +2 320 the first review's fixes, +368 the second's); static
DRAM 58 684 → 59 020 B (+336, `.bss`: the NVS mirror 160 B, the staged
record 144 B), IRAM ±0, RTC slow +12 B (the crash guard). Host suite
2 452 → **2 682 OK** (CI floor 2 682; counted serially — `make -j`
without `-O` interleaves output and loses a line now and then), ASan +
UBSan clean, 0 warnings. Static
worst cases unchanged (`main` 5 440 → 5 424, the rest equal; frame sums
in docs/ARCHITECTURE.md). Not yet on the sensor.

- **The record** (`tl_warm.h`, NVS `tl_state` / `warm_rec`): versioned
  binary, 108–141 B — the write time, 8-byte tags of our NodeKey and of
  the control key (a record written under other keys or for another
  control plane is ignored), our addresses, the peer's NodeID, NodeKey,
  DiscoKey, addresses and endpoints as IPv4 + prefix / port. The decode
  is strict (length for the counts, counts, flags, no 0/8, 127/8,
  224/3, no port 0): another layout or a damaged blob is no record, not
  a misparse. The strings `wg_dataplane_start` parses are re-made in
  Go's canonical form — the netmap's — so a warm start passes it byte
  for byte what the cold start passed from the same netmap. HomeDERP is
  not kept: nothing on the data plane reads it (the relay is our home
  region, DERP routes by NodeKey).
- **Written** by the telemetry task's 60-s housekeeping only, from what
  the long-poll staged after each netmap (our addresses + the peer
  `wg_dataplane_target_index` picks from the table now — the next boot's
  best guess at the cold choice), compared before writing, the
  timestamp aside: a change of peer, NodeKey, a tailnet address or our
  addresses at the next housekeeping, endpoints or DiscoKey alone at most
  once an hour after the boot's first write — the next boot's netmap
  update takes those in place anyway, and an endpoint list churning
  every minute costs 24 writes a day, not 1 440. The write time is the
  last confirmation: an unchanged record is rewritten at most once a day
  with a synced clock, and only while it is current — this boot's
  netmap handled, control heard within 10 min. Expected: one write at
  the first boot, then a few a week plus the daily refresh (the 1.3.5
  soak: 10 netmap updates and one endpoint change of the session's peer
  in 2.7 h).
- **The warm start** (`tinylink_warm_start`, main task, right after
  `tinylink_long_poll_start` — the long-poll at IDLE+4 sends the push
  first and the main task runs while it waits): only after a register
  that sent no auth key (control answered for the node it knows with
  these keys; one that needed the key may be a new node), with a record
  for these keys that a netmap confirmed within 30 days (a record
  written with the clock unsynced has no age and is taken), not right
  after a restart out of one, not after a reset during one (below), and
  with heap free ≥ 32 KiB and a largest block ≥ 16 KiB (both in its log
  line, before → after). The same
  steps as the first netmap's bring-up: `relay_boot_join` (the first
  INIT still waits ≤ 1 s for the DERP login), `wg_dataplane_start` from
  `s_self_addrs` / `s_last_peers` seeded with the record (the path-stale
  prepunch works on them), `telemetry_start`, the prepunch to the cached
  peer. The long-poll's first netmap shuts the gate (a mutex): a warm
  start under way finishes first, none begins after; the long-poll waits
  for it at most 30 s, fed to the WDT, then restarts cold (counted as a
  crash, below: a warm start that hangs every time is switched off). A
  failed
  `wg_dataplane_start` (the wg_rx task or the lwIP netif not created)
  leaves wg_netif as after its init (`wg_netif_abort_start`: the socket,
  wg_tx and every callback stay), and the netmap's start is the first.
- **Crash guard** (RTC no-init, checksummed): a warm attempt is marked
  before `relay_boot_join` and cleared when its start fails or once it
  settled — the netmap confirmed it, its changes were applied to the
  live session (`wg_dataplane_update_peers`, the full prepunch, the
  staging: a sequence no cold boot runs at boot) and the next
  housekeeping's store pass wrote the corrected record or found nothing
  due (`tl_warm_sm_settle`, from `warm_persist`, ≤ ~60 s after the
  netmap). A boot that finds the mark after any reset but a software one
  (panic, task / interrupt WDT, brown-out) erases the record and starts
  cold, so a fault in that update path costs the stale record and one
  cold boot, not a loop on the same diff. Settling clears the count;
  after two failures (crash or hang) the warm start stays off until a
  power cycle (power-on clears RTC memory, so it clears the guard). A
  netmap whose target cannot be stored (no endpoint) never settles: a
  later non-software reset of that run counts too.
- **The first netmap converges to a cold start's state**
  (`warm_netmap`, its verdict from `tl_warm_sm_netmap`). It replaces the
  seeded tables (an omitted `Peers`
  is an empty table, as cold), logs `netmap (initial)` as before, and
  compares what a cold start would run against — the netmap's pick, our
  netmap address — with the record (`tl_warm_diff`):
  - same peer, new NodeKey / DiscoKey / endpoints / tailnet address:
    `wg_dataplane_update_peers`, as any update (cold handshake on a new
    NodeKey, endpoint roam, DISCO keys), then the prepunch to the whole
    table (the cold path's initial one);
  - **new: a peer's tailnet address change is applied** (it was ignored
    for the rest of a run, cold sessions too): the TSMP advert's
    destination moves (`wg_netif_update_peer_tailnet`) and the advert
    goes again if the session is up;
  - another target peer, the cached one gone, another self address, a
    full netmap without peers or self address, a node control marks
    expired / deleted, or no netmap within
    `CONFIG_TINYLINK_WARM_START_MAX_S`: the record is erased and the
    device restarts into a cold boot — `wg_dataplane_stop` cannot be
    undone in place (the socket goes, and the STUN endpoint pushed for
    it), the way the self-address restart already went. Erase and
    restart run at the long-poll's top level, not under the stream
    callback. An RTC no-init mark makes the next boot cold even if the
    erase fails, so neither an unerasable record nor a target choice that
    flips with the STUN result between boots can loop: each such case
    costs one extra boot. The self-address restart of a cold session now
    erases the record first too.
  - a peer entry without a DiscoKey clears the session's (a cached one
    must not outlive the netmap): DISCO then runs as a cold start from
    that netmap runs it — no DiscoKey gate, permissive, as for a peer
    that never had one. This applies to cold sessions too (a full peer
    entry without `DiscoKey`; patches keep it);
  - Left as it is: a target with no endpoint keeps the warm session (via
    DERP) where a cold start would refuse to start — what a cold session
    does when its peer loses its endpoints.
- **What else a warm boot changes**: modem sleep waits for the session
  *and* the first netmap (`tinylink_netmap_seen`; still capped by the
  awake cap) — on a warm boot the session is up mid-download and the
  3-beacon listen interval stretched the netmap body out, and with it
  the trust window. The boot STUN re-probe waits for the first netmap
  too: wg_rx runs early on a warm boot, and the re-probe's endpoint push
  recycled the first map stream mid-body. A netmap's endpoint list now
  replaces the live endpoint unless that one is still listed or proven
  by a pong (`wg_netif_live_path_proven`): a session alive via DERP
  alone no longer keeps a dead cached endpoint. **This changes cold
  sessions too**: one alive only via DERP now loses an unlisted live
  endpoint to control's list (before, any live session kept it). The
  bound is checked by the long-poll loop as well (after each stream and
  each pass), so a warm session no netmap confirms ends even without a
  telemetry task. While wg_netif is IDLE after a failed start, wg_rx
  drops direct DISCO (with the zeroed peer the gate was permissive).
- **Trade-off** (Kconfig help, docs/SECURITY-MODEL.md "Warm start"):
  until the netmap the device trusts the previous boot's binding — this
  NodeKey is the peer at that address — from an authenticated netmap,
  possibly old. A peer key rotated or revoked since is still dialled, and
  whoever holds the old private key can answer via DERP and receive
  telemetry until the netmap: normally seconds, at most
  `CONFIG_TINYLINK_WARM_START_MAX_S` (default 600 s, three times the
  longest netmap gap seen, 181 s in 1.3.7; checked by the 60-s
  housekeeping, so up to a minute more). The cached DiscoKey is trusted
  the same way: its holder gets DISCO pings answered, its CallMeMaybe
  endpoints punched and can move the endpoint with a pong (frames stay
  encrypted to the session). No reachable control plane, no register,
  no warm start.
  Upstream tailscaled keeps its last netmap through a control outage
  within a run, as tinylink after its first netmap. No packet filter is
  skipped (none is enforced). `CONFIG_TINYLINK_WARM_START` default y, to
  be confirmed with the owner.
- **Test (`test_warm`, +230):** the decisions live in `tl_warm.h` as a
  pure state machine `tinylink.c` drives one call per event — the go
  verdict (`tl_warm_go`), seeding and the first frame's table reset,
  the netmap verdict, settling, the bound and age (both tasks' poll),
  the RTC guard, the boot's load behind an I/O seam (`tl_warm_load`:
  reset reason, erase and not read after a crash), netmap-seen and the
  refresh's freshness, the target pick `wg_dataplane.c` runs, the
  DiscoKey, peer-address and register rules — tested over boot
  sequences on a fake NVS (crash before settle → erased and counted,
  settle then crash → not counted, a settle clears the count, two
  failures → off until a power-on, hangs too, restart mark → one cold
  boot); 52 mutants of those rules (the reset of the seeded flag
  dropped, the warm dispatch moved, the crash count kept at settle, a
  settle on a failed write or a cold session, the hang not counted, the
  record read after a crash, the reset reason ignored, off-by-ones in
  the pick and the freshness, the long-poll's restart dropped) all fail
  it. Not reachable from the host: the glue's call sites themselves
  (the handler's dispatch to `warm_netmap`, the `warm_poll` calls, the
  `esp_reset_reason()` argument). Also the text forms (accepted and refused),
  the netmap → record → `wg_dataplane_start` inputs round trip for every
  target of a three-peer table, all 48 count shapes encoded and decoded,
  every truncation, each refused count / flag / address / port, 20 000
  mutations and 20 000 random blobs (what decodes re-encodes to its own
  bytes), each field's diff bit, NodeID 0 matched by NodeKey, the restart
  set, the write policy over a fake NVS across reboots (first write,
  unchanged, soft held an hour, hard at once, an unreadable layout
  replaced, a failing NVS tried once per change, a day of minute-by-
  minute endpoint churn: 24 writes; the daily refresh only while
  current), the age text, the bound.
- On the sensor, first boot after the flash: `warm start: no cached
  netmap — WireGuard waits for the netmap`, the usual cold boot, then
  ~60 s later `warm start: record stored for the next boot (peer
  100.x.y.z/32)`. Every boot after it: `node registered`, `warm start:
  WG up from the cached netmap (peer 100.x.y.z/32, cached ≥ N min ago,
  clock not synced; heap free A→B, largest C→D)` (exact age once SNTP
  synced before the line) a few ms after the `WG bringup` line, `session
  up` 0.1–0.3 s later — around
  the endpoint push's answer, ~2.4–2.6 s after reset with the DERP login
  done (expected 1.2–5.4 s earlier than 1.3.8) — telemetry `tx seq=0`
  right after, then `netmap (initial)` and `netmap confirms the warm
  start (peer …)` or `netmap differs: peer DiscoKey — updated (peer …)`
  (a peer tailscaled restart). A W `netmap differs: … — restarting into
  a cold start` should be rare, followed by one cold boot (`warm start:
  no cached netmap`). No second `WG bringup` on a warm boot. `modem
  sleep (MAX_MODEM) on after N ms awake` comes after `netmap confirms`
  on a warm boot (`— no netmap yet` if the cap hit first), the boot STUN
  re-probe after the netmap. After a panic / WDT reset during a warm
  start (until the first housekeeping after its netmap): W `warm start:
  the last one ended in a reset (reason N) before it settled — record
  erased`, then a cold boot; after two failures `warm start: off after
  2 failed attempts (a reset or a hang) — until a power cycle; …`.

#### Neutral defaults, a deployment's values in `sdkconfig.local`

`CONFIG_TINYLINK_DEVICE_HOSTNAME` defaulted to the production sensor's
hostname and `CONFIG_TINYLINK_TELEMETRY_DEST` to its collector's tailnet
address. They now default to `tinylink` and empty (no samples, no
/stats, a W line saying so; the device still joins the tailnet), and a
git-ignored `sdkconfig.local` next to `sdkconfig.defaults`
(`sdkconfig.local.example`) carries a deployment's values. The root
`CMakeLists.txt` appends it last, after `sdkconfig.defaults` and any
`-D SDKCONFIG_DEFAULTS` list. With the sensor's `sdkconfig.local` the
generated `sdkconfig` is identical to the one before the change, and
the image the same size (758 336 B). The neutral build is 755 056 B.

#### The first telemetry sample of a boot

Every 1.3.x boot log has `telemetry: sendto failed: errno=-1` right
after the netmap: `telemetry_start` runs when the WireGuard netif comes
up, the session one handshake later (80–200 ms in the 1.3.7–1.3.8 boot
logs), and the first sample went out in between — `send_plaintext`
refuses frames until the session is up — and was lost. A due sample now
waits for the session (`tlm_hold`, `tlm_sched.h`): re-checked every
100 ms, at most 2 s past its instant, after which a session still down
(the cold-handshake fallback) gets the old behaviour. The grid keeps its
instants. Host suite +5 checks (`hold/*` in `test_tlm_sched`). On the
sensor: no `sendto failed` at boot; `tx seq=0` a few ms after `session
up`.

#### DERP close vs the task watchdog (`feat/r139-derp`)

A reviewer's finding, confirmed by reading the code, not seen on the
sensor: the DERP write lock was waited for with `portMAX_DELAY` by tasks
subscribed to the 60-s task WDT, while the other writer could hold it
for 4 × 30 s. The supervisor (`tinylink_derp`) closes after its stream
read gives up — 4 silent 30-s polls, or the next poll after a GOT_IP
with a new address — fed last by that poll's `tls_io` hook, then waits
in `derp_client_close` for the lock; wg_tx in a waiting write on the
same stalled conn (a RELAY-mode frame, the re-send, since 1.3.8 a held
INIT copy, a frame whose sendto failed) holds it until its own 4 polls
of `SO_SNDTIMEO` end, feeding only itself. The close outlives the budget
whenever that write began blocking more than 60 s after the last byte
the supervisor received — in an uplink outage with the Wi-Fi up, RELAY
mode at one frame per sample fills lwIP's send queue (16 segments,
5 760 B) a minute or two after the stall, sooner behind a re-send — and
the board resets (`PANIC=y`). The same wait sat in the supervisor's
pongs (`derp_send_frame_locked`) and DISCO pongs behind wg_tx, and in
wg_tx behind those. Image 745 840 → **746 848 B (+1 008)**; static
DRAM 58 676 → 58 684 B (+8), IRAM ±0. Host suite 2 318 → **2 447 OK**
(CI floor 2 447), ASan + UBSan clean, 0 warnings; the new test
TSan-clean on 1, 2 and 16 CPUs. Static worst cases unchanged: `wg_tx`
3 440 / 5 120, `tinylink_derp` 5 248 / 8 192. Not yet on the sensor.

- **Every wait for the lock feeds (`derp_wlock.h`).** Writers wait in
  1-s slices with a feed after each and leave without the lock, as
  refused, once the conn they set out for is closing or replaced (a
  connect count: a frame that waited behind a dying write never lands on
  the next conn). `connected` is the writers' abort flag: a frame's
  write stops at its next poll once a close began. The close drops it,
  gives a writer mid-frame 1 s to end it, then cuts the socket
  (`shutdown(SHUT_RDWR)`: with `LWIP_NETCONN_FULLDUPLEX` lwIP fails a
  blocked send at once with `ERR_CLSD`; the fd stays allocated until the
  destroy, the TCP close is the one `close()` would do) and takes the
  lock in fed slices — always: the TLS context is still freed under it.
  A refused shutdown leaves the writer to its next poll (≤ 30 s). The
  feeds stop after 240 s of waiting in total (`DERP_WL_FED_MAX_MS`, twice
  a stalled write's hold) with one E line: a lock never given back — a
  leak — ends in the task WDT's reset, not in a relay hung for good. A cut
  frame is a failed one, which its sender handles as before (kept for
  the re-send, a refused INIT copy, the direct send). `connect_login` no
  longer memsets the struct, which zeroed the lock handle for an instant
  under a sender; the flag and the count are atomics.
- **A failed write closes the conn to frames.** It may leave part of a
  TLS record on the stream, and mbedtls flushes that record's tail on
  the next write and reports the new frame as written
  (`ssl_write_real`, `out_left != 0`). Until now the conn stayed up: the
  next waiting write sat out another 4 × 30 s, and one that got through
  was reported sent and never went (a relayed sample lost, or the held
  INIT behind a failed re-send frame left to its 5-s retry). Now the
  conn takes no more frames (the relay reads as down, so INITs go as in
  1.3.7) and the reader leaves at its next poll (`abort_reads`), then
  the supervisor reconnects; the login kick re-sends first. No shutdown
  from wg_tx: lwIP's TCP close and the Wi-Fi TX under it would run on
  its 5-KiB stack (+288 B static worst).
- **Ordering, as 1.3.8 relies on it:** a frame reported sent is whole on
  the conn it was written to; nothing is written after a cut or failed
  frame on that conn; a frame never moves to the next conn while
  waiting. Unchanged (pre-existing): a relay call that starts after a new
  login completed goes on the new conn — between two wg_tx queue items,
  past the backoff and a full TLS login; the stress below, reconnecting
  in ≤ 1 ms, saw it once in ~60 rounds.
- **The other lock users:** the smoke and `connect_on`'s failure closes
  run with no writer admitted (one take); `tinylink.c` reads the flag
  through `derp_client_is_connected`. The pong and relay writes share
  one `send_frame`. `tools/stack_worst.py` knows `derp_tls_write` and
  the re-send's relay site (`tx_rescue`, unresolved and costed 0 B
  before): the re-send's path 3 008 → 2 992 B, a relayed frame 2 912 →
  2 896, the pong 3 104 → 3 152, the DISCO pong 4 336 → 4 320, the close
  3 696 → 3 760.
- **Test (`test_derp_wlock`, +129):** `derp_client.c` itself, built on
  the host over fakes of esp_tls, FreeRTOS and `select()` with a
  scripted DERP login (`derp_client_connect_login` for real), pthreads
  for the lock primitives; the fake conn keeps mbedtls's write semantics
  (a record copied once and flushed across calls, WANT_WRITE after a
  poll, the tail-flush above), and every thread counts its waits and
  feeds. Forced: a close against a writer whose poll never ends here
  (cut after the grace, fed, done in ms), a refused shutdown (one poll,
  not four), no writer (one take), a writer done within the grace (not
  cut), a waiter behind a stalled holder (fed each slice, leaves
  unwritten), a waiter that leaves within a slice while the holder still
  writes, one that wins the lock after the close began (refused though
  the count matches), one parked while its conn is replaced (refused by
  the count with the next conn up), a failed relayed write and a failed
  pong (the next frame refused, the reader told; under 1.3.8's rule
  reported sent and absent from the wire), a best-effort copy on a
  socket that cannot take it, the cap (writer and close: one overdue,
  no feeds after, done once the lock comes back). Seeded stress, 60
  rounds of closes, reconnects, stalls and refused shutdowns at random
  instants: no use after free, no frame reported sent that is not whole
  on its conn, none twice or elsewhere, per-writer order, every lock
  wait fed and bounded, none overdue. Mutants that fail it: 11 of the
  protocol (no cut, no count check, HELD on the count alone, no feed in
  either wait, no abort flag, no closed exit while waiting, no count
  bump, no cap, an unbounded close wait, a failed write leaving the conn
  up) and 8 of `derp_client.c` (no `frame_failed_locked` call, no
  `abort_reads`, no writability check, no abort in the adapter, raw
  writes, the old memset, a close that frees nothing or takes no lock).
- On the sensor, a close that had to cut a writer logs `DERP close: a
  write still held the conn after 1000 ms — cut, the lock free after N
  ms` (N ≈ 1 000), usually with esp-tls's `write error :-0x004E:` from
  the cut write; a write that failed on its own `DERP write failed
  (-0x10000) — no more frames on this conn, reconnecting`, then
  `derp supervisor: stream ended 0xffffffff` within 30 s and a reconnect;
  a lock never given back `DERP write lock held over 240 s: no more WDT
  feeds for it`, then a task-WDT reset. None in a healthy run; no
  `task_wdt` reset after a DERP stall.
- **Review.** An independent review found no high or medium item (lock
  order, the shutdown on IDF 5.5.6, fd reuse, use after free, writes
  after a close, the feeds and the ordering checked). Lows, fixed: no
  test forced a waiter winning the lock between the close's first step
  and its take (a mutant granting on the count alone passed); the test
  re-implemented `derp_client.c`'s glue, so deleting the failure call,
  the `abort_reads` set or the writability check failed nothing — it now
  builds the real file; the fed waits had no total bound; two comments
  still named `write_lock`.
- **Residual (pre-existing, every TLS writer):** one `esp_tls_conn_write`
  can span two 30-s sends — a partial one, then one that moves nothing —
  so a holder's own feeds can be ~61 s apart. lwIP's 16-segment queue
  limit binds before the 5 760-B buffer at the sensor's frame sizes,
  which makes the partial send unlikely; not addressed here.

#### Boot: the initial netmap's body, timed; TCP receive-side A/B (`feat/r139-boot`)

Measured on 1.3.8 (sensor series): the map stream's HEADERS come one
RTT after the request (`map stream answered: HTTP 200 in` ~180 ms), the
~26 KB initial netmap (`stream peak: body=25962`) 720, 730, 790, 840,
920, 980, 2 000, 2 500, 3 820, 5 120, 6 230 ms after them — on the path
reset → WireGuard up, the WG handshake starts right after the netmap.
Two readings fit and nothing logged told them apart. The transport:
lwIP's receive window is 5 760 B (4 × MSS 1 440), so 26 KB takes 5
flights, 4 RTTs = 720 ms behind the HEADERS — the floor; a segment lost
from a flight of ≤ 4 seldom draws the 3 duplicate ACKs of a fast
retransmit, and without SACK (`LWIP_TCP_SACK_OUT` is off) Linux has no
tail-loss probe or RACK for the conn, so the server waits out its RTO
(srtt + ≥ 200 ms, doubling) — the tail. Or the server: HEADERS at once,
the body when the netmap is computed. (Our HTTP/2 windows, 64 KiB, are
not in it.) Image 746 848 → **747 840 B (+992)**; static DRAM 58 684 →
58 732 B (+48), IRAM ±0. Host suite 2 447 → **2 498 OK** (CI floor
2 498), ASan + UBSan clean, 0 warnings. Static worst cases unchanged
(`tinylink_lp` 5 232 / 7 168, `main` 5 440 / 8 192, the rest as
before). Not yet on the sensor.

- **One `map body:` line per map stream (always on).** When the stream's
  first MapResponse is complete — mapreq's framing, before its handler
  runs; at boot the initial netmap, on a reconnect the full one again:
  `h2: map body: 25962 B in 2000 ms after HEADERS (first DATA +10 ms,
  9 reads, waits 1890 ms, longest 1100 ms at 11 KB, stalls > 350 ms:
  1 = 1100 ms, busy 100 ms)`. *first DATA*: HEADERS → the end of the read
  that brought the first body byte (the server's share); *reads*: Noise
  records from the HEADERS' one on; *waits*: time blocked in those reads
  after the first DATA (the transport's share); *longest*, and the DATA
  bytes in before it; *stalls*: waits over twice the request → HEADERS
  time, clamped to 300–1 000 ms — past any window-limited wait (≤ 1 RTT)
  and at an RTO's scale — their number and sum; *busy*: our own time
  between reads (HTTP/2, the JSON split and parse). in = first DATA +
  waits + busy, exactly. A stream that ends first logs `map body:
  incomplete, N B in …` (N: DATA bytes; the end has its own line).
  `h2_client.c` times each record read while armed (two esp_timer reads)
  and the stream's DATA; the counters are `tl_bodystat.h` (48 B of BSS,
  no heap, no per-read logging); armed by a 200 only — an error body is
  no MapResponse. One log call for both variants (a call each was
  432 B more).
- **No lwIP counters.** lwIP 2.1's `tcp_pcb` keeps no receive-side loss
  count. Its out-of-order queue is empty again the moment the
  retransmission fills the hole, so sampling it between record reads
  (safe under the core lock, `LWIP_TCPIP_CORE_LOCKING=y`) would see a
  loss only by chance; the one drop counter (`TCP_STATS`, `tcp.drop`) is
  global and needs `LWIP_STATS`; counting out-of-order and duplicate
  segments per pcb takes a `LWIP_HOOK_TCP_INPACKET_PCB` on every segment
  in tcpip_thread, through a hook header compiled into the lwip
  component. The stall pattern and the A/B below answer the question
  without them.
- **A/B fragments (`tools/power/`, stacked after `sdkconfig.defaults`,
  measured at boot).** `ab-tcp-sack`: SACK only — losses recovered in
  ~1 RTT, the floor unchanged; +1 072 B flash, 32 B heap per TCP pcb.
  `ab-tcp-wnd8`: window 11 520 B, RECVMBOX 10 (IDF's WND/MSS + 2; a full
  mailbox makes lwIP drop the next data segment unACKed — a loss of its
  own), OOSEQ 5 (IDF's DYNAMIC_RX / (TCP conns + 1)), SACK — 3 flights,
  ~2 RTTs. `ab-tcp-wnd12`: 17 280 B, RECVMBOX 14, OOSEQ 8, SACK, Wi-Fi
  dynamic RX buffers 16 → 24 — 2 flights, ~1 RTT (the first is the
  server's initial cwnd, 10 segments; a bigger window gains nothing more
  on this body). The window is credit, not memory, but it is every TCP
  socket's (lwIP has no per-socket window), and each segment unread or
  out of order holds a Wi-Fi dynamic RX buffer (~1.6 KB) until its task
  reads it: worst case, control and DERP both full and unread, 12.8 KB
  of heap today, 25.6 KB with wnd8, 38.4 KB with wnd12 (heap_free min
  157 KB over the 1.3.6 soak); wnd12's one full window plus the 6-frame
  AMPDU reorder window is 18 buffers, over the driver's 16, hence 24 (a
  cap: buffers are allocated per received frame). Mailbox slots: 4 B
  each per TCP socket. Images, all from `4918106`: default 747 840 B,
  sack 748 912, wnd8 748 928, wnd12 748 944; each build's sdkconfig
  checked for the values.
- **Reading the boots.** Window-limited (the fast boots): first DATA
  ≈ 0, ~8 reads, waits ≈ 4 RTTs, longest ≈ 1 RTT, no stall. Server:
  first DATA ≈ in − the floor, no stall — no fragment changes first DATA.
  Transport: first DATA ≈ 0, stalls ≥ 1, their sum ≈ in − the floor,
  each ≥ 2 RTTs and roughly doubling when several (RTO backoff) — then
  `ab-tcp-sack` shortens them. busy in the hundreds of ms would be our
  own parse, neither. A bigger window shows as in falling to ~2 RTTs
  (wnd8) / ~1 RTT (wnd12) on the stall-free boots.
- **On the sensor** (36 boots, 3 rounds × 4 images × 3 boots, images
  interleaved, `ab139tcp_*`): every slow body was transport — first DATA
  +1–6 ms in all 36, busy 14–15 ms; the slow ones had one stall of
  2.4–3.4 s, none a late first byte (not the server). Body median / mean
  (ms) and stalls: default 830 / 1 180, 1 of 9 (3 401 ms at 12 KB); sack
  950 / 909, 0 of 9; wnd8 440 / 1 020, 2 of 9 (2 741, 2 914 at 20 KB);
  wnd12 480 / 933, 2 of 9 (2 655, 2 377 at 24 KB; the second with a DERP
  TCP connect timing out at the same moment). The window halves the
  median, but its stalls sit at the body's tail, three of four on the
  first boot after a flash (a reboot seconds after the last) and were
  followed by `prepunch sendto: errno=12` — Wi-Fi TX buffers full —
  which the default window never showed there (0 of 3). Adopted: SACK
  (`sdkconfig.defaults`); the window stays 4 × MSS — with the warm start
  the netmap is off the WireGuard path, so its median matters less than
  its tail.

### Optimization round 1.3.8 — TLS handshake, WireGuard silence, stalled polls, PSK (branch `feat/opt-1.3.8`)

Four parallel tracks on top of 1.3.7 plus a register retry ladder;
independent reviews: three passes on the data plane (a medium finding
each time — wireguard-go's responder keypair rules, DERP down mid-
rescue, DERP's non-blocking write — all fixed and re-checked), two on
the control and TLS tracks (low findings, fixed), one on the PSK (none).
Image 731 952 → **745 840 B (+13 888)**; host suite 2 092 → **2 318
OK** (CI floor 2 318), ASan + UBSan clean, 0 warnings. Hardware section
at the end of this entry.

- **Register retries on a ladder** (`main.c`): a failed register was
  retried after a fixed `CONFIG_TINYLINK_REGISTER_RETRY_MS` (30 s); one
  series boot lost both TCP conns for ~20 s right after the association
  and waited until 44 s for the retry. Now `tl_backoff_ms` from 2 s
  (±25 %) up to that value; a rate-limit answer still waits what
  control asks.

#### Data plane (`feat/r138-dp`)

What the 1.3.6 soak (3.5 h) showed about WireGuard silence: 25 doubts
(the direct path answers DISCO, the peer's WireGuard has been silent for
a 12-s window), two of which ran into the RX-stale rekey 13 s after the
doubt, 30 s after the peer's last packet (`seen direct=0 derp=0`). In one
nothing came until that rekey's response, ~130 ms after its INIT — the
1.3.5 failure, a session only an INIT revives; in the other (doubt 10) a
keepalive under the old keys, answering our first frame sent both ways,
arrived 30 ms after the INIT and before its response (the 1.3.6 entry
credits both to the rekey). The rest were a lost frame or keepalive,
settled by the peer's own WireGuard 1.3–8.0 s after the lapse. And with
only our direct WireGuard toward the peer dropped, the first episode lost
the frames older than the 40-s re-send window (1.3.6 "Known gap"). Image
731 952 → **734 352 B (+2 400)**; static DRAM 58 116 → 58 228 B (+112), IRAM
±0, ~500 B more heap in use (rescue ring 8 → 10 slots). Host suite 2 092 →
**2 147 OK** (CI floor 2 147), ASan + UBSan clean, 0 warnings. Static worst
cases unchanged: `wg_rx` 5 728 / 8 192, `wg_tx` 3 440 / 5 120 (`start_rekey`
and `tx_rescue` +16 B each, off the deepest chains). Not yet on the
sensor. All numbers below are from the keypair-aware simulation, with
our DERP send queue modelled (see the review); "host test" numbers are
what `test_wg_path` prints, the others from sweeps of the same code.

- **D1 — a doubt is tested at once with a handshake (`WG_PATH_ACT_TEST`).**
  The pong that puts the path in doubt owes a test; the RX task's timer
  pass, which runs right after the pong, starts a make-before-break
  rekey (`rekey init sent (… doubt test)`), direct and via DERP, the
  current session carrying our data until the response. One INIT in
  flight only — never while a handshake is pending (a responder that
  gets a second INIT keeps only the second session, see
  `WG_INIT_FRESH_AFTER_MS`), never within REKEY_TIMEOUT of the last
  (whitepaper §6.1) — else the pending one's response does the same;
  once per silent streak (after a silence no doubt is tested again until
  a transport packet from the peer). The response is a WireGuard packet
  from the peer and settles the doubt as a keepalive does: the first doubt
  since a direct proof back to DIRECT, the second UNDELIVERED — the INIT
  went both ways, so it proves the session, not our direct path. A broken
  session is replaced by it. Simulated (100 random instants, the peer's
  session dead until an INIT, DISCO alive): **the session is back 12.3–13.0
  s after the first unanswered frame (1.3.7: 25.2–27.9 s), 16.4 s on
  average / 17.9 s at most after the peer's last packet (1.3.7: 29.9 /
  30.6 s)**, frames sealed with the dead keys 2.1 on average (1.3.7: 5.0).
  Cost, healthy path with random WireGuard loss, 6 h, 20 runs each against
  the same rules without the test: **+6 / +12.5 / +27 / +42 handshakes on
  195** at 0.5 / 1 / 2 / 3 % (~14 / 26 / 55 / 86 doubts; a doubt's
  handshake also moves the next proactive one 110 s on; each ~25 ms of
  CPU, the INIT, the response and the two adverts); 2 % is a doubt every
  ~6.5 min, the soak's rate was one per 8.4 min. A doubt now ends within
  a round trip, so fewer frames go both ways during one: DERP copies 21 /
  44 / 91 / 148 → 1.6 / 3.0 / 17 / 46, frames re-sent 0.8 / 6 / 26 / 58 →
  15 / 30 / 82 / 138 (mostly ahead of a DERP-only test, below; the peer's
  replay window drops those it has; data frames via DERP in all still
  fewer), frames lost to the random loss 21.7 / 41.4 / 80.5 / 115.6 →
  21.4 / 41.0 / 78.4 / 113.3, and the RX-stale rekeys the loss caused
  (0.25 / 0.70 / 1.80 / 3.85, each after 30 s of silence) are gone.
  UNDELIVERED under random loss 0.05 / 0.60 / 2.65 / 6.05 → 0.3 / 0.6 /
  3.5 / 8.75 (a second doubt before a direct proof is now settled in a
  round trip; each costs 10–20 s of DERP only and a re-send). With our
  direct WireGuard dropped for an hour (host test): 0 lost, 47 tests (1
  behind a re-send), 79 handshakes (1.3.7: 69, 18 of them RX-stale), 0
  forced rekeys, re-tests still backed off to one a minute.
- **No INIT costs a frame still to re-send (`wg_path_init_route`,
  `wg_rescue_init_risk`).** wireguard-go as responder
  (`BeginSymmetricSession`) parks the new keypair as `next` and deletes
  `previous`; a re-sent frame sealed under a deleted keypair is dropped.
  Each ring slot records the keypair it was sealed under, and the ring
  the keypairs it re-sent in the last 5 s (`WG_RESCUE_TRANSIT_MS`, from
  when the re-send's last frame left: maybe still on the DERP stream).
  While a pending or just re-sent frame is under the keypair an INIT
  would delete (our previous once a packet of the peer under the current
  one confirms it, else the current one too), every INIT of a live
  session, new or re-sent, whatever started it — the doubt's test,
  SILENT, the proactive and RX-stale rekeys, the 5-s retry, a fresh INIT
  at a path event, the re-sends at a DERP login, a CallMeMaybe, link-up
  or a pong — goes via DERP only, behind a re-send of the pending frames
  on the same TCP stream, with the waiting write the re-send uses
  (`build_and_send_init` and `init_resend` both ask; `… via DERP behind a
  re-send` in their log lines). The login kick re-sends first, and its
  INIT copy, fresh or not, waits too. Only while DERP is connected (a new
  `wg_netif_set_relay_state_callback`, the supervisor's flag): with it
  down the INIT goes as in 1.3.7. And for one attempt (`WG_PATH_INIT_HOLD_MS`
  = REKEY_TIMEOUT from the first INIT held, DERP up all along): the retry
  of an unanswered held INIT goes both ways. A cold handshake goes as
  before (no session carries data). 2.3 / 4.5 / 11 / 18 of the 13 / 26 /
  54 / 85 tests above went behind a re-send. Known gap, 2 000 random
  block instants: the test sent as it comes loses 6 157 frames (3.1 per
  episode, 1.3.7: 2.3); held, **0**. With our DERP also down 3 / 8 / 20 s
  within the episode (host test, 500 instants, each seeded on its own):
  holding only the test (81134de) loses 59 / 166 / 403; now **1 / 3 / 22**,
  every one pushed out of the full ring by the outage, none to a deleted
  keypair (2 000 instants: 194 / 636 / 1 575 → 0 / 2 / 60). DERP down for
  good and the peer's keys lost 1 ms after a proactive rekey's response
  (before it confirmed ours): back 12.6 s mean, 13.0 s max, as without any
  hold (fee2336, holding regardless: 72 s, the rekey given up). Withholding
  the test instead leaves a third of the WG-silent breaks to the RX-stale
  rekey (34 of 100 in the host test; 1 000 instants: 111 breaks over 14 s
  after the first unanswered frame, up to 28.0 s); held, recovery is
  unchanged (12.6 s mean, 13.1 s max, none over 14 s). `wg_path_rekey_gate`
  keeps the timing rules (no session, one INIT in flight, REKEY_TIMEOUT
  since the last); both pure functions are what `wg_netif.c` and the
  simulation call.
- **Rejected: an in-tunnel probe.** An empty keepalive is never answered
  (wireguard-go arms its passive keepalive only for packets with a
  payload). A TSMP ping is answered by tailscaled without a new session,
  but into a session only an INIT revives it goes unanswered: that
  failure would need a probe timeout and then the INIT anyway, 1–2 s
  later, to save ~25 ms of X25519 per doubt (about seven an hour), and it
  depends on the peer being tailscaled. Also rejected: the doubt's INIT
  direct only (its answer would prove our direct path) — a lost INIT
  (1–2 % on the sensor's Wi-Fi) would read as UNDELIVERED, and the
  attempt-to-path bookkeeping is new state; not counting a handshake
  response that lands between a lapse and its pong (it proves only the
  session) — no difference in any simulation once the advert's timing was
  faithful, so `wg_path.h` keeps the 1.3.6 rule.
- **D2 — the rescue ring ages by the last proof of delivery
  (`wg_path_rescue_from`, `WG_PATH_RESCUE_MAX_MS`).** A keepalive that
  proves the direct path answers a frame the peer received
  KEEPALIVE_TIMEOUT before sending it, plus a round trip and our wake
  (MAX_MODEM at a 3-beacon listen interval: up to ~307 ms): frames sent
  12 s (`WG_PATH_ANSWER_MS`) before it got through, those after stay in
  the ring until re-sent or proven — 180 s at most (REJECT_AFTER_TIME: an
  older frame can never be accepted), 10 slots (2 000 random block
  instants: 8 lose 59 frames, 9 lose 19, 10 none); a frame whose DERP
  copy or re-send was refused stays until sent, whatever a later proof
  covers; a pong, a keepalive within a window of a DERP copy or one
  ending a doubt prove nothing. Our TSMP advert no longer takes a slot (not application data;
  with D1's extra handshakes it pushed out a lost sample). The known gap,
  first episode with only our direct WireGuard toward the peer dropped
  (direct → doubt → direct → lapse → doubt → UNDELIVERED, up to 9
  direct-only samples): **1.3.7's rules lose 2.3 on average (4 596
  frames in 2 000 random block instants); now 0** (host test: 500
  instants, 0 lost; the test sent as it comes: 1 582).
  `re-sent via DERP the N direct-only frames sent since the last one
  proven delivered, X s ago (rescued: M)`.
- **The simulation now models wg_netif's handshakes**: one INIT in
  flight, REKEY_TIMEOUT retries replacing it (an answer to a replaced
  INIT dropped), the proactive rekey 110 s after the last completed one
  (was every 110 s whatever happened), RX-stale only with no rekey in
  flight, the fallback to a cold handshake after 12 unanswered attempts
  (data refused), INIT loss, our advert sent after the response (sent at
  the same instant, a lapse on it equalled `peer_wg_us` and its pong
  confirmed instead of doubting), and the real rescue ring. Since the
  review, also the peer's keypair slots (`previous` / `current` / `next`,
  the responder's deletions, `next` promoted by our first packet under
  it, which sends the peer's advert; the peer sends under `current`
  only, and drops a replayed INIT), our single receive session
  (`wg_netif` keeps one: a peer packet under another keypair is dropped),
  the DERP stream's order, and loss as ground truth (every frame followed
  to delivery under a keypair the peer holds, an end-of-run drain). Since
  the second pass, also our DERP connection down (the relay refusing,
  what the peer relays to us lost) and its login kick, and the INIT
  re-sends a pong makes; since the third, lwIP's send queue toward DERP
  (a best-effort write refused while 8 segments are unacknowledged). Every
  scenario prints the 1.3.7 behaviour beside it (the test action
  ignored).
- **Finding (pre-existing, not fixed): WireGuard dropped on the direct
  path both ways with DISCO passing**, the peer keeping its direct path:
  the peer gets what goes via DERP and answers on the blocked path, so no
  handshake completes; the first rekey (1.3.8 the doubt's test, 1.3.7
  the silence's or RX-stale's) gives up after 12 attempts and the cold
  handshake refuses data — the tunnel is down while the block lasts
  (706 of ~720 frames in the simulated hour, 1.3.7: 701). The old simulation sent INITs
  without retries and showed no loss. Only the peer's path choice can fix
  it; the old keys would carry our frames via DERP at most until
  REJECT_AFTER_TIME anyway.
- On the sensor, a doubt should read `… answers DISCO (rtt N ms), but no
  WireGuard packet from the peer for 12.x s — via DERP too until one
  comes, testing the session with a handshake (doubt N)`, then `rekey
  init sent (attempt 1, …, doubt test)` (or `doubt test, via DERP behind
  a re-send` after a `re-sent via DERP …` line), `session rekeyed` 50–400 ms
  later and `direct path re-confirmed (WireGuard from the peer, 0.x s off
  direct)`; no `RX stale` within 30 s of a doubt; `session rekeyed` up by
  about the doubts (minus the proactive ones they move); free heap ~500 B
  lower. `wg_netif_get_stats` gains `doubt_rekeys`.
- **Review.** An independent review found one medium and two low items.
  Medium: D1 undid D2 — the doubt's INIT made the peer delete the keypair
  that sealed frames still to re-send, which the old simulation, without
  keypairs, could not see (3.1 frames lost per known-gap episode, more
  than 1.3.7's 2.3); fixed by re-sending them first and sending that
  INIT via DERP behind them (above), chosen over withholding the test,
  which kept the loss but gave back a third of the WG-silent recovery.
  Low: a direct keepalive's proof covered frames sent up to 10 s before
  its arrival, a round trip and our wake after the frame it answers, so
  one sent 150 ms after that frame, then lost, was never re-sent — the
  cutoff is now 12 s; and a frame held while DERP refused
  its re-send could fall behind a later proof's cutoff — now kept until
  sent. Low: the one-INIT rule in `wg_netif.c` had no host test — now
  `wg_path_rekey_gate`, shared with the simulation, which also models our
  single receive session. Tests: `proof/margin`, `rescue/refused-owed`,
  `rescue/owed-past-proof`, `risk/*` (9), `gate/*`,
  `sim/known-gap-keypairs`. A second pass found that the fix held only
  the test: with DERP reconnecting, the login kick's INIT, the 5-s retry
  and a pong's re-send still went direct ahead of the owed re-send (the
  reviewer's simulation: 39 / 120 / 390 re-sent frames dropped in 500
  episodes at 3 / 8 / 20 s down), and a frame just handed to DERP was
  invisible to the check — every INIT now asks one decision
  (`wg_path_init_route`, tests `route/*`, `transit/*`,
  `sim/derp-down-*`). It also noted that "no relay, no test" cannot
  happen on the device (the relay callback is always registered; the
  ring keeps frames only with one): that branch is gone. A third pass
  modelled lwIP's send queue: a held INIT's only copy went as a
  best-effort write and was refused behind a re-send of 8 frames (9 of 32
  held WG-silent tests, recovery up to 17.8 s; the login kick's fresh INIT
  the same, until the rekey gave up), and with DERP down for good the
  hold starved the handshake until the cold fallback (~72 s) — held
  copies now take the waiting write, the hold needs DERP connected and
  lasts one attempt, the transit window starts when the re-send's last
  frame left (tests `route/relay-down-any`, `route/hold-*`,
  `transit/from-last-write`, `sim/derp-down-no-starving`). fee2336's
  message quoted a 2 000-instant sweep as the host test's numbers; the
  test now seeds each trial on its own and checks what is lost, not how
  much.

#### Control plane (`feat/r138-ctl`)

What a stalled map poll cost on the 1.3.7 sensor: after tailscale.com
ended a map stream cleanly, the reconnect's streaming MapRequest got no
answer at all and sat out the stream's 4 × 30-s budget (`control stream
silent past 120 s — declaring dead`, twice), the conn after it its
netmap 26 / 55 s after the request — 152 / 181 s without a netmap.
Image 731 952 → **733 168 B (+1 216)**; static DRAM 58 116 → 58 212 B
(+96), IRAM ±0. Host suite 2 092 → **2 142 OK** (CI floor 2 142),
ASan + UBSan clean, 0 warnings. `tools/stack_worst.py`: `tinylink_lp`
5 168 → 5 232 / 7 168 (the seventh request header in
`h2_drive_request`'s frame, the buffered-bytes check under a write),
`main` 5 424 → 5 440 / 8 192, the rest unchanged. Not yet on the
sensor.

- **C1 — the map stream's first-response deadline.** Every first
  response in the 1.3.0–1.3.7 captures (`~/tinylink-backups`, 111 conns
  with a stream request; the first `stream peak` after it — headscale
  sends the headers with that frame, its first Write, and tailscale.com
  cannot send them later): the 104 that did not follow a clean server
  end (91 boots, 13 reconnects — 9 after a FIN) came 0.86–11.43 s
  after the request, median 1.19 s, 90 % within 5.06 s; all 5 after a
  clean end (`/machine/map stream closed cleanly`) were slow — 59 s
  (1.3.5), 104 / 108 s (1.2.0, M16 soak), twice nothing within 120 s
  (1.3.7, then 26 / 55 s on the next conn): 61–181 s from the end to a
  netmap. Upstream has no shorter deadline: its 120-s watchdog "also
  covers the initial request (effectively the pre-body and initial-body
  read timeouts)" (`direct.go`). Now the response headers must arrive
  within **15 s** of the request (3.6 s over the slowest ordinary
  answer; `TS2021_RESP_TIMEOUT_MS`): `ts2021_response_deadline` runs on
  the one-shot deadline's 2-s polls, counted from the request, and
  `h2_io_on_status` ends it before any DATA reaches the stream
  callback; after the headers the stream budget only, unchanged. An
  expiry recycles the conn — one W line, no E line: `resp_expired`, not
  `io_failed`. The next stream gets twice as long, up to the stream
  budget (15, 30, 60, 120 s: at the top a poll has the 120 s 1.3.7
  gave every poll); after an answer, twice that
  answer's time, at least 15 s — a server that answers in 20 s gets
  40 s next time instead of a cut at every reconnect. With the push
  riding along (B1, default off), a push that closes before the stream
  answers hands the conn to the stream's deadline, counted from the
  burst. The first poll after a clean server end is the exception
  (Review below): it keeps the 120 s 1.3.7 gave it. Logs:
  `ts2021: control stream: no response within 15000 ms — recycling the
  conn` (W), `long-poll stream recycled (no response) — reconnecting`
  (I); every stream `h2: map stream answered: HTTP 200 in N ms` (I) —
  against the `stream peak` line it shows whether tailscale.com sends
  its headers ahead of the netmap, which the frames above cannot.
  `req_idle` 8 → 16 bits (a 3 600-s budget is 1 800 polls). Tests:
  `test_ts2021` +11 (expiry, counted from the request, write side,
  disarm, the :80 / address rules after one and two expiries),
  `test_h2_interop` +11 against nghttp2 (silent server and the back-off
  to the cap, reset by an answer and the reconnect, headers 1 µs before
  / after the deadline, a body long after the headers, the B1
  hand-over); a reconnect probe (clean end, two unanswered conns, an
  answered one, each EarlyPayload split) 33 / 33.
- **C2 — a recycle is not a :80 failure; a repeated one is** (outside
  the first poll after a clean server end, whose expiry never is). The
  1.3.5 rule (a :80 conn that fails within 120 s of its handshake sends
  the next dial to :443 — tailscale#13597, upstream's "recent noise
  dial") and the cached-address rule (a young conn there that fails →
  the next dial resolves the name) both read `io_failed`. A first
  expiry does not set it: the :80 transport carried the Noise
  handshake, the EarlyPayload and the server's HTTP/2 preface; both
  stalls followed a clean end on :80 conns that had worked for 230 /
  646 s, and the :443 conn after them was as slow (26 / 55 s) — the
  server, not the port; and :443 costs a full TLS handshake (2.4–3.0 s
  against 0.37–0.77 s on :80 on the sensor, 3.7 KB more heap) on every
  recycle. From the second expiry in a row `h2_post_json_stream` marks
  the conn failed, so a stall that persists also tries :443 and a fresh
  DNS answer — the hedge against a :80 middlebox that passes the
  upgrade and then blackholes, which 1.3.7 had only through the 120-s
  silence.
- **C2 — redial at once after a healthy stream.** A stream up ≥ 10 s
  reset the long-poll backoff to its 1-s base, so every reconnect still
  waited 0.75–1.25 s: most of the 1.4 s from a stream's end to the next
  Noise init on the sensor (647.86 → 649.26 s). Upstream resets its
  backoff with every netmap and waits n² × 10 ms × [0.5, 1.5] — 5–15 ms
  — before the next poll. Now 7–12 ms (`LP_REDIAL_MS`) after such a
  stream — a server end, a FIN, a first-response recycle, a push
  recycle; a failure of that redial waits from the base as before.
- **C2 — `Ts-Lb` load-balancer hint.** Upstream adds `Ts-Lb:
  nodekey:<hex>` (`tailcfg.LBHeader`) to register, map and every other
  Noise request since 2024-03 (`ts2021.AddLBHeader`), so tailscale.com's
  reverse proxy can route a request to the node's backend without
  reading its body; tinylink never sent it. Not a security input
  ("strictly denormalized redundant data as an optimization"); headscale
  ignores it. Set from the node key at each control connect
  (`h2_client_set_lb`), +80 B per HEADERS. Whether it changes how fast
  tailscale.com answers a reconnect's poll cannot be measured from here;
  it removes one difference from the official client on the path that
  stalled. Tests: `test_h2_interop` +3.
- **C2 — analysed, not changed.** *A fresh conn for the long-poll*
  (the 1.3.3 experiment for the boot-connection FIN): it was to tell
  "the conn that carried the register" from "the first map session
  after a (re)connect". The 1.3.7 soak already does: its FIN at
  1 166 s hit the :443 conn from 774 s — a reconnect's conn that never
  carried a register, the first one served after the stall, 392 s into
  its session. The variant would cost every boot one more connect
  (+0.4–0.6 s to the netmap) to show that again; a FIN costs the
  control stream ~2 s now (redial at once, :80, netmap ~1.2 s), the
  data plane nothing. Not built. *The same conn for the next poll after
  a clean end* (upstream's HTTP/2 pool would reuse it): one :80 connect
  (0.4–0.8 s) against a 61–181-s wait on the server's side. *The :80
  early-drop rule on a FIN* (1.3.5 series boot 10: FIN at 27 s → :443,
  +1.8 s): kept — it is the #13597 hedge, and upstream's rule is wider
  (any dial within 2 min of the last).
- **Review.** An independent review found one demonstrated defect and
  one design risk, both fixed. With the push riding along (B1, default
  off), a push that closed after the stream's own deadline had passed
  armed it in the past, and the next read failed before reading the
  stream's 200 already received behind the push's answer — recycled as
  "no response", the second time with the :443 / DNS escalation; the
  first-response deadline now is not past while received bytes wait
  unread (`ts2021_rx_ready`, the 1.3.7 rule for the push; the one-shot
  deadline keeps no such grace), the review's demo is a host test. And
  every poll after a clean server end had been slow on the server's
  side, so cutting those at 15 / 30 s and then dialing :443 would have
  only resubmitted them (59 s → ~105 s, 104 s → ~210 s): the poll after
  a map stream the server ended (END_STREAM after its 200) gets the
  stream budget — 120 s; 60 s would have cut three of the five answers,
  the 59-s one by 1 s — and its expiry moves neither the ladder, the
  streak nor the conn's failure accounting (`map stream after a clean
  server end: 120000 ms for its answer`, I); boots, FINs, errors and
  recycles keep 15 s. So on the two 1.3.7 stalls the change from 1.3.7
  is the redial at once and no :443 detour on the first conn; the 15-s
  deadline is for polls that stall without such an end. The "second
  expiry in a row → :443" rule is now tested end to end
  (`test_ts2021_e2e`: `h2_post_json_stream` on conns `ts2021_connect`
  dials, through `ts2021_close`). Tests: `test_h2_interop` +10,
  `test_ts2021` +1, `test_ts2021_e2e` 7; image +176 B. A second pass
  found the patience outliving that poll — cleared only by an answer,
  so a server that completes the handshake and never answers got 120-s
  polls forever and the :443 / re-resolve escalation never engaged (as
  in 1.3.7, but against the design): now it covers the one poll after
  the end, whatever ends it (an expiry, a FIN, an error, a recycle);
  then the ladder, its second expiry escalating. An endpoint push that
  runs out of its one-shot deadline ahead of that poll (push first, the
  default) or riding with it (B1, where the push's deadline governs the
  conn until the stream answers, as in 1.3.7) is not counted as a
  transport failure either — the server's delay — and takes the
  patience with it. The reviewer's demos are host tests:
  `test_h2_interop` +4 (one poll then the ladder, a FIN in it, the push
  ahead of it and with it), `test_ts2021_e2e` +3 (a FIN or a recycle
  ends it; the ladder after it to :443); image +32 B.

#### Wi-Fi (`feat/r138-wifi`)

With the 1.3.7 channel hint, STA start → auth is ~180 ms on the sensor,
~170 ms of it the driver's PBKDF2 on the passphrase (1.3.7 W4: 32.98 M
instructions, 161–169 ms at 240 MHz, on the Wi-Fi task between the scan
match and the auth frame). Image 731 952 → **738 192 B (+6 240)**; static
DRAM +176 B (.bss), IRAM ±0; with the option off 732 016 B (+64, the
credential scrubs). Host suite 2 092 → **2 120 OK** (CI floor 2 120),
ASan + UBSan clean, 0 warnings; QEMU crypto job: every suite, 133 OK
lines. Static worst cases: new `wifi_psk` 1 408 / 2 048 B, every other
task unchanged. Not yet on the sensor.

- **W4b — the PSK derived on CPU 1 (`main/wifi_psk.h`,
  `CONFIG_TINYLINK_WIFI_EARLY_PSK`, default y).** `app_wifi_start` reads
  the credentials first (before esp_netif, the event loop and
  `esp_wifi_init`; they came after) and starts `wifi_psk`, pinned to CPU 1
  (priority 5, 2-KB stack, exits): PBKDF2-HMAC-SHA1(passphrase, SSID,
  4096, 32) with the HMAC pad states computed once and every loop block —
  a 20-B digest after a pad block — through an unrolled SHA-1 with the
  constant message words folded in (one 3.9-KB copy): 23.8 M instructions
  against the IDF's 32.98 M (rolled, 61.3 M), ≈ 115–120 ms at 240 MHz at
  the 1.3.7 CPIs (DFS only starts after got-ip). The STA_START handler
  waits for it (≤ 200 ms), writes the 64 lowercase hex digits into the
  station config (`esp_wifi_get_config` / `set_config`, which keeps the
  channel hint) and connects. In the driver, wpa.c `wpa_set_passphrase`
  derives only when the profile's PMK is stale
  (`esp_wifi_sta_get_reset_nvs_pmk_internal`): a password of
  `os_strlen` 64 goes through `hexstr2bin` into the profile PMK, anything
  else through `pbkdf2_sha1` (crypto_mbedtls.c → fastpbkdf2 on the
  ESP32), and both continue with the same
  `esp_wifi_sta_update_ap_info_internal` — so with WIFI_STORAGE_RAM the
  hex path stores what the passphrase path did, nothing on flash. The
  blob's station set_config has no hex check (its "password convert fail"
  is the SoftAP's) and keeps 64 bytes plus a terminator
  (`wifi_nvs_validate_sta_password`). Its PMK cache, keyed by SSID +
  password string, then holds the hex form, so the 1.3.7 re-apply stays a
  cache hit. Late, refused (a passphrase under 8 or of 64 characters, an
  SSID of 0 or over 32 B — the driver's business as before), the task not
  created or set_config failing: the passphrase config set before
  `esp_wifi_start` stays and the driver derives. `tl_psk_publish` /
  `tl_psk_claim` give the result one owner; the side that loses scrubs.
  Scrubbed: `app_wifi_start`'s passphrase buffer and station config, the
  task's copy, the PMK, the hex digits, the config in `psk_set_config`,
  and the task's stack frames (a 768-B burn below `psk_task` before it
  exits — the stack goes back to the heap as is). Not with WPA3-SAE (the
  commit needs the passphrase; the option depends on
  `!ESP_WIFI_ENABLE_WPA3_SAE`, off here) nor on a unicore build. The
  config sits in `psk_set_config`'s own frame, so the sys_evt path under
  the log call (2 304-B stack) grows by 32 B only.
- **Verification.** `test_wifi_psk` (28 cases): IEEE 802.11-2020 J.4.1
  (3), RFC 6070 (c = 4096), OpenSSL edge vectors (63-B passphrase with 32
  NUL bytes of SSID, 0xff bytes with a 1-B SSID, an 8-B passphrase), a
  byte-oriented reference PBKDF2 on 30 random length pairs, both
  compressions against FIPS 180 and the reference, bounds, the hex digits
  back through hostap's `hexstr2bin`, the hand-off. On the target
  (`tools/qemu_crypto`, CI): the same suite, plus `psk_qemu.c` —
  `tl_psk_derive` against the IDF's own `pbkdf2_sha1`, what wpa.c calls,
  on 36 random passphrase / SSID pairs: byte-identical.

Expected: STA start → auth ~180 → ~40–50 ms on every boot (−130–140 ms,
got-ip the same): with the credentials read ~270–290 ms after reset the
PSK is ready at ~390–410 ms, STA start comes at ~377 ms, so the handler
waits ~15–35 ms, then the hinted scan (~10 ms) and the auth frame.
Nothing else on STA start → auth is worth 30 ms: the hinted scan is
10 ms in 13 of 17 boots (60–100 ms in the rest, the AP's probe response;
a shorter active dwell risks missing it), and PHY calibration (~60 ms,
before STA start) is now under the derivation, which sets the pace from
there (auth ≈ max(STA start, PSK ready) + scan). What the series must
show: `app_wifi: STA start, connecting`, then `wifi psk: derived on CPU 1
in N ms, waited W ms — PSK to the driver, no PBKDF2 at the auth` (N ≈
115–125, W ≈ 0–40), `init -> auth` ~10 ms after that line (~180 ms after
STA start in 1.3.7), got-ip; never `wifi psk: not derived after …` or
`esp_wifi_set_config failed`. A wrong PSK would read as a reason-15 4-way
timeout on every attempt and no got-ip — the option off restores the
driver's derivation.

#### TLS handshake (`feat/r138-tls`)

The DERP TLS full handshake was on the boot's critical path: on the
1.3.7 boots the DERP login landed at got-ip +1.8–2.2 s, the netmap at
+1.7 s, so half the boots' first WireGuard INIT waited for DERP. In the
logs a full handshake took 1.72 s: 1.15 s from the connect attempt to
`Certificate validated` (two ~60-ms round trips plus the chain verify),
0.57 s from there to `TLS up` (one round trip plus the ServerKeyExchange
verify and both ECDHE halves). Image 731 952 → **735 680 B (+3 728)**;
static DRAM 58 116 → 58 292 B (+176), IRAM ±0, RTC slow +1 156 B. Host
suite 2 092 → **2 185 OK** (CI floor 2 185), ASan + UBSan clean, 0
warnings. Static stack worst cases unchanged (`tinylink_derp` 5 248 /
8 192, `tinylink_lp` 5 168 / 7 168); the DERP connect subtree 4 400 →
4 352 B, `ts2021_connect` 4 832 unchanged. Not yet on the sensor.

- **T1 — what a full handshake verifies.** `openssl s_client`,
  2026-10-30, derp16b and controlplane alike. To mbedTLS's default offer
  (ECDHE-ECDSA suites listed) both serve leaf P-256 ← YE2 / YE1 (P-384) ←
  Root YE (P-384) ← ISRG Root X2 (P-384, cross-signed by X1, RSA-4096),
  plus on DERP the Ed25519 `derpkey…` meta certificate (skipped by
  mbedTLS: unknown signature algorithm), ServerKeyExchange
  ecdsa_secp256r1_sha256, ECDHE X25519. mbedTLS walks the served chain
  to its top (the bundle callback only anchors the last link), so the
  client does three P-384 ECDSA verifies, one RSA-4096 (X2 ← X1 from the
  bundle), one P-256 (the ServerKeyExchange) and two X25519. Cost per
  primitive from `CONFIG_TINYLINK_BENCH_TLS` on Espressif QEMU with
  `-icount shift=0` (k-instructions; the in-tree X25519's 2 436 matches
  the 2.43 M of 1.3.3, i.e. 12.55 ms on the chip, CPI 1.24; the RSA unit
  is emulated with zero latency), 1.3.7 configuration → 1.3.8:
  P-384 verify 38 079 → 47 317 (software multiplication, below); P-256
  verify 20 722 → 21 325; RSA-2048 verify 899 → 580; RSA-4096 4 213 →
  2 620; whole ECDSA chain through the bundle 118 789; whole RSA chain
  9 749 → 6 188; X25519 keygen + shared 9 014 + 9 021 (mbedTLS) → 2 436 +
  2 437 (in-tree); ECDHE P-256 4 722 + 13 440, P-384 8 064 + 24 586. The
  client's handshake crypto (chain parse + verify, ServerKeyExchange,
  ECDHE): **157.7 M → 11.7 M instructions (−93 %)**, ≈ 0.81 s → 60 ms at
  CPI 1.24 plus the RSA unit's own time; on the chip the 1.3.7 path took
  ≈ 1.5 s, so the unit's latency was ≈ 0.5 s of it.
- **ECDHE-RSA offered first (`src/tls_offer.{c,h}`,
  `CONFIG_TINYLINK_TLS_RSA_FIRST=y`).** Both servers pick their
  certificate from the ClientHello (Go autocert's supportsECDSA): with no
  ECDHE-ECDSA suite listed they serve leaf RSA-2048 ← YR2 (RSA-2048) ←
  Root YR (RSA-4096) ← ISRG Root X1 (in the common bundle) and sign the
  ServerKeyExchange rsa_pkcs1_sha256; ECDHE stays X25519, records
  AES-128-GCM. The DERP and control (:443) connects offer
  TLS_ECDHE_RSA_WITH_AES_{128,256}_GCM only: four RSA public-exponent
  operations instead of four ECDSA verifies. The TOFU `/key` fetch keeps
  the full mbedTLS offer: its TLS is all that vouches for the control key
  it pins, and it runs once per pin, so it is not narrowed for speed —
  controlplane answers that offer with its ECDSA chain (P-256 leaf, ~1.5
  s once). The offer still lists the RSA suites, so a server may answer
  with an RSA chain, verified against the bundle all the same: "ECDSA-
  capable", not "P-256 enforced" (review). A handshake failure
  on the RSA offer (an ECDSA-only server, a chain the bundle does not
  anchor — esp-tls `ESP_ERR_MBEDTLS_SSL_HANDSHAKE_FAILED`, not a TCP
  failure or a timeout) redials at once with the full mbedTLS offer and
  no session — unless the verdict is a certificate for another name; a
  success there makes that host:port take the full offer directly for 6
  h. A saved session is offered under the suite family it was made in.
  Log: `TLS up to … (full handshake, RSA offer, N ms)`. **Security:** the
  chain is verified in full by the same code against the same bundle
  (names, dates, CA and key-usage bits, path length, the bundle anchor);
  forward secrecy and record protection are unchanged (X25519,
  AES-128-GCM). The server is authenticated by RSA-2048 (≈ 112-bit,
  NIST SP 800-57: acceptable through 2030) instead of P-256 (≈ 128-bit),
  the strength Let's Encrypt issues for RSA; both chains end at ISRG
  roots. An attacker can only force the full offer (by failing the RSA
  handshake), which is the pre-1.3.8 behaviour. The ts2021 traffic on
  :443 is Noise IK inside (pinned key), DERP's login is a NaCl box to the
  server key: TLS is the outer layer of both. No pinning.
- **X25519 on the in-tree Curve25519 (`src/tls_x25519.c`,
  `CONFIG_TINYLINK_TLS_X25519_INTREE=y`).** The link wraps
  `mbedtls_ecp_mul_restartable` (`-Wl,--wrap`; ecdh.c's two calls go to
  the wrapper, ecp.c's internal ones keep the original) and diverts
  Curve25519 to the constant-time fiat32 code: same argument checks
  (`mbedtls_ecp_check_privkey` / `_pubkey`), same R = (X, Z = 1), an
  all-zero result an error. −13.2 M instructions per full handshake
  (−19.9 M against software multiplication). The bench checks both
  halves (d·9, d·Q) against mbedTLS's ladder: 16/16 equal. +240 B.
- **Bignum multiplication in software, RSA exponentiation on the
  accelerator (`CONFIG_TINYLINK_TLS_MPI_MUL_SW=y`, `mbedtls_user_config.h`
  undefines `MBEDTLS_MPI_MUL_MPI_ALT`).** With `HARDWARE_MPI` alone every
  multiplication goes to the RSA unit padded to ≥ 512 bits, with a lock,
  a clock enable + reset and DPORT copies per call. On the RSA path the
  R² mod N of each fresh key (a long division) multiplies the 4096-bit
  modulus by one limb per step — two padded 2048-bit unit multiplications
  each: RSA chain 9 749 → 6 188 k-instructions before the unit's latency
  is even counted. The ECDSA fallback path goes 38 → 47 M per P-384 in
  instructions but sheds the unit's per-call latency; the on-chip bench
  decides it (`tools/tls_bench/sdkconfig.mul-hw`). `HARDWARE_MPI=n`
  (D10's A/B) is rejected: RSA chain 48.9 M (software exponentiation).
- **Measured and left alone.** `MBEDTLS_ECP_WINDOW_SIZE`
  (`CONFIG_TINYLINK_TLS_ECP_WINDOW`, A/B knob, default 4): P-384 verify
  w=2 +11 %, w=3 +2.8 %, w=5..7 −0.3 % for +3.5 KB transient heap (5.8 →
  9.2 KB); P-256 never goes past 4. `ECP_FIXED_POINT_OPTIM` off: P-384
  +45 %, P-256 +41 %, −5.6 KB — kept for the fallback path and P-256/384
  ECDHE. Group order: both servers already take X25519 first. Signature
  algorithm order: the ServerKeyExchange algorithm follows the
  certificate's key, only the certificate choice moves it (above).
- **TLS sessions across warm resets (`src/tls_rtc.h`, `tls_resume.c`,
  `CONFIG_TINYLINK_TLS_RESUME_RTC=y`).** Every kept session is also
  serialized by mbedTLS (`mbedtls_ssl_session_save`: master secret,
  ticket, suite, server-certificate digest, behind a version /
  configuration header `mbedtls_ssl_session_load` checks) into one of two
  572-B records in RTC slow memory; the first connect to that host:port
  after a software, panic, interrupt-WDT or task-WDT reset resumes (157
  ms on the sensor, 1.3.6 soak) instead of a full handshake. Same bounds
  as the RAM copy: host:port, 24 h of master-secret age counted on the
  RTC timer (which runs through those resets), a failed connect clears
  it, plus an FNV checksum against garbage, a refusal when the RTC timer
  reads earlier than the record's last write, and one restore per record
  per boot. Any other boot, and expired or garbage records, are zeroed by
  a sweep first thing in every boot (`tinylink_bootstat_record`, before
  anything can restart). Log: `tls_resume: TLS
  session for … from RTC memory (master secret N s old)`. +2 272 B
  (mbedTLS's session (de)serializer). **NVS rejected:** NVS is not
  encrypted here; a TLS 1.2 master secret at rest there would let anyone
  holding the board decrypt every recorded connection resumed from it
  for up to 24 h (resumption has no fresh ECDHE), every keep would be a
  flash write (a sector erase stalls both CPUs 70–500 ms), and after the
  RSA offer a cold boot's full handshake costs ~0.1 s more than a resumed
  one.
- **Review (independent, no medium / high findings; all fixed).** (1) Low,
  demonstrated on the host: esp_clk restarts the RTC timer from 0 when
  its calibration register reads 0 (an RTC-domain reset — the
  bootloader's RTC WDT stage, a brown-out, maybe EN) while RTC slow
  memory can survive, so a session made 23 h earlier restored as "2 s
  old" and was offered 46 h after its handshake. Now the record carries
  its last-write time (refused when the RTC timer reads earlier), only
  the four warm reset reasons restore, and a master secret older than
  the RTC time is not saved instead of clamped (`test_tls_rtc`, 53
  checks). (2) The full-offer retry fired on every handshake failure,
  including a certificate for another name (a stale cached address, an
  impostor): no retry when the RSA attempt's verify result — read from
  the SSL context, since esp-tls's own capture needs the peer certificate
  this build does not keep — has `BADCERT_CN_MISMATCH`; an alert, an
  unanchored, expired or policy-failing RSA chain still retries (separate
  certificates, renewals and hierarchy). (3) Expired records kept their
  master secret until looked up and an overwrite left the previous
  ticket's tail: the boot sweep, and a seal zeroes the tail. (4) `/key`
  back on the full offer (above). A second pass: (5) Low, demonstrated:
  the sweep ran in `tinylink_init`, after Wi-Fi; a cold boot without
  Wi-Fi restarts from bringup 60 s later — a software reset, i.e. warm —
  so a record last written before an RTC-timer restart, once the new
  timer had run past that write, came back (a 23-h secret as "80 s
  old"). The sweep now runs first thing in every boot
  (`tinylink_bootstat_record`); suite test
  `glue_cold_boot_then_sw_restart_not_restored`. (6) The `/key` wording
  above: the full offer is ECDSA-capable, not P-256-enforced.
- **Rejected after the RSA offer.** Anchoring the ECDSA chain at the
  served X2 (bundle name + key) to skip its X1 cross-sign: one RSA-4096,
  2.9 M instructions, ECDSA path only. Memoizing verified signatures
  (digests of key, hash and signature, in RAM / RTC / NVS — semantically
  pure): would save the chain verify after the first handshake, 6.2 M
  instructions now — not worth a flash writer. A faster P-256 (p256-m)
  for the ServerKeyExchange: moot with an RSA one.
- **Boot bench `CONFIG_TINYLINK_BENCH_TLS` (default n,
  `src/tinylink_bench_tls.c`, `tools/tls_bench/`).** Runs first thing in
  bringup(), before NVS and Wi-Fi, then the firmware boots as usual:
  single verifies from the served certificates (P-384, P-256, RSA-2048,
  RSA-4096 ×2, each key parsed fresh), each whole chain through the
  bundle callback, ECDHE X25519 (in-tree and mbedTLS, cross-checked),
  P-256, P-384, best of 3, heap peak per operation, stack high-water
  mark; `bench-tls:` lines (the source lists them). One image per
  configuration (`sdkconfig.bench` + `sdkconfig.mul-hw` / `mpi-off` /
  `win*` / `nofp`; `sdkconfig.qemu` for the emulator). Vectors:
  `tools/tls_bench/gen_vectors.py`, public data only.
- Expected on the sensor: a full DERP handshake ≈ 3 round trips + ~0.1 s
  (was 1.45–4.19 s), the boot's DERP login at ≈ got-ip +0.5 s (ahead of
  the netmap), the same on every reconnect that cannot resume.

#### Hardware (deployed sensor, app partition only)

The 1.3.6 `ota_0` backup from round 1.3.7 stays the rollback image.

- **TLS bench on the chip** (`CONFIG_TINYLINK_BENCH_TLS`, one image per
  accelerator setting; µs): handshake CPU (chain parse + verify,
  ServerKeyExchange verify, ECDHE) **ECDSA chain 976 265, RSA chain
  65 948** with the 1.3.8 defaults (RSA exponentiation on the
  accelerator, multiplication in software); multiplication on the
  accelerator too (as up to 1.3.7): 1 063 998 / 143 402; no accelerator:
  1 064 244 / 318 497. Per step (defaults): ECDSA P-384 verify 268 336,
  P-256 125 853; RSA-2048 3 632, RSA-4096 15 191–16 683; X25519 in-tree
  12 478 per operation against mbedTLS's 72 018–79 874 (16 / 16
  results equal); P-256 ECDHE 30 541 + 82 327, P-384 59 734 + 180 357.
  With 1.3.7's ECDSA chain and mbedTLS X25519 a full handshake cost
  ~1.18 s of CPU; now 66 ms.
- **Smoke (`9ba76cf`):** `wifi psk: derived on CPU 1 in 139 ms, waited 4
  ms`, `init -> auth` at 0.44 s; `TLS up to derp16b.tailscale.com:443
  … (full handshake, RSA offer, 391 ms)` (1.3.7: ~1.7 s), DERP login at
  got-ip + 0.57 s — before the register; `h2: map stream answered:
  HTTP 200 in 183 ms`. That boot's map stream then got no keep-alive
  for 120 s after its netmap and was declared dead (reconnect answered
  in 276 ms, keep-alives normal) — not seen again in the series.
- **8 × 3 min (`9ba76cf`):** register without Auth 8 / 8, 0 crashes,
  keep-alives on every stream, heap ~157 KB. `init -> auth` at 0.42 s
  every boot (PSK derived in 117 ms, waited 17–25 ms); got-ip 1.63 s
  (no comeback), 3.61–3.65 s (the AP's 2-s handshake) or 4.65–4.67 s
  (its 4-way timeout + the immediate retry); DERP login at got-ip +
  0.56–0.86 s (1.3.7: +1.8–2.2 s), so WG up now follows the netmap
  (got-ip + 1.69–1.99 s, server side) at +1.90–2.18 s. Reset → WG up
  median ~6.6 s (3.8–8.7). One boot lost both TCP conns for ~20 s right
  after the association and came up at 52 s on the fixed 30-s register
  retry — the ladder above.
- **Soak (`24f1d14`, 161 min, cut to flash 1.3.9):** 0 resets / panics
  / WDT / brown-outs, **0 RX-stale**, 0 roams; first boot got-ip 1.62 s,
  netmap 7.74 s (its 26 KB body took 5.1 s after the HEADERS — round
  1.3.9 times it), WG up 7.89 s. 90 rekeys (one needed a retry, answered
  in 70 ms). Path selection: 4 lapses — three doubts settled by the
  peer's WireGuard 0.1–0.6 s after the doubt handshake, one undelivered
  (the peer answered only DERP copies; 9 frames re-sent via DERP behind
  the doubt INIT, direct re-confirmed by a pong 20.2 s later), 0 dead.
  One long-poll end: the boot connection's FIN at 397 s (the known
  tailscale.com pattern), reconnect in 0.78 s, netmap 3 s later; the
  3 E lines are that end. Telemetry 1 940 samples, the only failure the
  boot's first (fixed in 1.3.9). heap_free min **154 892 B**, largest
  block 110 592 B; stack lows (B free) `tinylink_lp` 4 264 of 7 168,
  `tinylink_derp` 4 724 of 8 192, `wg_rx` 3 988 of 8 192, `wg_tx`
  2 760 of 5 120, `tinylink_tlm` 2 616 of 4 608, `esp_timer` 3 032 of
  4 608.

### Optimization round 1.3.7 — Wi-Fi association, boot control path, steady-state power (branch `feat/opt-1.3.7`)

Three parallel tracks on top of 1.3.6, reviewed independently twice
(all findings low, all fixed), then measured on the sensor; two
defaults changed after the hardware runs (steady-state power below, the
endpoint-push pipelining under B1). Image 725 536 → **731 952 B
(+6 416)**; host suite 1 791 → **2 092 OK** (CI floor 2 092), ASan +
UBSan clean, 0 warnings. On the sensor (hardware section at the end of
this entry): reset → WG session up median **7.1 s** over a 10-boot
series of hardware resets (1.3.6: 9.3 s), 4.1 s with no stale
association on the AP; light sleep 81.4 → 89.8 % of the time with the
new modem-sleep default.

#### Wi-Fi association (`feat/r137-wifi`)

Wi-Fi was 60–80 % of the boot. Over 68 captured boots of 1.3.1–1.3.6
(all hardware resets — the serial DTR pulse; `boots=1 … RTC record
restarted` every time): STA start 0.37–0.43 s; the connect scan walked
channels 1..11 at ~110 ms each before the AP answered on 11 (+1.21–1.30
s); 140–170 ms more to the auth frame; every association refused once
(`comeback time 1100 (TUs)`: the AP still held the old PMF association,
+1.13 s); then the 4-way handshake took 10–30 ms (16 boots), exactly 2.0 s
(30) or died at exactly 3.0 s with reason 15 (22), the retry adding a
0.40–0.63 s backoff, a 2.28–2.29-s rescan and a 10–40 ms handshake.
got-ip 3.02–3.15 / 5.00–5.39 / 8.75–9.23 s after reset (medians 3.05 /
5.05 / 8.88), DHCP 110–420 ms of it (median 130). Image 725 536 →
**727 840 B (+2 304)**; static DRAM 57 644 → 57 700 B (+56), IRAM ±0,
RTC slow +16 B; the diagnostic build (below) 731 152 B. Host suite 1 791
→ **1 846 OK** (CI floor 1 846), ASan + UBSan clean, 0 warnings. Static
worst cases: `esp_timer` 3 248 → 3 328 / 4 608 (the station config on the
re-apply path), `tinylink_tlm` 3 712 / 4 608 unchanged (the NVS write
from the hook is not its deepest path), the rest unchanged. Not yet on
the sensor.

- **W1 — the last AP's channel first (`main/wifi_hint.h`).** The channel
  of the last AP joined, bound to a hash of the SSID: an RTC no-init copy
  written at every connect (software / panic / WDT resets) and NVS
  `tl_state/wifi_ap` (6 B) written only when it differs — from the 60-s
  housekeeping (`tinylink_set_persist_hook`, new) and, while the node is
  not registered yet (no telemetry task), from main's register retry loop
  after each wait; a day of housekeeping, 100 reboots, or 100 reconnects
  across a mesh's nodes on one channel: 0 flash writes in the tests. At start
  `sta.channel` = the record: the driver scans that channel first, then
  1..N without it (IDF wifi.rst), and WIFI_FAST_SCAN ends at the first
  match — a moved AP costs one extra dwell (~110 ms), never a lock-out.
  `bssid_set` stays off — no gain on the hinted channel, and a replaced AP
  would turn every attempt into NO_AP_FOUND after a full scan — so no
  BSSID is kept at all;
  `failure_retry_cnt` / `sort_method` need WIFI_ALL_CHANNEL_SCAN (a full
  scan every time). Any failed attempt drops the hint (scan 1..N) until
  the next connect, which rewrites the record whatever channel it
  landed on; a lost working link keeps it. Logs: `wifi hint: channel N
  first (RTC | NVS record)`, `wifi hint: AP on channel N — in RTC now…`,
  `wifi hint: channel N stored`. Expected −1.2 s on every cold boot (scan
  1.21 s → one dwell) and on every reconnect.
- **W2 — the 2-s / 3-s handshake, and an immediate retry.** The 3.0-s
  failure is raised locally (`run -> init (0xf00)`: reason 15, no frame;
  an AP deauth reads 0xfc0) at exactly 3.000 s after `assoc -> run`; the
  blob's own handshake timers (1 / 10 / 30 s by its log strings) report
  204 (IDF wifi.rst), so the one source that fits is wpa.c's deauth on the
  4th M1 (MAX_EAPOL_RETRIES 3, its `wpa_printf` compiled out). Then the AP
  re-sends M1 every second and does not take our M2 for 0, 1, 2 or ≥ 3
  periods after the comeback — its old PMF association (likely a stale
  pairwise key) not yet gone. Nothing in the station config changes that
  (PMF, auth threshold and power save left alone); the diagnostic build
  below confirms or kills the hypothesis. What the station did next cost 3 s: the driver blacklists the
  BSSID (libnet80211 `cnx_add_to_blacklist`), so after the backoff the
  rescan saw the AP at once (its FT-PSK line came first), walked every
  channel for 2.29 s and only then took it anyway ("no ap found, connect
  to ap in blacklist") — and finished the handshake in 10–40 ms in 22 of
  22 boots. Now the first 4-way timeout (15 / 204) of a failure streak is
  retried at once, record or not, the config re-applied
  (`wifi_set_config_process` calls `cnx_clear_blacklist` first thing; its
  PMK cache, keyed by SSID + passphrase, should spare a second PBKDF2; a
  failed re-apply stays pending for the next attempt), the hint kept: the
  scan found the AP, the handshake is what failed. One per streak; a
  second failure takes the old ladder without the hint; a wrong
  passphrase costs one extra attempt per streak. `disconnected (reason
  15), retry now — 4-way timeout after association: config re-applied,
  channel 11 first (0 = 1..N)`. Expected on the 32 %
  of hard resets that hit it: got-ip ~4.8 s (8.9 s); if the AP is still
  not ready ~3 s after the comeback, ~0.6 s worse than before.
- **`CONFIG_TINYLINK_WIFI_DIAG` (default n, out of the default image).**
  Links the supplicant's EAPOL path through `-Wl,--wrap` (`wpa_sm_rx_eapol`,
  `wpa_ether_send`, `eapol_txcb`, `esp_wifi_internal_issue_disconnect`):
  every M1 / M3 handed to wpa.c with its replay counter, ANonce byte and
  wpa.c's verdict, every M2 / M4 sent and whether the AP ACKed it, a
  supplicant-raised disconnect, plus connect / disconnect (reason, RSSI) /
  retry / got-ip — into a 64-entry ring on the Wi-Fi task, printed as
  `wifi_diag: t=<ms> …` from the event handler at each disconnect and at
  got-ip. `CONFIG_TINYLINK_WIFI_DIAG_SNIFF` adds promiscuous capture of
  the frames addressed to the station until got-ip: auth / (re)assoc
  response status, the AP's (protected) SA Query, deauth / disassoc
  reasons, every unprotected EAPOL frame on the air (MAC retries
  included) and protected data frames before our keys exist (a M1
  encrypted with a stale key). Reading it: the AP ignoring our M2 shows as
  `rx M1 rc=1…4` one second apart, each followed by `tx M2` and `txdone M2
  … ok`, then `rx M3` (the 2-s boots) or `supplicant disconnect, reason
  15` (the 3-s ones); a lost or late M1 as a first `rx M1` ~2 s after
  `assoc -> run`, with the sniffer's `air M1` / `air protected data`
  before it (dropped / stale key) or nothing (sent late).
- **W3 — DHCP INIT-REBOOT (`CONFIG_LWIP_DHCP_RESTORE_LAST_IP`).** The
  last bound address is re-requested (REQUEST / ACK) instead of DISCOVER /
  OFFER / REQUEST / ACK, at boot and at every re-association (esp_netif
  stops the client on each disconnect). Flash is written only on change:
  esp_netif stores at each bind whose address differs from its last one
  and `nvs_set_u32` skips an equal value (nvs_storage.cpp writeItem →
  cmpItem; `nvs_commit` is a no-op). A NAK falls back to DISCOVER at once;
  a server without our lease must stay silent (RFC 2131 §4.3.2), costing
  the two REBOOTING tries (1 + 2 s). Nothing else in the client waits
  (ARP / ACD checks already off since 1.3.1, no start delay). Expected
  ~−60 ms of the 130-ms median. Makes `idf-patches/0001–0002`
  load-bearing: on a stock v5.5.6 the WG netif's `netif_set_addr` reaches
  `dhcp_ip_addr_store` with no DHCP data.
- **W4 — PMK cache in RTC: rejected.** The driver derives the PMK at every
  boot (WIFI_STORAGE_RAM keeps the credentials off `nvs.net80211`), on
  the Wi-Fi task between the scan match and the auth frame: 4096 × 2
  HMAC-SHA1 in software (fastpbkdf2 forces SW SHA on the ESP32), 32.98 M
  instructions under QEMU `-icount` — at the CPI of the same build's
  ChaCha20 (1.17) and X25519 (1.23) against the 1.3.3 on-chip bench,
  **161–169 ms at 240 MHz**, i.e. the whole observed 140–170-ms gap. An
  RTC copy only survives software / panic / WDT resets, of which the 68
  boots had none (and those resets skip the comeback anyway); flash is
  out. Not done but measured as the next step: deriving the PMK on CPU 1
  from app start, in parallel with Wi-Fi init (~60 ms) and the hinted
  scan, and handing the driver the 64-hex PSK — ~−100 ms on every boot,
  at the cost of an IDF-internal `pbkdf2_sha1` call and the hex-PSK path.

- **Review.** An independent review found four low items, two
  demonstrated: with one SSID on one channel across several BSSIDs (a
  mesh), every reconnect to another node was an NVS write (100 reconnects
  → 100 writes for one hint change) — the record now holds the channel
  only (blob v2, 6 B; the BSSID had no reader with `bssid_set` off); and
  the immediate retry also fired with no record, against the header's
  comment — kept (the blacklist and the backoff cost the same either way)
  and documented. Also fixed: the hint reached NVS only from the telemetry
  task, which starts once registered (now also from the register retry
  loop), and a failed config re-apply dropped its blacklist clear. Each
  is a suite test (`store/mesh-nodes-one-channel-one-write`,
  `retry/no-record-immediate-too-1..N`,
  `config/failed-reapply-stays-pending`).

Expected on the hardware-reset series: got-ip ~1.8 / 3.8 / 4.8 s for the
three handshake outcomes (3.05 / 5.05 / 8.88), mean ~3.6 s (5.8 s, −37 %);
after a software restart (no comeback) ~0.7 s. What the series must
show: `wifi hint: channel 11 first (NVS record)` from the second boot on,
`init -> auth` ~0.55 s after reset (1.76 s), the immediate retry's `init
-> auth` within ~50 ms of its `disconnected (reason 15)` line (~170 ms if
the re-applied config cost a PBKDF2), and no `wifi hint: channel …
stored` once the record is in NVS.

#### Steady-state power (`feat/r137-power`)

The sensor idles between a sample every 5 s, a rekey every ~111 s and
the servers' keep-alives, under tickless idle + light sleep (DFS 240/80)
and `MIN_MODEM`. There is no power meter on it, so the proxies are time
in light sleep and light-sleep exits per second: this round adds a
diagnostic that measures them, removes the telemetry task's surplus
wakes, and prepares the knobs to A/B. Image 725 536 → **725 936 B
(+400)**, IRAM and static DRAM ±0. Host suite 1 791 → **1 916 OK** (CI
floor 1 916), ASan + UBSan clean, 0 warnings. `tinylink_tlm` static
worst case 3 712 → 3 728 / 4 608 (also with the diagnostic on). Not
yet on the sensor.

- **Finding: under auto light sleep the RTOS tick runs 1.25–1.47 %
  ahead of esp_timer.** Log time against the capture's wall clock:
  22 189 s in 21 900 (1.3.5 soak), 21 897 in 21 600 (1.3.3), 15 920 in
  15 689 (1.3.2); the 60-s stack diag lands every 60.75 s of log time.
  `vApplicationSleep` (esp_pm/pm_impl.c) steps the tick count by the
  whole ticks slept and then forces one more tick, every sleep. So log
  timestamps overstate time by that much, tick-counted waits
  (`vTaskDelay`, `SO_RCVTIMEO`, lwIP's timers, whose clock is the tick)
  are that much shorter, and a tick-counted wait for an esp_timer
  deadline ends ~1.3 % early. WireGuard, path and telemetry deadlines
  are esp_timer and keep their length.
- **Telemetry: one light-sleep exit per sample, was ~2.15.** Its 5-s
  wait ended ~50–65 ms before the sample's esp_timer deadline (the
  drift above, net of lwIP select's round-up), found nothing due and
  slept again for the rest; the 60-s housekeeping and the 5-min STUN
  re-probe each kept their own phase and paid the same twice.
  `tlm_sched.h`: samples on a fixed grid (5.000 s apart; 5.01–5.02 s
  before; a grid instant reached late — a STUN probe blocked through
  it — is dropped rather than sent ms after the late one, the grid
  starts at the first sample), a wake within 1/16 of the period (≤ 1 s)
  of the sample's
  instant is the sample's, a sample due just past the 5-s `/stats`
  slice replaces it (a drift-shortened slice otherwise crept earlier
  every period until one cost a wake), and the housekeeping and the
  re-probe run at the last sample wake before they are due — ≤ one
  period early, never late, the housekeeping still every 60 s on
  average. Without sampling they keep their deadlines and take a wake
  ≤ 1 s early. `tinylink_stun_reprobe_poll` gains the early window.
  Replayed with the loop's code and lwIP's tick rounding:
  **1 546–1 554 → 721 wakes per hour** at 1.25–1.47 % drift (789 → 720
  without drift), −0.23 wakes/s. `test_tlm_sched` (61). The `/stats`
  slice that bounds a GOT_IP re-probe can now stretch to 6 s.
- **Wakeup audit, steady state** (estimates from the code and the soak
  rhythm; the diagnostic below measures them), wakes/s 1.3.6 → 1.3.7:
  Wi-Fi beacons under `MIN_MODEM` 9.8 at DTIM 1 / 3.3 at DTIM 3 (the
  AP's setting) → same; lwIP's TCP timer, 250 ms while any TCP conn is
  open — control and DERP always are — 4 → 4; lwIP's ARP + DHCP coarse
  timers (both 1 s, started in the same tick and phase-locked; the
  gratuitous ARP every 60 s runs inside) 1 → 1; telemetry 0.4 → 0.2;
  housekeeping 0.033 → 0; STUN re-probe 0.007 → 0; `wg_rx`'s 5-s RX
  cap ~0.1 → ~0.1 and the peer's passive keepalive ~0.1 → ~0.1 (both
  needed: the cap bounds how late `wg_rx` sees a deadline `wg_tx` or the
  long-poll moved, the keepalive is 1.3.6's path proof); control and
  DERP server keep-alives + the 30-s poll after each ~0.07 → same;
  rekeys ~0.027, call-me-maybe ~0.02, SNTP 1/h → same; `wg_tx` (rides
  the sample; its 10-s WDT pace only fires without frames), the
  firmware's esp_timers (`wifi_ps` stopped at `MIN_MODEM`,
  `wifi_reconn` / `tlm_retry` unarmed), the task WDT (hardware) and the
  FreeRTOS tick (suppressed while asleep) add none. Total ≈ 15.5 →
  15.3 (DTIM 1) / 9.0 → 8.8 (DTIM 3): what is left is the AP's beacon
  rate and lwIP's TCP timer, both A/B items below.
- **`CONFIG_TINYLINK_POWER_DIAG` (default n,
  `tools/power/sdkconfig.power-diag`).** Three lines after every 60-s
  stack diag (the first dump only arms it): `pwr diag: dt=… sleep=…%
  lslp=… rate=…/s tmr=… rtos=… early=… short=… tick_drift=±… ms` —
  light-sleep residency and count, split by what ended each sleep, an
  esp_timer alarm (in steady state the Wi-Fi driver's beacon timers;
  the ESP32 has no Wi-Fi wake source) or a FreeRTOS timeout (tasks,
  lwIP) — the hardware cause register says TIMER for both; `pwr diag:
  slen ms<30/110/260/520/1100/5100/inf tmr=…/… rtos=…/…` (bins that
  separate a DTIM-1 / DTIM-3 beacon, the 250-ms TCP and 1-s ARP timers,
  the 5-s waits); `pwr diag: cpu busy=…% tiT=… wifi=… …` (run time per
  task, % of one core, IDLE tasks left out). From IDF's light-sleep
  callbacks (`CONFIG_PM_LIGHT_SLEEP_CALLBACKS`) and FreeRTOS run-time
  stats, both selected. `esp_pm_dump_locks` / `esp_timer_dump`
  (`PM_PROFILING`, `ESP_TIMER_PROFILING`) are not used: they print with
  `%lld`, which the ROM's newlib-nano printf cannot format, and full
  printf needs more stack on tasks with ~1 KB free (`wifi`). Cost:
  +2 784 B image, +72 B IRAM, +1 128 B static DRAM, ~100 B heap. No
  extra wake (it rides the 60-s dump); per sleep two 32-B callbacks
  inside `vApplicationSleep` (one esp_timer list read; the PM subtracts
  the enter callback's time from the sleep), one esp_timer read per
  context switch, three log lines a minute. Run time is matched by task
  number, not handle (a recreated `wg_rx` can reuse the address).
  `test_pwr_diag` (64).
- **A/B fragments, prepared, not decided (`tools/power/`, stack after
  `sdkconfig.power-diag`).** Sizes against the default image:
  `ab-wifi-active20` (`ESP_WIFI_SLP_DEFAULT_MIN_ACTIVE_TIME` 50 → 20 ms:
  the radio stays in RX that long after every frame; ~0.36 frames/s ×
  50 ms ≈ 1.8 % RX duty at 95–112 mA today; a later reply waits at the
  AP ≤ one DTIM; ±0 B) — likely the largest; `ab-maxmodem-li3`
  (`MAX_MODEM`, listen interval 3, new Kconfig: a third of the beacon
  wakes on a DTIM-1 AP, ≤ ~307 ms more inbound latency, broadcast at
  skipped DTIMs lost — covered by the 60-s gratuitous ARP; the interval
  goes into the association request; ±0 B); `ab-tcp-tmr500` (TCP timer
  500 ms, −2 wakes/s; delayed ACK ≤ 500 ms, initial RTO set to 1–2 s
  from 1.0–1.5 s; boot-series A/B needed; ±0 B); `ab-pm-iram`
  (`PM_SLP_IRAM_OPT` + `PM_RTOS_IDLE_OPT`, ~330 µs less awake per sleep
  per the Kconfig help; they select no Wi-Fi option —
  `ESP_WIFI_SLP_IRAM_OPT`, the one that broke association here, selects
  them, not the reverse; +464 B image, **+5 176 B IRAM** (40 869 free),
  +1 008 B static DRAM); `ab-cpu160` (160 MHz boot and DFS max:
  `configure_pm` now takes `CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ`; 80 and 160
  share the 320-MHz PLL, so DFS steps stop retuning it; CPU-bound work
  ×1.5 — X25519 ~13 → ~20 ms, AEAD ~390 → ~590 µs per MTU; ±0 B);
  `ab-idle2` (light sleep from 2 idle ticks; ±0 B); `ab-txpower13`
  (13 dBm cap; the radio transmits < 0.1 % of the time, so it moves the
  TX peak, not the average — the module's table has 379 mA peak for 11b
  at 19.5 dBm, 258 mA for MCS7 at 13 dBm; ±0 B).
- Rejected: `LWIP_DHCP_COARSE_TIMER_SECS` 1 → 10 (shares ARP's wake: 0
  saved, T0 ±9 s); longer control / DERP polls (−0.017/s against the
  60-s WDT margin); a longer `wg_rx` cap (needs a wake path into a
  `recvfrom`-blocked task, e.g. eventfd + `select`, on the data plane
  under soak) and drift compensation in `wg_recv_timeout_ms` (one extra
  ~50-ms wake per RX deadline, ~0.009/s); gratuitous ARP off (keeps the
  router's entry fresh, inside ARP's own wake);
  `PM_LIGHTSLEEP_RTC_OSC_CAL_INTERVAL` > 1 (10 RC cycles ≈ 67 µs per
  sleep against RC drift); the per-sample log line at DEBUG (soak greps).
- **Review.** An independent review (and a 20 000-case randomised
  replay of the loop: periods 0.5–600 s, 0–3 % drift, 100 / 1 000 Hz,
  kicks, STUN blocks to 24 s) found no spin, WDT or lateness path; fixed:
  a sample reached late was followed by the next one 10–72 ms later, the
  grid started at boot (a 600-s period's second sample came 560 s after
  the first), a recreated task could read as a counter wrap in the cpu
  line, a half-registered callback pair blocked arming for good, two
  "≤ 5 s" comments. Left: the stack-diag snapshot shared with the
  wedge-restart dump (pre-existing; only the dump before `esp_restart`).

#### Boot control path (`feat/r137-boot`)

got-ip → WG session up on the 1.3.6 boots: control conn up 0.42–0.66 s
(TCP + Noise IK on :80), register, then the endpoint push and the
streaming MapRequest as two more serial round trips, netmap → first
INIT 50 ms, with 14 X25519 (~12.5 ms each at 240 MHz, 1.3.3 bench) on
that path and the DERP login (TLS full handshake 1.45–1.76 s, 3.3 and
4.2 s outliers) running beside it. Image 725 536 → **730 128 B
(+4 592)**; static DRAM 57 644 → 58 060 B (+416), IRAM ±0. Host suite
1 791 → **1 912 OK** (CI floor 1 912), ASan + UBSan clean, 0 warnings.
Static worst cases (`tools/stack_worst.py`, fixed below): `tinylink_lp`
5 136 → 5 168 / 7 168, `main` 5 312 → 5 424 / 8 192, `tinylink_derp`
5 152 → 5 248 / 8 192, `wg_rx` 5 648 → 5 728 / 8 192, the rest
unchanged. X25519 in a boot up to the first CallMeMaybe (4 peers, 3
endpoints each, one CMM): 33 → **18**; on the got-ip → session-up
path 14 → **7**. Expected got-ip → netmap −0.26–0.29 s, → first INIT
−0.27–0.30 s; session up gains the same unless the DERP login comes
later (half the projected boots: then the login bounds it). Not yet on
the sensor.

- **B1 — the endpoint push rides with the map stream.** The push
  (Stream=false + OmitPeers=true lite update: at capver ≥ 68 a
  Stream=true MapRequest is read-only, headscale's
  handleEndpointUpdate takes the same path) took 0.18–0.21 s on the
  1.3.6 boots before the stream request even left. It now goes as a
  second HTTP/2 stream in the same burst as the map stream, on the
  lower ID — upstream's updateRoutine runs its lite updates beside the
  poll the same way; the server sees the same two requests in the same
  order. `h2c_request_pair` (`h2_core.c`): a side stream parsed and
  checked like the main one (status, content-length, windows,
  RST_STREAM, GOAWAY) but kept off the `h2_io_on_*` hooks; it goes
  whole or not at all (a small window falls back to push-then-stream).
  The conn is under the push's one-shot deadline until the map stream
  answers; a push unanswered when the stream ends goes again with the
  next connect's stream (refusals and late answers: Review below).
  `tinylink_dataplane_start` no longer touches the wire. Log:
  `endpoint push: HTTP 200 (with the map stream)`. Tests: `test_h2_core`
  +31, `test_h2_interop` +12 (nghttp2's server: answered first /
  mid-stream / never, RST, 429, the deadline and its doubling).
  **Off by default after the hardware runs** (`CONFIG_TINYLINK_CONTROL_PUSH_PIPELINE`,
  default n): against tailscale.com the map stream of both such boot
  connections was later ended cleanly by the server (h2 END_STREAM at
  229 s and 645 s; with the push first a clean end came once in ~30
  boot connections of 1.3.5–1.3.6 and twice mid-soak on 1.2.0), and the
  next poll got no answer for 120 s, the one after it its netmap 26–55 s
  late (~1.3 s normally; 59–112 s after the earlier clean ends too). A host probe of the
  reconnect (`h2_client` / `h2_core` / `ts2021_client` against nghttp2,
  55 checks) found no client fault, so the server is reacting to the
  pair; the push goes first again and the stream after it on the same
  connection (the sequential path above), −0.2 s of the boot given back.
- **B2 — Noise DH while Wi-Fi associates.** `tinylink_preload` (main.c,
  between `app_wifi_start` and `app_wifi_wait_connected`: RF on, so
  `esp_fill_random` is a TRNG) derives the three public keys (3 X25519,
  ~40 ms after got-ip before) and, with a pinned control key, runs
  `ts2021_precompute`: ss for the boot and one ephemeral + es for the
  first handshake (`noise_ik_precompute`, `noise_ik_write_msg1_pre`;
  same msg1 bytes). Expected −~75 ms got-ip → control conn up; every
  later control connect −1 X25519 (ss kept, keyed by both public keys,
  scrubbed on change; the ephemeral used once, scrubbed when taken).
  Log: `sent init in X-Tailscale-Handshake (101 bytes, DH ahead: ss +
  e)`. Tests: `test_noise_ik` +10, `test_ts2021` +6.
- **B2 — the first INIT before the DISCO box key.** `wg_netif_start`
  computed the peer's DISCO K (1 X25519) ahead of the INIT; now after
  it, before wg_rx exists. netmap → `handshake init sent` 50 → ~37 ms.
- **B2 — DERP box key once.** The login sealed ClientInfo and opened
  ServerInfo with K derived twice from the same keys: once now
  (`derp_login_key`), kept for a reconnect to the same server key
  (none then), scrubbed on change, low-order key or a ServerInfo that
  does not open. −12.5 ms per boot login, −25 ms per reconnect. Log:
  `DERP login OK: server version=2 (box key new|reused)`. Tests:
  `test_derp` +12.
- **B2 — relayed DISCO gated before any X25519; one K per peer.**
  Relayed DISCO was opened with our private key, then checked against
  the active peer's DiscoKey: one X25519 per frame from any DERP client
  that knows our NodeKey, two for a PING. The sender key is read off
  the cleartext header first (`disco_gate`); the peer's frames use the
  K wg_netif caches. A CallMeMaybe cost 2 + n X25519 (~60 ms of the
  DERP task; 59 in 30 min of the 1.3.6 soak), now none; the netmap
  prepunch 12 → 3 (one per peer, none for the active one, ~110 ms of
  the long-poll task after the first netmap). K copies scrubbed after
  use. Tests: `test_disco_handler` +11.
- **B3 — the first INIT waits for the DERP login in flight (≤ 1 s).**
  An INIT that reaches the peer before our DERP login is answered via
  DERP into a relay not up yet, and the copy re-queued at the login is
  the same INIT, a TAI64N replay: 1.3.5 boots with the login ≥ 0.21 s
  after the INIT came up 1.2–2.2 s after the netmap (8 of 21; two far
  later), the others 0.16–0.54 s but one. 1.3.6 had the login first by
  40–390 ms, a margin the earlier netmap eats in two of six boots. The
  first netmap now waits (static event group) for the outcome of the
  supervisor's first connect attempt; a failed attempt, later netmaps
  and reconnects never wait. Log: `first INIT waited N ms for the DERP
  login`.
- **B3 — analysed, not changed.** TLS session tickets: esp-tls v5.5.6
  stores the session after the handshake and offers it on the next
  connect (`tls_resume.c`, `test_tls_resume`); on the sensor a DERP
  reconnect in the 1.3.6 soak resumed in 157 ms against 1.45–1.76 s for
  a full handshake. Control uses :80 at boot (no TLS). The DERP full
  handshake is the boot's next critical item: derp16b's chain is an
  ECDSA P-256 leaf under three P-384 signatures (YE2, Root YE, ISRG
  Root X2) plus the P-256 ServerKeyExchange, all software ECC. Options left for a later round, each with a cost:
  mbedTLS ECC speed options (image / DRAM), a pinned intermediate
  (needs a security review), a session kept across reboots in RTC RAM.
- **`tools/stack_worst.py`: entries sharing a prefix.** Two variant
  entries with the same prefix shared one node and the second replaced
  the first's target: the long-poll's one-shot variant analysed only
  the push. 1.3.6's `tinylink_lp` worst case is 5 136 B (the register's
  reconnect), not 4 960. Rule for the push callback added.
- **Review.** An independent review found one demonstrated defect and
  three suspected ones in B1, all fixed. A server advertising
  SETTINGS_MAX_CONCURRENT_STREAMS 1 got two streams and refused the map
  stream on every reconnect, so it never ran; the engine now records
  the limit and a pair under 2 sends nothing (`H2C_ERR_STREAMS`) and
  takes the push-then-stream fallback on the same conn — a limit learned
  after a burst is remembered until a reboot. The push's 10-s deadline
  also covered the map stream, so a push answered late (52 s once on
  the sensor) dropped a working conn after the netmap; from the
  stream's final response on, the conn has the stream's budget and a
  push past its deadline is cancelled (RST_STREAM CANCEL, the next
  deadline doubled) while the stream goes on. A push throttled or reset
  mid-stream waited for the stream's end, Retry-After ignored; it now
  gets one stream recycle after max(the server's wait from the push's
  own Retry-After, 30 s) per failure streak. The pair's rollback
  reported "session intact" after a failed send of its control frames.
  The review's demo is a host test; test_h2_core +16, test_h2_interop
  +10. Image +1 488 B, static DRAM +16 B. A second pass found the
  cancel too eager: a push whose final 200 was in (body pending) was
  cancelled and doubled the next deadline, and one whose answer already
  sat received but unread behind a long stream callback was cancelled
  as unanswered — a needless recycle and a second push; now only a push
  without its final response, with nothing left to read
  (`ts2021_rx_ready`), is cancelled, and a push refused by a GOAWAY
  goes with the reconnect instead of after 30 s. Its tests (test_h2_core
  +9, test_h2_interop +4) fail without the fixes; image +400 B.

#### Hardware (deployed sensor, app partition only; the 1.3.6 `ota_0` + `otadata` read back to `~/tinylink-backups/` first)

Backup valid (1.3.6 `gf7d95e1`, image checksum and hash OK; otadata seq
1, CRC OK). Images: `078ebae` with `CONFIG_TINYLINK_WIFI_DIAG` (series),
`078ebae` + `CONFIG_TINYLINK_POWER_DIAG` and the A/B fragments (power),
`bef0eb5` and `694876a` (soaks).

- **Smoke + 10 × 2 min, EAPOL diagnostic on (all hardware resets):**
  register without Auth 10 / 10, 0 E lines, 0 crashes, heap ~157.1 KB.
  `wifi hint: channel 11 first (NVS record)` from the second boot on:
  `init -> auth` at 0.56–0.65 s (1.77 s). Every boot still had the PMF
  comeback (+1.13 s), and the diagnostic showed what follows it: the AP
  re-sends M1 at 1-s intervals and ignores our first M2s (each one
  ACKed at the MAC layer), then sends M3 after the third M2 (5 boots,
  got-ip 3.73–3.76 s) or a fourth M1 that makes the supplicant give up
  (reason 15; 5 boots) — the immediate retry was associated and
  through the 4-way handshake 30–60 ms later (got-ip 4.79–4.92 s, ~8.9
  s on 1.3.6). AP behaviour, not ours; software restarts deauth first
  and never see it. Got-ip → WG up 1.9–2.4 s (one boot 4.35 s: the peer
  answered the second INIT). **Reset → WG up median 7.1 s (5.70–8.11),
  1.3.6 9.3 s (7.3–11.1).**
- **Power A/B** (`CONFIG_TINYLINK_POWER_DIAG`, 8 min per variant, first
  interval dropped; light sleep % of the time): 1.3.7 as built 81.4 %
  (10.5 light-sleep exits / s, CPU busy 1.8 %, of it the Wi-Fi task
  1.45 %); **MAX_MODEM at listen interval 3: 89.8 %** (6.6 / s, Wi-Fi
  task 0.59 %); **2 idle ticks before sleep: 84.7 %**; 20-ms Wi-Fi
  minimum active time 83.7 %; 500-ms TCP timer 83.3 %; 160 MHz 83.0 %
  (CPU busy up); PM_SLP_IRAM_OPT + RTOS_IDLE_OPT 81.3 % (+5 KB IRAM).
  The first two became the defaults (`bef0eb5`), the rest were not
  taken (within the run-to-run spread of ~1 %, or a cost).
- **Endpoint-push pipelining (B1) on tailscale.com:** both boot
  connections that carried the push beside the map stream (the A/B run
  and the first soak, `bef0eb5`) had the map stream ended cleanly by the
  server (229 s, 645 s); the next poll got no answer for 120 s and the
  one after it its netmap 26–55 s late. A host probe of the reconnect
  found no client fault; B1 went behind
  `CONFIG_TINYLINK_CONTROL_PUSH_PIPELINE` (default n, `694876a`). Clean
  ends with the push first are rare (once in ~30 boot connections of
  1.3.5–1.3.6, twice mid-soak on 1.2.0), each followed by a slow poll
  too — round 1.3.8 looks at that.
- **Soak (`694876a`, 152 min, cut to flash 1.3.8):** 0 resets / panics
  / WDT / brown-outs, 0 E lines, **0 long-poll stream ends**; first boot
  got-ip 1.75 s and WG up 4.1 s after reset (no comeback: the previous
  boot had ended cleanly); 80 rekeys (4 needed a retry); path selection
  6 doubts, all settled by the peer's WireGuard, 0 undelivered / dead,
  0 roams; one RX-stale with the direct path answering DISCO and the
  peer's WireGuard silent on both paths (the 1.3.5–1.3.6 pattern; the
  rekey ended it in ~60 ms — round 1.3.8's doubt handshake targets it).
  heap_free min **157 412 B**, largest block 110 592 B; stack lows (B
  free) `tinylink_lp` 4 308 of 7 168, `tinylink_derp` 4 592 of 8 192,
  `wg_rx` 4 084 of 8 192, `wg_tx` 2 852 of 5 120, `tinylink_tlm` 2 620
  of 4 608, `esp_timer` 3 032 of 4 608.

### Optimization round 1.3.6 — data-plane path selection (branch `feat/opt-1.3.6`)

What the 1.3.5 hardware runs showed about the direct path: any
authenticated datagram on the UDP socket "confirmed" it and stopped the
DERP copies, though a peer→us packet proves nothing about our sends;
the failover to DERP waited for the 30-s RX-stale watchdog (42 RX-stale
events in 47 min while the collector sat behind a worse WAN link, ~30 s
of telemetry each); and with the peer's two working endpoints on one
address the sensor roamed on every pong (41 roams in 2 h; one such
double roam was followed by a 30-s WireGuard blackout). Image 716 688 →
**725 536 B (+8 848)**; static DRAM 57 412 → 57 644 B (+232), IRAM ±0,
~1.9 KB more heap in use (the re-send ring). Host suite 1 592 → **1 791 OK** (CI
floor 1 791), ASan + UBSan clean, 0 warnings. Static worst cases: `wg_rx`
5 648 / 8 192, `wg_tx` 3 440 / 5 120, `tinylink_tlm` 3 712 / 4 608,
`tinylink_derp` 5 152 / 8 192. Hardware section at the end of this entry.

- **Path selection by proof (`wg_path.h`).** Direct-only only after a
  pong to our own ping, kept by the peer's passive keepalives (it
  answers data it received within KEEPALIVE_TIMEOUT 10 s; 12-s window);
  a lapse sends direct + DERP with one ping; no pong in 5 s → DERP only,
  endpoints re-probed 10 → 60 s. Passive evidence instead of upstream's
  3-s heartbeat + 6.5-s trust (~40 packets a minute): no extra packets
  in steady state, the failover lands ~12–27 s after a break instead of
  30 s + the rekey. Above a ~22-s telemetry period (Kconfig allows 600 s)
  every sample goes direct + DERP with one ping / pong, as upstream's
  trust expiry does; the default 5-s period is unaffected.
- **A lapse answered by DISCO but not by WireGuard is a doubt**, still
  sent both ways, until any WireGuard packet from the peer: one lost
  keepalive or frame costs a few frames sent both ways and no rekey (0
  forced rekeys per simulated 6 h at 0.5–2 % loss). Two silent windows →
  DERP only + make-before-break rekey (24–29 s after the first
  unanswered frame — no faster than the RX-stale rekey; going under
  ~16 s without false rekeys needs an in-tunnel probe such as a TSMP
  ping, not done); WireGuard answering only our DERP copies twice
  ("undelivered") → DERP only without a rekey, direct re-tests backed
  off to one a minute (a simulated hour with our direct WireGuard
  dropped: 0 rekeys, 134 pings). A keepalive proves the direct path only
  if no frame went via DERP in the 12 s before it.
- **A confirmed lapse re-sends via DERP the direct-only frames of the
  last 40 s (≤ 8, `wg_rescue.h`)**, including those whose DERP copy was
  refused; kept while DERP is down and re-queued at the next login. The
  peer's replay window drops the copies it already has. 0 frames lost
  in 200 simulated breaks (3–5 per break on 1.3.5).
- **No endpoint flapping.** A valid endpoint moves only for a clearly
  better pong of the same round (upstream's betterAddr scoring, > 15
  points and ≥ 25 ms, +20 for private addresses); WireGuard packets from
  another source don't roam it.
- **Handshake re-sends:** a pong refreshes a pending INIT only when it
  changed the path and the INIT is ≥ 2.5 s old (was 1 s); a late answer
  to a replaced INIT is logged once and dropped (keeping the old
  initiation's keys was rejected: wireguard-go drops the first session
  when the second INIT lands). The DISCO prober hands back a matched
  ping's send time, so pongs carry an RTT.
- One log line per path transition (`direct path unconfirmed …`,
  `… re-confirmed (pong …)`, doubt / silent / undelivered / dead);
  `/stats` gains `wg.path` and `wg.lapses` (893 of 896 B worst case).
- **Review.** An independent review of the first cut found three real
  defects, each demonstrated: one lost packet on a healthy path was
  taken as WireGuard silence (forced rekey + DERP only + probe round +
  8 duplicate re-sends; 9 / 21 / 47 rekeys per 6 h at 0.5 / 1 / 2 %
  loss), `wg_rx` spun at the tick rate after a late wake in DERP-only
  mode, and the one-rekey-per-streak rule could be reset by a keepalive
  answering our DERP copies (120 rekeys / h with WireGuard us→peer
  dropped on direct only); plus two pings per endpoint change and
  re-send frames lost while DERP was down. All fixed; each demo is now a
  host test that fails on the first cut, and a deadline fuzzer (597 055
  ticks up to 500 ms late, every mode) never saw a deadline at or before
  `now`. A second pass found no stuck or black-hole state. Known gap:
  with only our direct WireGuard toward the peer blocked, the first
  episode loses 3–6 frames older than the 40-s re-send window (later
  episodes lose none).

#### Hardware (deployed sensor, app partition only; the 1.3.5 `ota_0` + `otadata` read back to `~/tinylink-backups/` first)

Backup byte-identical to the flashed 1.3.5 (`b497bde`), otadata seq 1 /
CRC OK; flashed `827c1b9` (reports `gf7d95e1`, the pre-rewrite hash).

- **Smoke (180 s) + 5 × 2 min:** register without Auth 6 / 6, 0 E lines,
  0 crashes; WG up 1.94–2.41 s after got-ip (4.14 s once, the netmap
  3.7 s after the request, server side); heap 159 064 B free, largest
  block 110 592 B.
- **Soak (`827c1b9`, 211 min; a 28-min first run ended when the capture
  host rebooted, the second was cut to flash 1.3.7):** 0 resets /
  panics / WDT / brown-outs; 112 rekeys (16 needed a REKEY_TIMEOUT
  retry), 2 486 telemetry packets. Path selection: 30 lapses of the
  direct path — 25 doubts settled by the peer's own WireGuard 1.3–13.1 s
  later (no rekey), 2 "undelivered" (DERP only, direct re-confirmed by a
  pong 23–33 s later), 3 "dead" (no pong in 5 s → DERP only,
  re-confirmed 5.1–45.5 s later); 33 direct-only frames re-sent via
  DERP; **1 endpoint roam** (the peer's restart; 149 in 6 h on 1.3.5).
  **3 RX-stale:** two with the direct path answering DISCO and nothing
  from the peer's WireGuard on either path (`seen direct=0 derp=0`),
  over within ~130 ms of the forced rekey's INIT (in the second a packet
  under the old keys arrived 30 ms after the INIT, before its response)
  — the 1.3.5 soak's post-rekey silences, which path selection cannot
  see; the third the peer's
  nightly restart at 02:00 (DERP `peer-gone`, the peer back with a new
  DiscoKey 48 s later, session up 6.3 s after that, on the 5-s INIT
  retry). One WAN event at 00:12: the DERP server's stream ended (TLS
  read error) and the reconnect **resumed the TLS session in 157 ms** —
  the first resumption seen on the sensor (full handshakes 1.45–4.19 s);
  the control stream went silent for 120 s and reconnected; heap dipped
  to 142 540 B for that minute, 158.9 KB otherwise, largest block
  110 592 B throughout. Stack lows (B free): `tinylink_lp` 4 412 of
  7 168, `tinylink_derp` 4 616 of 8 192, `wg_rx` 3 980 of 8 192, `wg_tx`
  2 780 of 5 120, `tinylink_tlm` 2 628 of 4 608, `esp_timer` 3 024 of
  4 608.

### Optimization round 1.3.5 — boot and reconnect latency (branch `feat/opt-1.3.5`)

The rest of round D's latency items (D9, D10, a D11 slice), built in three
parallel branches — control transport (`feat/r135-ctl`), bringup order
(`feat/r135-boot`) and DNS (`feat/r135-dns`, added after the first
hardware series) — on top of 1.3.4. The 1.3.4 boot spent got-ip → WG
session up 6.7 s in the smoke and 6.0–20.3 s over the 10-boot series: a
serial STUN probe (0.04–7.09 s), the control TLS handshake (2.4–3 s), a
DERP connect that waited for the netmap, and DNS answers lost in 12 of
30 boots. Image 707 088 → **716 688 B (+9 600)**; static DRAM 57 140 →
57 412 B (+272), IRAM ±0. Host suite 1 330 → **1 592 OK** (CI floor
1 592), ASan + UBSan clean, 0 warnings. `tools/stack_worst.py` static
worst cases: `main` 5 312 / 8 192, `tinylink_lp` 4 960 / 7 168,
`tinylink_derp` 5 136 / 8 192, `tinylink_stun` (new) 3 648 / 5 120.
Hardware section at the end of this entry.

#### Control transport (`feat/r135-ctl`)

- **D10a — ts2021 over plain HTTP :80, TLS :443 as the fallback.** As
  upstream `controlhttp`: `POST /ts2021` to `controlplane:80` first,
  since Noise IK authenticates the server by its pinned key, and TLS
  :443 inside the same connect on any :80 failure (refused, the 3-s
  connect / answer budget, a reverse-proxy redirect, a fake 101, a
  forged or other-key msg2, an error frame); a :80 failure that :443
  then gets past keeps the rest of the boot on :443 (RAM). Only with a
  key pinned before the boot (NVS pin or compile-in fallback; a TOFU
  boot and `/key` stay on TLS), the default control port 443 and
  `CONFIG_TINYLINK_CONTROL_PLAIN_HTTP` (new, default y). A key rotation
  fails both ports as it failed :443 before (no re-fetch); a :80 conn
  that fails within 120 s of its handshake sends the next dial to :443
  (upstream's tailscale#13597 workaround). The connection is not up
  until the first transport record (the EarlyPayload) has been
  decrypted with the handshake's keys. One line per connect:
  `control conn up on :80 (plain HTTP, Noise IK) in N ms`. From a
  desktop the whole :80 connect + Noise took 340–380 ms against
  tailscale.com (the firmware's `ts2021_client.c`, a throwaway machine
  key). `tls_io_sock_read/_write`: the esp_tls read/write contract over
  a plain socket. Tests: `test_ts2021` +50 (`d10_*`), `test_tls_io` +16.
- **D9 — TLS 1.2 session resumption (control :443, DERP).**
  `CONFIG_MBEDTLS_CLIENT_SSL_SESSION_TICKETS` /
  `CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS` on (off since 2026-05; the
  sdkconfig.defaults history rewritten for ~159 KB free / 110 KB
  largest block). `tls_resume.c`: one session per server, RAM only,
  never offered to another host:port, dropped after a failed connect
  and 24 h after its full handshake. A resumed reconnect skips chain
  verify + ECDHE; a rejected ticket is a full, verified handshake. Both
  servers resume TLS 1.2 tickets (openssl, mbedTLS 3.6.7 `ssl_client2`,
  2026-10-29); controlplane's ticket keys are per address (8 A records,
  TTL 60 s — resumed 3/3 on the issuing address, 0/7 on the others),
  derp16b resumed 5/5, still after 300 s. Logs: `(TLS, session resumed
  | full handshake)`, `derp_client: TLS up to … (resumed | full
  handshake, N ms)`. `test_tls_resume` (19). The soak re-tests the
  2026-05 DYNAMIC_BUFFER + tickets suspicion.

#### Bringup order (`feat/r135-boot`)

- **D11 slice — STUN probe off the boot critical path.** The boot probe
  ran on the main task ahead of the register (got-ip → "public
  endpoint" 0.04–7.09 s over the 1.3.4 series). `tinylink_stun_probe_start()`
  now runs it on a short-lived `tinylink_stun` task (5 KiB, IDLE+2)
  while the register runs; `tinylink_dataplane_start` waits ≤ 300 ms
  for it. A later probe is abandoned and the push goes without an
  endpoint (the old failure outcome); the re-probe runs once wg_rx
  exists and pushes the endpoint through the async path (one
  control-stream recycle after the first netmap). A failed probe now
  does the same instead of waiting 5 min. Until wg_rx exists the probe
  reads the WG socket itself, blocking only in `select()` and reading
  `MSG_DONTWAIT` under a mutex the give-up also takes (`stun_boot.h`):
  after the give-up it never reads or publishes. The request is
  retransmitted at 500 / 1 500 ms inside the 3-s budget (was one send);
  an early re-probe request waits for wg_rx instead of reading the
  socket itself. `stun_match_v4()` is shared by both probes. Tests:
  `test_stun_boot` (every probe / waiter interleaving), `stun_match_v4`
  vectors.
- **D10 slice — DERP connects at boot.** The supervisor waited for the
  first netmap before its TLS connect; its login landed ~1.8 s after
  the netmap, so the first WG INIT had no relay and the session came up
  on attempt 2, ~1.9 s after the netmap, every boot. It now connects
  alongside the register, so the first INIT's DERP copy (B7) is
  answered. The wait's 2026-05 reasons are gone (~11 KiB free then,
  ~159 KB / 110 KB largest now; PreferredDERP is compiled in and the
  Kconfig host is the netmap's node of it; a different node still moves
  the supervisor at the next DERP frame). Before the first netmap,
  relayed DISCO is dropped unopened; `wg_netif_start` writes the peer
  config under `g.lock`. `tinylink_wait_dataplane_ms` removed.

#### DNS and request deadlines (`feat/r135-dns`)

- **DNS off the boot path — servers at their last-known address.** The
  sensor's lookups lost answers in 12 of 30 boots (lwIP resends after
  1, 2, 4, 7 s), on the control, DERP and STUN names. The DERP map's
  node `IPv4` / `STUNPort` are parsed (`tl_derp_node_t`); the home node
  and the last good control address are kept in NVS `tl_state`
  (`derp_node`, `ctl_addr`; `tl_addr.h`, written on change only, from
  the 60-s housekeeping). The DERP supervisor dials the node's address
  and the boot / re-probe STUN goes to its STUN service (UDP 3478) —
  `CONFIG_TINYLINK_STUN_HOST` stays the fallback; the control connect
  dials its last address first, for 10 min after the boot or the
  by-name conn that reached it. The server is authenticated as by name
  (Noise IK on :80; on :443 / DERP the chain against the host name via
  esp-tls `common_name` → SNI + hostname check; TLS sessions keyed by
  name); any failure at the address — 3 s per step up to Noise msg2 /
  the DERP login — is retried by name in the same connect, never turns
  :80 off, and a conn there that fails within 120 s sends the next dial
  to the name. Logs: `address cache: …`, `stun probe: home DERP node at
  a.b.c.d:3478 (no DNS)`, `control conn up on :80 (…) at a.b.c.d
  (cached | resolved)`, `TLS up to <host>:443 at a.b.c.d`. Tests:
  `test_addr` (48), `test_ts2021` +44 (`dns_*`), `test_mapresp` +19,
  `test_tls_io` +3.
- **One-shot control requests get a deadline.** Register and the
  endpoint push had the stream's 4 × 30-s budget — one sensor boot sat
  52 s in a push. Now 10 s in 2-s polls (`TS2021_REQ_TIMEOUT_MS`), one W
  line `control request: no answer within N ms — dropping the conn`, an
  io failure (a :80 conn → next dial on :443); doubled after each expiry
  up to 120 s and reset by an answer, so a slow control plane is waited
  out. The map stream is not under it. A boot push that got no answer
  is retried by the long-poll before the stream. A requested recycle
  logs one I line (no E from h2 / mapreq / register). Tests:
  `test_ts2021` `deadline_*`, `test_h2_interop` +4.
- SNTP stays at got-ip: lwIP already delays its start 0–5 s at random,
  and a later start would leave the boot TLS handshakes date-unchecked.

#### Fixes

- **HTTP/2: a 1xx's Retry-After no longer carries over to the final
  response** (`h2_io_on_status` clears it with each `:status`). Found by
  an independent review of the in-tree client against Go's x/net/http2
  server (`ServeConn` with `-tags http2legacy`, net/http h2c, python-h2;
  ~1.6 GB through Go with random Noise record cuts, 80 000 real Go HPACK
  blocks at random splits, ~29 M libFuzzer runs under ASan + UBSan — no
  other defect that Go or headscale can trigger). `test_h2_interop`'s
  103 now carries a Retry-After.
- `tools/stack_worst.py`: `esp_timer` budget 6 144 → 4 608 (B18's
  value), derp 10 → 8 KiB, wg_tx 7 → 5 KiB in its task table.

#### Hardware (deployed sensor, app partition only; `ota_0` + `otadata` read back to `~/tinylink-backups/` before each flash)

Two images: `9a54b88` (ctl + boot branches) and `b497bde` (+ DNS);
(hashes after the pre-push history rewrite that took the peer's public
address out of a `test_mapresp.c` fixture — the flashed images still
report the old ones: 1.3.4 `g26b589d` = `2c22a8b`, 1.3.5 `g817c484` =
`9a54b88`, `g6dc9d83` = `b497bde`, 1.3.6 `gf7d95e1` = `827c1b9`);
each backup byte-identical to the image it replaced, otadata seq 1 /
CRC OK. Times below are from got-ip (the AP's association after a
serial reset took 3–9 s and is not ours).

- **`9a54b88` smoke + 10 × 5 min:** register without Auth 10 / 10;
  control conn on :80 in 440–590 ms (1.57 s behind a DNS retry), register
  0.66–1.94 s (1.3.4 series 2.62–11.49 s, median 4.7); with DNS
  answering at once WG up **2.04 s** (1.3.4 median 8.7 s). It also
  showed what was left: DNS answers lost on the now-parallel lookups
  (STUN abandoned once, DERP TLS 1.8–6.4 s), one endpoint push that sat
  52 s on the control conn (→ the request deadline), and three ~3.5-s
  stalls on both TCP conns at once right after association (the AP; in
  1.3.4 the netmap showed the same +1 / +3 s steps). Two boot-connection
  FINs: one on :80 at 230 s → reconnect on :80 in 1.8 s (3.3 s over TLS
  on 1.3.4); one at 27 s → the "< 120 s" rule sent the next dial to
  :443 (TLS, 2.35 s), as designed. From ~15:07 to ~16:12 the peer
  answered from another public address (a different WAN link on its
  side): DERP `peer-gone`, unanswered handshakes, direct paths dying —
  the RX-drop counters showed `seen direct=0 derp=0` every time, nothing
  dropped on the sensor; it recovered by itself each time.
- **`b497bde` (+ DNS), first boot (nothing stored):** everything by
  name; `address cache: … stored` once at 64 s. Warm boots: STUN to the
  home DERP node (`stun probe: home DERP node at …:3478 (no DNS)`),
  control and DERP at the stored addresses. **10 × 2 min:** register
  without Auth 10 / 10, 0 crashes, 0 E lines, no NVS write after the
  first; medians register **0.70 s**, DERP login **2.2 s**, netmap
  **2.4 s**, WG up ~4 s (boots 3–10; the peer was still settling in
  boots 1–2); 19 / 20 connects at the stored address, one DERP attempt
  failed there during an association stall and went by name (+2.7 s).
  Heap 161 100–161 380 B free (158 968 on 1.3.4).
- **Soak (`b497bde`, 370 min):** 0 resets / panics / WDT / brown-outs,
  0 E lines; **0 long-poll stream ends** (no boot-connection FIN this
  time); 198 rekeys (22 needed a REKEY_TIMEOUT retry), 2 RX-stale — both
  with the healthy peer, 30–47 s of WireGuard silence right after a
  rekey / double roam between the peer's two endpoints (`seen direct=0
  derp=0`, nothing dropped), fixed by the rekey in 60 ms (→ round
  1.3.6); 149 roams (the two endpoints, every pong round); DERP logged in
  twice (the server closed the stream at 3 h 34; reconnect at the stored
  address, full handshake 2.0 s — the server likely restarted, so the
  ticket was not honoured; resumption is still unobserved on the
  sensor), 0 DERP errors; 73 STUN re-probes, 4 368 telemetry packets; no
  NVS write (the stored addresses did not change). **heap_free min /
  last 160 548 / 160 564 B, largest block 110 592 B throughout** (93 604
  / 77 824 on 1.3.3). Stack lows (B free): `tinylink_lp` 4 368 of 7 168,
  `tinylink_derp` 4 532 of 8 192, `wg_rx` 4 116 of 8 192, `wg_tx` 2 904
  of 5 120, `tinylink_tlm` 2 636 of 4 608, `esp_timer` 3 032 of 4 608.

### Optimization round D 1.3.4 (branch `feat/opt-1.3.4`)

Round D of `docs/rounds/2026-10-optimization-list.md` (memory), built in
two parallel branches — control transport (`feat/r134-ctl`) and map
parsing (`feat/r134-map`) — on top of 1.3.3. Image 763 328 → **707 088 B
(−56 240 B; −252 161 B / −26.3 % since 1.3.0)**; static DRAM
95 516 → 57 140 B (−38 376 B); static IRAM +10 240 B (NOLOAD token
table); no nghttp2 session per connect; `tinylink_lp` 12 → 7 KiB and the
main task 24 → 8 KiB of stack. Host suite 1 006 → **1 330 OK** (CI floor
1 330; CI now installs libnghttp2 as the HTTP/2 interop peer), ASan +
UBSan clean, 0 warnings. On the sensor: smoke + 10-boot series
(hardware section); the 6-h soak runs on 1.3.5, which contains all of it.

#### Control transport (`feat/r134-ctl`)

- **D5 — no `rx_residual` copy.** `consume_early_payload` leaves the
  first HTTP/2 bytes in the conn's `h2_rx` record buffer and the HTTP/2
  layer reads them by offset, instead of copying them into a second
  4 077-B buffer; bytes that matched the EarlyPayload magic on a stream
  without one are put back in front. `h2_rx` grows to 4 096 B. Static
  DRAM −4 064 B; `test_ts2021` (window by offset, put-back across
  records, worst-case window, 2 000-case record-segmentation fuzz).
- **D1 — in-tree HTTP/2 client replaces nghttp2.** `h2_core.c` (frames,
  flow control, one stream at a time) and `hpack.c` (literal encoder,
  streaming decoder, canonical Huffman over 282 B of tables) behind the
  unchanged `h2_client.h`; no heap — the engine lives in `ts2021_conn_t`,
  received records are parsed where they lie, requests are built in the
  record buffer. On the wire: the same preface, SETTINGS
  (HEADER_TABLE_SIZE 0, ENABLE_PUSH 0) and header list; literal without
  indexing with raw values instead of never-indexed + Huffman (+17–19 B
  per HEADERS); preface + SETTINGS in one Noise record and HEADERS + DATA
  in one (register + endpoint push: 7 records → 3); the server's
  SETTINGS ACKed on arrival. Behaviour changes: a 1xx is followed by the
  final status; no DATA reaches the stream callback after it stops; a
  connection-level protocol error returns `ESP_FAIL`. The nghttp2
  component and `CONFIG_ESP_NGHTTP2_INBOUND_BUFFER_LENGTH` are gone.
  Image −57 104 B (nghttp2 59 946 B, the new client 9 564 B), static DRAM
  +368 B, no 10–14 KiB nghttp2 session per connect. Tests: RFC 7541
  C.1–C.6, codec / flow-control / malformed-frame tests and fuzz,
  `test_h2_interop` / `test_h2_ref` — nghttp2's server in memory against
  the new client and the 1.3.3 nghttp2 client on the same scenarios.
- **D4 — records decrypted and sealed in place.** Each received record
  is decrypted in place in `h2_rx` (was a 4 096-B `ct` stack array);
  requests are sealed there in records of ≤ 2 048 B, one TLS record each
  at `MBEDTLS_SSL_OUT_CONTENT_LEN` (was a 4 096-B `rec` stack array).
  `tools/stack_worst.py`: `tinylink_lp` static worst case 7 856 →
  4 864 B (a reconnect's TLS handshake 4 672 B) → stack **12 → 7 KiB**;
  main task 8 272 → 5 312 B → **24 → 8 KiB** (+16 KiB of heap during
  bringup); `app_main` logs `main stack: hwm=` since the 60-s stack diag
  never sees main. Image +176 B.

#### Map parsing (`feat/r134-map`)

- **Fix found on the way: token walks bounded by the token count.**
  jsmn (non-strict) counts an object member without its colon
  (`{"NodeID"02,…}`) as two children; the key/value walkers never looked
  at the token count, so such an element read stale tokens of an earlier
  sub-parse and, with a full table, past its end (1.3.3: ASan
  global-buffer-overflow in `tok_eq`). Reachable only from the
  authenticated control plane. `jsmn_tree_ok` (`jsmn_skip.h`) checks the
  tree iteratively, bounded by the count and the depth cap; `sub_parse`
  refuses a tree it rejects like a jsmn error. +228 B.
- **D2 — MapResponse split on the stream: 32 → 8 KiB.**
  `mapresp_stream_feed` takes the DATA bytes cut anywhere (the LE32
  length prefix included), follows the top object byte by byte, scans
  past every member tinylink does not read, and copies only the element
  being collected — the self `Node`, one `Peers` / `PeersChanged` /
  `PeersRemoved` / `PeersChangedPatch` entry, one `DERPMap.Regions`
  value — into an 8 KiB element buffer for the unchanged element
  parsers. Same results as the 1.3.3 whole-body parser for any input
  whose elements fit (kept as `tools/test/ref/mapresp_133.c`; 100 random
  chunkings from 1 B, every two-chunk cut, every truncation + resync,
  40 000 random edits). An element over 8 KiB is skipped with an error
  log (an oversized patch forces a full-map refetch); the frame cap is
  now a 4 MiB desync guard. The sensor's largest element is the
  179-token self node (~3.2 KB in a real-shaped fixture, 2.6×
  headroom); `stream peak: … elem=E (cap=8192)` reports it. Static DRAM
  −24 440 B, image +784 B.
- **D6 — jsmn token table in IRAM.** The 640-token table (10 KiB) moves
  to IDF's NOLOAD `.iram.bss`. IRAM takes 32-bit loads / stores only;
  `tools/iram_access_check.py` proves on the object code that every
  access to the table is 32-bit (8 functions in `mapreq.c`, all
  `l32i` / `s32i`) and runs after every component build, failing it on a
  finding — its fixture `tools/iram_check_neg.c` plants 8 violations,
  all caught, including `(type & 0xff) == 4`, which GCC compiles to an
  `l8ui`. Static DRAM −10 240 B.

#### Review

An independent review ran the firmware's HTTP/2 stack (`h2_client.c` →
`h2_core.c` / `hpack.c` → `ts2021_client.c`, real Noise records cut at
random sizes) against Go's x/net/http2 `ServeConn` (`-tags
http2legacy`, tailscale.com's path), net/http h2c (headscale's) and
python-h2 (padding, PRIORITY, unknown frame types, PINGs): ~1.6 GB
through Go byte-exact with both windows staying in 12.7 K…65 535,
request bodies up to 250 KB, 80 000 real Go HPACK blocks at random
splits, all 256 Huffman symbols, GOAWAY / RST_STREAM / 1xx / trailers /
CONTINUATION, ~29 M libFuzzer runs under ASan + UBSan (whole vs
byte-split input, flow-control invariants at every frame). Nothing that
Go or headscale can trigger; four minor deviations only a non-Go server
reaches (a 1xx's Retry-After carried to the final response — fixed in
1.3.5; a graceful GOAWAY covering our stream still returns at once, as
with nghttp2; a table-size update > 0 before our SETTINGS is a
COMPRESSION_ERROR; how much of an over-long body reaches the caller
depends on record cuts).

#### Hardware (deployed sensor, app partition only; the 1.3.3 `ota_0` + `otadata` read back to `~/tinylink-backups/` first)

Backup byte-identical to the flashed 1.3.3 (`b58273f`), otadata seq 1 /
CRC OK; flashed `2c22a8b`.

- **Smoke** (180 s): `register … (known node, no auth)`; **heap_free
  158 968 B (94 884 on 1.3.3, +64 KB), largest block 110 592 B
  (77 824)** — the static DRAM above, no nghttp2 session, and the two
  smaller stacks; `main stack: hwm=4260 B free of 8192`; `stream peak:
  body=25923 elem=2825 (cap=8192)`, `mapresp peak: tokens=179/640`;
  netmap 1.04 s after the stream request; no stream / decrypt /
  protocol / IRAM / stack error. Stack use (B of alloc): `tinylink_lp`
  2 708 / 7 168 (7 280 / 12 288 on 1.3.3), `tinylink_derp` 4 108 /
  8 192, `wg_tx` 2 216 / 5 120, `esp_timer` 1 576 / 4 608, `wg_rx`
  3 612 / 8 192.
- **Reboot series, 10 × 5 min:** register without Auth 10 / 10, 0
  RX-stale, 0 crashes, heap min 158 748 B; WG up 15.0–25.3 s after
  reset (Wi-Fi association 3–9 s; the serial STUN probe 0.04–7.09 s;
  netmap 1.06–11.11 s after the stream request, server side). Two
  boot-connection FINs (236 s, 77 s; the known 1.3.x pattern) — both
  reconnects ran the in-tree client's TLS + Noise + HTTP/2 path on the
  7-KiB long-poll stack: `tinylink_lp` 3 444 B used (static worst case
  4 864), netmap 4.7 s after the drop, heap unchanged.

### Optimization round 1.3.3 (branch `feat/opt-1.3.3`)

- **B22 — a known node registers without Auth.** A restarted tailscaled
  sends `RegisterRequest` with `Auth` nil (`json:",omitempty"`) and
  control answers with the node's current state (headscale
  `handleRegister`: Auth nil + zero Expiry + node not expired → returned
  unmodified). tinylink sent the auth key on every boot, so every boot
  ran a full auth-key login server-side — a node-record write and change
  notification — on the same connection that then pushes endpoints and
  opens the map stream. That is the prime suspect for the 1.3.2 soak's
  early stream FIN (3 of 8 boots at 47 / 115 / 244 s, mid keep-alive,
  only ever on that first connection); a reboot series on 1.3.2 vs 1.3.3
  tests it (result in the hardware section: the FIN stays — B22 is
  still worth it for not sending the key). Now NVS `tl_state/reg_keys` (machine_pub ‖ node_pub, written
  only when the verdict changes) records that control authorized these
  keys; while it matches, register sends no `Auth` and the auth key is
  not even read out of NVS. Any refusal of that request — not authorized,
  `NodeKeyExpired`, an error or malformed answer, a 4xx/5xx other than
  429/503 — repeats it with the key on the same connection and clears
  the record; a throttle or a lost answer changes nothing. The long-poll
  recovery ladder (node expired / deleted / map rejected) still always
  sends the key. Side effect: revoking the auth key after the first
  registration (docs/SECURITY-MODEL.md) is now really free. The deployed
  node has key expiry disabled, which is why a months-old auth key never
  mattered. Image +720 B; host suite 881 → **899 OK** (CI floor 899):
  no-Auth body KAT, exact-fit / one-short, and the fallback table.

#### Data plane (`feat/r133-dp`)

- **C2 — RX and TX AEAD outside `g.lock`.** Until 1.3.2 `g.lock` was
  held across every transport AEAD (~400 µs per MTU), so a decrypt
  (wg_rx / DERP task) and an encrypt (tiT / telemetry) never ran on both
  cores at once. Each direction now works on a ticket holding a copy of
  the key taken under the lock: TX reserves the counter together with
  the send key of the same keypair, then seals unlocked; RX copies the
  receive key and the keypair generation after the replay pre-check,
  opens unlocked, and commits under the lock. The commit refuses a
  ticket whose keypair was replaced or scrubbed in between, re-checks
  the window (the DERP and direct copies of one packet can now be in
  flight together), then records the counter. S1 holds, no AEAD reads
  key bytes a rekey or stop may rewrite, and a packet straddling a
  rekey is dropped (`keypair replaced during decrypt`). The window
  update clears whole bytes (an 8 191-counter jump: 2.3 → 0.15 MTU
  AEADs). Image +632 B; +77 host checks, including a pthread test of the
  lock protocol with the races forced at fixed points (TSan-clean on 1,
  2 and 16 CPUs).
- **C1, intermediate steps — decrypt into the lwIP pbuf, core-locked
  `ip_input`.** The AEAD writes the plaintext straight into the pbuf
  lwIP receives (was: a 1 536-B stack buffer, a memcpy and a scrub), and
  `wg_rx_inject` runs `ip_input` under `LOCK_TCPIP_CORE()` in the
  decrypting task instead of posting to tiT (core locking was already
  on). Per inbound packet, passes over the payload 4 → 2 and task hops
  3 → 2; no tiT message alloc, no ERR_MEM on a full mbox. The direct-path
  note and endpoint roaming now happen before delivery, since replies are
  built on the same task. `handle_transport` frame 1 616 → 96 B. Lock
  order is now `hs_lock` → lwIP core lock → `g.lock`. Image +120 B. The
  full C1 (raw `udp_recv` endpoint in tiT, wg_tx removed) is deferred: it
  would put the RX AEAD under the core lock with the TX encrypt, undoing
  C2, and needs C7 and an unaligned-fast AEAD first.
- **Fixes found on the way:** the tunnel netif is brought up under the
  lwIP core lock (`netifapi_*`; pre-existing, every boot);
  `wg_netif_stop` wipes the handshake and DISCO state under their locks
  (pre-existing, bringup-failure path). +104 B.
- **C10 — task layout analysed, not changed:** recommendation is wg_rx
  at IDLE+5 pinned to CPU1 and wg_tx at IDLE+5, together with a flood
  budget in wg_rx (without it a pinned priority-5 task can starve IDLE1
  into a watchdog reboot).

#### Crypto (`feat/r133-crypto`)

- **C4 — ChaCha20 in pair-wise rounds with a fused feed-forward XOR.**
  The 20 rounds run on 16 scalar locals, two quarter-rounds in lockstep
  (one `ssai` per step, a bare `src` per rotate); aligned full blocks
  write `out = in ^ (rounds + state)` straight from the registers
  instead of storing the keystream, re-reading it and copying the state
  in with a ROM memcpy. Measured on the firmware's compiled code
  (instruction-level simulation): double round 141 → 130 instructions
  (spills 34 → 15), `chacha20()` over 1 500 B 43 289 → 35 412 (−18 %),
  AEAD encrypt per MTU 73 833 → 65 691 (−11 %), frame 240 → 208 B; same
  instruction trace and addresses for any key and plaintext. IRAM
  +852 B (two inlined copies of the rounds). Tests: RFC 8439 §2.3.2 /
  A.1 / A.2 at all alignments and in place, HChaCha20, 5 000 random
  trials against the 1.3.2 code (`tools/test/ref/chacha20_132.c`).
- **C6 — constant-time X25519 (closes S3).** Donna's int64 limb sums
  compiled on the LX6 to 162 `bgeu` carry branches, executed 342 266
  times per scalarmult. Replaced by fiat-crypto's verified 32-bit
  Curve25519 (Linux `curve25519-fiat32.c`, taken under MIT) with
  `fe_mul` / `fe_sqr` / `fe_mul121666` rewritten carry-free: each
  product split at bit 28 into two 32-bit column accumulators (`mull`,
  `muluh`, `src`, `and`, `add`, `add` in one asm statement). 3.51 M →
  2.43 M instructions per scalarmult (−31 %, ~14 ms est. vs 20 ms); no
  data-dependent branch or address left (static listing + identical
  traces for any scalar and point); frame 2.7 → 0.85 KiB; flash −1.4 KB.
  Tests: `test_x25519` (RFC 7748 iterated 1 / 1 000, 1 000 000 on
  demand; 4 000 cross-checks against donna, kept as the host-only
  oracle; the field operations against an independent mod-p reference
  at their bounds; low-order rejection).
- **C9 — BLAKE2s / Salsa20 with one SAR write per step; KDF3 reuses its
  extract.** BLAKE2s compression 2 051 → 1 656 instructions (−19 %),
  Salsa20 20 rounds 1 904 → 1 413 (−26 %); `noise_hkdf3` 20 → 16
  compressions (one per WireGuard handshake), KDF2 / KDF3 −17 % / −33 %
  instructions. Outputs pinned against Python hashlib / hmac. Image
  −1.2 KB.
- The boot bench (`CONFIG_TINYLINK_BENCH_AEAD`) gains an X25519 KAT,
  time per scalarmult and a CCOUNT spread probe, and its AEAD KAT now
  covers the aligned and unaligned paths.
- **Verification beyond the host suite.** An independent read-only
  review ran the compiled firmware code through its own Xtensa
  interpreter: asm vs C fallback bit-identical on 40 000 field cases,
  the accumulator bounds re-derived (worst case L ≤ 1.375·2^31,
  H ≤ 1.246·2^30; nothing overflows below ~4.5·2^w) and asserted on
  27.6 M field operations of 3 000 ladders, KDF3 equal to WireGuard's
  Kdf3 on 3 000 random inputs, 8 of 9 deliberately injected carry bugs
  caught (the ninth is unreachable). Its three low findings: the
  SECURITY-MODEL scrub claim was too strong (fixed: compiler spills
  remain, no scalar bits), a ChaCha20 call leaves key words in its
  callee frame (pre-existing, documented), and nothing in the tree ran
  the SAR-dependent asm — fixed by:
- **`tools/qemu_crypto` + CI job `qemu-crypto`.** The crypto suites
  built for the ESP32 with the firmware's -O2 islands and run on
  Espressif's QEMU (`-machine esp32`, `idf_tools.py install
  qemu-xtensa`): ChaCha20, ChaCha20-Poly1305, Poly1305, BLAKE2s, HKDF,
  NaCl box, plus the field operations asm vs the C fallback (both built
  for the LX6) bit for bit on 200 000 inputs at the loose bounds,
  X25519 asm vs C vs donna on 3 000 pairs (u ≥ p, u = p, small u,
  all-ones scalars) and RFC 7748 iterated 1 / 1 000 — all pass, ~2 min
  in QEMU. It is the first check of the asm on an ISA implementation
  nobody on this project wrote.

#### Stacks (`feat/r133-stack`, B18)

- **`tools/stack_worst.py` — static worst-case stack per task.** Builds
  the call graph from GCC's `-fcallgraph-info=su` (frames = the `entry
  a1, N` immediates), the precompiled blobs' and libc's disassembly with
  relocations (2 900 Wi-Fi blob indirect calls resolved through the
  `g_wifi_osi_funcs` table) and the ROM ELF; hand-resolved indirect calls
  (nghttp2 / esp_tls / mbedTLS / wg_netif / lwIP netif callbacks);
  bounded recursion; runtime-infeasible edges cut with a stated reason;
  +368 B fixed overhead (alignment, coprocessor area, one interrupt
  frame, canary). Validated: static ≥ measured on all seven tasks of
  1.3.2, and on the May build that overflowed it gives 20 528 B against
  the 20 004 B measured. **Verdict on the `tinylink_lp` 20 KB burst:**
  the LP task's first ts2021 re-connect (9.9 KB `ts2021_connect` frame
  → `nghttp2_session_recv` with a 4 KiB inbound buffer → record
  decrypt), never seen by the boot smoke because boot connects on the
  main task; removed by `92c09dd` and 1.3.1's 512-B nghttp2 buffer. No
  task's static worst case exceeds its allocation.
- **B18 — trims from the static worst case** (static / measured over
  the 6-h 1.3.2 soak → new size): `tinylink_lp` 7 856 / 7 284 B →
  24 → **12 KiB**; `tinylink_derp` 5 424 / 5 028 B (an RSA-PSS chain
  verify covered too) → 10 → **8 KiB**; `wg_tx` 3 200 / 2 380 B → 7 →
  **5 KiB**; `esp_timer` 3 248 / 1 580 B → 6 → **4.5 KiB**. Kept:
  `wg_rx` (C1-S / C6 changed its paths — re-measure on 1.3.3 first),
  `tinylink_tlm` (688 B over its static worst case), tiT. **−17.5 KiB of
  heap**; `TL_DIAG_MAX_TASKS` 32 → 20 (−432 B BSS). Next cut found:
  the Noise record buffers `ct[4096]` / `rec[4096]` on the LP stack
  (~4 KB) and `rx_task`'s `buf[1536]`.

- **RX drops by cause at RX-stale** (observability, found on the
  sensor): transport packets seen per path and refused per cause (old
  keypair index, other index, replay, tag, C2 commit race, pbuf) since
  the last good decrypt, printed with the current / previous receiver
  index when the 30-s watchdog fires — so a silent window says whether
  nothing arrived or what was dropped. +464 B.

Round 1.3.3: image 763 792 (B22) → **763 328 B** (`b58273f`); host
suite 899 → **1 006 OK** (CI floor 1 006), ASan + UBSan clean,
0 warnings; QEMU crypto run clean.

#### Hardware (deployed sensor, app partition only; the 1.3.2 `ota_0` + `otadata` read back to `~/tinylink-backups/` first)

The `ota_0` read failed twice at 460 800 baud ("serial data stream
stopped") and went through at 230 400; the backup matches the flashed
1.3.2 image byte for byte, otadata seq 1 / CRC OK. Flashed a bench build
first, then 1.3.3 (`85a3b55`, then `b58273f` with the RX-drop counters).

- **Bench on the silicon** (`CONFIG_TINYLINK_BENCH_AEAD`): ChaCha20-
  Poly1305 RFC 8439 KAT OK (aligned and unaligned), **326.5 µs per
  1 500-B packet (~385 µs on 1.3.2, −15 %)**, raw ChaCha20 173.6 µs /
  1 500 B; X25519 RFC 7748 KAT OK — the fiat32 asm on real LX6 silicon —
  **12.55 ms per scalarmult (~20 ms with donna, −37 %)**; the timing
  probe's per-input minima spread 2 831 cycles over 8 inputs (0.09 % of
  2.98 M, about one tick interrupt — no sign of data-dependent timing;
  same-input jitter up to 153 k cycles is interrupts).
- **Smoke** (180 s): `register … (known node, no auth)` →
  `MachineAuthorized=true` — tailscale.com takes a register without Auth
  for the known node; **heap_free 94 884 B (76 588 on 1.3.2, +18.3 KB),
  largest block 77 824 B (59 392)**; the B18 stacks within the static
  prediction (`tinylink_lp` 7 268 used of 12 288, static 7 856;
  `tinylink_derp` 4 068 / 8 192; `wg_tx` 2 212 / 5 120; `esp_timer`
  1 572 / 4 608; `wg_rx` 3 696 — 5 380 on 1.3.2, the C6 frame).
- **Reboot series, 10 × 5 min:** register without Auth in 10 / 10 boots
  (0.21 s after the Noise handshake), 0 early stream FINs in the first
  300 s (3 of 8 boots on 1.3.0–1.3.2, at 47 / 115 / 244 s) — **but the
  6-h soak's boot connection still got one at 352 s, after a register
  without Auth: B22 does not remove the FIN** (the series windows were
  too short to see a later one). What holds across every capture: the
  FIN only ever hits the boot connection (register + push + netmap),
  never a later one, mid keep-alive, at a random 47–352 s; it costs one
  3.7-s reconnect. Leading guess: tailscale.com moving the first map
  session after a node (re)connects; telling that from "the connection
  that carried the register" needs a variant that opens a fresh
  connection for the long-poll — deferred. WG up 1.9–2.3 s after the netmap except two boots where
  the peer answered only the 4th / 2nd INIT (peer-side propagation of
  the new boot's endpoint; the sensor retried on schedule); 20 rekeys,
  0 RX-stale, 0 E-level lines, 0 crashes, heap min 94 404 B. Netmap
  arrival after the stream request 1.1–5.1 s (server side, as before).
- **Post-rekey silences:** the smoke and the first series boot each had
  one (a rekey completes, then no decrypt for 30 s, RX-stale, re-keyed
  at once) — the same pattern as 1.3.2's 03:13 event. All three fell
  between 03:13 and 03:26, across two firmware versions, and none in the
  20 rekeys after 03:32: an environmental window (the collector after
  its 02:00 reboot, or the path), not a 1.3.3 regression. The RX-drop
  counters above were added to name the cause next time.
- **Soak (`b58273f`, 365 min):** 0 resets / panics / WDT / brown-outs;
  195 rekeys, 0 RX-stale (the RX-drop counters never fired), 17 rekeys
  needed a REKEY_TIMEOUT retry (three needed 3–4 INITs, all within the
  180-s session lifetime — lossy direct path in the morning; candidate:
  copy rekey INITs to DERP from the 2nd attempt, as B7 does for the
  cold handshake); 4 306 telemetry packets, 72 STUN re-probes, DERP
  logged in once with 0 errors; one stream FIN on the boot connection
  at 352 s (above). **heap_free min / last 93 604 / 94 668 B (75 024 /
  76 588 on 1.3.2), largest block never below 77 824 B (59 392).**
  Stack lows (B free): `tinylink_lp` 4 992 of 12 288, `tinylink_derp`
  4 032 of 8 192, `wg_tx` 2 900 of 5 120, `esp_timer` 3 028 of 4 608,
  `wg_rx` 4 392 of 8 192, `tinylink_tlm` 2 632, `tiT` 2 776 — all within
  `stack_worst.py`'s static bounds. Side note: the device's uptime ran
  1.3 % ahead of the host clock (21 761 s against 21 473 s) — light
  sleep re-bases esp_timer on the internal RC slow clock; harmless
  (protocol timers 1.3 % early, wall time from NTP).

### Optimization round B 1.3.2 (2026-10-28, branch `feat/opt-1.3.2`)

Round B of `docs/rounds/2026-10-optimization-list.md` — the code items,
built in four parallel branches (control plane, crypto, data plane,
system), merged, then reviewed as a whole. Image **826 768 → 762 535 B
(−64 233 B; −196 714 B / −20.5 % since 1.3.0)**; static DRAM 108 220 →
95 884 B (−12.3 KB); IRAM 73 867 → 73 935 B. Host suite 633 → **881 OK,
0 FAIL** (CI floor 881), ASan + UBSan clean, 0 compiler warnings.
Flashed to the deployed sensor (three smokes, two fixes found there —
B7b, B7c); hardware section at the end of this entry. B18 (stack trims
from soak data) is left for after the 1.3.2 soak.

#### Control plane (`feat/r132-ctl`, −42.1 KB)

- **B1 — no esp_http_client** (−21.9 KB): the TOFU `GET /key` runs on
  esp_tls like ts2021 / DERP, with a host-tested HTTP/1.1 response
  parser (`tl_http1.h`: Content-Length, chunked, read-to-EOF). Same
  timeouts, Host header, capver query, status handling and body cap;
  redirects are no longer followed (neither tailscale.com nor headscale
  redirects `/key`). `esp_http_client` and `tcp_transport` excluded.
  Only runs without an NVS pin — not exercised on the deployed sensor.
- **B2 — no cJSON** (−5.0 KB): RegisterRequest built with snprintf + a
  JSON-escaping writer, responses read with jsmn; byte-identical to
  cJSON's output (goldens + 50 000-case fuzz). `json` excluded.
- **B3 — float printf/scanf stubs** (−15.4 KB): the audit found one
  linked float format, an ESP-MESH debug line in the Wi-Fi blob (mesh
  unused); the stubs print `?` and fail soft.
- **B8 — TCP_NODELAY** on the control and DERP sockets; one TLS write
  per DERP frame and per Noise record (was 3 writes → Nagle waited an
  RTT per relayed packet). New 1.5 KB static DERP send buffer.
- **B9** — the first HTTP/2 request goes out without waiting for the
  server's SETTINGS ACK (−1 RTT per control connect).
- **B15 — one shared 33 KiB control buffer** (`ctrl_buf.h`, −5.1 KB
  static; the 32 KiB MapResponse cap is kept): register request /
  response, the stream request and the netmap body never overlap; a
  claim guard logs `control buffer busy` if they ever would. The
  register request (it carries the auth key) is scrubbed after sending.
- Frames: `register_emit` 2 432 → 288 B, `mapreq_push_endpoints`
  1 344 → 64 B, `ts2021_connect` 1 712 → 688 B.

#### Crypto (`feat/r132-crypto`, −25.0 KB)

- **B4** — ts2021 Noise records and the NaCl box run on the in-tree IRAM
  ChaCha20-Poly1305 / Poly1305 (Noise nonce: 4 zero bytes + 64-bit
  **big-endian** counter); mbedTLS ChaCha20 / Poly1305 off. Byte
  identity proved against an independent OpenSSL generator and the old
  mbedTLS path (`test_noise_ik`, RFC 8439 vectors). Side effect: TLS
  now negotiates **ECDHE-ECDSA-AES128-GCM-SHA256** (hardware AES) — in
  1.3.1 it was ECDHE-ECDSA-CHACHA20-POLY1305 in software, contrary to
  the old comments (verified with IDF's mbedTLS 3.6.7 against
  controlplane and derp16b); key exchange X25519 in both.
- **B5** — `mbedtls_user_config.h` (repo root, build-wide, project-
  relative): ARIA, CFB / OFB, three paddings and PKCS#12 out; XTS stays
  (nvs_flash compiles its encrypted-partition code), PKCS#5 stays (WPA2
  passphrase). Applied to all 170 TUs that include mbedTLS headers.
- **B6** — -O2 per source: mbedcrypto bignum / bignum_core / ecp /
  ecp_curves, MPI glue and the AES-GCM record path (≈ 99 % of a
  profiled handshake); tinylink crypto, WG data plane + handshake,
  DISCO, DERP, keys, TMP117; everything else -Os.
- **B12** — `chacha20_init` and the zero pad out of flash; in-tree IRAM
  `tl_secure_zero` (memset + compiler barrier) replaces the flash-
  resident mbedTLS zeroize and the remaining plain-memset secret
  scrubs.

#### Data plane (`feat/r132-dp`, +3.1 KB flash, −2.9 KB static)

- **B7 — the first WG INIT is no longer lost**: while a handshake is
  pending the *same* INIT bytes are re-sent on DERP login (via DERP), on
  CallMeMaybe (direct + DERP while no direct path is confirmed) and on a
  matched pong; new INITs are copied via DERP until a direct path is
  verified. Copies are not new attempts (the peer drops duplicates as
  replays — wireguard-go / magicsock behaviour); the old pong
  "fast INIT" that built a new INIT 500 ms apart is gone. RX/TX waits
  run to the next timer deadline. Expected WG-up − netmap ≈ 2.0–2.3 s
  (was 5.4 s).
- **B7b (found on the sensor, first 1.3.2 smoke)** — re-sending the same
  INIT did not help at boot: the first INIT reaches the peer, which
  answers via DERP before our DERP login (dropped) and direct to our
  previous NAT mapping (the router hands out a new port per boot), and
  every later copy of that INIT is a TAI64N replay to the peer — only
  the REKEY_TIMEOUT retry got through (INIT 8.1 s, copies 9.8 s / 11.2 s
  unanswered, new INIT 13.0 s answered in 70 ms). On DERP login and on a
  solicited pong, an INIT older than 1 s is now replaced by a new one;
  CallMeMaybe and link-up still re-send the same bytes.
- **B7c** — the first retry of a cold handshake burst is 2 s instead of
  REKEY_TIMEOUT (second 1.3.2 smoke: DERP took 6 s to log in and the
  prepunch pongs came back 0.3 s after the INIT, so neither B7 nor B7b
  could fire; by 2 s the prepunch has validated the direct path and a
  new INIT is answered directly). Later retries and rekeys keep 5 s.
- **B10** — the direct-path DISCO pong is sealed with the cached shared
  key: ~20 ms → ~50 µs per ping; deepest direct-DISCO wg_rx chain
  5 696 → ~3 250 B.
- **B11** — static-static DH and both mac1 keys computed once per
  identity (recomputed on peer / local key or PSK change): −20 ms per
  INIT / rekey; INIT bytes pinned to the from-scratch path in a test.
- **B13** — `wg_lwip_linkoutput` frame 1 568 → 32 B (chained pbufs, rare
  with `LWIP_NETIF_TX_SINGLE_PBUF`, go through a noinline `pbuf_clone`
  path under the core lock): tiT ICMP-reply chain ≈ 2 590 → 1 040 B.
- **B14** — TX queue is a 4-slot ring of indices (same capacity and
  drop semantics): −2 × 1.5 KB copies per packet, −3.1 KB static.
- **B21** — one clock read per loop, WDT feed ≤ 1/s, idle wakes ≈ 3/s →
  0.3/s, demux switch on the first byte (also closes a 1-in-2³² chance
  per handshake of misrouting a session to the STUN handler), public
  nonce built with word stores.

#### System (`feat/r132-sys`, −5.9 KB static, ≈ +9 KB heap expected)

- **B16** — only the PreferredDERP region of the DERPMap is stored,
  matched on RegionID (never position): 28 → 1 region, −6 KB BSS.
- **B17** — the STUN re-probe task is folded into the telemetry task
  (−3.5 KB heap); with telemetry disabled the task still runs the
  re-probe, stack diag and time floor.
- **B19** — `/stats` gains `heap_min` and `"boots":{total, brownout,
  panic, task_wdt, int_wdt}` (RTC no-init record with magic + FNV
  check; restarts at zero after a power loss). The reply buffer is
  768 → 896 B (worst case 862 B, host-tested).
- **B20** — the NVS time floor is written once a sync lands ≥ 1 day past
  the stored value (daily in steady state; still immediate after a
  long power-off). Fewer 4 KB erases that stall both CPUs.

#### Integration review — fixed before flashing

An independent review of the merged diff (cross-branch interactions,
lock graph, per-task worst-case stacks from the objdump frames) found
no crash or deadlock; confirmed the B4 nonce, B5 on every mbedTLS TU,
B9 against both x/net `http2.Server` front ends, the B15 claim order
and that B7 never builds INITs faster than REKEY_TIMEOUT. Fixed:
- **B7 × B8: a half-open DERP conn could stall all TX for up to
  120 s.** B7 relays while the direct path may be fine (INIT copies,
  dual send), and a relay write blocks under the DERP write lock for up
  to 4 × 30 s of send timeouts — with wg_tx sending one item at a time,
  direct traffic queued behind it. Redundant copies now go through
  `derp_client_try_send_packet`: lock with a zero timeout and a
  zero-timeout `select()` (lwIP reports writable only above
  TCP_SNDLOWAT ≈ 2.9 KB free, more than a frame needs), else declined.
  The relay callback gained a `best_effort` flag; the RX-stale and
  sendto-errno relays still wait.
- The first INIT in `wg_netif_start` is built under `hs_lock` (a late
  first netmap lets the DERP supervisor's B7 kicks read `g.init_msg`
  concurrently).
- The ENETUNREACH backdate of `last_transport_recv_us` in
  `send_to_peer` takes `g.lock` (it now also runs on the DERP task).
Worst-case stack use per task after the merge (frames + 512 B
overhead): wg_rx 73 % (uncached DISCO → donna), tinylink_tlm ≈ 70 %
(/stats → sendto → encrypt; STUN 2.5 KiB, NVS write 1.3 KiB), tiT 61 %,
tinylink_derp 54 %, wg_tx 39 %, tinylink_lp / main 31 %.

#### Hardware (deployed sensor, app partition only; the 1.3.1 `ota_0` + `otadata` read back to `~/tinylink-backups/` first)

Three 180-s smokes at 500 kbaud, each `boots:1 panics:0 wdt:0`, 0 E-level
lines outside the events below; final image `c1db6c5` (763 072 B).
- **`5daec1e`**: TLS now AES-128-GCM, `derp_regions=1`, the boot line
  `boots=1 (brown-out 0, panic 0, task WDT 0, int WDT 0) — RTC record
  restarted`, **heap_free 62 7xx → 76 7xx B (+14 KB), largest block
  51 200 → 59 392 B**. But WG still came up 5.1 s after the netmap:
  INIT 8.1 s, its DERP copy at DERP login 9.8 s and a direct copy on a
  pong 11.2 s unanswered, the REKEY_TIMEOUT retry answered in 70 ms →
  B7b.
- **`f303bab`** (B7b): DERP took 6 s to log in (after the session was
  up) and the prepunch pongs came 0.3 s after the INIT, so B7b could not
  fire — WG up 5.2 s after the netmap → B7c.
- **`c1db6c5`** (B7c): INIT 14.03 s, DERP login 15.78 s, `handshake init
  sent (attempt 2, …, fresh: DERP relay up)` 15.82 s, **session up
  15.89 s — WG-up − netmap 1.94 s (5.2–5.4 s in 1.2.0–1.3.1)**. This
  boot's netmap came 8 s after the stream request (server side: the
  long-poll reuses the register conn, no TLS in between; 1.1–1.8 s in
  the other boots). One server-side TCP FIN on the long-poll at 120.6 s
  (no GOAWAY, as in the first 1.3.0 smoke), reconnected and re-parsed
  in 5 s.
Stack HWMs (B free), 1.3.1 → 1.3.2: `wg_rx` 2 084 → 2 808,
`tinylink_tlm` 940–1 084 → 2 836 (now also runs STUN), `tiT` 2 768 →
3 000, `wg_tx` 5 628 → 4 948, `tinylink_derp` 5 172 → 5 292,
`tinylink_lp` 16 584 → 17 300, `wifi` 1 008 → 1 016; `tinylink_stun_re`
and its 3 KiB stack are gone.

**Soak (`c1db6c5`, 265 min, stopped early to flash 1.3.3):** 0 resets /
panics / WDT / brown-outs, 143 rekeys (two needed a REKEY_TIMEOUT retry —
a lost INIT or response), 3 128 telemetry packets, 52 STUN re-probes,
DERP logged in once with 0 errors, heap_free min / last 75 024 / 76 588 B,
largest block never below 59 392 B. Stack lows (B free): `wg_rx` 2 444
(the 02:00 event below — a new peer DiscoKey means an uncached DISCO
X25519 on wg_rx, donna's 2.7-KB frame), `tinylink_tlm` 2 608, `tiT`
2 776, `wg_tx` 4 788, `tinylink_derp` 5 212, `tinylink_lp` 17 292,
`esp_timer` 4 564. Events:
- one server-side TCP FIN on the long-poll at 253 s — the boot connection
  that carried register + push + netmap, as in 3 of 8 boots of 1.3.0–1.3.2
  (47 / 115 / 244 s, mid keep-alive, never on a later connection); every
  boot re-sent the auth key, so B22 (1.3.3) tests that hypothesis;
- the collector's nightly 02:00 reboot (a 24/7 server on general-purpose
  hardware at ~2 400 m): DERP `peer-gone`, RX-stale forced rekey at
  +30.3 s, the peer's new DiscoKey at +44.5 s, endpoint roam + `session
  rekeyed` + direct path at +50.8 s — **outage 50.8 s, 6.2 s after the
  peer was back** (`peer_restart.py`, kept per version from now on);
- at 03:13 a direct-path loss right after a normal rekey (no peer
  restart): the peer sent call-me-maybe twice, RX-stale at +30 s, re-keyed
  5 s later — 35 s without inbound. Seen once in the 1.3.1 soak too.
  Upstream re-validates the path every few seconds and falls back to
  DERP after ~6.5 s without a pong; candidate for a later round.

### Optimization round A 1.3.1 (2026-10-28, branch `feat/opt-1.3.1`)

Round A of `docs/rounds/2026-10-optimization-list.md` — the Kconfig /
one-liner items, every claim re-checked against the IDF v5.5.6 source,
then an independent review (its findings are folded in below). Image
**959 249 → 826 768 B (−132 481 B, −13.8 %)**; static IRAM 78 767 →
73 867 B; static DRAM 108 952 → 108 220 B. Host suite 633 OK / 0 FAIL,
0 compiler warnings, partition table byte-identical (app-only flash).
Flashed to the deployed sensor: boot to WG session **16.6 → 13.6 s**,
hardware section at the end of this entry.

- **-Os globally, -O2 where packets flow.** `COMPILER_OPTIMIZATION_SIZE`
  replaces IDF's -Og; tinylink, main and mbedcrypto stay -O2, and lwIP
  `inet_chksum.c` / `pbuf.c` / `udp.c` / `ip4.c` plus FreeRTOS
  `queue.c` become per-source -O2 islands (top-level `CMakeLists.txt`).
- **Common-CA certificate bundle** (43 roots: ISRG X1/X2, GTS R1–R4,
  DigiCert, GlobalSign, Amazon, USERTrust…) instead of the full Mozilla
  list. Live chains re-checked: controlplane leaf → YE1 → Root YE → ISRG
  X2 (cross-signed by X1), derp* the same via YE2. A self-hosted control
  server under a root outside that set now fails closed; build with
  `CONFIG_MBEDTLS_CERTIFICATE_BUNDLE_DEFAULT_FULL=y` for it. Closes
  owner item G.
- mbedTLS: PEM parsing and the extended / compressed EC key forms off
  (DER bundle, no client key); **ECP fixed-point tables on** (−0.45…0.6 s
  per full TLS handshake, +5.6 KB).
- **Log V2**, no colours, static log levels (`LOG_TAG_LEVEL_IMPL_NONE`).
  V2's call chain is ≈ 150–200 B deeper, so `tinylink_tlm` 4 096 → 4 608 B
  and the Wi-Fi driver task +512 B (M16 soak lows: 452 / 584 B free).
- **DHCP ARP probe really off** — the old `LWIP_DHCP_DOES_ARP_CHECK=n`
  set a choice member and was ignored; 2 × 500 ms per DHCP bind.
- `nghttp2_session_recv` inbound buffer 4 096 → 512 B (−3.6 KB of
  long-poll stack; `recv_cb` serves it from the decrypted record).
- **No FreeRTOS software timers** (no xTimer anywhere; "Tmr Svc" task
  gone) and **no run-time stats** (an esp_timer read per context switch).
- **Brown-out detector level 0 (2.43 V) → 6 (2.77 V ±0.05)**: the lowest
  level that stays above the flash's 2.7 V minimum across its tolerance.
  IDF's XMC brown-out reset only covers vendor 0x20; this flash is 0x46.
- **Console at 500 000 baud** (was 115 200; `idf.py monitor` and
  `tools/serial_capture.py` follow). 921 600 is unreachable with PM on
  (REF_TICK 1 MHz → ≈ 941 k).
- **Wi-Fi awake for the boot exchange**: `WIFI_PS_NONE` until the WG
  session is up (an `esp_timer` in `app_wifi.c` switches to
  `MIN_MODEM`, at the latest 60 s after Wi-Fi start) instead of every
  inbound burst waiting for a DTIM beacon. New `tinylink_session_up()`.
- **Reset reason** in the boot log (`reset: brown-out, 9`) and in
  `/stats` (`"reset_reason"`) — the ROM's own line is unreadable at the
  new console rate.
- CMake now warns when `sdkconfig` predates 1.3.1: an existing sdkconfig
  keeps its old choice selections over `sdkconfig.defaults`. **Delete
  the checkout's `sdkconfig` once** when moving to this release.
- Not done: errata RTC-126 workaround (A7) — IDF's hidden
  `ESP_SLEEP_RTC_BUS_ISO_WORKAROUND` already keeps RTC_PERIPH on in
  light sleep; `docs/esp32/REFERENCE.md` corrected.
- Comment fixes in `sdkconfig.defaults` (TLS 1.2 only, ECDHE-ECDSA suite,
  current LE chain, Camellia gone / ARIA still linked, printf float,
  partition offsets, a no-op `SSL_MAX_CONTENT_LEN` line removed).

#### Hardware (deployed sensor, app partition only; the 1.3.0 `ota_0` + `otadata` read back to `~/tinylink-backups/` first)

`build_r131/tinylink.bin` (commit `e16ecf5`, 826 816 B) → 0x20000,
hash verified; `otadata` untouched (seq 1 → `ota_0`). 180-s smoke at
500 000 baud: `boots:1 panics:0 wdt:0 stream_ended:0`, boot line
`tinylink 1.3.1 starting on sensor-cali (reset: power-on, 1)`, 0 E-level
lines, only the usual warnings. Boot milestones against the 1.3.0
smoke:

| milestone | 1.3.0 | 1.3.1 |
|---|---:|---:|
| got IP (DHCP ARP probe gone, modem awake) | 4.4 s | 3.0 s |
| register 200 | 8.8 s | 6.4 s |
| initial netmap | 11.2 s | 8.2 s |
| DERP login | 13.6 s | 10.0 s |
| WG session up | 16.6 s | 13.6 s |

Modem sleep switched on 13.5 s after Wi-Fi start (right after session
up). The remaining ≈ 5 s before session up is the lost first INIT
(round B). heap_free 60 324 → 62 692 B, largest block 47 104 → 51 200 B.
Stack HWMs (B free): `tinylink_lp` 13 488 → 17 308 (nghttp2 buffer),
`tinylink_tlm` 572 → 1 084 (same 3 524 B used — its peak is not a log
call), `wifi` 616 → 1 008 (+120 B used under Log V2: the +512 was
needed), `esp_timer` 5 292 → 4 572, `wg_rx` 2 052 → 2 084, `tiT`
2 848 → 2 768. 6-h soak running.

### Upstream sync round 1.3.0 (2026-10-28, branch `feat/upstream-sync-2026-10`)

Inputs: a two-sided upstream audit — tailscale `31d8badb3..f7c1b8e52`
(329 commits, v1.105.0-pre, `CurrentCapabilityVersion` 145 → 149) and
headscale `89fa72e0..2d220b2e` (330 commits, 0.29.6,
`MinSupportedCapabilityVersion` 115 → **116**, capver table up to 148) —
plus the owner's decisions: capver **148**, firmware **1.3.0** (1.3.x is
the work line, 1.4.0 the next stable), ESP-IDF **v5.5.6**. Every
finding, decision and constraint is kept in
`docs/rounds/2026-10-upstream-sync.md`. Host suite **633 strict OK, 0
FAIL** (+63), ASan + UBSan clean. Image 946 037 → 959 249 B (+6 056 B
from IDF 5.5.6, +7 156 B from the round's code incl. the review fixes and
the S1/S2 security fixes); BSS 93 048 → 94 320 B (+128 IDF, +1 144
code). Compiler warnings: 0. Flashed to the deployed sensor (app
partition only) after owner approval: 180-s smoke + 30-min soak clean,
hardware section at the end of this entry.

#### 1 — Capver 148 (= Tailscale v1.104), every step honoured

The owner's rule: only claim a capver that maps to an even-minor (stable)
release; 149 is a sentinel on the odd 1.105-pre line and is not claimed.
143 (control drops conn25 attrs below it), 145 (macOS quad-100), 146
(`debug-conn-reject`: a local aggregator, nothing to enforce) and 148
(`Node.StableTailnetID`) need no client behaviour. Peers gate on a
remote's capver only at ≥ 121 (relay) and ≥ 26 (DNS proxy); headscale
only checks its floor. The two that do need behaviour:

- **144 — TSMP disco-key advertisement.** `tsmp.h` builds the 53-byte
  packet upstream marshals (`net/packet` `IP4Header` +
  `TSMPDiscoKeyAdvertisement`: IHL 5, TTL 64, proto 99, `'a'` + raw
  disco key, RFC 1071 checksum); `wg_netif.c::send_disco_advert` sends it
  through the tunnel after every accepted handshake response — cold or
  rekey, direct or DERP-relayed — which is every new keypair for an
  initiator-only node (wireguard-go `receive.go` → magicsock). Src/dst
  are the self / peer tailnet /32s (new `wg_netif_peer_config` fields);
  skipped without a peer DiscoKey. Being the first transport packet
  under the new keys it also makes the peer confirm them at once after a
  rekey. `/stats` gained `wg.disco_adverts`. Inbound adverts are still
  dropped before lwIP (applying them is deferred: control's DiscoKey
  patches now reach the data plane within seconds anyway).
- **147 — Retry-After, upstream's exact rules** (`direct.go`
  `isRateLimitedResponse` + `parseRateLimitError`, `auto.go`
  `waitRetryAfter`): rate-limited iff 429, or 503 with a non-empty
  Retry-After; the value is Atoi-clean seconds or an IMF-fixdate (only
  once NTP is synced); ≤ 0, > 1 h or junk → uniform 5–10 s; capped at
  5 min; the backoff is neither advanced nor reset while waiting; scope
  `/machine/register` + `/machine/map`. Before: `10abc` parsed as 10,
  > 300 clamped to 300 instead of 5–10 s, a 503 without the header was
  treated like a rate limit, an HTTP-date was ignored, and a throttled
  in-loop re-register did not pace the next cycle. `tl_date.h` (new,
  libc-free) holds the IMF-fixdate and RFC 3339 parsers. Public API:
  `tinylink_last_retry_after_s()` → `tinylink_last_rate_limit_ms()`.

#### 2 — headscale delta frames (real bugs the current server triggers)

- **Deleted / expired node never recovered (HIGH).** Since 0.29.4
  headscale answers a deleted node's `Stream=true` map with **HTTP 200**
  and one frame — `{"Node":{"Key","KeyExpiry":"1970-01-01T00:00:01Z",
  "Expired":true},"Debug":…}` — then ends the stream (`noise.go`,
  juanfont/headscale#3410); an expired node keeps streaming with
  `Expired` set. No 4xx ever reached the M13 re-register path and every
  byte fed the wedge clock: an endless ~30-s reconnect loop until power
  cycle. `parse_node_obj` now reads `Expired` and `KeyExpiry`; an expired
  self (explicit, or KeyExpiry ≤ `time(NULL)`, which is never ahead of
  real time) ends the stream (`MAPREQ_STREAM_RECYCLE`) and re-registers
  on the first frame (a bare 4xx still waits for the second). A node that
  comes back with a new tailnet address restarts into the boot path.
  Re-registering after delete/expiry needs a reusable or tagged key
  (PROVISIONING.md).
- **Peer key rotation never reached the data plane (HIGH).** The session
  peer was matched by its boot NodeKey and wg_netif had no key setter:
  after every peer tailscaled restart (a new DiscoKey each start) the
  DISCO pre-filter and the relayed-DISCO gate dropped everything from the
  peer until our reboot, and a peer re-login left WireGuard dead. The
  "recycle the stream on a Key/DiscoKey patch" refetch (M13) fetched the
  keys — and then nothing applied them. Now: the peer table is keyed by
  NodeID and merged in upstream's order (`map.go`: `Peers` replace and
  stop; else `PeersRemoved` → `PeersChanged` → `PeersChangedPatch`);
  patches apply Key / DiscoKey / Endpoints / DERPRegion in place (headscale
  sends endpoint moves only as patches since 59f3ff12); the data plane
  tracks its peer by NodeID; `wg_netif_update_peer_keys()` swaps the
  DiscoKey + NaCl shared key under the locks (X25519 runs first, in the
  long-poll task — `curve25519_donna` alone is a 2.7 KiB frame wg_rx
  cannot absorb) and restarts the session with a cold handshake on a new
  static key. DISCO readers snapshot the key under `g.lock`.
- **Removal-only and DERPMap-only frames were dropped as KeepAlives**
  (`!have_self && n_peers == 0`); headscale sends both alone. Any frame
  with self, peers, removals, patches or a DERPMap is now dispatched.
- **Combined frames** (headscale 7a2335dc folds a tick into one response:
  `PeersChanged` for A + a patch for B) lost B's patch; fixed by the
  above. Delta lists over the per-frame caps (`TL_MAX_PEER_PATCHES` 4,
  `TL_MAX_PEERS_REMOVED` 8) now recycle the stream for a full map instead
  of applying part of a delta.
- `wg_dataplane_start` takes the merged table (self addresses + peers)
  instead of one frame; dead `wg_dataplane_update_peer()` removed.

#### 2b — Independent review of the round (fixed before any flash)

- **Irrelevant patches recycled the stream**: every PeerChange counted
  against the 4-slot cap, incl. headscale's per-peer `Online` /
  `LastSeen` patches folded per tick — two or three peers reconnecting
  together forced a TLS + Noise reconnect + full map. Only entries with
  Key / DiscoKey / Endpoints / DERPRegion are kept now (duplicates by
  NodeID folded), and the table counts as changed only when a value
  actually moved (each change costs a prepunch round of X25519s).
- **Expired node could re-register every cycle forever** (control
  accepts the register but keeps the key expired): `NodeKeyExpired` in
  the RegisterResponse is now a failure (upstream rotates the key;
  tinylink doesn't yet — disable key expiry for the node or re-auth),
  and the rejection streak only resets after a stream delivers a live
  self node, so the 1, 2, 4… schedule holds. The streak no longer
  saturates at 1024 (a power of two → re-register on every cycle after
  ~8.5 h); past 1024 it fires every 1024th cycle.
- **A control endpoint patch could override a working roamed endpoint**
  (endpoint-dependent NAT: the live target is the peer's real source
  port). Kept when it is still advertised or a packet authenticated
  within the RX-stale window; the stale probe + pong roam move it when
  the path dies. Endpoint is applied before keys, so a re-login's
  cold-handshake INIT goes to the new address.
- Unlocked reads of the peer static key (DERP relay destination, inject
  source check) now snapshot under `g.lock` — only when relaying.

#### 3 — ESP-IDF v5.5.4 → v5.5.6, tooling, docs

- **IDF v5.5.6** (2026-10-16; Wi-Fi supplicant security fixes; same
  toolchain). Both `idf-patches/` still apply and are still needed; the
  crt-bundle verify callback `tl_time.c` relies on and the mbedTLS
  `_ALT` hooks are unchanged. v6.x rejected for now (mbedTLS 4 / PSA
  drops `mbedtls_chachapoly_*`, +27–41 KB flash, +800 B stack per HTTPS
  conn, deprecated CAs removed, FreeRTOS forced into flash, patches to
  re-validate). CI pins v5.5.6; host floor 623.
- **`docs/esp32/`**: the deployed part read from eFuses —
  ESP32-WROOM-32E-N4, ESP32-D0WD-V3 **rev v3.1**, 40 MHz XTAL, XMC
  (0x46) 4 MB flash — plus `fetch-docs.sh` and a page-cited
  `REFERENCE.md` digest (TRM v5.9, datasheet v5.3, WROOM-32E v2.1,
  errata v3.1, Xtensa ISA RM). PDFs are not committed.
- `nvs_provision.py` accepts headscale `hskey-` keys
  (`--allow-legacy-key` for pre-0.28 plaintext keys).
- `/stats` buffer 640 → 768 B: with a 63-char hostname the reply could
  exceed 640 B and was then silently not sent.
- Docs: capver / floor / prologue mentions, `ARCHITECTURE.md`
  re-register paragraph, stale `http2.Server.ServeConn` comments,
  `wg_dataplane.h` (still described trombik/esp_wireguard).

#### Upstream drift audit — verified no-impact items

controlbase / controlhttp / ts2021 framing (fuzz tests only; client-side
1 MiB body cap), `disco/` (unchanged; heartbeat 3 s, trust 6.5 s,
session-active 45 s unchanged), `net/stun` (tests only; derper now
replies from the request's address), DERP frames (`derp.go` unchanged;
keepalive 60 s + re-jittered, unknown frames > 65 568 B close the conn —
tinylink sends none), `/machine/register` + `/machine/map` JSON (only
`StableTailnetID`), `watchdogTimeout` 120 s, map 404 = node deleted
(already re-registers on 4xx), `types/key` NL→TL rename (wire prefixes
`nlpub:` kept), wireguard-go bump (perf/metrics only, no per-peer PSK on
the wire), peer relay (CallMeMaybeVia ignored as before), packet-parser
hardening (constrains the advert: IHL 5, exact length — satisfied).
headscale: net/http h2c front end (`62714564`: identical SETTINGS,
MAX_FRAME 1 MiB, MCS 250, IWS 1 MiB, no idle timeout / server PING /
idle GOAWAY; the server now waits for the client preface before its
SETTINGS — nghttp2 sends the preface first), floor 116 checked before
the register handler, same-NodeKey re-register still skips key
validation, stopped sessions reset after 5 s only if we stop reading,
`/machine/set-dns` (never called), CertDomains / https cap / logtail
`Debug` (skipped), SSH policy changes (skipped), DERP admission still
by NodeKey, no Retry-After on any path tinylink uses.

#### Hardware (deployed sensor, app partition only; the 1.2.0 `ota_0` + `otadata` read back to `~/tinylink-backups/` first)

`build_v556/tinylink.bin` written to 0x20000 at 460 800 baud, hash
verified; `otadata` untouched (seq 1 → `ota_0`). Against
controlplane.tailscale.com with capver **148** in the Noise prologue:

- **180-s boot smoke:** `boots:1 panics:0 wdt:0`, register 200 at
  +8.8 s, initial netmap at +11.2 s (body 25 971 B, 179/640 tokens,
  4 peers, 28 DERP regions), DERP login at +13.6 s, WG session up at
  +16.6 s (the known lost first INIT → one retry), rekey at +128.6 s,
  telemetry every 5 s. One long-poll stream end at +54.9 s:
  `tls_read_full failed: -1` = TCP FIN from the server, no GOAWAY, no
  idle timeout; reconnected and re-parsed the full netmap 7 s later.
- **30-min soak** (a fresh boot — opening the port resets this board):
  `boots:1 panics:0 wdt:0 stream_ended:0`, 16 rekeys, 1 boot handshake
  retry, 0 rx-stale / roams / DERP errors, 6 STUN re-probes, 361
  telemetry datagrams, 33 keep-alive frames, 0 E-level lines; heap_free
  ≥ 59 860 B, largest block ≥ 47 104 B. Stack HWMs unchanged from the
  smoke (`tinylink_tlm` 572 B, `wifi` 616, `wg_rx` 2 052,
  `tinylink_lp` 13 488 free).
- The single FIN is not a capver-148 signal: none in the 30-min run,
  and the 1.2.0 (capver 142) M16 soak saw two server-side stream ends
  in 3.2 h. The multi-hour soak runs on 1.3.1, which carries all of
  this code.
- `/stats` could not be queried from the workstation: the single-peer
  dataplane only holds a session with Servidor1 (by design).

### To-95 round (2026-09-04, part 3, branch `feat/to-95`)

Closes every improvement-list item that needs neither router/admin
access nor an owner decision (`docs/ROADMAP.md` § "Improvement list");
the remaining 5 % is written down as the next owner's checklist in
§ "The last 5 %". Host suite **570 strict OK, 0 FAIL**, ASan/UBSan clean.
Hardware numbers at the end of the entry.

#### 1 — TLS certificate dates are validated once the clock is NTP-synced (item 6)

`CONFIG_MBEDTLS_HAVE_TIME_DATE=y` at last. New `tl_time.c`: at boot the
system clock is floored to max(build epoch — injected by CMake —, last
NTP time persisted in `tl_state:time_floor`), both ≤ real time by
construction; SNTP (lwIP, `CONFIG_TINYLINK_SNTP_SERVER`, default
pool.ntp.org) starts once WiFi has an address. All three TLS clients
(control plane, DERP, `/key`) go through `tl_crt_bundle_attach()`, which
installs a verify callback in front of the IDF bundle's: while the clock
is not yet synced it clears `BADCERT_FUTURE`/`BADCERT_EXPIRED` — exactly
the pre-existing "no date check" behaviour, now limited to the first
handshakes of a boot — and once synced dates are enforced. (The IDF
bundle callback only acts on a bare `NOT_TRUSTED` flag, so without the
wrapper an unsynced clock would have failed every handshake; verified
against `esp_crt_bundle.c`.) The telemetry task persists the synced
time hourly so the floor advances across reboots; an offline boot keeps
working with the last floor.

#### 2 — `PeersRemoved` and delta merge (item 10)

`mapresp_parse` now distinguishes `Peers` (full list) from
`PeersChanged` (delta) via `peers_is_delta` and parses `PeersRemoved`
NodeIDs. `long_poll_handler` keeps the canonical peer table
(`s_last_peers`): replace on `Peers`, upsert by NodeKey on
`PeersChanged`, delete by NodeID on `PeersRemoved`; KeepAlive and
patch-only frames leave it alone — before this every frame overwrote the
table and a KeepAlive *emptied* it, so the RX-stale probe had no
endpoints to try for most of the stream's life, and a delta carrying
another peer wiped the WG peer's endpoints. The data plane is updated
from the merged table (`wg_dataplane_update_peers`). Four new
`test_mapresp` cases incl. an oversized element that is skipped without
losing the rest of the map.

#### 3 — WireGuard handshake state under a lock; roam on any authenticated packet (items 8, 9)

`g.hs_lock` serializes the handshake state machine between `wg_rx`'s
timer blocks, the DISCO-pong fast-INIT and the DERP-relayed response
path (`wg_netif_inject_packet`, another task); every peer-endpoint
write (`update_peer_endpoint`, pong roam, the new `roam_to`) runs under
`g.lock`, which the TX worker already holds when it snapshots the
sockaddr, so a torn `0.0.0.0:0` destination is no longer possible. And
the pre-authentication source filter is gone for TRANSPORT and handshake
RESPONSE datagrams: they are authenticated first (AEAD + replay window /
Noise response verification) and, if genuine, the peer endpoint follows
the source — the WireGuard whitepaper's roaming rule. A peer NAT rebind
used to blackhole inbound until the 30-s RX-stale probe elicited a pong;
now the first authenticated packet from the new mapping re-routes us.
Replayed packets fail the window and cannot roam; INIT/COOKIE from
unknown sources are still dropped unauthenticated.

#### 4 — `/stats` over UDP on the tunnel (item 18)

The telemetry socket binds `CONFIG_TINYLINK_STATS_PORT` (27822); any
datagram from a 100.64.0.0/10 source is answered with one JSON line:
uptime, heap free/largest, NTP state, control conn (open, alive age,
reconnects, endpoint pushes), DERP (connected, host), public endpoint,
WG (state, rekeys, cold handshakes, RX-stale events, roams, TX drops,
relayed/relay errors, last-RX age), telemetry seq. Waiting is
`select()`-based on a fixed deadline, so the 5-s cadence is unchanged.
`tinylink_get_stats()` is the public snapshot API; wg_netif grew the
four counters. No httpd, no heap.

```
$ echo | nc -u -w1 100.67.60.92 27822
```

#### 5 — AEAD hot path placement decided by measurement (item 16)

`crypto/tl_hot.h` + `CONFIG_TINYLINK_CRYPTO_IN_IRAM` mark
`chacha20()`, the Poly1305 block/update/finish functions and the AEAD
glue `IRAM_ATTR`. The bench (`CONFIG_TINYLINK_BENCH_AEAD`) gained a
**cold** variant that evicts the 32 KiB flash cache (reads 64 KiB of
mapped text) before each timed call — the per-packet situation after
TLS/WiFi code has run, which the hot loop cannot show. Measured on the
sensor (ESP32-WROOM-32E, 240 MHz, QIO@80, two bench images flashed back
to back):

(First measurement — only the AEAD glue had actually landed in IRAM,
see item 7; the full-placement numbers are there.)

| ChaCha20-Poly1305 | crypto in flash | AEAD glue in IRAM |
|---|---:|---:|
| hot loop, 1500 B enc / dec | 374.7 / 375.0 µs (250 ns/B) | 374.5 / 375.2 µs |
| hot loop, 64 B enc / dec | 31.7 / 32.2 µs | 31.8 / 32.3 µs |
| **cold**, 1500 B enc / dec | 545 / 527 µs | **451 / 452 µs** (−17 %) |
| **cold**, 64 B enc / dec | 157 / 162 µs | **112 / 113 µs** (−29 %) |
| IRAM used | 75 079 B | 76 787 B (+1 708 B) |

Hot numbers are identical, as predicted — and 1.76× better than the
660 µs/1500 B recorded before the M8/M14 optimizations. The cold case
is what a WG packet actually costs after TLS/WiFi code ran in between;
1.7 KiB of the 56 KiB unused IRAM buys 90 µs per MTU packet there, so
`CONFIG_TINYLINK_CRYPTO_IN_IRAM` defaults to **y**.

#### 6 — Tests

`test_mapresp` +4 (full vs delta, PeersRemoved ids, oversized element
skipped). CI floor 570.

#### 7 — ISA pass with the Xtensa ISA Reference Manual (RB-2010.1)

Three things the manual settled, all verified on the compiled objects:

- **Poly1305's block loop was not constant-time.** Table 8-246
  ("Instruction Idioms") prescribes `add / add / bgeu / addi` for a
  64-bit add — the LX6 has no carry flag and no `SALT` — and that is
  what GCC emitted for the five-product accumulation of every limb:
  **24 `bgeu` per 16-byte block**, branching on the secret-derived carry
  (PR #86 had removed the same leak from `poly1305_finish` only). Fix:
  each 32×32→64 product is split at bit 26 (`extui`-style mask + one
  `SRC` funnel shift) into two 32-bit accumulators that cannot overflow
  (5 terms < 2^29 and < 2^32), so the carry chain becomes 32-bit
  shifts/masks. `poly1305_blocks`: 349 → 407 instructions per block,
  **26 → 2 branches (loop control only)**; bit-identical (RFC 8439 KAT,
  AEAD, WG, DISCO, NaCl-box suites).
- **SAR is written once, not per shift.** A constant rotate is
  `ssai n; src v, v, v`; GCC re-emitted the `ssai` for every `src` even
  with the four quarter-rounds interleaved. On Xtensa the rotates are now
  a volatile `ssai` per lockstep step plus bare `src` per rotate
  (`chacha20.c`: 837 → 757 instructions, `ssai` 64 → 16), and Poly1305's
  25 funnel shifts share one `ssai 26` per block (512 → 407). The Poly1305
  `ssai` takes h0..h4 as asm inputs so GCC's own limb-extraction funnel
  shifts cannot be scheduled past it — the first build did exactly that
  (caught in the disassembly, would have produced wrong MACs on device
  while the host KATs stayed green). Hosts keep the plain-C rotates;
  the on-device oracle is the RFC 8439 §2.8.2 known answer added to
  `tinylink_bench_aead()`.
- **`TL_HOT_ATTR` had only moved the AEAD glue.** `tl_hot.h` did not
  include `sdkconfig.h`, so `CONFIG_TINYLINK_CRYPTO_IN_IRAM` was
  undefined in `chacha20.c` / `poly1305*` and the linker map showed them
  still in flash; the −17 % cold number above was measured with only
  `chacha20poly1305.c` in IRAM. Fixed; final numbers below.
- Read and not applicable: the `LOOP` body limit of 256 bytes (the
  ChaCha20 double round is ~480 B, so it stays a counted `bnez` loop —
  one branch per double round), `MOVNEZ`/`MOVEQZ` idioms (nothing left
  to make branch-free), `MUL16`/MAC16 (no gain over `MULL`/`MULUH`).

Measured on the sensor with the bench image (all of the above + full
IRAM placement), RFC 8439 §2.8.2 KAT **OK** on device:

| ChaCha20-Poly1305 | M16 first cut (glue-only IRAM) | **ISA pass (all crypto in IRAM, CT Poly1305, SAR-once)** |
|---|---:|---:|
| hot loop, 1500 B enc / dec | 374.5 / 375.2 µs | 385.0 / 378.6 µs (+2.7 % / +1 %) |
| hot loop, 64 B enc / dec | 31.8 / 32.3 µs | 31.6 / 32.8 µs |
| cold, 1500 B enc / dec (flash-only: 545 / 527) | 451 / 452 µs | **391 / 392 µs** (−28 % vs flash) |
| cold, 64 B enc / dec (flash-only: 157 / 162) | 112 / 113 µs | **47 / 48 µs** (−70 % vs flash) |
| IRAM used | 76 787 B | 78 667 B (+3.6 KiB vs flash-only) |

The constant-time Poly1305 costs ~3 % in the hot loop; the SAR-once
rotates give most of it back. Cold — the real per-packet case — is now
within 2 % of hot: the crypto no longer touches the flash cache at all.

Final image with the ISA pass (946 069 B flash, DRAM 107 696 B, IRAM
78 667 B), flashed and smoked on the sensor: `boots:1 wdt:0 panics:0
initial:1 wg_up:1 stun_ok:1 stream_ended:0`, NTP sync +6.0 s, register
+7.3 s, WG session up +18.8 s and a **proactive rekey at +131 s
completed against the peer's real WireGuard** — the branch-free Poly1305
and the asm rotates interoperate on live traffic, not just against the
RFC vector. Telemetry every 5 000 ms, `largest=49 152`. The 6-h soak
(owner item D) was restarted on this image.

#### Hardware (deployed sensor, app partition only; the M15 image read back to `~/tinylink-backups/` first)

Build: 0 warnings; flash 938 421 → 946 209 B (+7.8 KiB: SNTP, `/stats`,
IRAM copies of the AEAD); static DRAM 106 880 → 107 696 B (59.6 %);
IRAM 75 079 → 76 787 B. 180-s boot smoke: `boots:1 wdt:0 panics:0
initial:1 wg_up:1 stun_ok:1 stream_ended:0`, clock floored to the build
time at +1.9 s, **NTP sync at +2.5 s — before the first TLS handshake at
+4.7 s, so every certificate of this boot was date-validated**,
register 200 at +7.0 s, `/stats` responder up at +9.3 s, DERP login at
+11.7 s, WG session up at +14.6 s, 33 telemetry datagrams at the 5 000 ms
cadence, `heap_free=61 976 largest=49 152` at +125 s, no warnings beyond
the expected ones (legacy-namespace credentials, the pre-session
`sendto`, one boot handshake retry). The two bench images that preceded
it (crypto in flash / in IRAM, with all of this round's code) also
registered, parsed the netmap and brought the WG session up with the
task WDT silent. A multi-hour soak of this image is running as this
entry is written; its result belongs to owner-checklist item D.

### Road-to-100 round (2026-09-04, part 2, branch `feat/road-to-100`)

Works down the prioritized list in `docs/ROADMAP.md` § "Improvement list
(2026-09-04)". Host suite **566 strict OK, 0 FAIL** (+40: `test_jsmn_split`,
`test_tai64n`, `test_nacl_box`), clean under ASan + UBSan. Δ flash
946 293 → **938 421 B** (−7.7 KiB). Δ static DRAM 136 656 → **106 880 B**
(75.6 % → 59.1 %; BSS 122 024 → 92 248 B). Firmware version 1.0.0 →
**1.2.0** (`IPNVersion 1.2.0-tinylink` in the admin panel — 1.1.0 was
flashed first and the panel flipped `tsReleaseTrack` to *unstable*:
Tailscale treats odd minor versions as unstable builds, the same rule
PR #87 leaned on to reach *stable* with 1.0.0; even minors only from
now on). Compiler
warnings: 0. Hardware validation at the end of this entry.

#### 1 — MapResponse parsed one value at a time (−30 KiB BSS, no tailnet-size ceiling)

`mapresp_parse` used to tokenize the whole document into a 2 500-entry
jsmn table (40 KiB BSS) — and any tailnet whose MapResponse exceeded
that (≈ 30 peers with Hostinfo) failed to parse outright. New
`jsmn_split.h` (header-only, host-tested) iterates an object's members
/ an array's elements by byte range without tokenizing; `mapresp_parse`
now splits the top level, then hands jsmn one value at a time — the
self `Node`, each `Peers[i]` / `PeersChanged[i]`, each
`DERPMap.Regions[id]`; `PeersChangedPatch` entries are scanned for
`Key`/`DiscoKey` straight off the split with no tokens at all. The table
is 640 tokens (10 KiB); an oversized element is skipped with a log
instead of failing the map. Every other top-level key (DNSConfig,
PacketFilter, UserProfiles, …) is skipped by range. `test_mapresp`'s real
MapResponse stubs pass unchanged; `mapresp peak` now logs the largest
single sub-parse.

#### 2 — Task WDT for the application tasks (ROADMAP execution-queue item 2)

`wg_rx`, `wg_tx`, telemetry, the DERP supervisor and the map long-poll
subscribe to the ESP task WDT (`tl_wdt.h`, `CONFIG_TINYLINK_APP_TASK_WDT`,
default y) and feed once per loop iteration. Blocking TLS reads feed
through a new `tls_io` poll hook on every WANT_READ/WRITE poll (one 30-s
SO_RCVTIMEO each) and after every partial transfer; long sleeps
(Retry-After up to 5 min, reconnect ladders, the DERP dataplane wait)
go through `tl_wdt_sleep_ms` in 10-s slices. `sdkconfig.defaults` pins
`ESP_TASK_WDT_TIMEOUT_S=60` — the Kconfig maximum; the first flash of
this round set 90, which Kconfig silently dropped back to the 5-s
default, and the long-poll (which feeds once per 30-s TLS poll) tripped
the watchdog 24 s after boot in a reboot loop — caught by the smoke,
fixed by staying inside the range — and `ESP_TASK_WDT_PANIC=y`: a task
that stops iterating reboots the device into the known-good boot path,
the same stance as the control-path wedge restart. `wg_rx`/`wg_tx`
unsubscribe before `vTaskDelete`. Validation: boot smoke + stream soak
below; the multi-hour soak the roadmap asks for is still owed.

#### 3 — CapabilityVersion 138 → 142 (hardware A/B against tailscale.com)

142 = Tailscale v1.102, the newest version headscale's capver table
maps; buys ~4 more headscale releases before the floor (115 today,
"latest 10 minors") reaches us. 139–142 gate only client-side node
attributes and the c2n localapi proxy; 143–145 are deliberately not
claimed (144 would promise the TSMP disco-key adverts tinylink does not
send). Changes the Noise prologue (`Tailscale Control Protocol v142`),
`RegisterRequest.Version`, `MapRequest.Version` and `/key?v=` at once.

#### 4 — ts2021 connect-path buffer diet (−8 KiB of long-poll stack)

`ts2021_connect`'s frame was 9 888 B: a 4 KiB `resp_buf` for the HTTP
101 response plus the 4 077-B record scratch of the inlined
`consume_early_payload`. Both now borrow the conn's `h2_rx` ring, which
is idle until `h2_session_init` runs at the end of the connect and is
exactly one record long. Nothing in the Noise/record layer changed. The
24 KiB `tinylink_lp` stack stays for now — the measured margin grows;
trimming it needs the multi-hour soak the M10 lesson requires.

#### 5 — DERP: live relay switch, parsed port, fallback in the preferred region

A netmap that moves the preferred region's node only took effect at
the next reconnect, which on a healthy relay never came. The supervisor
now captures a host generation at connect; `update_derp_host_from_netmap`
bumps it (host or port change) and the event callback stops the stream
within one server keepalive, reconnecting immediately (no backoff) to
the new node. The parsed `DERPPort` is dialed (was hardcoded 443).
`CONFIG_TINYLINK_DERP_SMOKE_HOST` — the host used until the first netmap
arrives — defaults to `derp16b.tailscale.com`, in the same region as
`TINYLINK_PREFERRED_DERP=16`, instead of derp1 (region 1): a fallback in
another region leaves relayed DISCO/CallMeMaybe unreachable while it is
in use.

#### 6 — IP change recycles both TLS conns; WiFi reconnect backoff; storage order

`IP_EVENT_STA_GOT_IP` with `ip_changed` now aborts the control read
(`ts2021_abort_reads`) and the DERP read (new `abort_reads` flag on
`derp_client_t`), so both conns reconnect from the new address within
one poll instead of sitting half-open for the 120-s idle budget.
`app_wifi.c` paces `esp_wifi_connect()` after `STA_DISCONNECTED` through
a one-shot `esp_timer` on the shared jittered ladder (500 ms → 30 s,
reset on GOT_IP; `backoff.h` moved to the component's public include
dir) instead of reconnecting synchronously in a tight loop, and calls
`esp_wifi_set_storage(RAM)` BEFORE `set_config` — the old order wrote a
second copy of the SSID/passphrase into the driver's `nvs.net80211`
namespace (visible in the deployed sensor's NVS).

#### 7 — Control conn kept after register; Noise connect counts as alive

`tinylink_register` no longer drops `s_conn` on success — the rationale
("one nghttp2 session per request") has been obsolete since M5-2c. Saves
one TLS + Noise IK handshake (~5 s, ~12 KiB heap transient) per boot and
per in-place re-register. A failed register still drops the conn.
`ensure_control_conn` feeds the wedge clock on a completed handshake
(ROADMAP item 11): a node the server keeps rejecting with 4xx retries via
the re-register ladder instead of rebooting every hour for nothing.

#### 8 — Flash trims and dead code

`CONFIG_MBEDTLS_TLS_CLIENT_ONLY=y` (no TLS server anywhere in the image),
plain-RSA key exchange and PEM writing off, `ESP_WIFI_ENTERPRISE_SUPPORT`
off (WPA2-PSK only). Removed: `mapreq_fetch_once` (34 KiB malloc path, no
callers), `stun_probe_run` (ephemeral-socket probe, no callers), the
`tinylink_telemetry_start` stub and its `main.c` call, the unreachable
`WG_NETIF_FAILED` state.

#### 9 — Per-packet INFO logs → DEBUG

Direct DISCO ping/pong/CMM handling, prepunch and CMM punch pings, and
every relayed DERP packet no longer print at INFO (UART at 115200 blocks
the RX/DERP tasks for milliseconds per line). Telemetry `tx seq` and the
smoke/soak grep targets are unchanged.

#### 10 — Tests

`test_jsmn_split` (13 cases incl. tricky strings, depth bound, a
MapResponse-shaped split), `test_tai64n` (11: floor clamp, monotonicity,
reservation extend, persist failure, wire layout — `wg_proto.c`'s
cross-reboot logic had no host coverage), `test_nacl_box` (16: seal/open/
precomputed-shared/tamper against **libsodium** vectors generated with
PyNaCl — until now the NaCl box was only round-trip tested against
itself, so a shared bug in `salsa20.c` would have passed). CI floor
raised to 566.

#### Hardware (deployed sensor, app partition only; the M14 image was read back to `~/tinylink-backups/` first)

First flash of this round hit the WDT-range mistake described in item 2:
`tinylink_lp` tripped the 5-s watchdog 24 s after boot, panic, reboot
loop — everything before it (register with capver 142, the split parser
`mapresp peak: tokens=177/640 body=25838`, DERP login, WG session) was
already green. Reflashed with the 60-s budget: 180-s boot smoke `boots:1
wdt:0 panics:0 initial:1 wg_up:1 stun_ok:1 stream_ended:0
tls_read_failed:0 stream_silent:0`, register 200 at +7.5 s, initial
netmap at +19.8 s (4 peers, 28 regions), DERP login at +23.3 s, WG
session up at +25.0 s, telemetry every 5 000 ms from +29.9 s, 0 warnings.
Heap after the netmap: `heap_free=63 104 largest=49 152` (M14: 33 328 /
21 504; M13 and before: largest 9–11 KiB). `tinylink_lp hwm=13 496 B
free` — unchanged from M14, i.e. the long-poll's steady-state peak is the
streaming path, not the connect path the diet shortened; the trim of its
24 KiB stack still waits for the multi-hour soak.

20-min stream-stability run on the same image (1 200 s from +130 s of
uptime): `boots:0 wdt:0 panics:0 stream_ended:0 tls_read_failed:0
stream_silent:0`, 22 server KeepAlives, 244 telemetry datagrams at the
exact 5 000 ms cadence, 0 WiFi disconnects, 0 DERP reconnects, 0
warnings or errors, 21 stack-diag dumps with `heap_free` 62 664–63 396 B
and `largest` pinned at 49 152 B; task high-water marks unchanged from
the first dump to the last (`tinylink_lp` 13 496 B free, `tinylink_derp`
5 140 B, `wg_rx` 2 120 B). The task WDT stayed silent for the whole run
with every application task subscribed. The 1.2.0 image (version bump
only, same code) was then flashed: 120-s smoke `boots:1 wdt:0 panics:0
initial:1 wg_up:1 stun_ok:1 stream_ended:0`, register 200 at +8.4 s,
netmap +12.7 s, DERP +15.4 s, WG session +18.9 s, `largest=51 200` at
+68 s; the admin panel shows `1.2.0-tinylink` on the stable track.

### Audit + optimization round (2026-09-04)

Four inputs: a fresh two-sided upstream audit (tailscale
`71b90de0d..31d8badb3`, 247 commits, HEAD 2026-09-03, `CurrentCapabilityVersion`
142 → **145**; headscale `04830851..89fa72e0`, 48 commits, 0.29.3 → 0.30-dev,
`MinSupportedCapabilityVersion` 113 → **115**), a core-code review, an
ISA/memory pass over the *compiled* binary (objdump of the release
objects, `-fstack-usage`, the linker map) and — for the first time since
M13 landed — a hardware run. Host suite **546/0**, and the same suite now
also runs clean under ASan + UBSan. Δ flash **−2 331 B** (948 624 →
946 293 B, 60 % of the partition). Δ static DRAM **−12 656 B** (149 312 →
136 656 B, 82.6 % → 75.6 %). Compiler warnings: 0.

**Hardware.** Flashed to the deployed sensor (app partition only; a full
4 MiB flash backup with sha256 was taken first — `~/tinylink-backups/`).
The device was still on the M12 image (`0d5ec30-dirty`, 2026-06-10), so
this run is also M13's first smoke. 150-s boot capture: `boots:1
panics:0 initial:1 wg_up:1 stun_ok:1 stream_ended:0 tls_read_failed:0
stream_silent:0`; register 200 at +7.8 s, lite endpoint push 200 at
+11.9 s, initial netmap at +17.5 s, DERP login at +20.6 s, WG session up
at +23.4 s, telemetry every 5 000 ms from +27.6 s. Stack diag at +72 s:
`heap_free=33 636 largest=21 504` (largest contiguous block was 9–11 KiB
on the M10–M12 builds), `tinylink_lp hwm=13 496 B free`, no task under
500 B. The 20-min stream-stability check (M13 checklist item 2) is
recorded at the end of this entry.

#### 1 — endpoint-push task overflowed its stack on every real push (HIGH) → task removed

`tinylink_ep_up` (PR #49-era design, 12 KiB static stack in BSS) opened
its own control conn from a **stack-local** `ts2021_conn_t` (8 648 B)
and then called `ts2021_connect` (9 888 B frame, `entry a1, 0x26a0` in
the release object) → `recv_record_plaintext` (4 176 B) → the mbedTLS
handshake (~5 KiB): ≈ 28 KiB on a 12 KiB stack. The long-poll task runs
the same chain without the local conn and measured a 20 KiB lifetime
peak (PR #103) — the arithmetic is not in doubt. Every real push
(NAT rebind, WiFi re-association, M13's in-place re-register) therefore
wrote ~16 KiB past the stack array into the BSS below it (the DERP frame
buffer, `pxReadyTasksLists`, WiFi driver tables). It only looked fine
because that path never runs in steady state — and the one soak that
forced a rebind (PR #102, 2026-05-13) panicked with
`InstructionFetchError, PC=0x3ffb2a60 (DRAM)`, which was attributed to
the 1 KiB stack trim and "fixed" by reverting it. That was this bug.

Fix: the task is gone. `tinylink_endpoint_push_async()` now sets
`s_ep_push_pending` and calls the new `ts2021_abort_reads()`; the
long-poll's blocking record read returns `TS2021_ERR_READ_ABORTED` at its
next 30-s socket poll, the stream is dropped (logged as *recycled for
endpoint push*, healthy-stream backoff ≈ 1 s) and right after the
reconnect — before the read-only `Stream=true` cycle claims `s_conn` —
`long_poll_task` runs `mapreq_push_endpoints(&s_conn)`: the exact
sequence bringup runs at boot. The re-register path sets the same flag.
Cost: one extra control reconnect per endpoint change (rare); push
latency ≤ 30 s + one Noise handshake (the direct path recovers via DISCO
regardless). Gain: −12 640 B BSS (stack + TCB), no second Noise/TLS conn,
no overflow. `tinylink_endpoint_updater_start()` is removed from the
public API and from `main.c`.

#### 2 — headscale now rejects `GET /key?v=100` → `/key?v=` derives from `TINYLINK_CAPVER`

headscale `5b6e1e17` (2026-07-21, "gate /key on supported capability
version") replaced the old `v >= 39` check with the same
`MinSupportedCapabilityVersion` floor the Noise handshake enforces —
**115** on current main. tinylink's TOFU bootstrap sent a fixed `v=100`
(deliberately "a separate, lower floor" per the M12 notes), which now
gets `400 unsupported client version`; a fresh device with no NVS pin and
no compile-in fallback could never bootstrap against headscale ≥ 0.29.3.
`control_key.c` now sends `TINYLINK_CAPVER` (138), exactly like the
upstream client (`direct.go: /key?v=%d` with `CurrentCapabilityVersion`),
so all four wire sites derive from one macro. Note for the calendar: the
headscale floor is "latest 10 minor versions" and moved 113 → 115 in one
audit window; 138 (= v1.98) drops below it in roughly four more
releases, at which point both `/key` and `/ts2021` reject us — a capver
bump (hardware A/B) is due before then.

#### 3 — TSMP disco-key advertisements (capver 144) answered with ICMP → dropped before lwIP

Since tailscale `3799eaf26` + `b87203b83` (capver 144, 2026-07-31)
tailscaled sends a `TSMPDiscoKeyAdvertisement` — IPv4 proto 99, 33-byte
payload — into the tunnel after **every** WireGuard handshake and rekey,
to any disco-speaking peer, with no receiver-side capver gate. lwIP has
no proto-99 handler, so `ip4_input` answered each one with an ICMP
*protocol unreachable* through the tunnel: a pbuf, an encrypt and a TX
per handshake/rekey for nothing. `wg_rx_inject` now drops proto 99 (and
anything shorter than an IPv4 header) before allocating the pbuf.
tinylink keeps learning peer disco keys from the netmap, like every
pre-144 client — upstream tolerates that.

#### 4 — DERP client teardown raced the wg_tx relay (use-after-free)

`derp_client_close` destroyed the TLS context and **deleted the write
mutex** while `tinylink_relay_via_derp` → `derp_client_send_packet` on
the wg_tx task could be inside `esp_tls_conn_write` or blocked on that
very mutex (its state check ran unlocked, before the take). Now: the
mutex is created once per client and never deleted; `close` flips
`connected` first, takes the lock, destroys TLS under it and NULLs the
pointer; both writers re-validate `tls`/`connected` after acquiring the
lock. `connect_login` preserves the lock across its `memset`. Companion
config change: `CONFIG_MBEDTLS_SSL_RENEGOTIATION=n` (with it on,
`ssl_read` on the supervisor task can itself write on the SSL context the
wg_tx task writes to; no Tailscale server renegotiates).

#### 5 — ChaCha20-Poly1305: Xtensa LX6 fast paths (measured on the compiled objects)

The LX6 has no unaligned load/store, no byte-insert and no carry flag,
so for a 4-byte `__builtin_memcpy` from a `uint8_t *` of unknown
alignment GCC 14 emits 4× `l8ui` + 4× `s8i` *to the stack* + 1× `l32i`
(a store→load round trip per word). The previous "word-at-a-time" XOR in
`chacha20.c` therefore compiled to **19 instructions per word with 8 byte
accesses**; `poly1305_blocks` loaded each 16-byte block through five
such round trips at byte offsets 0/3/6/9/12 (three of them inherently
unaligned). Changes:

- `chacha20.c`: the double-round is `always_inline` inside a counted
  loop (was 10 out-of-line `l32r`+`callx8` calls per 64-B block under
  `-mlongcalls`, each a windowed `entry`/`retw`); the keystream block is
  `uint32_t[16]`; the XOR dispatches **once per call on the buffer
  addresses** (never on data): aligned → `__builtin_assume_aligned` +
  pointer bumping = `l32i, l32i, addi, xor, s32i, addi, addi` under one
  zero-overhead `loop` (**7 instructions/word, 0 byte ops**); unaligned →
  register-only shift/or assembly (no stack bounce). Calls in the object:
  22 → 2.
- `poly1305_donna_32.h`: each block is loaded as four LE words and the
  26-bit limbs are carved with funnel shifts (`ssr`+`src`), bit-identical
  to the byte-offset form; aligned buffers get 4× `l32i`. Byte ops in
  the object: 133 → 72 (the remaining ones are the unaligned fallback).
  `poly1305_init` derives `r` the same way.
- Alignment attributes on every hot buffer so the fast paths are actually
  taken: `wg_rx` packet buffer and decrypt buffer, `wg_lwip` chained-pbuf
  scratch, the AEAD's one-time key / length block / zero pads. The WG
  transport payload sits at offset 16, so an aligned packet buffer means
  an aligned AEAD input; lwIP pbuf payloads are `MEM_ALIGNMENT`-aligned.

Correctness: RFC 8439 KATs (§2.4.2, §2.5.2, §2.8.2 — the 114-byte AEAD
vector exercises the tail), WG transport/handshake and DISCO suites all
pass, plus the whole suite under UBSan's alignment sanitizer. No on-device
µs numbers this round (the AEAD bench needs `CONFIG_TINYLINK_BENCH_AEAD`
and a dedicated build); the static instruction counts above are from the
release objects.

#### 6 — DERP supervisor backoff folded onto `tl_backoff_ms`

The supervisor's private `TickType_t` doubling (15 s → 30 s, effectively
one step, no jitter, and a fixed 30-s sleep even after a healthy stream)
is replaced by the `backoff.h` ladder the long-poll already uses: capped
exponential with ±25 % jitter counted in consecutive failures (connect
failures, or streams that died before `DERP_SUP_HEALTHY_MS` = 10 s), reset
by a healthy stream. Same envelope (base = Kconfig, cap 30 s). With the
endpoint-push task gone the "three divergent backoffs" item is closed:
one implementation, host-tested.

#### 7 — provisioning contract matched to the firmware

`docs/PROVISIONING.md` + `tools/credentials.csv.example` said namespace
`tl_creds` in the `nvs_creds` partition flashed `--encrypt`; the firmware
read WiFi from namespace `tinylink` in the default `nvs` partition and
never mounted `nvs_creds`; `nvs_provision.py` demanded five WireGuard keys
that stopped existing in M2 and defaulted to an encrypted image the
firmware cannot read (flash encryption is off by decision; the
`CONFIG_NVS_ENCRYPTION=y` in `sdkconfig.defaults` was inert — it depends
on flash encryption and Kconfig dropped it silently). The deployed
sensor's NVS confirms the real layout: WiFi under `tinylink`, auth key
under `tl_creds`, both in `nvs`; `nvs_creds` blank. Now: `app_nvs_init`
mounts `nvs_creds` best-effort (never erased, never fatal); every
credential is looked up in `nvs_creds:tl_creds` → `nvs:tl_creds` →
`nvs:tinylink` (legacy, with a re-provision warning — visible on the
sensor's boot log); `read_auth_key` follows the same order;
`nvs_provision.py` requires exactly `wifi_ssid`/`wifi_pass`/`auth_key`
(`tskey-` prefix checked) and writes plaintext by default (`--encrypt`
opt-in). `sdkconfig.defaults` documents NVS encryption as off.

#### 8 — hygiene

- `ts2021_close` scrubs the Noise state (`s_priv` copy of the machine
  key, ephemeral key, both transport keys) with `tl_secure_zero` —
  the one secret struct the M12 sweep missed.
- The 2026-05-02 per-frame framing diagnostic in `stream_dispatch`
  (hex dump + six `memcmp`-per-byte substring scans over up to 32 KiB +
  three INFO lines on every long-poll frame) is removed; the
  `stream peak: body=` soak line stays.

#### 9 — tests / CI

`tools/test/Makefile`: `-Werror`, `EXTRA_CFLAGS` and `RUNNER` hooks, an
`asan` target (ASan + UBSan incl. alignment, clean rebuild), `.PHONY`
generated from `TARGETS`. CI: `set -o pipefail` (a compile error or a
crashing test binary used to leave the step green — `tee` swallowed
make's status), a floor on the strict `[..] OK` count (526), the
sanitized run as a second step, `make -j`, a job that dry-runs the two
`idf-patches/` against the pinned IDF, `idf.py size`/`size-components`
in the run summary, a `dependencies.lock` unchanged check, a
concurrency group, and `.github/dependabot.yml` for the action pins.

#### 10 — docs

`docs/PROVISIONING.md`, `tools/README.md`, `tools/test/README.md`,
`components/tinylink/README.md` (was still "stub / TODO"; component
version 0.1.0 → 1.0.0), `docs/ARCHITECTURE.md` (the task table now lists
the eight real tasks with stacks/priorities instead of the M1 plan;
endpoint-push item rewritten), `docs/BUILDING.md` (size table with this
round's column, CI section, provisioning wording), `docs/PROTOCOL.md`
(capver floor 115, `/key` note), `SECURITY.md` (dependency list —
`droscy/esp_wireguard` has been gone since M2; the "disabling NVS
encryption" clause), `CONTRIBUTING.md` (testing section was frozen at
M1), `tinylink.h` (capver audit stamp 2026-09-03: upstream 145, headscale
floor 115), README (status, numbers, limitations), `docs/ROADMAP.md`
(M14 entry, improvement list with completion estimates, backlog/GAPS
refresh).

#### Upstream drift audit — verified no-impact items

controlbase/Noise, DISCO (magic + all message types), STUN, DERP frames
(`ClientInfo` gained an optional `AppName`, `PeerPresent` grew an app-name
tail — watchers only), `/machine/register` + `/machine/map` JSON, the
Go 1.27 `encoding/json/v2` migration (`82cfea90c`, byte-identical wire
format by design), `DERPRegionID` type rename, the per-peer WireGuard PSK
plumbing (`31d8badb3`: no PSK field in `tailcfg.Node`, so nothing on the
wire yet — re-check if one appears, a mismatched PSK is a silent
handshake failure), `direct.go` (`watchdogTimeout` still 120 s, lite
update semantics unchanged), headscale's re-registration paths (the
untagged-node fast path tinylink uses is intact; `d28a6b11` removes a
spurious-401 race on followup). Cosmetic parity gap left as is: upstream
`parsePing` now skips an all-zero trailing NodeKey; tinylink never reads a
received ping's NodeKey.

#### Hardware — 20-min stream stability (M13 checklist item 2)

Second capture on the deployed sensor, 1 200 s starting at +130 s of
uptime: `boots:0 panics:0 stream_ended:0 tls_read_failed:0
stream_silent:0`, 22 server KeepAlives on the map stream (one per
~60 s, `stream peak: body=18`), 241 telemetry datagrams at the exact
5 000 ms cadence, 33 proactive WG rekey lines, 0 WiFi disconnects, 0
warnings or errors of any kind, 20 stack-diag dumps with
`heap_free` 33 328–33 696 B and `largest` pinned at 21 504 B throughout;
`tinylink_lp hwm=13 496 B free`, `tinylink_derp 5 120 B`, `wg_rx
2 096 B` unchanged from the first dump to the last. M13 checklist items
1–2 are therefore done; items 3–5 (forced half-open, ≥ 60-min drop,
node delete) still need router/admin access.

### Control-plane reconnect hardening round (2026-07-16, branch `fix/control-reconnect-hardening`)

Closes the one production failure mode observed since the 2026-06 round:
after weeks of clean uptime, a control-plane-side change (instance
replaced, LB swap, NAT flow expired) sometimes left the node offline
until a manual power cycle. Root cause: every blocking read/write on
the control and DERP TLS conns retried `WANT_READ`/`WANT_WRITE`
**forever** (`tls_io.c`) — a half-open TCP connection (no FIN/RST ever
delivered) parked the long-poll task in that loop permanently, and no
layer above had a liveness bound.

Paired with a fresh upstream audit (tailscale `632293de7..71b90de0d`,
217 commits, HEAD 2026-07-15; headscale `f585f8a9..04830851`, 135
commits, spans 0.29.0→0.30.0-dev): **zero wire-format drift** in
controlbase / disco / STUN / DERP frames / register / map JSON.
`TINYLINK_CAPVER 138` stays valid — headscale's
`MinSupportedCapabilityVersion` is still **113**, upstream
`CurrentCapabilityVersion` is **142** and the single 141→142 bump gates
only the c2n localapi proxy (no wire impact; no capver bump this round,
which would anyway require the HW A/B smoke). The audit surfaced one
silent contract break (`PeersChangedPatch`, fix 2) and supplied the
reference semantics that fix 1 mirrors. Also relevant server-side:
headscale 0.29.2's issue-#3346 cluster fixed three bugs that produced
exactly "client retries forever after a control-plane change"
(policy-lock stalls on reconnect storms `6f317c75`, empty-200 on
long-poll setup failure `4e4512c4`, delta-sent-before-initial-map
`f4eeb94b`) — fixes 1–4 below defend client-side against that entire
class regardless of server version.

Host suite: `make test` **546/0** (`grep -cE 'OK|PASS'`; was 531 — +11
`tls_io` idle-bound KATs, +4 `mapresp` patch KATs; strict per-case
count `^\[..\] OK$` = 526). Δ flash **+1 488 B** (947 136 → 948 624 B,
app partition 40 % free). **Hardware validation pending** — no device
was attached this round; smoke checklist at the end of this entry.

#### 1 — bounded stream silence: `tls_io` idle budget (`tls_io.{c,h}`)

`tls_io_read_full` / `tls_io_write_full` gain a `max_idle` parameter:
the number of **consecutive zero-progress** `WANT_READ`/`WANT_WRITE`
polls (one 30-s `SO_RCVTIMEO`/`SO_SNDTIMEO` period each) tolerated
before returning the new `TLS_IO_ERR_IDLE_TIMEOUT` (`-0x10000`,
deliberately outside the 16-bit mbedtls error space). Forward progress
resets the budget, so the healthy idle pattern (1–2 silent polls
between server KeepAlives) can never trip it; `max_idle = 0` keeps the
legacy unlimited semantics (host tests). The WANT_READ *retry* behavior
that `test_tls_io`'s regression gate protects (long-poll dying every
30 s, commit `c2d8d63`) is unchanged — the budget only bounds how long
"transient" is allowed to last.

Threaded through every blocking control/DERP call site: ts2021 record
reads + writes, both HTTP-101 upgrade readers (their open-coded retry
loops got the same counter), the DERP frame loop (`derp_run_loop` gains
a `max_idle` param) and both DERP send paths. The budget derives from
the new `CONFIG_TINYLINK_STREAM_IDLE_TIMEOUT_S` (default **120 s** =
4 polls = two missed KeepAlives), mirroring the upstream client, which
kills the map poll after 120 s of read silence
(`control/controlclient/direct.go` `watchdogTimeout = 120s`, re-armed
per read-loop iteration; server cadence: ~60 s per `direct.go:1051`,
headscale `poll.go:24` `keepAliveInterval = 50s` + 0–9 s jitter). On
breach the stream dies like any transport error → normal
reconnect-with-backoff path (full fresh Noise handshake, as upstream
does — the pooled-conn resume it *doesn't* do).

#### 2 — `PeersChangedPatch` identity detection → stream recycle

Upstream audit finding: headscale ≥ 0.29.2 (`4da06925`) and
tailscale.com deliver a peer's re-login — a **NodeKey/DiscoKey
rotation** — as a `PeersChangedPatch` delta, which tinylink's parser
ignored entirely (patch-only frames parsed to "no self, no peers" and
were logged as KeepAlives). On a healthy stream the next full netmap
may be hours away; until it arrives the data plane keeps handshaking
against the peer's dead keys — WG **and** DISCO both fail silently.
(Historical note: the pre-`c2d8d63` firmware never noticed because its
streams died every 30 s and every reconnect refetched a full map.)

tinylink still does not merge patches (delta-merge stays deferred on
multi-peer validation): instead `mapresp_parse` scans patch entries for
`Key` / `DiscoKey` and flags the netmap
(`tl_netmap_t.patch_identity_changed`), and `stream_dispatch` recycles
the stream (chunk-cb stop → clean h2 unwind → long-poll reconnect).
The reconnect's first frame is always a **full** netmap (guaranteed by
headscale `f4eeb94b`; tailscale.com always did), so the fresh keys
arrive within seconds. Endpoint/DERP-only patches remain ignored —
endpoint discovery is DISCO/CMM's job, matching upstream. 4 new host
KATs lock the contract: `Key` flags, `DiscoKey` flags, endpoints-only
doesn't, and a mixed frame sets the flag but the full peer list in the
same frame short-circuits the recycle (`n_peers > 0` gate).

#### 3 — in-place re-register on persistent map 4xx (`tinylink.c`)

If the server **actively rejects** the map request (HTTP 4xx other than
429) on ≥ 2 consecutive cycles, the long-poll task now re-runs
`tinylink_register()` with the stored NVS authkey, on a power-of-two
cycle schedule (2, 4, 8, …, counter saturates at 1024) so a
permanently-rejecting server isn't hammered. On success it signals the
endpoint-updater (`tinylink_endpoint_push_async`) so the fresh node
record learns the current public endpoint — `Stream=true` map requests
are read-only server-side. Deliberate, documented deviation from
upstream: the official client never re-registers from the map loop (it
surfaces `NeedsLogin` to a human; re-register fires only on key expiry
or `RegisterResponse.NodeKeyExpired`). A headless sensor's equivalent
of the human pressing "log in" is replaying the boot registration path,
which is exactly what this does. Covers control-side node-state loss:
headscale returns **404** on map for an unknown node / machine-key
mismatch (`hscontrol/noise.go::getAndValidateNode`) — a node deleted in
the admin (or a control DB migration) now self-heals in ~2 cycles. If
the authkey itself is spent/expired (headscale ≥ 0.29.0 `e759d9fc`
re-validates the PAK even for a same-NodeKey re-register of an expired
node), register fails visibly with the server's error text — the device
cannot do more without re-provisioning, and the log now says so.

#### 4 — wedge-restart last resort + bringup restart (Kconfig)

New `CONFIG_TINYLINK_CONTROL_WEDGE_RESTART_S` (default **3600**, 0 =
off): if not a single control-plane byte has arrived for the whole
window — despite fixes 1–3 keeping the reconnect loop provably live —
the long-poll task logs, dumps `tinylink_diag_dump_stacks()`, and
`esp_restart()`s back to the known-good boot path. Liveness is stamped
by `mapreq.c`'s chunk callback (`tinylink_control_mark_alive`) on every
control byte: netmaps, deltas, KeepAlives, even 4xx error bodies (a
reachable-but-rejecting control plane means restart won't help — fix 3
owns that case; the wedge clock only expires when *nothing* gets
through). This closes the SECURITY-MODEL "no `esp_restart`
self-recovery" gap **for the control path** — the wedge classes that
survive fixes 1–3 (persistent heap fragmentation starving mbedtls
handshakes, lwIP/DNS wedges) all recover with a reboot, and the TAI64N
floor exists precisely so reboots don't break WG handshake
monotonicity. The WG data plane can outlive a pure control outage, so
the default window is deliberately a full hour.

Paired: when the option is enabled, a failed `bringup()` (WiFi absent
at boot, NVS hiccup) now restarts after 60 s instead of parking in
"staying up for diagnostics" forever — a pre-existing brick path that
became load-bearing once the wedge restart could reboot into it (e.g.
restarting mid-AP-outage). Set the Kconfig to 0 to restore both legacy
stay-up behaviors for bench debugging.

#### Hardware smoke checklist (pending — run before merging to a device)

1. 90-s boot smoke: standard grep set — `boots:1 panics:0 initial:1
   wg_up:1 stun_ok:1 stream_ended:0 tls_read_failed:0`.
2. Stream stability ≥ 15 min: KeepAlives must keep the idle budget
   reset — zero `stream silent past` lines on a healthy stream.
3. Half-open simulation: silently drop the established control conn
   (router conntrack flush / upstream iptables `DROP` on the flow) →
   expect `control stream silent past 120 s — declaring dead` +
   reconnect + node back online, **no reboot**.
4. Wedge restart: keep the drop in place ≥ 60 min → expect diag dump +
   `restarting as last resort` + full recovery after reboot.
5. Node-state loss: delete the node in the admin panel mid-run →
   expect `map rejected 2 consecutive times` → re-register → node
   reappears (registered via authkey) without operator action.

### Audit fix round (2026-06-10, branch `fix/audit-cluster-1-protocol-wg`)

Six fixes from the 2026-06-10 upstream + security audit, each built, host-
tested (`make test` 531/0, up from 513 — +9 `keys_regen`, +9 `jsmn_skip`)
and hardware-validated A/B against `controlplane.tailscale.com`. Net flash
≈ +0.5 KiB. The remaining audit items are deferred on external conditions:
netmap `PeersChanged`/`PeersRemoved` delta-merge (needs a multi-peer
tailnet to validate), backoff consolidation (needs an extended soak), and
the forced-flap relay soak (needs Servidor1 root).

#### 1 — capver 138 at the Noise layer + stream-based early-payload (`971419c`)

Closes the standing headscale-compatibility item and fixes a dormant
control-channel framing bug that the bump exposed.

**The capver bump.** tinylink advertised Tailscale `CapabilityVersion`
`138` in its `RegisterRequest`/`MapRequest` JSON since 2026-05-02, but
the **Noise-layer** version field stayed hardcoded at `1`
(`ts2021_client.h` `TS2021_PROTOCOL_VERSION`). headscale `main` rejects
that in `earlyNoise` (`hscontrol/noise.go`) the moment the
`/ts2021` upgrade completes — `MinSupportedCapabilityVersion=113`
(`capver_generated.go`) is checked **before any JSON is read** — so
tinylink was never headscale-compatible at the Noise layer; it only
worked because tailscale.com SaaS tolerates a v1 client. Introduces a
single source of truth, `TINYLINK_CAPVER 138`
(`components/tinylink/include/tinylink.h`), from which the Noise
initiation header + prologue (`"Tailscale Control Protocol v138"`),
`RegisterRequest.Version` (`register.c`) and `MapRequest.Version`
(`mapreq.c`) all derive, so the three wire sites can never silently
diverge again. The bump is wire-safe: the server reconstructs the Noise
prologue from the client-claimed version
(`controlbase/handshake.go`), so both ends agree by construction.
(`control_key.c`'s `/key?v=100` is a deliberately separate, lower floor
— only needs `>= NoiseCapabilityVersion` — and is intentionally **not**
tied to the macro.) Upstream `tailcfg.CurrentCapabilityVersion` is `141`
as of 2026-06; `138` (= Tailscale v1.98) clears the headscale floor with
~9–10 minors of headroom.

**The bug the bump exposed.** Claiming v138 makes tailscale.com SaaS
send the optional `tailcfg.EarlyNoise` payload
(`magic[5] || BE32 length || JSON`) that it never sent to a v1 client.
The 9-byte header is **not** packed into one Noise record — observed in
vivo, the 5-byte magic `\xff\xff\xffTS` arrives as its **own** record,
with the length + 95-byte JSON in later records. The old
`consume_early_payload` (`ts2021_client.c`) was record-aligned: it
assumed the whole 9-byte header fit in the first record and, seeing a
5-byte record (`< 9`), mis-stashed the magic as HTTP/2 data — desyncing
the stream so the server closed the connection
(`h2_session_init` → EOF, nghttp2 `-902`). Rewritten to read the
early-payload header as a byte **stream** that spans Noise records,
mirroring upstream `control/ts2021/conn.go` `readHeader`
(`io.ReadFull` over the decrypted stream). The `EarlyNoise`
`NodeKeyChallenge` is drained and discarded — auth-key registration does
not require responding to it, same posture the upstream client takes in
production.

**Validation.** ESP32 boot against tailscale.com:
`EarlyPayload sentinel found, 95 bytes JSON (skipping)` →
`/machine/register status=200 MachineAuthorized=true` → dataplane up →
telemetry `seq 1..50` continuous → WG rekey at session age 110 s OK →
0 errors over a multi-minute soak. Flash delta ≈ 0 (the value change is
a constant; the early-payload rewrite adds ~320 B). Follow-up: a
host-side regression test feeding a split-record early-payload header
(magic and length in separate records) would lock in the fix.

#### 2 — lock rx transport decrypt + gate relayed DISCO (`e8997d7`)

**WGN-1 (rx side).** PR #105 closed the WGN-1 writer race but left the
reader unlocked: `wg_transport_decrypt` does a non-atomic read-modify-write
of the replay window and reads `recv_key` with no `g.lock`, while
`handle_transport` runs from **two** unpinned tasks — the `wg_rx` UDP task
and the `tinylink_derp` relay task (via `wg_netif_inject_packet`) — which
run in parallel on the dual-core LX6 whenever direct UDP and DERP traffic
overlap (NAT-traversal transitions, path-stale fallback). Concurrent RMWs
could accept a replayed packet or corrupt the window across a rekey. Take
`g.lock` around the decrypt, released **before** `g.rx_cb` (which re-enters
lwIP → `wg_netif_send_plaintext` → `g.lock`, a deadlock if held). Severity
is High/P1, not P0 — the rx race can't reuse a nonce or leak a key.

**Relayed DISCO knownPeerDiscoKey gate.** `handle_disco_relayed` acted on a
PING/CallMeMaybe sealed by **any** tailnet node's DiscoKey — and a
CallMeMaybe makes the node fire a UDP ping flood to the endpoints named in
it (attacker-chosen). Add the same pre-action gate the direct UDP path uses
(new `wg_netif_get_peer_disco_pub` accessor): drop relayed DISCO whose
decrypted sender DiscoKey ≠ the active WG peer's. (The pre-AEAD CPU-DoS
variant and the shared-K fast path are a noted follow-on.)

#### 3 — atomic machine+node identity regeneration (`573312f`)

headscale `main` now enforces a 1:1 `NodeKey`↔`MachineKey` binding on
registration **and** re-auth (upstream `eb57a3a6` + `4914f9f2`). `keys.c`
regenerated each key independently, so a partial NVS loss (e.g. machine
present, node missing) regenerated only the missing one → a
fresh-node/stale-machine pair the server rejects permanently. Treat machine
+ node as one unit: if either is absent **or corrupt**, regenerate and
persist **both**; the disco key stays independent. A hard NVS fault now
fails loudly instead of silently regenerating over a transient error. The
policy lives in the pure header `keys_regen.h`, host-tested across all 8
`(machine, node, disco)` presence combinations (`test_keys_regen`).

#### 4 — bound `skip_value` recursion depth (`0d5ec30`)

`skip_value` recursed once per JSON nesting level, so a control plane (or a
MITM past TLS) could send deeply-nested JSON to recurse it deep enough to
overflow the 24 KiB long-poll task stack. Factored into the pure header
`jsmn_skip.h` with a `JSMN_SKIP_MAX_DEPTH` (64) cap that returns a shallow,
always-in-bounds advance past the limit. Legitimate netmaps nest only a
handful of levels, so their skipping is byte-for-byte unchanged. Host-tested
(`test_skip_value`: exact at/below the cap, provably bounded past it).
Note: `jsmn_skip_d` is plain `static` (not `inline`) on purpose — the inline
hint makes -O2 recursively inline the self-call ~8 levels deep, +8–11 KiB
for no gain on this cold path.

#### 5 — secure_zero sweep (`df7b6bd`)

PR #105 added `crypto/secure_zero.h` but only adopted `tl_secure_zero` in
`chacha20poly1305.c`. Extend it to the remaining secret scrubs (39 sites):
WG session keys (`wg_netif.c`), handshake DH/chaining/tau/derived keys and
`wg_handshake_scrub` (`wg_handshake.c`), the XSalsa20 subkey (`salsa20.c`),
and the HKDF temp keys / HMAC pads / keystream (`hkdf_blake2s.c`). Public
values (nonces, timestamps, wire messages) keep plain `memset`. Behaviorally
identical — the crypto KATs are unchanged — but the scrub now holds by
construction across LTO / inlining / toolchain changes (CWE-14).

#### 6 — wifi-connect logging + dead-code + hygiene (`22969c4`)

- `app_wifi.c`: capture `esp_wifi_connect()`'s return and `ESP_LOGW` on
  failure — a synchronous error queues no `DISCONNECTED` event, so the
  silent call could leave an unattended node permanently offline.
- Remove `control_key_refresh()` — a dead primitive (zero callers) that
  also overwrote the TOFU pin unconditionally.
- Remove `CONFIG_TINYLINK_LOG_LEVEL` — defined + documented but never
  consumed.
- Fix a `derp_client.c` comment that wrongly claimed `DERPPort` is absent
  from the wire (`mapreq.c` parses it; the field is json `omitempty`).
- `.gitignore`: self-maintaining `test_*` pattern, ignore `.claude/`, and
  remove the orphan `test_disco_replay` binary that ran deleted code.

### Security audit round (2026-05-29, PR #105 — `d11dfd2`)

WGN-1 (HIGH) + four protocol hardenings, driven by a crypto/protocol
audit verified against ASM + upstream + a multi-agent workflow.

- **WGN-1 (HIGH, fixed):** `handle_handshake_response` called
  `wg_transport_session_init` (installs new `send_key`, resets
  `send_counter=0`) **without** `g.lock`, while
  `wg_netif_send_plaintext` does the counter RMW + key read **under**
  `g.lock`. `wg_rx` is unpinned and lwIP TCPIP is pinned to CPU0 → true
  dual-core parallelism → a concurrent encrypt could latch the OLD
  counter then read the NEW key, emitting `(new_key, old_counter)` and
  re-using it as the fresh session climbs from 0 — catastrophic
  ChaCha20-Poly1305 nonce reuse. Fix: wrap the swap in the same
  `g.lock`. HW-verified: 110 s rekey completed in ~60 ms, telemetry
  uninterrupted, no deadlock.
- **ROAM-3:** `disco_prober_match_and_remove` now binds a Pong match to
  the *probed destination* `(src_v4, src_port)`, rejecting spoofed-source
  Pong replays without burning the outstanding-probe slot
  (magicsock `sentPing.to` model). TDD'd (`test_disco_prober.c`).
- **CWE-14 scrub:** new `crypto/secure_zero.h` (`tl_secure_zero` =
  `mbedtls_platform_zeroize` on ESP, volatile-indirect memset on host);
  `chacha20poly1305.c` scrubs converted. (ASM showed plain `memset` was
  *not* actually elided at -O2 here, so this is by-construction
  hardening, not an active-leak fix.)
- **RC-2:** new pure `backoff.h` (`tl_backoff_ms`, exp + jitter, TDD'd in
  `test_backoff.c`); `long_poll_task` now exp-backoff (base 1 s, cap 30 s,
  reset after a ≥10 s healthy stream) instead of fixed 30 s. Retry-After
  still overrides.
- **ROAM-2:** STUN re-probe now waits on a binary sem; an
  `IP_EVENT_STA_GOT_IP` handler signals it → re-STUN within ~1 RTT on a
  local WiFi/DHCP change instead of waiting 5 min.
- Skipped **WGN-2** (message-count rekey): never fires at telemetry
  cadence → would be a dead primitive.

Host `make test` 513/0; ESP build clean; 150 s HW capture clean.

### Performance + resource round (2026-05-13, PRs #88–#104)

17 PRs, net **−68.1 KiB flash** and largest-contiguous-heap-block
**6 656 → 9 216 B**. Two stack trims were caught regressing and
reverted, which is why the round nets fewer than 17 wins.

- **#88** turn off `CONFIG_LWIP_PPP_SUPPORT` — dead code since the
  raw-IP WG netif (`4a915df`). **−21.4 KiB**.
- **#89** `EXCLUDE_COMPONENTS` for IDF subsystems with 0 callers.
- **#90–#93** mbedTLS 4-stage prune (**−13.6 KiB**): ECP curves trimmed
  to `{P-256, P-384, Curve25519}` (drop 8 unused), static-ECDH key
  exchanges off, X509 CRL + CSR parsers off, and CCM/PKCS7/non-AES-GCM/
  deterministic-ECDSA off. Curves verified against the live TLS cert
  chain first (LE E8 P-384 → ISRG Root X2 P-384).
- **#94** WiFi + lwIP trimmed for the single-AP/single-STA workload.
- **#95** `NEWLIB_NANO_FORMAT` + convert 11 `%lld/%llu` log call-sites.
  **−30.3 KiB**.
- **#96** `chacha20poly1305.c` LE helpers via `__builtin_memcpy`, drop
  byte loops.
- **#97** soak observability: per-task stack-hwm dump + jsmn/body-buf
  peak logs (the data source for the deferred stack/jsmn trims).
- **#98–#102** five stack trims, of which **two were reverted**:
  long-poll **#99 reverted by #103** (the 100 s smoke missed a 20 KiB
  peak at 18 min uptime); endpoint-push **#102 reverted by #104**
  (a 30-min stress soak hit a NAT-rebind + heap-frag panic). **#104**
  also bumped `CONFIG_LWIP_TCPIP_TASK_STACK_SIZE` 3 K → 4.5 K (`tiT` was
  at 95.5 % steady-state and overflowed under ENOMEM `sendto` pressure).
  Lesson recorded: stack trims of tasks with TLS reconnect/retry loops
  need a multi-hour soak, not a boot smoke (`uxTaskGetStackHighWaterMark`
  is a lifetime max). Final 30-min soak: 0 panics, heap stable.

### Misc round (2026-05-12, PRs #85–#87)

- **#85** (`a827843`) `h2_client` honors a server `Retry-After` header on
  429/503 throttles (`h2_retry_after.h`, parsed delta-seconds clamped
  into `[1, 300]`). +15 host tests.
- **#86** (`e2b4594`) branch-free carry in `poly1305_finish` — closes a
  documented LX6 timing side-channel. Bit-identical KAT vs the baseline
  tags.
- **#87** (`1be9708`) bump `IPNVersion` to `1.0.0-tinylink`, flipping the
  admin-panel `tsReleaseTrack` from unstable → stable (MINOR even via
  `version.IsUnstableBuild`). Derived from `TINYLINK_VERSION_*`, single
  source of truth in `tinylink.h`.

### DERP outbound round (2026-05-12 evening, PR-D0 + PR-D1)

Two PRs that together unlock the full DERP-mediated fallback path the
firmware already had wired in source but couldn't actually use because
of a chronic boot-time bug. After landing these, the failure mode that
the 2026-05-12 PM peer-loss incident demonstrated (~35 min telemetry
gap when Servidor1's WAN endpoint changed) gets reduced to a ~30 s
detection window with zero packet loss during recovery.

**PR-D0 — `feat/derp-supervisor-spawn-pre-tls`**: closes the chronic
`xTaskCreate(derp supervisor) failed — heap_free=~11.7K largest=~11.2K
need 12K contiguous` failure that fired on every boot across 3 soaks
(2026-05-11 post-#67, 2026-05-12 morning post-η, 2026-05-12 PM
combined post-perf-trim). Pre-PR the spawn happened AFTER the long-
poll's TLS handshake fragmented the heap below the 12 KiB the task
stack needs; xTaskCreate returned `ESP_ERR_NO_MEM`, the supervisor
never spawned, and ALL DERP-mediated features stayed dead (relayed
DISCO, CallMeMaybe ingestion, the upcoming relay TX path). Fix
mirrors PR #67's pattern: spawn the task EARLY (pre-TLS, heap
pristine) and move the wait-for-first-netmap into the task body so
the actual DERP TLS handshake still happens post-netmap. Pure
code-move + comment-update (60 insertions / 47 deletions, ~0 net
flash change).

**PR-D1 — `feat/derp-outbound-wg-transport-fallback`**: lossless
WG transport via DERP relay when direct UDP looks broken. Adds a
`wg_netif_relay_fn` callback typedef + setter and registers
`tinylink_relay_via_derp` (a thin wrapper over the existing
`derp_client_send_packet`). The TX worker (`wg_netif.c::tx_task_fn`)
decides on each packet:

  1. **Preemptive route**: if path-stale (`now -
     last_transport_recv_us > WG_RX_STALE_THRESHOLD_MS`) AND relay is
     registered, ship via DERP and skip the direct sendto entirely.
     Relay success increments `g.relayed_stale`; failure falls
     through to direct sendto.
  2. **Reactive route**: if direct sendto returns errno != 0 (and we
     didn't already try relay above), try the relay as last resort.
     Increments `g.relayed_errno` on success.

Three new public stats accessors (`wg_netif_get_relayed_stale`,
`_errno`, `_get_relay_errors`) for soak observability. The relay
goes through the callback so wg_netif stays decoupled from
tinylink/derp_client.

Combined effect on the incident scenario:

| Symptom | Pre-DERP-round | Post-DERP-round |
|---|---|---|
| Telemetry gap during Servidor1 WAN flap | 35 min | 0 packets (relay) + ~30 s detection |
| Recovery mechanism | Wait for `PeersChangedPatch[]` (35 min in practice) | CMM via DERP → prepunch new endpoints (seconds) |
| derp supervisor at boot | xTaskCreate fail; DERP path dead | task spawned, login OK, recv loop active |
| `disco_cmms_seen` counter | always 0 | live counter increments per CMM |

Measured impact (PR-D0 + PR-D1, esp32, IDF v5.5.4):
  flash app .text   +0.37 KiB  (728994 → 729382)
  DRAM               +32 B     (148484 → 148516)
  IRAM               0
  total app .bin    +0.39 KiB  (1015145 → 1015533)
  bootloader.bin     0

Smoke validated on hardware (30 min, the production WPA2+PMF AP):
  - 0 panics / asserts / WDT / xTaskCreate fails (3 prior soaks had
    the supervisor xTaskCreate fail; this one didn't)
  - derp supervisor task spawned t=5.9 s + login OK t=16.9 s on
    derp16b.tailscale.com
  - 9 CMMs processed via DERP supervisor (peer Servidor1 actively
    sending CMMs as part of its NAT-punch routine; each CMM triggers
    `cmm punch ping` to the 3 announced endpoints; prober matches the
    pongs; no roam needed because the direct path was already healthy)
  - 361 telemetry packets at 5 s cadence (seq 2..362)
  - 0 RX-stale forced rekeys, 0 path-stale events, single WG session
    survived the entire 30 min (`remote_idx=0x049221a7` constant)
  - 16 successful rekeys (within-session key rotation per WG spec)
  - 130 disco ping↔pong direct
  - 4 W-lines, all benign: 2 early-boot `telemetry sendto errno=-1`
    transients pre-dataplane, 1 normal handshake retry, 1 long-poll
    stream-reconnect (rc=0x0 = clean close)

External validation from peer-side ICMP-over-WG (`ping -c 2755
100.67.60.92` Servidor1 → ESP32 tailnet IP):

```
2755 packets transmitted, 2640 received, 4.17423% packet loss
rtt min/avg/max/mdev = 22.349/136.704/3230.099/97.257 ms
```

95.83 % delivery, RTT min/avg/max 22 / 137 / 3230 ms. The 4.17 %
loss matches the pre-DERP-round ICMP-over-WG baseline (M5 60-min
mega-ping at 3.86 % loss / 154 ms avg); no regression from the
DERP round.

PR-D1's relay path remained dormant during the 30-min soak — direct
UDP stayed healthy so no path-stale event fired. To explicitly
exercise the lossless-during-flap path, force a Servidor1-side UDP
block while the ESP32 is running:

```
# On Servidor1, with $ESP32_WAN known from `tailscale debug netmap`:
sudo iptables -A INPUT -p udp --dport 5815 -s $ESP32_WAN -j DROP
sleep 60
sudo iptables -D INPUT -p udp --dport 5815 -s $ESP32_WAN -j DROP
```

`wg_netif_get_relayed_stale()` should then be > 0 in the next status
dump. That validation is intentionally separated from this round —
the relay code is in place; whether it fires under a forced flap is
left for a follow-up soak.

### sdkconfig perf-trim round (2026-05-12 afternoon)

Five `feat/perf-*` branches landed in one afternoon after the post-η
4-h NAT-rebind soak was cut at t=35 min (clean baseline: 0 panics,
telemetry @ 5 s, PR #75 `KeepAlive:true` confirmed on-wire). The
round targets sdkconfig only — no `.c`/`.h` changes, no API surface
change. Each PR was validated independently by a 60-120 s smoke
(boot + register + initial netmap + ≥5 telemetry @ 5 s + 0 panic /
assert / WDT) on the same production WPA2+PMF AP, then
pushed.

| PR (branch) | Δ flash app | Δ DRAM | Δ IRAM | Other |
|---|---:|---:|---:|---|
| `feat/perf-error-strings-and-assertions` | **−75.6 KiB** | −2.6 KiB (83.78%→82.32%) | −3.4 KiB (79.64%→77.02%) | – |
| `feat/perf-vfs-trim` | −9.4 KiB | 0 | −1.1 KiB | – |
| `feat/perf-bootloader-log-none` | 0 | 0 | 0 | bootloader.bin −8 KiB (27808→19584) |
| `feat/perf-wifi-station-only-no-wpa3` | **−74.6 KiB** | −0.3 KiB | −0.1 KiB | wifi assoc 10s→2.7s |
| `feat/perf-iram-to-flash-moves` | +0.9 KiB | 0 | **−25.9 KiB (79.64%→59.42%)** | – |
| **Combined (projected)** | **−158.7 KiB** | **−2.9 KiB (~82.2%)** | **−30.5 KiB (~56.4%)** | bootloader.bin −8 KiB |

The IRAM relief is the headline: from ~80 % used down to ~56 %
unlocks future work that needs IRAM (a second persistent TLS
connection, selective IRAM_ATTR on hot WG paths, multi-peer state)
without crowding wifi/rtos/lwip.

**`feat/perf-error-strings-and-assertions`** flips three Kconfig
knobs that all attack the panic + error-return path while leaving
panic/abort behaviour itself intact:
- `CONFIG_COMPILER_OPTIMIZATION_ASSERTIONS_SILENT=y` (level 2→1).
  `assert()` still aborts on failure but does not print the message
  + `__FILE__` + `__LINE__` literal. Re-enable to level 2 in a
  "diag" overlay for field repro.
- `CONFIG_COMPILER_OPTIMIZATION_CHECKS_SILENT=y`. ESP_RETURN_ON_ERROR
  and ESP_GOTO_ON_ERROR drop their format-string parameter — error
  goto/return still taken, only the per-callsite log line elided.
  Removes a ~30 KiB cluster of "%s:%d at <fn>" literals scattered
  across IDF + components.
- `CONFIG_ESP_ERR_TO_NAME_LOOKUP not set`. Removes the ~7 KiB
  `esp_err_msg_table[]` rodata; `esp_err_to_name()` now returns
  "UNKNOWN ERROR" plus the hex code, which is still greppable
  against `include/esp_err.h`.
- `CONFIG_HAL_DEFAULT_ASSERTION_LEVEL` follows the compiler level
  via `HAL_ASSERTION_EQUALS_SYSTEM=y`, so the HAL surface inherits
  the new level=1 automatically.

**`feat/perf-vfs-trim`** turns off `VFS_SUPPORT_TERMIOS` and
`VFS_SUPPORT_DIR` (keeps `IO` for newlib stdout and `SELECT` for
lwIP socket select). Audited that tinylink has no `opendir`,
`readdir`, `tcsetattr`, `tcgetattr`, `isatty`, or any other VFS-
TERMIOS/DIR caller. Drops the dispatch tables (~1 KiB IRAM) plus
the backing implementations.

**`feat/perf-bootloader-log-none`** sets `BOOTLOADER_LOG_LEVEL_NONE
=y`. The bootloader's UART chatter (`ets Jul 29 2019…` reset banner,
partition table dump, `boot:` lines, `esp_image: segment` per-
segment load lines) disappears. The bootloader still runs the same
code; only the log prints compile out. Bootloader binary slot is
separate from the app partition so the app .bin is unchanged.
Recovery on a stuck boot is still possible by re-flashing with a
"diag" overlay that flips this back to INFO.

**`feat/perf-wifi-station-only-no-wpa3`** drops three WiFi feature
families that tinylink never exercises (audit: zero hits across
`main/` + `components/` for `WIFI_MODE_AP`, `esp_wifi_set_mode
(WIFI_MODE_AP)`, `softap_start`, `SAE`, `OWE`, `WPA3`):
- `CONFIG_ESP_WIFI_SOFTAP_SUPPORT not set` — removes the AP-side
  state machine (beacon scheduler, AID table, DTIM management on AP
  side, AP-side WPA supplicant, AP-side WPS). The bulk of the
  savings (~65 KiB of code only reachable through
  `esp_wifi_set_mode(WIFI_MODE_AP)`).
- `CONFIG_ESP_WIFI_ENABLE_WPA3_SAE not set` — drops the SAE-PWE
  Dragonfly + SAE-H2E handshake variants (~10 KiB). The production
  AP is WPA2-PSK-SHA256 + PMF, not WPA3-Personal.
- `CONFIG_ESP_WIFI_ENABLE_WPA3_OWE_STA not set` — drops the OWE
  handshake (open networks with encryption). Tinylink never
  associates to open APs.

Side effect: WiFi assoc is faster post-trim (2.7 s vs ~10 s in the
post-η baseline) because there's less init code to walk.

**`feat/perf-iram-to-flash-moves`** trades 0.9 KiB of net flash for
25.9 KiB of IRAM by moving never-from-cache-disabled-ISR code paths
into flash-XIP:
- `CONFIG_ESP_WIFI_RX_IRAM_OPT not set` — biggest single mover
  (~15 KiB). WiFi RX path runs from flash. Documented cost: WiFi
  RX throughput drops a few percent on the first call after a quiet
  window (flash cache miss). Tinylink's load (1 Hz telemetry +
  ~6/min long-poll inbound + WG handshake every ~85 s) is 3 orders
  of magnitude below the WiFi ceiling — invisible.
- `CONFIG_FREERTOS_PLACE_FUNCTIONS_INTO_FLASH=y` — vTaskSwitchContext
  / xQueue* / xSemaphore* into flash. Safe: tinylink never calls
  FreeRTOS from a cache-disabled ISR, and SPI flash auto-suspend is
  off (no IRAM-only critical sections).
- `CONFIG_RINGBUF_PLACE_FUNCTIONS_INTO_FLASH=y` — no ISR
  producer/consumer for any RingBuffer in tinylink (`esp_event`
  queue's producer is a regular task).
- `CONFIG_LIBC_LOCKS_PLACE_IN_IRAM not set` — newlib lock helpers
  leave IRAM. Same justification: no cache-disabled ISR mutates
  newlib state.

**Skipped after measurement** (the optimization research had
suggested these, but the build proved them wrong or harmful for
this target):
- `CONFIG_COMPILER_SAVE_RESTORE_LIBCALLS=y` — Kconfig does NOT
  exist in IDF v5.5.4 for Xtensa LX6. It's a GCC RISC-V flag
  (`-msave-restore`) only relevant for ESP32-C3/C6.
- `CONFIG_MBEDTLS_PEM_WRITE_C not set` — Δ = 8 B (noise). Section
  GC already strips PEM_WRITE because the cert-bundle path only
  needs PEM_PARSE.
- `CONFIG_MBEDTLS_ERROR_STRINGS not set` — Δ = 0. `nm tinylink.elf`
  shows zero references to `mbedtls_strerror`; the table is
  already dead-stripped by section GC.
- `CONFIG_LOG_MAXIMUM_LEVEL=ESP_LOG_WARN` — IDF's Kconfig clamps
  `LOG_MAXIMUM_LEVEL_X` with `depends on LOG_DEFAULT_LEVEL < N`,
  so with `DEFAULT=INFO` the MAXIMUM is already 3. The only real
  win is lowering DEFAULT to WARN, which strips every `ESP_LOGI`
  call site — and breaks tinylink's serial-grep smoke (no more
  "tinylink up", "telemetry tx seq", "netmap (initial)"). Deferred
  until the smoke can verify operation via Servidor1 tcpdump
  instead of UART logs.

A 4-hour soak with the COMBINED set is the remaining validation.
Each PR was 60-120 s smoke individually; cross-PR interaction is
unlikely (no .c changes, no API surface) but unverified.

### WG persistent keepalive + long-poll `KeepAlive:true` (2026-05-12)

Two upstream-tailscale alignment fixes for keepalive primitives at
different layers (WG data plane + control-plane long-poll).

**WG persistent keepalive originator** (`wg_netif.c`). Pre-PR tinylink
relied entirely on the peer to keep the upstream NAT mapping warm:
peer's keepalives flowed in, ours never went out unless we had data.
In normal operation the 5 s telemetry cadence keeps the mapping warm,
but if telemetry pauses (sensor disabled, I²C stall, app paused) the
mapping expires after ~30-60 s of CGNAT idle and the next packet is
silently dropped at the peer's upstream NAT until our path-stale
machinery kicks in 30 s later. Matches the typical wireguard.conf
`PersistentKeepalive=25` recommendation.

- New constant `WG_PERSISTENT_KEEPALIVE_MS = 25000`.
- New field `g.last_tx_us` (int64, 8 B BSS) updated by every successful
  `wg_netif_send_plaintext`.
- `wg_netif_send_plaintext` now accepts `pkt=NULL, len=0` and wraps
  encrypt+enqueue under the existing `g.lock` mutex — required because
  the rx_task-driven keepalive path becomes a SECOND writer to
  `g.transport.send_counter`, which is read-modify-written and NOT
  atomic on ESP32-LX6.
- Rx_task tick triggers the keepalive when `state == UP &&
  now - last_tx_us > 25 s`.

Mutex cost: ~1 µs per send (negligible vs ChaCha20 of ~25 µs / 1.4 KB).
No new threads, no new heap, +8 B BSS.

**Long-poll `KeepAlive:true`** (`mapreq.c`). Pre-PR the MapRequest body
omitted the `KeepAlive` field (Go default `false`). Upstream sets
`KeepAlive:true` on every MapRequest (direct.go:1078) to request
periodic server-emitted KeepAlive frames on the long-poll stream — an
application-layer liveness signal beyond TCP keepalives. Tinylink's
existing parser already handles `KeepAlive=true` frames
(`mapreq.c:746-799`); only the request flag was missing. One-line
change.

Smoke validation (`/tmp/tinylink_pr_eta_smoke_2026-05-12.log`):
0 panics / 0 errors / boot + session-up / 5 telemetry tx in 35 s
(5 s cadence preserved) / 0 keepalive sends (expected — telemetry
keeps the NAT mapping warm) / 2 server-emitted KeepAlive=true frames
received on the long-poll (validates the new request field worked
end-to-end without breaking the response parser).

The keepalive path is exercised in operation only when telemetry pauses
for more than 25 s. The user's 4-hour soak will confirm under realistic
conditions; a forced test would be disabling
`CONFIG_TINYLINK_TELEMETRY_ENABLE` for a build.

### Endpoint-updater exponential backoff (2026-05-12)

Closes the "fixed 3 s retry" gap surfaced by the 2026-05-12
comparative audit (Agent C against upstream
`controlclient.Auto.updateRoutine`). Pre-PR behavior: any failure of
`ts2021_connect` or `mapreq_push_endpoints` slept exactly
`TINYLINK_EP_PUSH_ERR_BACKOFF_MS = 3000 ms` before re-enqueueing —
sustained server unreachability meant 200 connect attempts in 10
minutes, hammering the unreachable host with no headroom.

Replace with an exponential capped backoff modeled on upstream
`auto.go:57` `backoff.NewBackoff("updateRoutine", c.logf,
30*time.Second)`:

- Base: `TINYLINK_EP_PUSH_ERR_BACKOFF_BASE_MS = 1000` ms.
- Cap:  `TINYLINK_EP_PUSH_ERR_BACKOFF_MAX_MS  = 30000` ms.
- On each consecutive failure (either failure path), double until
  hitting the cap.
- On first success after one or more failures, reset to base —
  matches `bo.Reset()` (auto.go:91-94) so a fresh outage starts the
  ramp over.

Result: in a 10-minute server outage the device now spends roughly
`1 + 2 + 4 + 8 + 16 + 30·N` seconds across retries (≈ 20 attempts)
instead of 200. The fastest path back to a healthy state on a
transient blip is unchanged (1 s — actually faster than the pre-PR
3 s).

Cost: +4 bytes BSS (the int counter). No new logs in steady state
(only logs on failure with the current backoff value).

Smoke validation (`/tmp/tinylink_pr_zeta_smoke_2026-05-12.log`):
0 panics, 0 errors, telemetry 5 s cadence preserved. Behaviour
under sustained outage is not yet measured — full validation is
the user's 4-h soak.

What this PR does NOT do (deferred):
- The CMM endpoint freshness cache (Agent B item #12) — marginal
  benefit for the single-peer model (CMM endpoints merge into the
  next netmap update), defer until a multi-peer scenario surfaces.
- `trustBestAddrUntil` analog (Agent B item #8) — overlaps with
  the RX-stale watchdog for tinylink's always-transmitting-telemetry
  workload, defer.

### DISCO outbound prober + tx-id binding (M3 step 3, 2026-05-12)

Closes deferred item #5 from the 2026-05-10 security audit. Pre-PR
behavior: `handle_disco_direct` roamed `g.peer.peer_endpoint_*` on
EITHER an inbound PING or PONG, gated only by the DiscoKey match and
the post-decrypt `disco_replay_check_and_record` nonce window (PR
#58). Upstream tailscale never accepted a PING as a roam trigger;
its `endpoint.handlePongConnLocked` (`endpoint.go:1706-1798`) is
keyed on a `sentPing` map populated when the local node *sent* the
corresponding probe — a Pong whose txid isn't there returns false
and no state changes.

This PR ports that primary control to tinylink:

- **New `disco_prober.{c,h}`** module. 16-entry table of
  `{txid, dst_v4_be, dst_port, sent_us, valid}` (~512 B BSS). On
  ESP-IDF the table is protected by a `portMUX_TYPE` so the
  supervisor task (recording records) and the wg_rx task (looking
  up + removing on inbound pong) don't tear slots mid-update. Host
  build uses no-op locks (single-threaded). Eviction is LRU with a
  fresh-entries-only cap: an in-flight slot is evicted only when no
  free or expired slot is available.

- **`tinylink.c`**: every successful `sendto` in
  `prepunch_pings_to_peers` and `send_disco_pings_to_cmm_endpoints`
  now records the outbound txid via `disco_prober_record`.

- **`wg_netif.c::handle_disco_direct`**:
    - PING branch: sends the sealed PONG reply as before but no
      longer roams `g.peer.peer_endpoint_*`. Replying to a ping
      remains useful (lets the peer learn that our AddrPort works)
      but the roam decision is deferred to the round-trip pong.
    - PONG branch: now gated by `disco_prober_match_and_remove`.
      A pong whose txid is not in the table is dropped silently;
      a fresh match removes the entry and triggers the existing
      roam + fast-INIT logic.

- **Deletes `disco_replay.{c,h}` + `test_disco_replay.c`**. The
  txid-table is a strictly stronger primary control: a replayed
  pong with no matching outstanding ping fails the `match_and_remove`
  check. (PR #58's window was defense-in-depth post-decrypt against
  replayed pings; with PING-roam removed the window has no remaining
  consumer.)

Net BSS: -2 560 bytes (-3 072 disco_replay + +512 prober). Flash:
+~290 B for the new module. CMakeLists / tools/test/Makefile
updated to match.

End-to-end validation
(`/tmp/tinylink_pr_delta_smoke_2026-05-12.log`): boot prepunch sends
11 pings across 3 peers, peer responds with a pong whose txid
matches the original `txid=960459a3..` prepunch, prober matches and
removes the entry, would-have-roamed but src == current endpoint so
no log. 0 panics, 0 errors, telemetry 5 s cadence preserved.

Host KAT 464 → 466 (16 new prober tests in
`tools/test/test_disco_prober.c` covering roundtrip, multi-txid,
timeout, LRU eviction, unknown txid, NULL safety; 14 deleted
`disco_replay` tests).

### Control-plane key bootstrap: explicit production profile (2026-05-12)

Closes deferred item #6 from the 2026-05-10 security audit. New
`TINYLINK_CONTROL_PROFILE` Kconfig choice:

- **Custom / development** (default): legacy behavior, empty
  `_FALLBACK_HEX` allowed → first boot does TOFU via
  `GET /key?v=100`. Suitable for Headscale / development.
- **Official / production**: a `_Static_assert` in `control_key.c`
  rejects builds with empty / wrong-length
  `CONFIG_TINYLINK_CONTROL_PUB_FALLBACK_HEX` at compile time, so
  production firmware cannot silently fall through to TOFU.

New overlay `sdkconfig.defaults.prod.example` documents the
discovery flow (curl /key?v=100, strip `mkey:` prefix, paste 64 hex)
and the canonical build invocation. Runtime path
(`parse_fallback`, `control_key_get`) unchanged — the production
profile is purely a compile-time gate on what hex value can ship.

Negative test verified: setting OFFICIAL profile with an empty
fallback fails the build with

    control_key.c: error: static assertion failed:
      "CONFIG_TINYLINK_CONTROL_PROFILE_OFFICIAL requires
       CONFIG_TINYLINK_CONTROL_PUB_FALLBACK_HEX to be exactly
       64 hex chars."

Smoke validation (`/tmp/tinylink_pr_epsilon_smoke_2026-05-12.log`):
0 panics, boot picks up pin from NVS unchanged.

### DISCO AEAD CPU-DoS defense (2026-05-12)

Closes the deferred item #4 from the 2026-05-10 security audit
(`reference_tinylink_security_audit_2026_05_10`). Pre-#58 audit raised
that an attacker who learned our public AddrPort could flood DISCO
frames sealed by arbitrary DiscoKeys; each frame forced our recv path
to run Curve25519 + HSalsa20 + XSalsa20 + Poly1305 (~5-10 ms per
frame on Xtensa LX6) before the existing roam-allowed gate dropped
the frame. PR #58's `disco_replay.c` mitigated replay-of-captured
frames but did NOT mitigate fresh-nonce floods because those never
hit the replay window — every frame still paid the full AEAD cost.

Two layered defenses, modeled on upstream tailscale
`wgengine/magicsock/magicsock.go::handleDiscoMessage`:

- **Pre-AEAD DiscoKey gate** (`wg_netif.c::handle_disco_direct`).
  Before invoking the codec, compare `frame[6..37]` (cleartext
  senderDiscoPub) against `g.peer.peer_disco_pub` when we know the
  peer's DiscoKey. Mismatch → drop pre-crypto. Upstream's analog is
  `c.peerMap.knownPeerDiscoKey(sender)` at
  `magicsock.go:2170-2177` which gates everything behind a
  netmap-derived allow-list. Reduces the per-frame attacker budget
  from "any unknown sender forces ~5-10 ms of CPU" to "must already
  be in our netmap and present the right DiscoKey".

- **Cached NaCl-box shared key K** (`crypto/nacl_box.{c,h}`,
  `wg_netif.c`). Add a new pair of functions
  `nacl_box_compute_shared` + `nacl_box_open_after_shared` that split
  the per-frame cost: the X25519 + HSalsa20 step is amortized once at
  `wg_netif_start` and the K = HSalsa20(X25519(my_priv, peer_pub),
  0^16) is cached in `g.peer_disco_shared_k`. The hot path then
  only runs XSalsa20 + Poly1305 per inbound DISCO frame. Models
  upstream `magicsock.discoInfoForKnownPeerLocked` at
  `magicsock.go:2631-2642` which lazily caches
  `box.Precompute(peer)` per known DiscoKey. Saved CPU per direct
  inbound: ~5-10 ms on the Xtensa LX6 (Curve25519 + HSalsa20 vs the
  ~1-2 ms of XSalsa20 + Poly1305 alone).

Drive-by improvement: `nacl_box.c` no longer `malloc`s its
keystream/tag buffer. Stack-resident `NACL_BOX_STREAM_BUF` (288 B)
covers every legitimate inner plaintext (DISCO CMM ≤ 146 B, EarlyNoise
~96 B). This removes a heap-fragmentation surface (after hours of
nghttp2+mbedtls churn the heap fragments and `malloc(146+32)` can
return NULL → false-positive auth failure that drops legitimate
DISCO frames) and removes two heap ops per inbound DISCO. Worst-case
RX stack is unchanged (still well under the 8 KiB budget).

API additions (non-breaking):
- `nacl_box_compute_shared(K, peer_pub, my_priv)` — expose
  `box_beforenm`.
- `nacl_box_open_after_shared(m, c, clen, nonce, K)` — opens with
  precomputed K.
- `disco_open_with_shared(pt, ..., shared_k)` — parallel to
  `disco_open` taking K.
- `disco_handle_recv_with_shared(...)` — parallel handler taking K.

Existing `nacl_box_open` / `disco_open` / `disco_handle_recv` still
work and now internally compose on top of the with_shared variants —
host KAT 452 → 462 (10 new equivalence assertions in `test_disco.c`).

Net cost: ~+500 B flash. +32 B BSS (cached K). No heap allocs on
the RX hot path. Smoke validation
(`/tmp/tinylink_pr_gamma_smoke_2026-05-12.log`): 0 panics, 11 DISCO
ping→pong roundtrips, 0 spurious "drop DISCO from unknown" (peer's
real DiscoKey passes the gate), telemetry 5 s cadence preserved.

What this PR does NOT do (deliberate split):
- It does NOT extend the pre-AEAD gate to the DERP-relayed path
  (`handle_disco_relayed` in `tinylink.c`). That path receives CMM
  frames from peers we are not WG-connected to (e.g. laptop in the
  netmap announcing endpoints) — gating it requires plumbing the
  netmap peer set into the relayed handler. Deferred to a follow-on PR.
- It does NOT yet remove `disco_replay.c`. The replay window still
  guards against replayed legitimate-peer frames; M3-step-3 (outbound
  prober + tx-id table) would obsolete it but is a bigger PR.

### Recovery after peer NAT rebind (2026-05-11)

Four commits fixing a "sometimes the device doesn't reconnect after
servidor1 reboots" pattern. Forensics in
`/tmp/tinylink_capture_2026-05-11_validate_v2.log` (pre-fix capture)
showed three independent failure modes stacking on the same trigger
(peer's outbound NAT mapping rotating during a brief outage):

1. **Endpoint-push `xTaskCreate` failed on fragmented heap.** After
   hours of operation the legacy
   `tinylink_endpoint_push_async` couldn't find a contiguous 24 KiB
   block to spawn its one-shot ts2021+push task. The push was dropped
   silently; the control plane kept the device's stale public AddrPort
   and the peer kept sending WG to a NAT mapping that no longer routed
   to the WG socket. Pattern reproduced at uptime 2716 s:
   `stun re-probe: endpoint changed :60697 → :40959` immediately
   followed by `endpoint_push: xTaskCreate failed`.
2. **Peer-endpoint selection sticky on stale.**
   `wg_dataplane.c::pick_peer_endpoint` selects the first public
   candidate from the peer's netmap-advertised endpoint list. After
   the peer's tailscale rebound to a new outbound port, the control
   plane often kept the stale entry at index 0 for a while; the device
   then hammered handshake INITs at the dead AddrPort indefinitely
   (60 s rekey budget + 60 s cold-handshake budget + 30 s backoff,
   repeating). LAN-direct (`192.168.1.x:41641`) was usually in the
   same list but never tried because the first public matched.
3. **wg_tx stack overflow at the moment of recovery.** When a
   handshake finally landed on a working endpoint, the first
   legitimate packet through the now-UP transport tripped a stack
   overflow in the wg_tx worker: `wg_netif: session up` immediately
   followed by `***ERROR*** A stack overflow in task wg_tx`
   + SW_CPU_RESET. The 4 KiB stack was marginal pre-#65 and
   insufficient post-#65 (per-component -O2 inlines more aggressively
   in the sendto → WiFi-TX chain). WG_TX_QUEUE_LEN=3 rules out a
   recovery-flood story; the crash fires on the first send.

**Fix (PR #66, 4 commits on branch `fix/endpoint-push-persistent-task`):**

- **Persistent endpoint-updater task** (`tinylink.c`). Replaces the
  one-shot `xTaskCreate` per re-probe with a single persistent worker
  signaled via semaphore + monotonic generation counter. Coalesces
  rapid concurrent triggers (multiple STUN re-probes during a flap
  fire only one push). Pattern mirrors upstream tailscale
  `controlclient.Auto.updateRoutine` in `auto.go:55-99`. Static
  allocation (`xTaskCreateStatic` with BSS-backed stack/TCB) so the
  spawn-vs-heap-fragmentation failure mode is eliminated entirely.
  Documents the `s_conn == NULL` path: if long-poll hasn't yet
  established the control-plane channel, the worker re-enqueues and
  waits (no fresh TLS handshake while the network path is unhealthy).
- **DISCO-driven path probe on transport-stale** (`wg_netif.c` +
  `wg_netif.h`). New callback fires from rx_task when WG transport
  has been silent past `WG_RX_STALE_THRESHOLD_MS` (30 s) AND the
  cooldown (`WG_PATH_PROBE_COOLDOWN_MS` = 10 s) has elapsed.
  Tinylink's handler runs `prepunch_pings_to_peers` against the
  latest known peer endpoints, sending sealed DISCO pings to all of
  them. The peer's pong from a different AddrPort is roamed by the
  existing `handle_disco_direct` PONG branch — so the next rekey or
  cold-handshake INIT lands on a live address instead of hammering
  the stale one for the full handshake budget. Modeled on upstream
  `wgengine/magicsock/endpoint.go::addrForSendLocked` +
  `setBestAddrLocked`: DISCO pong is the canonical path-liveness
  signal, not WG handshake.
- **wg_tx stack 4 KiB → 8 KiB**. Match `WG_RX_TASK_STACK_BYTES`,
  absorb the -O2 frame growth. +4 KiB permanent RAM cost.
- **Static-allocation + shrunk peers cache**. The persistent task's
  stack lives in BSS via `xTaskCreateStatic`, NOT in the DRAM heap
  arena that long-poll's nghttp2 + mbedtls draws from at boot. The
  path-stale callback caches `tl_peer_t[TL_MAX_PEERS]` (~1 KiB) not
  the full `tl_netmap_t` (~7.5 KiB; `derp_regions[28]` dominates)
  so total BSS impact fits WiFi init's contiguous-DRAM budget.

Net cost: ~13 KiB BSS + ~80 B heap (semaphore) + ~+4 KiB on wg_tx
task. Net runtime allocation: zero — once boot completes, neither
the persistent task nor the path probe touches the allocator.

The DERP-relay fallback that upstream tailscale's `addrForSendLocked`
provides (send to both direct + DERP while trust expires) is NOT in
this PR — it depends on M5-step-3 work (wiring DERP-relayed traffic
back into wg_demux from the supervisor task). The path-stale probe
already cuts recovery from ~9 min to <10 s in the validation
capture, so the DERP fallback is a longer-tail enhancement.

### Performance + power round (2026-05-10)

Five consecutive PRs took the firmware from the M7-close baseline to a
constant-time, light-sleep-managed, QIO@80, -O2 build. Aggregate cost
~+13 KiB flash; 26 % of the app partition still free. RAM unchanged.
The 60-min mega-ping regression gate (3.86 % loss / 154 ms avg from
M5) is preserved on every PR; on-device captures show 0 bcn_timeout,
0 wifi disconnects, 0 panics, and exact 5 s telemetry cadence after
each flash.

- **`-O2` per-component (PR #65, commit `86c04d3`).** Override the
  global `CONFIG_COMPILER_OPTIMIZATION_DEBUG=y` (`-Og`) for the
  perf-critical components only via
  `target_compile_options(${COMPONENT_LIB} PRIVATE -O2)`:
  `components/tinylink` (WG transport, ChaCha20-Poly1305, Curve25519,
  BLAKE2s, HKDF, DISCO/STUN/DERP codecs, netif fast path),
  `main` (app_main + app_wifi + app_nvs), and the IDF `mbedcrypto`
  library target (mbedtls's symmetric/asymmetric primitives;
  `mbedtls` + `mbedx509` left at default — bulk of their code is
  parsing/validation on cold TLS paths, and HW SHA/AES/MPI paths are
  already enabled separately in sdkconfig.defaults). Everything else
  (lwIP, esp_wifi, esp_phy, bootloader) stays at the global default,
  which scopes the documented toolchain hangs around certain lwIP
  files at -O2 out of the build. Drive-by fix in
  `main/app_wifi.c`: -O2 enables `-Wstringop-truncation` which trips
  on `strncpy(dst, src, sizeof(dst))` for the SSID/password load even
  though `app_nvs_read_str()` guarantees a NUL-terminated src.
  Replaced with `memcpy + strnlen` (bounded copy, zero-padded tail
  from the `{0}` initializer). Cost: +2.3 KiB flash from more
  aggressive inlining/unrolling.

- **`FREERTOS_HZ` 1000 → 100 (PR #64, commit `e19ccb3`).** The IDF
  default 1 ms tick is overkill for tinylink — no code path uses
  sub-100 ms delays. Lower tick-ISR overhead and deeper tickless idle
  entries. Audited before flipping: every `pdMS_TO_TICKS(N)` callsite
  in `components/tinylink/src` + `main/` uses N ≥ 100 ms (TMP117
  probe 500, TELEMETRY_PERIOD 5000, REGISTER_RETRY 30000,
  STUN_REPROBE 300000, derp-supervised backoff base, `step_ms=100`,
  plus literals 100/500/2000/8000/30000), 0 raw integer tick
  arguments to `vTaskDelay` / `xQueue*` / `xSemaphoreTake` in our
  code, 0 references to `configTICK_RATE_HZ` / `portTICK_PERIOD_MS`.
  Cost: +128 B flash (symbol-table variance only).

- **Flash mode `QIO@80MHz` (PR #63, commit `28cb49b`).** Flip
  `CONFIG_ESPTOOLPY_FLASHMODE_DIO`+`FLASHFREQ_40M` to
  `_QIO`+`FLASHFREQ_80M`. Per the WROOM-32E datasheet Table 17
  (Espressif v2.0 oct-2025), the integrated flash is guaranteed at
  80 MHz FC "through design and/or characterization" — pre-
  characterized by Espressif for this configuration, so no soak
  required for this specific module. Boot log on this device
  (rev v3.1) confirms `qio_mode: Enabling default flash chip QIO` +
  `SPI Speed: 80MHz` + `SPI Mode: QIO`; the "default flash chip QIO"
  path means the bootloader matched the chip via the fallback entry
  in IDF's `bootloader_flash_qe_support_list_default`
  (`flash_qio_mode.c:48` in v5.5.4), known-good for GigaDevice /
  FM25Q32 / BY25Q32. Effective flash-read bandwidth goes from
  ~40 Mbit/s (DIO@40, quad SPI lanes idle) to ~320 Mbit/s peak
  (QIO@80, all 4 lanes saturated for reads). Cost: −144 B flash
  (header bits change, no code change).

- **`esp_pm_configure` + `WIFI_PS_MIN_MODEM` (PR #62, commit
  `c63ce2c`).** Enable runtime light-sleep tickless idle by calling
  `esp_pm_configure(.light_sleep_enable=true, max=240, min=80)`
  AFTER `app_wifi_wait_connected()`, plus
  `esp_wifi_set_ps(WIFI_PS_MIN_MODEM)` in `app_wifi_start()`. IDF
  source review (`esp_pm/pm_impl.c:561, :829`) proved that
  `CONFIG_PM_ENABLE=y` + `CONFIG_FREERTOS_USE_TICKLESS_IDLE=y` alone
  were inert: without `esp_pm_configure(light_sleep_enable=true)`,
  `s_light_sleep_en` stays false, `pick_mode()` never returns
  `PM_MODE_LIGHT_SLEEP`, and `vApplicationSleep` short-circuits via
  `should_skip_light_sleep()`. The post-wait_connected ordering is
  critical — calling `esp_pm_configure` before assoc reproduces the
  disconnect-retry-loop seen in the previous perf round (the AP
  kicks the client because tickless idle puts the chip to sleep
  mid-AUTH/ASSOC, which the AP reads as missed beacons). Also
  confirmed empirically that `CONFIG_ESP_WIFI_SLP_IRAM_OPT`
  (auto-selects `PM_SLP_DEFAULT_PARAMS_OPT`) breaks initial
  association on WPA2-PSK+PMF AP regardless of any
  `esp_pm_configure` call — flag stays disabled in
  `sdkconfig.defaults` until A/B on a less strict AP. Cost:
  +2.2 KiB flash (esp_pm + sleep_modem infrastructure).

- **Constant-time `curve25519-donna` (PR #61, commit `dd6427a`).**
  Swap TweetNaCl-derived X25519 reference impl for
  `agl/curve25519-donna` (BSD-3, Google, ~860 LoC 1:1 upstream).
  Donna is the canonical constant-time 32-bit X25519 and is the
  right fit for Xtensa LX6. Motivation: the long-term MachineKey
  private key feeds every ts2021 Noise IK handshake (DH e/s and s/s)
  and every WG `handshake_init` (DH e/s, s/s). TweetNaCl's
  Montgomery ladder uses `sel25519` (constant-time cmov), but its
  M/S limb arithmetic has data-dependent timing in the carry path
  that has not been audited against the modern timing-channel
  literature. `curve25519.c` becomes a 70-line shim that delegates
  `scalarmult` to `curve25519_donna()` and keeps clamping +
  low-order rejection + keypair + derive_pub helpers; API
  unchanged. RFC 7748 §5.2 (two single-scalarmult vectors) + §6.1
  (DH round-trip Alice↔Bob) pass in `test_curve25519`; full host
  KAT battery 452 OK / 0 FAIL (matches post-#58 baseline). Cost:
  +8.6 KiB flash (~+0.7 %), constant-time MachineKey scalarmult on
  every Noise IK / WG handshake. The mbedTLS HW-MPI alternative was
  rejected after IDF source review: only `MBEDTLS_MPI_MUL_MPI_ALT`
  applies on ESP32 (`ESP_MPI_USE_MONT_EXP` keeps `exp_mod` in SW
  because IDF docs the ESP32 RSA peripheral as "slow for public key
  ops"), and no `_MXZ_ALT` hooks for the Montgomery-curve operations
  are defined in `port/mbedtls/esp_config.h` — the win vs donna
  pure-C would be small and would cost `MBEDTLS_ECP_C` + `_ECDH_C`
  flash.

### Security
- **DISCO replay window — fixes WireGuard endpoint hijack DoS.** NaCl
  box (XSalsa20-Poly1305) is a stateless AEAD: `nacl_box_open(peer_pub,
  my_priv, nonce, ct)` is deterministic. `wg_netif::handle_disco_direct`
  used a successful `disco_open` plus a DiscoKey match as sufficient
  authorisation to roam `g.peer.peer_endpoint_*` to the source AddrPort
  of the inbound frame, applying both to PING (line ~471) and PONG
  (line ~502) branches under the same `roam_allowed` gate. An attacker
  who passively captured one DISCO PING or PONG (peer→tinylink) could
  replay the bytes from a spoofed/owned source AddrPort and force the
  WireGuard transport target to that AddrPort — black-holing outbound
  WG transport, while the rx_task source filter (`wg_netif.c:556-561`)
  silently dropped legit peer's WG packets from the original AddrPort.
  Capture surface includes both peer-initiated PINGs AND peer-side
  PONGs answering tinylink's own prepunch/CMM PINGs (which fire on
  every netmap arrival), so capture windows recur ~1-2/min in steady
  state. Fix: new `disco_replay.{c,h}` module — sliding window of last
  128 nonces seen on inbound DISCO frames (~3 KiB BSS).
  `handle_disco_direct` consults it post-decrypt, before any side-effect
  (no roam, no Pong emit on replay). Host KAT in
  `tools/test/test_disco_replay.c` covers first-arrival, immediate
  replay, distinct-non-collide, ring-buffer eviction, and reset
  semantics. On-device verified with 30 s of normal traffic
  (peer 203.0.113.5:3176 + 192.168.1.38:41641 LAN endpoint,
  ~2-3 PING→Pong/s, all unique txids → all unique nonces → zero false
  positives).
- **`parse_keyed_hex` partial-write hardening (mapreq.c).** On a
  malformed hex nibble at position `k>0`, the parser previously wrote
  bytes `0..k-1` to the output buffer before returning
  `ESP_ERR_INVALID_ARG`. The "Key" → `peer->node_pub` call site at
  `parse_one_peer` ignores the return value, so a malformed control-
  plane MapResponse could land attacker-hex-prefix bytes into the
  WireGuard static peer pubkey. (Mitigated upstream by Noise IK auth
  to the control plane, but defense-in-depth costs nothing.) Now
  decodes into a scratch buffer and `memcpy`s into the caller-provided
  output only on full success.
- **`auth_key` memzero hardened (tinylink.c).** Replaced the post-use
  `memset(auth_key, 0, sizeof(auth_key))` with
  `mbedtls_platform_zeroize` so the compiler cannot eliminate the zero
  as a dead store on a no-longer-read buffer.
- **`register_emit` refuses truncated responses (register.c).** The
  `h2_drive_request` path silently latches
  `conn->h2_resp_overflow=true` when `/machine/register` answers with
  more than `RESPONSE_BUF-1` bytes (`h2_client.c:163-171`). The
  previous code parsed the truncated JSON, where attacker-shaped
  truncation could yield a misleading `MachineAuthorized` verdict.
  Now the overflow flag is checked before `cJSON_Parse` and the
  request is failed with `ESP_ERR_INVALID_RESPONSE`.

### Added
- **RX-stale watchdog + indefinite handshake-burst backoff.** Closes the
  "peer restart silent black-hole" gap that the existing age-based
  proactive rekey at session_age=110 s did NOT cover, plus the
  follow-on "permanent FAILED state" that a long peer outage triggered.
  - `wg_netif.c::handle_transport` now stamps
    `g.last_transport_recv_us` on every successful WG transport decrypt
    (including zero-length keepalives — the watchdog cares about
    session liveness, not payload direction). Initialized at
    `session up` and `session rekeyed` so a fresh session has a 30 s
    grace before the watchdog can fire.
  - rx_task tick: if state == UP and no transport decrypt in
    `WG_RX_STALE_THRESHOLD_MS = 30000`, force a rekey via the same
    make-before-break path as the proactive rekey. Catches "peer
    restarted, our transport keys are now garbage to the peer's fresh
    process" scenarios that the age-based rekey would only notice up
    to 110 s late.
  - **`WG_NETIF_FAILED` is no longer terminal.** Pre-fix, after the
    handshake retry budget (12 × 5 s = 60 s) exhausted, the firmware
    transitioned to `WG_NETIF_FAILED` permanently — required an ESP32
    reboot to recover from a peer outage longer than 60 s. Now,
    exhaustion logs `W handshake budget exhausted ... backing off Ns
    before next burst (peer may be rebooting)`, sleeps
    `WG_HANDSHAKE_BACKOFF_MS = 30000`, and starts a fresh burst.
    Repeats indefinitely. Recovery is fully autonomous regardless of
    peer outage length. The `WG_NETIF_FAILED` enum value is retained
    for forward compat / external-API stability but is unreachable in
    current code.
  - Empirical validation, `sudo reboot` of Servidor1 (~216 s downtime
    incl. BIOS+kernel+services):
      - Pre-fix (E.1): watchdog detected, rekey budget exhausted,
        cold-handshake budget exhausted, state = FAILED, telemetry
        `sendto failed errno=-1` continuous. Required ESP32 power-cycle.
      - Post-fix (E.2): proactive rekey exhausted at firmware time
        t=275 s → backoff 30 s → new burst at t=307 s → `session up`
        at t=335 s (attempt 6 of new burst). 27 telemetry packets lost
        during ~130 s observable outage; cadence resumed at seq=63
        within 4.3 s of `session up`. Zero ESP32 intervention.

### Added
- **Pre-punch on netmap-receive + WG endpoint roaming via DISCO.** Two
  coupled changes that together close the cold-start "direct connection
  not established" QoL gap (the first 3-DERP-rounds-then-direct
  observation in `docs/ROADMAP.md`).
  - On every non-KeepAlive netmap arrival,
    `prepunch_pings_to_peer_endpoints` (in `tinylink.c`) sends a sealed
    DISCO ping to every v4 endpoint advertised for every peer. This
    opens or refreshes our NAT mapping proactively, so the very first
    inbound packet from any peer finds an open path instead of the
    closed one that was the symptom previously. Boot evidence: 11 pings
    fan-out across 3 peers ~1.5 s after `netmap (initial)`; Servidor1
    starts replying with direct DISCO pongs ~9 s after that.
  - `handle_disco_direct` (in `wg_netif.c`) now promotes the *src*
    AddrPort of any DISCO ping/pong sealed by the WG peer's DiscoKey to
    `g.peer.peer_endpoint_v4_be`+`peer_endpoint_port`. Prior code only
    accepted `wg_netif_update_peer_endpoint` from netmap-driven
    `pick_peer_endpoint` — the netmap-picked address is often a stale
    public NAT mapping, so peer-side ICMP echo requests came in via
    direct UDP but our echo replies went to the netmap endpoint and got
    dropped or DERP-relayed. The roam migrates WG transport to the
    verified-working AddrPort. Gated by DiscoKey: only frames from the
    WG peer's DiscoKey trigger roaming, so other Tailscale peers in the
    netmap (e.g. a laptop with its own NodeKey) cannot flap our WG
    transport target.
  - To enable the gate, `struct wg_netif_peer_config` gained
    `peer_disco_pub[WG_KEY_LEN]` + `has_peer_disco_pub`; sourced from
    `tl_peer_t::disco_pub` in `wg_dataplane.c`.
  - Empirical results (Servidor1 → ESP32 ICMP, 38-min mega-ping
    n=2301): 4.95 % loss, 23 ms min RTT, 147 ms avg, 2071 ms max,
    170 ms mdev. Compare to prior IS_PPP+no-prepunch baseline: 4.2 %
    loss, 156 ms avg, 60 ms mdev (n=71, ~1 min). Compare to no-IS_PPP
    without prepunch (C.9, n=3445, 60 min): 3.86 % loss, 154 ms avg,
    243 ms mdev, 4847 ms max. Net effect: avg RTT slightly lower
    (direct UDP latency vs DERP+) and max RTT cut by 57 % vs the
    pre-prepunch 60-min run.
  - 30-min firmware-side capture during the mega-ping shows: 0 panics,
    0 `tx queue full`, 0 `sendto failed` (steady state), 0 `endpoint
    roam` events after boot lock-on (gate keeps the endpoint stable),
    667 successful DISCO direct pong exchanges with Servidor1, 16
    successful proactive rekeys, 360 telemetry tx (5 s cadence
    preserved across all rekey cycles).

### Changed
- **WG netif no longer fakes PPP** (already on this branch since commit
  `4a915df`, called out here for completeness). Replaced
  `ESP_NETIF_FLAG_IS_PPP` + `ESP_NETIF_NETSTACK_DEFAULT_PPP` with a
  custom static `s_wg_netstack_config` whose `init_fn` performs the
  full netif setup (mtu / output / linkoutput) inside the
  `netif_add()` callback rather than in `wg_lwip_attach()` (which
  would have its work zeroed by `netif_add()` line 321-339 before
  `init_fn` runs). `netif_set_up()` / `netif_set_link_up()` are
  intentionally NOT called from `init_fn` — they are deferred to
  post-`esp_netif_action_start()` because firing
  `LWIP_NSC_STATUS_CHANGED` on a netif not yet linked into
  `netif_list` (line 437-438 of `lwip/.../netif.c`) caused 23 % ICMP
  loss and 1760 ms avg RTT in earlier iterations.
  - **Requires** the two patches in `idf-patches/` applied to ESP-IDF
    (whitelist+null-guard for `dhcp_ip_addr_store` against non-DHCP
    custom netifs). Building against stock IDF panics in
    `dhcp_state.c:52` from the lwIP task at WG bring-up.
  - Net runtime improvements: -3 KiB binary (PPP/LCP/FSM linker-
    dropped), +4.4 KiB heap free at boot (no `ppp_pcb`),
    `stun_reprobe` task spawn succeeds first try (vs failure +
    30 s retry under IS_PPP heap pressure pre-`#34`).

### Fixed
- **`CONFIG_TINYLINK_TELEMETRY_DEST` default points at a real tailnet
  peer.** The Kconfig default was `100.64.0.1:9000`, a placeholder IP
  in the `100.64.0.0/10` CGNAT range that wasn't assigned to any
  device — telemetry datagrams were dropped at the tailnet routing
  layer (no peer claimed the address) before reaching anyone, so a
  fresh build would silently emit into a black hole. Updated to
  `100.88.250.54:27821`, the actual tailnet IP of the receiving host
  in the reference deployment. Port moved off `9000` (already in use
  on the receiver) to `27821`: `> 9000` and below the Linux ephemeral
  range (`32768-60999`), so the receiver's bind survives daemon
  restarts without colliding with a transient outbound socket. Also
  fixed an internal comment in `long_poll_handler` that referenced
  `100.64.0.1` as a stand-in for "the telemetry destination" —
  replaced with generic "tailnet IP" since the comment was about WG
  route ordering, not the specific destination. Verified end-to-end
  on hardware: serial log shows `telemetry → 100.88.250.54:27821
  every 5000 ms` followed by `tx seq=N temp=...°C (47 B)` lines from
  `seq=2` onwards (`seq=0/1` fail with `errno=-1` while the WG
  dataplane is still coming up — known boot transient covered by the
  surrounding `s_dataplane_started` gate). On the receiver,
  `tcpdump -ni tailscale0 udp port 27821` captures
  `100.67.60.92.<port> > 100.88.250.54.27821: UDP, length 47` with
  the same JSON `{"host":"sensor-cali","seq":N,"temp_c":29.250}`
  emitted by the firmware, at exactly 5 s cadence. Downstream
  consumers of the UDP path (e.g. `sensor_app` running with
  `PRIMARY_TRANSPORT=udp`) must align `UDP_BIND_HOST=100.88.250.54`
  and `UDP_BIND_PORT=27821` in their `.env` to match.

### Changed
- **STUN re-probe now runs via the live WG socket** (was: ephemeral
  socket). Pre-fix `stun_probe_run` opened its own UDP socket whose
  source port differed from `g.sock`'s; the public AddrPort the STUN
  server learned therefore couldn't be advertised to peers (their
  DISCO punches would land on a closed port). Symptom on hardware:
  `tailscale ping` reverted to `via DERP(...)` after a NAT rebind even
  though ICMP kept working (Servidor1 learns the live port from the
  source of `HANDSHAKE_INIT`, refreshed every 110 s by the proactive
  rekey). Fix splits send/recv across the existing tasks: the reprobe
  task `sendto`s the STUN binding request directly on `g.sock` (lwIP
  `sendto` is thread-safe, no ownership transfer); `rx_task` already
  classifies `WG_DEMUX_STUN`, now dispatches the response to a
  callback registered via the new `wg_netif_set_stun_callback()`. The
  callback parses, matches the in-flight txid, and signals a
  semaphore. Zero packet loss in the dispatch path (RX task keeps
  decoding DISCO + WG transport normally), no race (only one
  recvfrom-er still). On endpoint change, a one-shot
  `tinylink_ep_push` task (24 KiB stack) opens its own ts2021
  channel, fires `mapreq_push_endpoints`, and exits — keeps the
  long-poll's `s_conn` untouched. Also: `wg_demux_classify` upgraded
  to detect STUN by the magic cookie at offset 4 (RFC 5389 §6),
  catching both binding requests and responses (the prior shape only
  caught requests; a STUN response with byte 0 = 0x01 collided with
  WG `MSG_RESPONSE` and got DISCARDed). Verified on hardware: 7-min
  capture shows `stun re-probe ok via wg socket: 198.51.100.37:53174`
  (the WG socket's actual port), 3 clean rekey cycles, 80 telemetry
  packets uninterrupted, 0 crashes. Removes the *"followup PR
  re-probes via wg socket"* TODO from `tinylink.c`.

### Security
- **Constant-time disassembly review of crypto primitives.** Walked
  the post-#51 compiled `.o` for `chacha20`, `chacha20poly1305`,
  `blake2s`, `curve25519`, `poly1305_donna` with
  `xtensa-esp-elf-objdump -d -S`. All hot paths — including the
  high-risk `poly1305_finish` mask select (`g[i] &= mask; h[i] = (h[i]
  & ~mask) | g[i]`) and `sel25519` — confirmed branch-free at the ASM
  level: the optimizer respected the constant-time idioms in source.
  One residual finding, low severity: `poly1305_finish`'s 64-bit
  add-with-carry compiles to four `bgeu` carry-detect branches on
  Xtensa LX6 because the ISA has no add-with-carry instruction. Leak:
  ~4 bits per MAC; the WG key rotates every 110 s (initiator-side
  proactive rekey from PR #46), so the attack window per key is
  small. Documented in `docs/SECURITY-MODEL.md` § "Constant-time
  review (M7-6, post-AEAD-perf-sprint)" with the branch-free carry
  idiom that would close it if a future deployment needs a stricter
  side-channel posture. Closes M7 within the in-scope items; eFuse-
  NVS-encryption and Secure-Boot V2 are intentionally out of scope
  for this project (irreversible per-device operations) — see
  `docs/ROADMAP.md` § "M7 — Hardening".

### Added
- **TAI64N handshake-timestamp persistence across reboots.**
  `wg_proto.c::wg_tai64n_now` previously fell back to
  `monotonic_seconds()` whenever wall-clock was unset (no SNTP yet);
  every reboot rewound that to 0, so the next handshake's TAI64N
  timestamp could be lower than the value the responder saw before
  the reboot, and the responder rejected the handshake as
  out-of-order. New shape: `wg_tai64n_init(floor, reservation,
  persist_fn)` installs a persisted seconds floor at boot;
  `wg_tai64n_now` clamps emitted seconds to `floor + 1` minimum and
  asks the orchestration layer to extend the reservation forward by
  `WG_TAI64N_RESERVE_CHUNK_SECS` (1 day) when needed. New
  `tinylink_tai64n_floor_init()` (public API) reads the floor from
  NVS namespace `tl_state` key `tai_floor`, pre-reserves a chunk
  forward, and persists it so a subsequent reboot reads it back.
  `main.c::bringup` invokes it between `tinylink_init` and the first
  WG handshake. NVS write cost: one per boot (the pre-reserve);
  inline extends from `wg_tai64n_now` only fire if a single boot
  session emits past 1 day of seconds. Verified on hardware across
  three sequential resets: NVS chained 86400 → 172800 → 259200 →
  345600 (Δ = chunk exact every time). Fail-soft: NVS errors fall
  back to legacy unprotected behavior so a transient NVS issue
  doesn't brick boot. Fourth M7 hardening item.

### Fixed
- **`stun_reprobe` task spawn now retries on `ESP_ERR_NO_MEM`.**
  Previously, if the boot-time `xTaskCreate(stun_reprobe_task)` failed
  due to a low largest-contiguous-heap-block at boot (typical: ~3.5 KiB
  free during the supervisor TLS handshake transient, below the
  4 KiB+TCB requirement), `tinylink_stun_reprobe_start` logged
  `"continuing static"` and silently dropped the re-probe. The
  endpoint pushed at boot then stayed stale forever, and any later NAT
  rebind broke the direct-UDP path with no recovery — observed on
  hardware as `tailscale ping` reverting to `via DERP(...)` after
  router-side port rotation. Fix: schedule an `esp_timer` one-shot at
  +30 s on spawn failure; the callback retries `xTaskCreate` and
  reprograms itself if still failing. Verified on hardware: failed at
  t=18 s with `largest_block=3456 B`, succeeded at t=48 s with
  `largest_block=12800 B` once the TLS-handshake transient freed.
  Third M7 hardening item.

### Added
- **Compile-in fallback control plane pubkey
  (`CONFIG_TINYLINK_CONTROL_PUB_FALLBACK_HEX`).** New optional Kconfig
  string (64 hex chars or empty). When set, `control_key_get()` installs
  the fallback as the NVS pin on first boot without contacting the
  network — eliminating the TOFU window where a MITM during the initial
  `GET /key?v=100` could substitute the pin. `control_key_refresh()`
  also refuses any fetched key that disagrees with the fallback, closing
  the malicious-refresh vector after first boot. Resolution order is
  now: NVS pin (operator-accepted) → compile-in fallback (production
  pin) → TOFU via `/key` (legacy, logs a loud WARN). Empty fallback
  preserves the previous TOFU behavior so existing development
  `sdkconfig` files keep working unchanged. Second M7 hardening item.

### Changed
- **DERP supervisor reconnect backoff is now exponential, capped at 30 s.**
  `tinylink.c::derp_supervised_task` previously slept a fixed
  `CONFIG_TINYLINK_DERP_SUPERVISED_BACKOFF_MS` (default 15 s) between
  every connect failure, hammering a downed server at the same rate
  whether it was the first failure or the hundredth. New behavior: the
  Kconfig value is the *base* delay; the supervisor doubles it on every
  consecutive failure up to a hardcoded 30 s cap, and resets to base on
  a successful login. The Kconfig help text is updated to reflect the
  new shape; the symbol name is unchanged so existing
  `sdkconfig.defaults` overrides keep working. First M7 hardening item
  (see `docs/ROADMAP.md` § "M7 — Hardening").

### Fixed
- **WG session expiry at exactly 180 s of inactivity.** Symptoms: ICMP
  from a peer to the device's CGNAT IP started failing 100 % at
  `icmp_seq=181`; `tailscale ping` reactivated the path because DISCO
  forced new outbound traffic; ping then worked again until the next
  180 s window. Root cause: the device is initiator-only by design
  (incoming `HANDSHAKE_INIT` is dropped — `wg_handshake.h:5-7`), so
  when the responder hits `REKEY_AFTER_TIME = 120 s` and tries to
  rotate, its INIT goes nowhere; at `REJECT_AFTER_TIME = 180 s` the
  responder invalidates our transport keys and our outbound enters a
  silent black hole (`g.state` is still `UP`, but the responder
  drops every encrypted packet). Fix: proactive rekey on the
  initiator side. A new timer in `wg_netif.c::rx_task` fires
  `start_rekey()` once session age exceeds `WG_REKEY_AFTER_MS`
  (110 s, slightly before the responder's 120 s mark). The rekey is
  make-before-break — `g.state` stays `UP` and the existing
  `g.transport` keeps serving traffic until
  `handle_handshake_response` swaps in the new keys via
  `wg_transport_session_init`. If the rekey exhausts its 12-attempt
  retry budget (60 s) we fall back to a cold handshake before the
  180 s mark so we never silently zombie. Verified on hardware:
  6 consecutive 110 s rekey cycles, 0 retries, 0 fallbacks, telemetry
  cadence unbroken across each rekey (tx seq deltas held at 5003 ms).
  Responder-mode is no longer needed for steady-state operation; it
  remains a follow-up for peer-roaming corner cases where the peer
  endpoint changes mid-session and only the peer can re-initiate.

### Added
- **M3 first cut: TMP117 telemetry over UDP-through-WG.**
  - New `tmp117.{c,h}`: I²C driver using IDF v5.5
    `driver/i2c_master.h`. Reset-default CONFIG (continuous, AVG=8) is
    fine, so we only read TEMP_RESULT (and DEVICE_ID at init for a
    fast-fail wiring check). Result is reported in milli-°C using the
    documented 7.8125 m°C/LSB scale.
  - New `telemetry.{c,h}`: 4 KiB-stack FreeRTOS task `tinylink_tlm`
    that periodically reads the sensor and emits a JSON datagram
    `{"host","seq","temp_c"}` to `CONFIG_TINYLINK_TELEMETRY_DEST`
    over UDP. The socket binds to the default route, which is the WG
    netif once `tinylink_dataplane_start()` has run, so packets reach
    the home peer end-to-end.
  - New Kconfig submenu `Telemetry (M3)` exposes I²C pin selection,
    sensor address, sample period, destination IP:port, and a
    compile-time enable/disable so boards without a TMP117 still
    build and run.
  - New public API `tinylink_telemetry_start()`; `main.c` calls it
    after the long-poll task is up.
  - Build size: `tinylink.bin` 0x118d10 → 0x11e890 (+22 KiB).

- **M2 long-poll MapRequest stream.**
  - `h2_client` now exposes `h2_post_json_stream(...)` that invokes a
    per-chunk callback; the one-shot `h2_post_json` and the streaming
    variant share an internal driver.
  - `mapreq_run_stream()` POSTs `/machine/map` with `Stream:true` and
    walks the upstream `LE32 size || body` framing
    (`tailscale/control/controlclient/direct.go:~1248`). KeepAlive
    messages are absorbed; non-KeepAlive messages are parsed into a
    `tl_netmap_t` and dispatched to a caller-supplied handler.
  - `wg_dataplane_update_peer()` compares the new endpoint against the
    currently-configured one and reconnects WG only if it changed.
  - New public API `tinylink_long_poll_start()` spawns an 8 KiB-stack
    FreeRTOS task `tinylink_lp` that drives the loop indefinitely and
    reconnects (with the existing `CONFIG_TINYLINK_REGISTER_RETRY_MS`
    backoff) on stream EOF or transport error. `main.c` invokes it
    after the data plane is up.
  - Build size: `tinylink.bin` 0x1182e0 → 0x118d10 (+2.6 KiB).

- **M2 first-cut data plane: WireGuard via `trombik/esp_wireguard`.**
  - Added `trombik/esp_wireguard@0.9.0` (BSD-3) as a managed component
    in `main/idf_component.yml`.
  - New `wg_dataplane.{c,h}` shim translates `tl_netmap_t` →
    `wireguard_config_t`: base64-encodes the device NodePrivate and the
    peer's NodePublic, splits `Node.Addresses[0]` into local IP +
    netmask, splits `Peers[0].Endpoints[0]` into host + port, then
    drives `esp_wireguard_init` + `esp_wireguard_connect`. 25-second
    persistent keepalive is enabled until DISCO takes over keepalive
    duty in M3.
  - New public API `tinylink_dataplane_start()` opens a fresh ts2021
    channel, calls `mapreq_fetch_once()`, and brings up the WG netif
    against the first peer announced. `main.c` invokes it after
    `tinylink_register()` succeeds.
  - The `wireguardif.c` UDP-socket-sharing patch (so DISCO/STUN can
    multiplex on the WG socket) is intentionally deferred to M3 — until
    DISCO actually needs the same socket, the upstream
    `udp_bind(IP_ADDR_ANY, port)` is fine.
  - Build size: `tinylink.bin` 0x111a50 → 0x1182e0 (+25 KiB).

- **M2 scaffolding: `MapRequest` + `MapResponse` parser.**
  - Vendored `jsmn` (single-header zero-alloc tokenizer, MIT, ~350 LoC)
    at `components/tinylink/src/jsmn.h`.
  - `tl_netmap_t` (`netmap.h`) holds the M2 working set: self addresses,
    up to 4 peers (`{ID, NodeKey, DiscoKey, Addresses, Endpoints,
    HomeDERP}`), and up to 4 DERP regions. v6 entries are dropped at
    parse time since the lwIP netif is v4-only.
  - `mapreq_fetch_once()` POSTs `/machine/map` with `Stream:false` and
    `Compress:""`; the server replies with a single `MapResponse` and
    closes the stream. The `Stream:true` long-poll form lands alongside
    the WireGuard bringup.
  - `mapresp_parse()` is platform-independent and runs under a host KAT
    (`tools/test/test_mapresp.c`) that exercises a one-peer +
    one-DERP-region stub.

### Performance
- **ChaCha20-Poly1305 AEAD: ~10% faster encrypt and ~12% faster decrypt
  on 1500 B payloads on ESP32 LX6.** Three changes in
  `components/tinylink/src/crypto/`:
  1. `chacha20.c`: keystream/plaintext XOR loop in `chacha20()` and the
     16 keystream stores in `chacha20_block()` now go through
     `__builtin_memcpy` of `uint32_t` chunks instead of byte-by-byte.
     `output[CHACHA20_BLOCK_SIZE]` is `__attribute__((aligned(4)))` so
     the compiler folds these to single `l32i`/`s32i` on Xtensa.
  2. `poly1305_donna_32.h`: `U8TO32` rewritten as `__builtin_memcpy`.
     Compiler emits `l32i` when alignment is provable (the
     leftover-completing call always passes `st->buffer`, which is
     4-aligned) and falls back to the original byte path otherwise.
     Strict-aliasing-safe by construction.
  3. `chacha20.c`: `U8TO32_LITTLE` / `U32TO8_LITTLE` macros switched to
     `__builtin_memcpy`; `chacha20_init` now bulk-copies the 32-byte
     key into `state[4..11]` so GCC schedules the loads/stores
     interleaved instead of expanding 8 separate macro instances.
- **Bench harness.** New `CONFIG_TINYLINK_BENCH_AEAD` (off by default)
  builds an opt-in micro-bench (`components/tinylink/src/tinylink_bench.c`)
  that times encrypt + decrypt over 64 B and 1500 B payloads with
  `esp_timer_get_time()` and verifies a round-trip before reporting
  numbers. Used to measure the changes above; left in place as the
  reference for future crypto work.
- Measured on Freenove ESP32-WROOM-32E, ESP-IDF v5.5.4, `-Os`:
  enc 739→659 µs, dec 740→654 µs at 1500 B. Variance run-to-run is
  ~1-2 % on MTU; treat sub-3 % deltas as noise.

### Fixed
- **ts2021 wire format corrected against upstream.** Initial implementation
  put the Noise IK msg1 in the HTTP body and used a 4-byte invented frame
  header. After cross-checking `tailscale/control/controlbase/messages.go`,
  `controlhttp/client.go`, and `control/ts2021/conn.go`:
  - The 101-byte initiation frame now travels base64-encoded in
    `X-Tailscale-Handshake`, with `Content-Length: 0` on the upgrade.
  - Initiation header is 5 bytes (`BE16 version || type(1) || BE16 len`);
    all subsequent records are 3 bytes (`type(1) || BE16 len`).
  - Frame types pinned to `1=initiation / 2=response / 3=error / 4=record`.
  - Noise prologue is the **string** `"Tailscale Control Protocol v1"`,
    not the byte `0x01` (that byte appears only in the cleartext header).
  - Optional EarlyPayload sentinel (`"\xff\xff\xffTS"` + BE32 len + JSON)
    is drained and discarded; upstream never acts on it either.
- **`/machine/register` body fixes.** `Version` changed from `100` to `1`
  (the Noise transport `CapabilityVersion`, not a marketing version);
  `NLKey` added as required `"nlpub:" + 64 zeros` (TKA disabled);
  `NodeKeySignature` removed (only set for TKA pre-auth flows upstream).

### Changed
- **Milestone 1 redefined.** The original M1 was "static WireGuard against a
  fixed peer + TMP117 telemetry over UDP." It is now "ts2021 control plane:
  the device registers with `controlplane.tailscale.com` and shows up in the
  Tailscale admin panel as an online node." There is no data plane in the
  new M1 — that returns in M2 alongside MapResponse.
- Roadmap shifted: M2 = MapRequest streaming + WireGuard data plane,
  M3 = DISCO + TMP117 telemetry, M4 = STUN, M5 = DERP, M6 = hardening.

### Added
- `tinylink` core component now contains the real M1 implementation:
  - Vendored crypto: BLAKE2s (RFC 7693), HMAC-BLAKE2s + HKDF, Curve25519
    (TweetNaCl-derived placeholder, swap with constant-time donna for
    production), Salsa20/HSalsa20/XSalsa20, NaCl-box.
  - Noise IK state machine (`Noise_IK_25519_ChaChaPoly_BLAKE2s`).
  - ts2021 client: TLS to control plane, HTTP/1.1 Upgrade with the
    initiation frame in `X-Tailscale-Handshake`, controlbase 5/3-byte
    framing, post-handshake EarlyPayload drain.
  - HTTP/2 client over the Noise channel via nghttp2
    (`espressif/nghttp`), with HPACK dynamic-table disabled.
  - Control plane public key bootstrap with NVS pinning.
  - `RegisterRequest` builder + response parser.
- `tools/credentials.csv.example` simplified to the M1 set
  (`wifi_ssid`, `wifi_pass`, `auth_key`).

### Removed
- `main/app_wireguard.{c,h}`, `main/app_sensor.{c,h}`,
  `main/app_telemetry.{c,h}`. These return in M2/M3.
- WireGuard-specific entries in `sdkconfig.defaults`.
- `examples/milestone1_static_wg/`, `examples/milestone1_tailscale_peer/`.
  Replaced by `examples/milestone1_register/`.

[Unreleased]: https://github.com/bryamzxz/tinylink/compare/v1.4.0...HEAD
[1.4.0]: https://github.com/bryamzxz/tinylink/compare/v1.2.0...v1.4.0
