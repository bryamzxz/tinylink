# Backlog after 1.4.0

1.4.0 is the last release of the 1.3.x optimization line (rounds
1.3.1–1.3.9). What is left goes here, to do later. Each item has the
evidence that put it on the list and why it waited. The numbers are from
the sensor logs in CHANGELOG.md.

## Boot and control plane

- **Bigger TCP receive window.** A window of 2–3 × the current 4 × MSS
  halved the netmap body's median (830 → 440 / 330 ms, 36-boot A/B,
  round 1.3.9). It also stalled 2 of 9 boots for 2.4–2.9 s at the body's
  tail. Three of the four stalls came on a boot seconds after the
  previous one, and each was followed by `prepunch sendto: errno=12`
  (Wi-Fi TX buffers full). Find what blocks Wi-Fi TX for ~2.7 s after a
  quick reboot before adopting it (`tools/power/sdkconfig.ab-tcp-wnd*`).
  The warm start moved the netmap off the WireGuard path, so the payoff
  is smaller now.
- **Wi-Fi TX stall after a quick reboot.** The ~2.7-s TX blackout above,
  seen with the bigger windows. Unexplained: AP-side state from the
  previous association, RX/TX buffer pressure, or the driver.
- **Prepunch burst vs a full TX queue.** The 9–11 DISCO pings go out
  back to back. After a TX stall several fail with ENOMEM. Pace them, or
  retry once after a few ms.
- **Fixed local UDP port.** The sensor binds a random UDP port at every
  boot, and the home NAT preserves ports, so the public endpoint changes
  at every boot. Control then pushes a peer update to every peer.
  tailscaled keeps 41641 for the same reason. A port kept in NVS or a
  Kconfig would make the boot's endpoint push a no-op.
- **Peer answers the first INIT late.** 2 of 36 boots: the response to
  the first INIT came via DERP 2.6–3.1 s later, in the same instant as
  the peer's call-me-maybe, after the 2-s retry had replaced it. It was
  dropped as late. The cause is likely peer-side (its reconfiguration on
  our endpoint change; see the fixed port above). Keeping the replaced
  INIT's state for one more response would win ~0.1 s.
- **Register and push in one burst.** Saves ~200 ms per boot. Push +
  stream pipelining (B1, `CONFIG_TINYLINK_CONTROL_PUSH_PIPELINE`) made
  tailscale.com end the map stream cleanly. Re-test B1 now that the
  `Ts-Lb` header (1.3.8) is sent, then decide on register + push.
- **Boot connection FIN.** tailscale.com closes the boot's control
  connection once, ~400 s in. The reconnect takes < 1 s. Try a fresh
  connection for the long poll.
- **Boot map stream without keep-alives.** 1 of 9 boots (1.3.8 smoke),
  silent past 120 s, then a clean reconnect. Watch only.
- **Post-association network stall.** One series boot lost both TCP
  connections for ~20 s right after the association. The DERP
  cached-IP 3-s per-step budget is tight then (one fallback in 20
  connects).
- **TLS ticket resumption.** Implemented (RTC session store) but never
  yet seen to resume on the sensor: the DERP servers restart often.

## Data plane

- **In-tunnel TSMP probe.** Would bring WG-silent failover below the
  ~13 s of the doubt handshake (1.3.8).
- **No 15-s "stopped hearing back" handshake on the DERP-only path.**
  WireGuard initiates a new handshake when data sent got nothing back
  for KEEPALIVE + REKEY_TIMEOUT (15 s). tinylink does it on the direct
  path (the doubt handshake at 12 s, 1.3.8), but on DERP only it waits
  for the 30-s RX-stale. Seen in the 1.4.0 soak after a ~70-s outage of
  the collector: a rekey answered via DERP, then 45 s with nothing from
  the peer, the RX-stale rekey at 30 s, answered on its 4th try.
- **A relay that goes silent takes 120 s to be declared dead**
  (`CONFIG_TINYLINK_STREAM_IDLE_TIMEOUT_S`), then the reconnect backoff:
  on the DERP-only path the tunnel is down for all of it (1.4.19 soak:
  about 3 min without the tunnel, twice; the blackhole A/B of 1.4.20:
  119–120 s to the close). The RX-stale rekey notices at 30 s and its
  INITs go unanswered through the same relay; it could tell the
  supervisor to try a fresh connection sooner.
- **The control connection still closes the old way** (no
  `SO_LINGER {1, 0}`, 1.4.20 did the relay's): closed dead with data
  unacknowledged, its PCB retransmits until `TCP_MAXRTX` (19 min at the
  1.5-s RTO floor, over an hour seen on the relay). It mostly receives,
  so what is left is a FIN or one request, not a send buffer of frames.
  Before applying the option there, check that nothing written right
  before `conn_teardown` must still arrive.
- **Warm start, second iteration.** On the sensor (1.4.0, 7 warm boots)
  got-ip → session up was median 1.55 s / mean 2.34 s, against
  2.17–2.20 / 2.49–2.74 s for 18 cold boots. In 4 of 7 the peer answered
  the early INIT in 100–590 ms. In 3 of 7 it answered only 3.4–4.4 s
  after our endpoint push, together with its call-me-maybe; the INIT
  before the netmap lands in that window more often than a cold boot's
  (2 of 36). The fixed local UDP port above should remove the window.
  Also measure how often the netmap corrects the warm start, and
  whether the 600-s bound (`CONFIG_TINYLINK_WARM_START_MAX_S`) and the
  30-day record age are right.

## Cryptography (post-quantum, before 2031)

- **WireGuard cookie replies.** tinylink is initiator-only and drops
  MessageCookieReply (`wg_netif.c`, mac2 always zero), silently: a peer
  under load, which answers INITs with a cookie until mac2 carries it,
  would keep ignoring ours. Handling it needs XChaCha20-Poly1305
  (`hchacha20` is already in `crypto/chacha20.c`). At least count and
  log the cookies first: in the 1.4.0 soak, during the collector's ISP
  failover (its backup link at 2–4 s RTT), the peer answered our DISCO
  pings but none of ~70 INITs for 9 min 15 s (rekey exhausted at
  3 428 s, session up at 3 983 s; 105 telemetry samples lost). Cookies
  would show as such a silence, and the log cannot tell.

- **What RSA-first changes, and what it does not.** Since 1.3.8 the TLS
  client offers the ECDHE-RSA suites first (TLS 1.2), so the DERP and
  control :443 servers present their RSA chains. That choice only
  selects the servers' certificate signatures: we verify them (RSA
  verify is cheap on the chip, 976 → 66 ms of handshake CPU), and the
  key exchange is X25519 ECDHE in both offers. A server without an RSA
  chain gets the full offer (`tls_offer_fallback`). Authentication only
  has to hold during the handshake, within a certificate's ≤ 90-day
  life, so the 112-bit vs 128-bit difference and a future quantum
  forgery do not reach past sessions.
- **Harvest now, decrypt later is the key exchange.** All of it is
  X25519: TLS (outer layer for DERP and the :443 fallback), Noise IK to
  control (:80, the main path, control key pinned), and WireGuard to
  the peers (end to end, inside DERP). A hybrid X25519MLKEM768 for TLS
  needs TLS 1.3 (compiled out today) and an ML-KEM implementation
  (mbedTLS 3.6 has none). Noise and WireGuard are Tailscale's protocol:
  post-quantum there follows upstream, and upstream has started with
  WireGuard — done here too (next item). Control's Noise IK is still
  X25519 in v1.106.
- **Hybrid WireGuard handshake: done (1.4.5 – 1.4.19).** The device
  advertises capver 152 and handshakes
  `Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s` with every peer
  at ≥ 152 (`docs/PROTOCOL.md`, `docs/SECURITY-MODEL.md`). What it left
  open:
  - **Still X25519 only**, all of it upstream's to change: the control
    protocol's Noise IK (a recording gives the netmap and, on a first
    registration, the auth key), WireGuard's authentication and the
    sealed static, DISCO. Upstream gives no date for refusing classical
    handshakes; `disable-hybrid-handshakes` is its temporary rollout
    switch, and control can hold a pair classical with it.
  - **TLS (outer layer).** X25519MLKEM768 needs TLS 1.3, compiled out
    today; the ML-KEM it needs is now in-tree, but mbedTLS 3.6 cannot be
    handed an external group. Follows the IDF's mbedTLS.
  - **A hybrid response that the direct path fragments** is lost (IP
    reassembly is off) and recovered through DERP by the flagged retry,
    5 s later. Never seen on the sensor; if a path shows it, the cure is
    reassembly for that one size, not a smaller handshake.
  - **Options measured or estimated and not taken** (owner picks; QEMU
    instruction counts unless marked, baseline keygen 780 025 and decaps
    895 483):
    - `keccak_f1600` in IRAM: 1.7 KB of IRAM. The chip runs keygen in
      3.98 ms and decaps in 4.51 ms from flash with the cache warm; what
      IRAM would save was not measured.
    - Seed-only decapsulation key (64 B instead of 2 400 B, −2.3 KiB of
      `.bss`): every decapsulation then regenerates the key, ≈ 1.68 M
      instructions instead of 0.90 M (Est.).
    - The three working polynomials at 12 bits: −384 B of RAM, +5–10 k
      instructions (Est.).
    - Precomputed ζ products for ŝ (+768 B, −4.6 k per decaps), 32-bit
      accumulators with lazy reduction (+512 B, −6 k), a block buffer
      for the matrix sampler (+228 B, ≈ −3 %): each under 1–3 % (Est.).
    - Hand-written assembly for `keccak_f1600`: ≈ 556 instructions per
      round now against ≈ 515 essential — 3–5 % of a handshake's
      ML-KEM (Est.).
    - `-Os` for the two files: −705 B of flash, keygen +10.3 %, decaps
      +12.4 % (measured).
    - A stack burn after each handshake, for what the compiler spills
      (measured residue in `crypto/keccak.h`, `SECURITY-MODEL.md`): one
      zeroing of the handshake's stack depth per handshake; today no
      crypto in the tree does it.
  - **Control tells a peer a node's new capver when that peer reopens
    its own map stream, not before** (2026-12-10/11, Tailscale's
    control, the sensor's 148 → 152). The MapRequests carried 152 from
    the first boot (lite and stream, HTTP 200). A v1.106 workstation on
    the tailnet kept reading `Cap: 148` for the sensor for over two
    hours and read 152 at its first poll after its tailscaled had lost
    and reopened the stream; the collector answered only the classical
    handshake for six hours and the hybrid one in 0.44 s on its return
    from the nightly restart. In between the probe in `wg_netif` held
    the pair on the classical handshake (5 s late at every rekey, the
    third INIT of a cold burst). With a peer that never reconnects the
    window does not close. **Closed in 1.4.21**: tried on the sensor
    (2026-12-11), a `Hostinfo.Services` entry is not passed on to the
    peers at all and a capver change alone waits for a general refresh
    (275–989 s), but a node with a new DiscoKey goes to every peer in
    about 3 s — so the DiscoKey is now derived from the NVS key and the
    capver (`keys_disco.h`, CHANGELOG 1.4.21). What that left:
    - **The peer's own INIT goes unanswered.** A v1.106 peer that sees
      our DiscoKey change keeps the session and sends an INIT of its
      own with its next packet (`ScheduleHandshakeOnUserSend`); tinylink
      is initiator-only, so the peer retries every 5 s (wireguard-go's
      timers: about 3 hybrid INITs of 1 348 B, dropped here unread and
      unlogged) and each retry cancels its pending keepalive, until our
      doubt test, 12 s after its last keepalive, replaces the session
      (25–31 s after the reset, in each of the four boots that showed a
      new DiscoKey and got a session). Taking the peer's INIT as the signal to
      start ours would end it at the first one. Not done: once per
      capver change, ≈ 2.7 KB of reception and one ping saved, against
      a new way for an unauthenticated datagram (mac1 is keyed with our
      public key) to make the device handshake.
    - **Telemetry through that window, seen from the collector.** The
      device log and upstream's code say the session carries data all
      along (the peer does not drop its keys); nobody has counted the
      samples on the collector's side.
    - **headscale.** A DiscoKey change is a peer change there too
      (`PeerChangeFromMapRequest`); not measured.
  - **A 4.3-s stall inside the initial netmap body**, once (first boot
    at capver 152, 27.6 KB body, stalled at 20 KB; 1.0 s in the three
    boots after it and in the 148 boots). Not reproduced; the body
    timing line is there to catch it again.
  - **The first wait of `wg_rx`** was the 5-s cap, so the 2-s quick
    retry of a cold handshake went out at 5 s on boots where nothing
    arrived in between (DERP-only path). Fixed in 1.4.19; the same slip
    remains for a cold INIT kicked from another task while `wg_rx`
    already sleeps (peer re-login, kind change): up to 5 s instead
    of 2.
  - **The warm record and `disable-cache-network-maps`.** Capver ≥ 149
    asks control for the `cache-network-maps` attribute; upstream's
    client caches netmaps on disk under it and has a
    `disable-cache-network-maps` attribute to turn that off. tinylink's
    warm-start record (one peer, in NVS) predates both and reads
    neither.
- **NIST IR 8547 calendar.** The 2024 draft deprecates the 112-bit
  parameters (RSA-2048) after 2030 and disallows classical RSA / ECDSA
  after 2035. The owner reports that the final (2026-10-27) deprecates
  P-256 and RSA-3072 after 2030 as well; check the published text. When
  the WebPKI chains move (ML-DSA, new hierarchies), the client must
  verify them: TLS stack and certificate bundle update.

## Identity keys (`keys.c`, found by the review of 1.4.21, older than it)

- **A stored key longer than 32 bytes stops every boot.**
  `nvs_get_blob` answers `ESP_ERR_NVS_INVALID_LENGTH` when the blob
  does not fit the buffer, and `load_one` takes that for a hard NVS
  fault (no regeneration, `tinylink_init` fails) — the "wrong size →
  regenerate" its comment promises holds for shorter blobs only.
  Reproduced on the host over the in-memory NVS of `test_keys_load`.
  Needs a blob nobody writes today (corruption, a foreign tool).
- **A half-regenerated machine / node pair can stay.** IDF's
  `nvs_set_blob` writes at once and `nvs_commit` has nothing left to
  do. With the machine key missing and the node key present, the new
  machine key is written, and if the node write then fails (NVS full,
  power cut) the next boot loads both as good: a new machine key with
  the old node key, the mix `keys_regen.h` exists to prevent (headscale
  refuses it for good). Reproduced the same way. A fix writes the pair
  as one blob, or the node key first under a marker. It writes NVS on
  the production sensor: needs the owner's OK.

## Wi-Fi

- **PMF comeback on every quick reboot (+1.1 s).** The AP still holds
  the old security association and SA-queries it. On software restarts
  (OTA, warm-start corrections) a deauth before `esp_restart` would
  avoid it. Panics and power cuts cannot.
- **Legacy NVS credentials namespace.** Every boot warns that `wifi_ssid`
  and `wifi_pass` are in the legacy `tinylink` namespace. Migrating them
  writes NVS on the production sensor: needs the owner's OK.
- **802.11r (FT).** The AP advertises FT-PSK. Only useful with several
  APs.

## Footprint and build (from `docs/rounds/2026-10-optimization-list.md`)

- D8 mbedTLS direct, D13 Wi-Fi RX buffers (low value now that the heap
  is ample), D3 single core (recommended skip: it conflicts with the
  parallel handshakes), D12 core dump (needs a full-flash authorization).
- Kconfig defaults: the device hostname and the telemetry target default
  to the production sensor's values. Move them to generic defaults plus
  a local, git-ignored overlay (owner decision).

## Test infrastructure

- **Own ESP32 QEMU.** Built like the maintainer's RouterOS QEMU twin, on
  the newest upstream QEMU release at the moment the work starts, with
  the Espressif ESP32 machine patches on top. Espressif's QEMU build
  stays the reference until then.
- **Fault-injection lab ("war hardening").** Provoke the failures
  instead of waiting for them on the sensor: Wi-Fi drops, WAN stalls,
  DERP and control restarts, flash and heap pressure. Deferred on
  2026-10-29. Needs the QEMU above.
- **What the collector's outages of 2026-12-11/12 showed** (the sensor's
  only peer down for 7 h 47 min, then restarting several times in ten
  minutes; logs `soak1420b_*`, `disco_20261212_T1_*`, `outage_cand_*`):
  no panic or reset, free heap 148–150 KB with the largest block
  unchanged for the whole outage, the relay and the map stream up
  throughout, and after a restart of the peer the session back 110 ms
  after the netmap update that followed its return (69 s after the
  first handshake it left unanswered).
  Open from it:
  - **The retry rate never falls.** 12 INITs 5 s apart, 30 s off, for
    as long as the peer is away: 3 690 INITs in 7 h 47 min, 1 537 of
    them the probe's classical ones — a hybrid INIT is 1 348 B, by the
    direct path and the relay. Upstream does the same while there is
    data to send. Control says the peer is offline (the netmap's
    `Online`), and its update is what brought the session back: a
    slower rate while it says so is an option, with the cost that a
    peer control wrongly calls offline is found later.
  - **A warning per attempt.** 13 053 warning lines in that outage:
    `telemetry: sendto failed` at every sample (5 358) and `wg_netif:
    sendto: errno=-1` at every INIT (3 689). The second is the
    collector's first endpoint, an address inside 100.64.0.0/10 that
    the sensor cannot reach by its Wi-Fi; whether upstream ever sends
    to such an endpoint has not been read.
  - **A dead peer still gets the samples of the first minute.** Until
    the rekey gives up (12 attempts, 60 s) telemetry goes out under the
    old keys and is logged as sent.
