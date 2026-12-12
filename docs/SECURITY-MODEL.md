# Security model

This document captures the threat model and the rationale behind the
cryptographic choices that the README and `PROTOCOL.md` summarize.

## Adversary

We assume an attacker who:

- Controls the local WiFi network (passive sniffing, active MITM, DHCP
  spoofing, ARP poisoning).
- Can reach `controlplane.tailscale.com` from the same internet path the
  device uses.
- Cannot mount physical attacks beyond casual inspection: no decapping,
  no laser fault injection, no nanoprobing. Side channels at the level
  of electromagnetic emissions are out of scope.
- May know that a tinylink device exists at a given IP.

We **do not** defend against:

- Physical attackers with persistent access to the board (e.g. an attacker
  who can clip onto the I²C lines, read flash with a programmer, or burn
  fresh eFuses). On the current build the bar is even lower than the
  encrypted-NVS scenario implies: flash encryption is **not** enabled
  (`CONFIG_SECURE_FLASH_ENC_ENABLED` / `CONFIG_FLASH_ENCRYPTION_ENABLED`
  unset in `sdkconfig`), so the NVS partition holding the Curve25519
  private keys is plaintext on flash — a single `esptool.py read_flash`
  recovers every identity without touching eFuses. See the **at-rest key
  storage** note under "Long-term keys": closing this gap is on the
  hardening roadmap, not done.
- Compromise of `controlplane.tailscale.com` itself.

## Long-term keys

| Key             | Purpose                       | Storage                        |
|-----------------|-------------------------------|--------------------------------|
| MachineKey      | Noise IK static (ts2021)      | NVS `tl_keys/machine` (32 B)   |
| NodeKey         | WireGuard static (M2+)        | NVS `tl_keys/node` (32 B)      |
| DiscoKey        | NaCl-box (DISCO, M3+)         | derived at boot from NVS `tl_keys/disco` (32 B) and the capver (1.4.21, below) |
| NLKey           | TKA / network-lock signing    | currently sent as 32 zero bytes (`"nlpub:" + 64 zeros`) — TKA is disabled in M1 and the server tolerates a zero NLKey. M7 hardening swaps in real Ed25519 NLPrivate generation and NVS persistence. |
| Tailscale auth key (`tskey-auth-…`) | one-time register | NVS `tl_creds/auth_key` (str)  |
| WiFi PSK        | local network association     | NVS `tl_creds/wifi_pass` (str) |
| Pinned control plane pub | TOFU pin               | NVS `tl_pin/control_pub` (32 B)|

**The DiscoKey is derived (1.4.21).** NVS holds one 32-byte disco
secret, generated once. The key the node uses and advertises is
`BLAKE2s-256(key = that secret, "tinylink disco v1" || capver LE32)`,
clamped (`keys_disco.h`) — one per capver the firmware has advertised,
so that a firmware change of capver reaches the peers at once
(`PROTOCOL.md`, "Telling the peers"). Keyed BLAKE2s is used as a PRF:
the public keys of two capvers, and the private key of one if it
leaked from RAM, say nothing about the others or about the NVS secret.
An image older than 1.4.21 uses the NVS secret itself as its DISCO
key, so the same 32 bytes are an X25519 scalar there and a BLAKE2s key
here; no relation between the two uses is known. Whoever reads the
flash has the secret and every key derived from it, as before (next
paragraph). `keys_load_or_generate` returns all zeroes on any error,
and the key block of the keyed hash is erased; what a hash leaves in
dead stack frames is not (the same residue as every other key use in
the tree, see the handshake's below).

**At-rest key storage — NOT currently encrypted.** The keys are read and
written through the plain default NVS partition (`keys.c` calls
`nvs_open("tl_keys", …)` against the default `nvs` partition; the
`nvs_creds` slot in `partitions.csv` only ever holds provisioner-written
credentials, and its `encrypted` flag is inert without flash
encryption). NVS encryption is off: `sdkconfig.defaults` used to carry
`CONFIG_NVS_ENCRYPTION=y`, but on the ESP32 that option depends on
`CONFIG_SECURE_FLASH_ENC_ENABLED`, which is unset, so Kconfig dropped it
silently — the line was removed 2026-09 and the state documented. Net
effect: the
Curve25519 MachineKey / NodeKey / DiscoKey private blobs sit in flash in
the clear. Enabling eFuse-backed flash encryption + a real encrypted-NVS
partition is **explicitly declined** (owner decision 2026-07-16,
reaffirming the M7 out-of-scope call: eFuse burns are irreversible and
recovery would depend on a control plane the project does not operate)
— do not assume at-rest confidentiality, now or in future releases.

The Curve25519 identities are generated on first boot using
`esp_fill_random()` (RF-derived entropy) and never leave the chip over
the wire. As of the identity-regen hardening (`keys.c`
`keys_load_or_generate`), the MachineKey and NodeKey are regenerated
**atomically as a unit** if either is absent or corrupt — matching
headscale's 1:1 NodeKey↔MachineKey binding — while the DiscoKey
regenerates independently. A hard NVS fault is propagated, never papered
over by silently minting a fresh identity over a recoverable one.

The Tailscale auth key is **single-use by convention** — once
`MachineAuthorized=true` returns, the auth key has done its job and
should be revoked from the admin panel. Because the device persists its
NodeKey, future re-registrations would require a new auth key flashed
into NVS. Since round 1.3.3 (B22) a reboot of an authorized node sends
no auth key at all and does not read it out of NVS; it is only sent on
the first registration and when control refuses the known node (deleted,
expired, needs approval) — so a revoked or expired key costs nothing
until then.

## X25519 — constant-time fiat-crypto field (round 1.3.3)

`components/tinylink/src/crypto/curve25519.c` is a thin shim over
`curve25519_fiat32.c`: fiat-crypto's formally verified 32-bit Curve25519
as carried by Linux (`lib/crypto/curve25519-fiat32.c`, "GPL-2.0 OR MIT",
used here under MIT), with the field multiplication, squaring and
×121666 rewritten for the Xtensa LX6. The MachineKey and NodeKey private
keys are exercised on every Noise IK handshake and every WG
`handshake_init` (DH e/s, s/s), the DISCO key on every uncached ping.

From PR #61 to 1.3.2 the primitive was `agl/curve25519-donna`. Donna's
C is constant-time, but on the LX6 — no carry flag — GCC compiles its
int64 limb sums to `add; add; bgeu; addi`, a branch on the carry of
secret-dependent data (finding S3 of the 2026-10 optimization list).
Measured on the 1.3.2 firmware's compiled code (instruction-level
simulation of the Xtensa objects): 162 `bgeu` sites executing 342 266
times per scalarmult, and the instruction count varies with the scalar
(by up to ~2 000 across seven random ones). fiat32's own u64 column
sums would compile the same way. The rewrite never adds 64-bit values:
each 32×32→64 product is split at bit 28 into two 32-bit column
accumulators (`mull`, `muluh`, `src` with SAR = 28, `and`, `add`,
`add`), and carries move between columns with 32-bit shifts; the bound
analysis is in the file header.

Evidence, on the 1.3.3 firmware ELF:
- static: the field functions (`fe_mul_impl`, `fe_sqr_impl`,
  `fe_mul121666_impl`, `fe_add_impl`, `fe_sub_impl`, `fe_cswap`) contain
  no conditional branch; the only branches left in the ladder and the
  inversion are their fixed loop counters (9 sites), and `fe_mul_impl` /
  `fe_sqr_impl` write SAR exactly once, before every `src`;
- dynamic: run in the simulator over random and edge-case scalars and
  points (zero, all-ones, u = 9, p − 1, non-canonical u), the X25519
  executes the identical instruction sequence, the same memory addresses
  and the same branch outcomes — 2 430 825 instructions every time.
- not covered: MULL / MULUH latency is not documented as
  operand-independent (`docs/esp32/REFERENCE.md`, "Multiplier timing is
  unspecified"); `CONFIG_TINYLINK_BENCH_AEAD`'s X25519 timing probe
  reports the cycle spread over eight inputs on the device.

3.51 M → 2.43 M instructions per scalarmult, frame 2.7 → 0.85 KiB, and
the named stack temporaries are scrubbed with `tl_secure_zero` (donna
left its whole 2.7 KiB frame). Not every byte, though: compiler spills
in `fe_tobytes`, the `fe_mul_impl` frame and `fe_sqr_impl`'s `e[10]` sit
below the caller's stack pointer afterwards — the 1.3.3 review counted
54 nonzero words after one scalarmult, one of them bytes 22..25 of the
DH output, no scalar bits. Those bytes are overwritten by the task's
next calls; scrubbing them would take a stack burn after every DH. API unchanged: `curve25519_scalarmult`, `curve25519_keypair`,
`curve25519_dh`, `curve25519_derive_pub`. RFC 7748 §5.2 (two vectors,
iterated 1 / 1 000 times; 1 000 000 on demand) and §6.1, 4 000 random
cross-checks against donna (kept as the test oracle,
`tools/test/ref/curve25519_donna.c`) and the field operations against
an independent mod-p reference at their input bounds are in
`tools/test/test_curve25519.c` / `test_x25519.c`.

### Why vendored, not mbedTLS

The same argument applies even more strongly to mbedTLS's curve25519
path: it has not historically been written with the same constant-time
discipline, and on ESP32 the HW assistance is weaker than the
generic "mbedTLS uses HW MPI" narrative suggests. IDF source review
(v5.5.4, re-checked unchanged in v5.5.6):

- `port/mbedtls/esp_config.h` defines `MBEDTLS_MPI_MUL_MPI_ALT` only —
  there are **no** `_MXZ_ALT` hooks for the Montgomery-curve operations
  (NORMALIZE_MXZ_ALT / DOUBLE_ADD_MXZ_ALT / RANDOMIZE_MXZ_ALT), so the
  curve25519 ladder runs in pure SW with HW assist only on individual
  modular multiplications.
- `port/include/bignum_impl.h:8-14`: ESP32 sets `ESP_MPI_USE_MONT_EXP`
  and uses SW Montgomery exponentiation because IDF documents the
  ESP32 RSA peripheral as "slow for public key operations". So `exp_mod`
  doesn't even hit hardware on ESP32.

Net: mbedTLS X25519 on ESP32 would not be measurably faster than the
vendored pure C, and would cost `MBEDTLS_ECP_C` + `MBEDTLS_ECDH_C`
flash + a non-constant-time risk profile. ChaCha20-Poly1305 stays on the
in-tree vendored implementations because the ESP32's hardware AES
accelerator is irrelevant to ChaCha and the implementations are
already constant-time. BLAKE2s is small enough that vendoring is
cheaper than dragging in another dependency.

## Post-quantum: the hybrid handshake (1.4.x → 1.6.0)

**Why now.** On 2026-12-02 the NSA advised owners, operators and
vendors of US National Security Systems to accelerate the transition to
post-quantum cryptography immediately: discoveries disclosed by
frontier AI companies "impact the security of some cryptographic
systems currently in use" (unnamed), and "adversaries are already
collecting encrypted information to decrypt once the capabilities
become available". Its actions: inventory the public-key dependencies
(signatures and firmware validation included), put quantum-resistant
firmware signatures and hardware roots of trust first, require
CNSA 2.0, and keep processing power and memory in reserve for
algorithm changes. tinylink is not such a system; the threat it names —
harvest now, decrypt later — applies to any tunnel. The same day
Tailscale v1.106 added the hybrid WireGuard handshake this device now
speaks (`PROTOCOL.md`).

**Inventory — every public-key operation on the device:**

| Where | Algorithm | Against a recording decrypted later |
|---|---|---|
| WireGuard session keys, peer ≥ v1.106 | X25519 **+ ML-KEM-768**, both ephemeral | protected: the keys need both broken |
| WireGuard session keys, older peer (or control disabled hybrid) | X25519 | **exposed** — the peer has to upgrade |
| WireGuard authentication (static keys) and the sealed static in the INIT | X25519 | identities in a recording can be read later; impersonation needs the break at handshake time, the past stays closed |
| ts2021 control (Noise IK, control key pinned) | X25519 | **exposed**: the netmap (peers' public keys, endpoints), and the auth key of a first registration — upstream's protocol, unchanged in v1.106 |
| TLS to DERP and the control :443 fallback | ECDHE X25519, RSA / ECDSA chains | the outer layer only: inside it WireGuard (above) and DISCO |
| DISCO (NaCl box, static disco keys) | X25519 | path metadata: endpoints, ping timing |
| Firmware validation | none (secure boot off, serial flashing, no OTA) | no signature scheme to migrate; physical access is outside the model (Adversary, above) |

Symmetric primitives (ChaCha20-Poly1305 with 256-bit keys, BLAKE2s) are
not what the advisory is about.

**What the hybrid handshake gives and does not give.**

- *Forward secrecy against a quantum attacker* for the tunnel: the
  transport keys depend on the ephemeral X25519 secret **and** on the
  ML-KEM-768 secret. ML-KEM-768 is NIST category 3, the parameter set
  Tailscale chose; CNSA 2.0 names ML-KEM-1024 — interoperability
  decides here, and the code is specific to 768.
- *Not* post-quantum authentication, and not identity hiding: both
  remain X25519, as upstream. The Tailscale PSK slot is all zeros.
- *Downgrade.* The kind is chosen from the netmap (`peer.Cap ≥ 152`
  and no `disable-hybrid-handshakes` capability), so the control plane
  — or whoever controls it — can hold a pair at the classical
  handshake. That is upstream's trust model (its comment calls the
  capability "a temporary panic disable … to be deleted to remove the
  control server's ability to downgrade"). Nothing on the wire can:
  the two kinds have different protocol names in the hash and a
  responder drops the kind its own netmap does not name. The initiator
  here does send the other kind when the netmap's goes unanswered
  (`PROTOCOL.md`, "When the two netmaps disagree" — control tells the
  two ends at different times, measured in minutes), and that changes
  nothing for an attacker: a classical session needs a responder whose
  control data says classical, which is the case control already
  decides; dropping our hybrid INITs buys a classical INIT the peer
  drops. Every session logs its kind (`session up … [hybrid-pq]`), a
  session of the kind the netmap does not name is a warning, and a kind
  change is logged with the peer's capver.
- *The window after a capver change.* Until control has told the peer
  that this device is at 152, the pair is classical — for the peer by
  rule, for the device by probe — and such sessions are exposed like
  any classical one. Each rekey (2 minutes) asks for the hybrid
  handshake first, so the exposure ends with the first rekey after the
  peer is told. Control tells a peer when the peer reopens its own map
  stream: on the sensor's bump (2026-12-10) the collector took six
  hours, until its nightly restart, and answered the hybrid handshake
  0.44 s after it was back; a peer that never reconnects keeps the pair
  classical (`docs/BACKLOG.md`).
- *headscale before 0.29.8* sends the viewer's capver as every peer's
  `Cap` (fixed by `ca934617`): a capver-152 tinylink there asks peers
  that cannot answer it for the hybrid handshake first, at every
  handshake, and gets the classical one an attempt later. It works;
  0.29.8 or later removes the wasted attempt.

**Implementation properties** (each measured or tested, see
`CHANGELOG.md` 1.4.5–1.4.19):

- *Ephemeral.* A fresh ML-KEM pair per INIT (`esp_fill_random`, with
  the radio on — a handshake only happens then); the decapsulation key
  lives in static memory from the INIT to its response or its
  replacement and is scrubbed with the rest of the live Noise state.
- *Constant time.* No division, no secret-dependent branch or index in
  the object code; decapsulation takes the same cycle count on the chip
  for valid, tampered and random ciphertexts (per-input minimum
  1 081 219 cycles, spread 0). Implicit rejection: a ciphertext that is
  not one yields a secret nobody else has, and the handshake's final
  tag fails like any other forgery. The object-code part is a property
  of one compiler: `tools/crypto_objcheck.py` fails the CI build on a
  division instruction or a libgcc helper in the two objects; which
  branches depend on what was audited by hand on that object code and
  has to be audited again when the toolchain changes. Not covered, as
  for X25519: whether the multiplier's latency depends on its operands
  on LX6 silicon beyond that measured spread, and electromagnetic side
  channels.
- *What stays in memory.* The workspace, the named temporaries and the
  decapsulation key are zeroed; compiler spills are not, as everywhere
  in `crypto/`. Measured below the stack pointer after a decapsulation:
  five words of Keccak column parities from the last permutation and a
  few noise coefficients — no chunk of a key, seed, message, the
  re-encryption coins or the shared secret. The task's next calls
  overwrite them.
- *Reviewed by someone who did not write it* (1.4.18): no high or
  medium finding in the ML-KEM / Keccak code nor in the handshake's
  integration; the ranges re-derived by interval analysis, the sampler
  driven through states SHAKE128 reaches once in 2^105, the firmware's
  own objects run on QEMU against a plain FIPS 203 reference.
- *Deterministic memory.* No heap: the key, the opened ciphertext and
  the primitive's workspace are static (≈ 5.9 KiB); the calls take
  672 / 704 B of stack and no task's worst case moved.
- *Work before authentication.* A forged 1 196-byte response costs the
  keyed mac1, then one X25519 and one AEAD pass; the decapsulation
  (4.5 ms) runs only after an AEAD tag that needs the peer's static
  key. A classical forgery costs two X25519 as before.
- *Verified against the real thing.* The unmodified responder of
  tailscale/wireguard-go accepts this initiator's INITs and its
  responses yield its keys (`test_wg_hybrid`); ML-KEM against NIST's
  ACVP vectors, Go's accumulated test and OpenSSL; both known-answer
  tests on the chip itself.

**Reserve for the next change** (the advisory's "cryptographic
agility"): 51 % of the app partition and 147 KB of heap are free
after this, and a handshake's ML-KEM is 8.5 ms of CPU every two
minutes. A larger parameter set or a post-quantum signature for the
control protocol would fit; they follow upstream.

## What we explicitly do not enforce on-device

- **ACLs / packet filter from MapResponse.** The device assumes the
  upstream peer or the broader Tailscale ACL system enforces who is
  allowed to connect to it. This matches MicroLink's posture and avoids
  shipping a filter engine on a 4 MiB-flash device.
- **MagicDNS resolution.** We use raw `100.x.y.z` peer IPs.
- **Tailnet Lock.** tinylink does not verify the tailnet-lock signature
  on `NodeKey` updates. If you need this, do not use tinylink.
- **TLS certificate validity windows.** Since M16 (2026-09-04)
  `MBEDTLS_HAVE_TIME_DATE=y` and `tl_time.c` floors the clock at boot
  and runs SNTP: `notBefore`/`notAfter` are enforced on every handshake
  after the first NTP sync, and tolerated before it (the first seconds
  of a connected boot; the whole session of an offline one). During
  that window the pinned control key + chain signatures are the trust
  anchors, as they were for every handshake before M16.
- **NVS private keys are plaintext at rest.** See "Long-term keys":
  flash encryption is off, so the Curve25519 identities are recoverable
  from a raw flash dump. Accepted permanently by owner decision
  (2026-07-16) — irreversible eFuse burns paired with recovery that
  depends on a third-party control plane are a worse failure mode than
  the (out-of-scope) physical-access risk they mitigate.
- ~~**No general task-WDT coverage for application tasks.**~~ *Closed in
  M15 (2026-09-04)*: every application task subscribes (`tl_wdt.h`),
  `CONFIG_ESP_TASK_WDT_PANIC=y`, 90-s budget. What remains is the
  multi-hour validation soak. Historical note kept below for context:
  before M15 the task WDT only subscribed the two idle tasks.
  *Narrowed in the 2026-07 round:* the control path now has a dedicated
  self-recovery ladder (bounded stream silence → reconnect → in-place
  re-register → `esp_restart` after
  `CONFIG_TINYLINK_CONTROL_WEDGE_RESTART_S` of total control silence,
  plus restart-on-failed-bringup), so a control-plane wedge is no longer
  a brick. A wedge confined to a *data-plane* task still bricks that
  function until the control-path watchdog happens to reboot the device
  (only if the wedge also starves the control stream) or a physical
  power-cycle.

## Control transport and TLS sessions (round 1.3.5)

- **ts2021 over plain HTTP :80, TLS :443 as the fallback**
  (`ts2021_client.c`, `CONFIG_TINYLINK_CONTROL_PLAIN_HTTP`, default y),
  as the upstream client does (`control/controlhttp/client.go`). Only
  when the control key was pinned before the boot (NVS pin or compile-in
  fallback, `control_key_pinned()`); the TOFU `/key` fetch and the rest
  of a TOFU boot stay on TLS. Without TLS the server's identity rests on
  Noise IK alone: msg2's tag is keyed by DH(e, rs) and DH(s, rs), so only
  the holder of the pinned key's private half can produce it, and the
  conn is not up before at least one transport record has opened under
  the keys of that chain — an on-path attacker can refuse, redirect,
  stall or garble :80 but not complete it. Every such failure (no 101, a
  redirect, a fake 101, a forged or other-key msg2, an error frame, a
  3-s connect / answer budget, a trickled header past its deadline)
  falls back to :443 inside the same connect and, when :443 then works,
  keeps the rest of the boot on :443 (RAM only); the control key is
  never re-fetched over either port, so a genuine key rotation fails
  both, as it failed on :443 before. What :80 gives up is the
  confidentiality of the HTTP Upgrade request (host, path, the claimed
  capability version and the base64 Noise msg1 — an ephemeral public key
  and the machine key sealed under DH(e, rs)) and TLS's cover of record
  sizes and timing, which Noise does not pad either way. Host tests:
  `test_ts2021` (`d10_*`).
- **TLS 1.2 session resumption** for the :443 control conn and DERP
  (`tls_resume.c`, `CONFIG_MBEDTLS_CLIENT_SSL_SESSION_TICKETS`): one
  session per server in RAM, never written to flash, dropped after 24 h
  per master secret (TLS 1.2 resumption reuses it), on a failed connect,
  or for a different host:port. A resumed handshake skips the chain
  verify; the session it resumes came from a full handshake verified
  under `MBEDTLS_SSL_VERIFY_REQUIRED` in the same boot, and a rejected
  ticket is a full, fully verified handshake. Before the first NTP sync
  a full handshake tolerates certificate dates (`tl_time.h`); a session
  from that window can be resumed after the sync, i.e. it lives as long
  as an open conn would have.
- **Last-known server addresses** (`tl_addr.h`, NVS `tl_state/derp_node`
  and `ctl_addr`): the control conn dials the address of the last conn
  that came up, the DERP supervisor and the STUN probes the home DERP
  node's IPv4 from the DERP map (which arrives over the Noise channel),
  before any DNS. An address only decides where the SYN goes: on :80
  the server must still complete Noise IK with the pinned key, on :443
  and DERP the chain is verified against the host *name* (esp-tls
  `common_name` → SNI + `mbedtls_ssl_set_hostname`), TLS sessions stay
  keyed by name — and the DNS answers these replace were never
  authenticated either. A stale or forged address (an attacker who can
  write NVS can also replace the pinned key) can only fail the attempt,
  which is retried by name in the same connect, with a 3-s budget per
  step at the address up to the end of the Noise handshake / DERP
  login; the `:80 off` latch is decided on the name's failure only, a
  conn at the address that fails young sends the next dial to the name,
  and the control address is first for 10 min after the boot or the
  by-name conn that reached it (then the name is resolved again). The records' host names are checked for host-name bytes
  on load (they reach the SNI and an HTTP Host header). STUN answers
  were never authenticated (the transaction ID is the check, as before).
  Host tests: `test_addr`, `test_ts2021` (`dns_*`).

## Warm start (round 1.3.9)

`CONFIG_TINYLINK_WARM_START` (default y) brings WireGuard up from the
previous boot's netmap — our tailnet address and the target peer's
NodeID, NodeKey, DiscoKey, endpoints and tailnet addresses, NVS
`tl_state` / `warm_rec` (`src/tl_warm.h`) — once this boot's register
has succeeded without the auth key, instead of after this boot's
netmap. Until that netmap arrives the device trusts a binding — this
NodeKey and this DiscoKey are the peer at that tailnet address — that
an earlier, authenticated netmap gave it, possibly long ago. A peer key
rotated or revoked since (the peer removed, its key leaked) is still
used:

- **NodeKey.** Whoever holds the old private key can answer the
  handshake — via DERP, which routes by NodeKey — and then receives the
  telemetry and can query `/stats` (`CONFIG_TINYLINK_STATS_PORT`, served
  over the tunnel: counters, version, uptime).
- **DiscoKey.** The relayed-DISCO gate and the direct path's admit the
  cached DiscoKey: its holder gets pings answered, has the endpoints of
  its CallMeMaybe punched (DISCO pings to addresses it names, at most
  the endpoints one CMM carries) and can move our WireGuard endpoint
  with a pong (traffic analysis or a dropped path; the frames stay
  encrypted to the session, which needs the NodeKey).

How long: until the netmap replaces the binding — normally seconds; at
most `CONFIG_TINYLINK_WARM_START_MAX_S` (600 s) plus up to 60 s (the
telemetry task's 60-s housekeeping checks the bound; without a telemetry
task the long-poll checks it at every reconnect, up to a reconnect
backoff or a control `Retry-After` later), after which the record
is erased and the device restarts into a cold boot. Also not used: a
record no netmap stood behind for 30 days (`written` is refreshed at
most daily while it is current; before SNTP the floor clock gives a
lower bound of the age, and a pending session ends once SNTP shows the
record too old), a record written under another NodeKey or control key,
a boot whose register needed the auth key (a new or re-created node),
and a boot after a reset during a warm start before it settled (its
netmap applied, the record for the next boot stored) or after one that
hung (the record is erased; after two, the warm start stays off until a
power cycle). No warm start
without a register answered by the Noise-authenticated control plane.
The netmap's own binding replaces the cached one in place (keys,
endpoints, address; a peer entry without a DiscoKey clears the cached
one — DISCO then runs as for a cold start from that netmap, i.e.
permissive) or the device restarts cold (another peer, another
self address, no peers, an expired or deleted node). Nothing else is
skipped: tinylink enforces no packet filter (above). The record is
checked only against corruption (strict decode); like every NVS key it
is not protected against a physical attacker (out of scope). Host test:
`test_warm`.

## Audit + optimization round (2026-09) — memory safety + upstream drift

Fourth audit round; details per item in `CHANGELOG.md`, threat-model
view here.

- **Stack overflow in the endpoint-push task (memory safety, HIGH).**
  `tinylink_ep_up` ran `ts2021_connect` + the TLS handshake from a
  12 KiB static stack that the call chain (stack-local `ts2021_conn_t`
  8 648 B + 9 888 B + 4 176 B + ~5 KiB mbedTLS) exceeds by ~16 KiB; every
  real push wrote into the BSS below the stack (DERP frame buffer,
  FreeRTOS ready lists, WiFi driver tables). Not attacker-triggerable
  on its own — it fires on NAT rebind / WiFi re-association /
  re-register — but a network-positioned attacker can provoke all three
  (drop the NAT flow, deauth, delete/expire the node). Fixed by removing
  the task: the push runs on the long-poll task after a cooperative
  stream recycle. Verified from the compiled `entry` frame sizes.
- **Use-after-free in the DERP client teardown.** `derp_client_close`
  freed the TLS context and deleted the write mutex while the wg_tx
  relay could be inside a write or blocked on the mutex. The mutex is
  now per-client and permanent, teardown takes it, and both writers
  re-validate under it. TLS renegotiation is disabled so `ssl_read` on
  the reader task can never write on the shared SSL context.
- **Control-plane compatibility.** headscale now gates `/key` on its
  `MinSupportedCapabilityVersion` (115); the bootstrap sends
  `TINYLINK_CAPVER`. The floor tracks the ten latest minor releases, so
  138 has a shelf life of roughly four headscale releases — a tracked
  dependency, not a vulnerability.
- **Noise state scrub.** `ts2021_close` now `tl_secure_zero`s the
  Noise IK state (machine-key copy, ephemeral key, transport keys) —
  the last secret struct left out of the 2026-06 sweep.
- **Constant-time posture of the AEAD fast paths.** The new
  ChaCha20/Poly1305 aligned-vs-unaligned dispatch branches on buffer
  *addresses* (loop-invariant, set by the caller's buffer layout),
  never on key or message bytes; the round loop has a fixed trip count.
  The host suite runs under UBSan's alignment check so the aligned
  branch can never be reached with an unaligned pointer.
- **TSMP.** Peer-sent `TSMPDiscoKeyAdvertisement` packets (capver 144)
  are dropped before lwIP rather than answered with ICMP — one fewer
  reflected packet per handshake, no parsing of a new in-tunnel format.
- **Provisioning.** NVS is confirmed plaintext (the inert
  `CONFIG_NVS_ENCRYPTION=y` was removed so nobody believes otherwise);
  the credential lookup order is documented in `docs/PROVISIONING.md`.
- **Poly1305 block loop made constant-time (M16 ISA pass).** The Xtensa
  ISA manual's preferred 64-bit-add idiom is a branch (`bgeu`), and GCC
  used it 24 times per Poly1305 block — data-dependent branches on the
  MAC accumulator that the M7-6 / PR #86 review had only caught in
  `poly1305_finish`. The accumulation is now radix-2^26 split with
  32-bit-only arithmetic: 2 branches per block, both loop control.
  Rotates/funnel shifts use explicit `ssai`/`src`; neither depends on
  data. Re-verified from the disassembly of the release objects.
- **Part 2 (M15), same day.** Application tasks are under the task WDT
  (90 s, panic → reboot) — closes the "wedge in a data-plane task
  bricks its function" gap below for good, pending the multi-hour
  soak. The MapResponse is parsed one value at a time, so an oversized
  or adversarially large element is skipped rather than failing the
  map (and the 40 KiB token table is 10 KiB). The NaCl box now has
  independent libsodium vectors; the TAI64N floor has host coverage.
  CapVer 142 claims only client-side node attributes tinylink ignores.
  TLS is compiled client-only.

## Reconnect-hardening round (2026-07) — control-path availability

Four fixes, driven by the observed production failure "node stops
reconnecting after a control-plane change" and a fresh two-sided
upstream audit (zero wire drift; capver 138 still valid — headscale
floor unchanged at 113, upstream current 142). This round is an
**availability** hardening: none of it changes the confidentiality /
integrity posture, all of it removes ways the device can silently fall
off the tailnet. Commit detail in `CHANGELOG.md`. **HW smoke pending**
(no device attached when the round landed).

- **Bounded stream silence.** All blocking control/DERP TLS I/O now
  carries an idle budget (`CONFIG_TINYLINK_STREAM_IDLE_TIMEOUT_S`,
  default 120 s, mirroring upstream `watchdogTimeout`): a half-open TCP
  connection — control instance replaced without FIN/RST, NAT flow
  expired, or an adversary black-holing the flow — can park the
  long-poll / DERP supervisor for at most one budget window instead of
  forever. Availability note: an *active* MITM able to drop packets
  could always deny control-plane service; the change removes the
  amplification where one dropped flow denied it permanently.
- **`PeersChangedPatch` identity refetch.** A patch rotating the peer's
  `NodeKey`/`DiscoKey` forces a full-netmap refetch instead of being
  silently ignored — the data plane no longer keeps handshaking against
  dead peer keys for hours. (Trust in the patch content itself is
  unchanged: it arrives over the Noise-authenticated control channel,
  and tinylink acts on it only by refetching from the same channel.)
- **In-place re-register on persistent map 4xx.** Server-side
  node-state loss (node deleted, control DB migrated) self-heals with
  the NVS authkey instead of requiring a power-cycle. The authkey was
  already the boot-time trust anchor; this reuses the identical code
  path at runtime, introducing no new credential exposure.
- **Wedge `esp_restart` last resort.** One hour
  (`CONFIG_TINYLINK_CONTROL_WEDGE_RESTART_S`) of *zero* control-plane
  bytes → diagnostic dump + reboot into the known-good boot path; a
  failed bringup likewise retries via reboot after 60 s. TAI64N floor
  persistence (2026-05) is what makes surprise reboots safe against WG
  handshake-replay rejection, so the two mechanisms compose.

## Audit-fix round (2026-06) — control + transport posture

Six fixes from the 2026-06 cluster, all hardware-validated against the
live `tailscale.com` control plane. Each is summarized here for the
threat-model record; the commit-level detail lives in `CHANGELOG.md`.

- **Control-channel capability floor.** The ts2021 Noise handshake now
  advertises `TINYLINK_CAPVER = 138` (= Tailscale v1.98) as the single
  source of truth (`components/tinylink/include/tinylink.h`). It is mixed
  into the Noise prologue (`ts2021_client.c`: `"Tailscale Control
  Protocol v138"`, was hardcoded `1`) and into `RegisterRequest.Version`
  / `MapRequest.Version`. 138 clears headscale's
  `MinSupportedCapabilityVersion` earlyNoise floor (113 at the time,
  115 as of 2026-09 — it moves with every release, so the bump is a
  tracked dependency), so the device is no longer silently rejected by
  a current headscale. Since M14 the `/key?v=` TLS-bootstrap fetch in
  `control_key.c` sends the same macro (headscale gates `/key` on the
  same floor). Changing the macro re-hashes the prologue, so a bump
  requires a hardware A/B smoke against the live control plane.
- **EarlyNoise payload drained, not trusted.** `consume_early_payload`
  (`ts2021_client.c`) now reads the 9-byte EarlyNoise header
  (`magic[5] || BE32 len || JSON`) as a byte **stream** spanning Noise
  records — the control plane flushes the 5-byte magic as its own
  record, so the prior record-aligned reader desynced the HTTP/2 stream.
  The EarlyNoise JSON (which carries the `NodeKeyChallenge`) is length-
  checked and then **drained and discarded**: tinylink does not act on
  the challenge, it only consumes the bytes so the HTTP/2 residual lines
  up. The challenge is a server-anti-replay hint, not a client secret,
  so discarding it costs nothing.
- **WGN-1 transport-key race — FULLY closed.** PR #105 had wrapped only
  the session-init *writer* (the recv-key swap) under `g.lock`. The rx
  *reader* path is now also locked: `handle_transport` (`wg_netif.c`)
  takes `g.lock` around `wg_transport_decrypt`, which does a non-atomic
  read-modify-write of the replay-window bitmap and reads
  `g.transport.recv_key`. `handle_transport` is reachable from two
  unpinned tasks (`wg_rx` and `tinylink_derp`), so without the lock a
  concurrent session swap could let two decrypts race the same
  `(recv_key, replay-window)` state — the classic `(key, nonce)`-reuse /
  replay-window corruption. With both the writer lock (#105) and this
  reader lock, the WGN-1 window is closed; the rx path is **no longer
  unlocked**. Since 1.3.3 (C2) the AEAD itself runs outside `g.lock`
  and the same guarantee comes from tickets: under the lock,
  `wg_transport_rx_begin` copies the receive key and the keypair
  generation after the replay pre-check, the AEAD runs on that copy, and
  `wg_transport_rx_commit` (locked again) refuses the ticket if a session
  swap or scrub happened meanwhile, re-checks the window and only then
  records the counter; TX reserves its counter together with a copy of
  the send key from the same keypair (`wg_transport_tx_reserve`). No
  AEAD reads `g.transport` while another task may rewrite it, and a
  sealed frame never pairs a new key with an old counter.
- **Relayed-DISCO sender gate (`knownPeerDiscoKey`).**
  `handle_disco_relayed` (`tinylink.c`) now drops a DERP-relayed
  `PING` / `PONG` / `CallMeMaybe` whose decrypted sender `DiscoKey` does
  not match the active WG peer's, via the new
  `wg_netif_get_peer_disco_pub` accessor. This mirrors the direct-UDP
  path's existing gate. `disco_open` only proves the frame was sealed
  *to* us — any tailnet node can do that — so before this gate an
  attacker-sealed `CallMeMaybe` could make the device fire a UDP ping
  flood at attacker-chosen endpoints. The gate is permissive only during
  early bringup, before any peer DiscoKey is known (same as the direct
  path). Relayed *WireGuard* traffic falls through to
  `wg_netif_inject_packet`, which gates separately by source NodeKey.
- **Adversarial-MapResponse depth bound.** `jsmn_skip` (`jsmn_skip.h`)
  is now depth-bounded at `JSMN_SKIP_MAX_DEPTH = 64`: a malicious
  control plane (or MITM past the Noise layer) can no longer hand the
  long-poll task a pathologically nested JSON object that recurses the
  skip walk deep enough to overflow that task's stack. Legitimate
  netmaps are nowhere near 64 levels deep, so well-formed responses are
  unaffected.

## Verification status

Done (host KATs in `tools/test`, run in CI plain and under ASan/UBSan):
RFC 7693 BLAKE2s, RFC 7748 X25519, RFC 8439 ChaCha20 / Poly1305 /
AEAD (incl. Appendix A.3 / A.5), FIPS 202 SHA-3 / SHAKE (NIST CAVP),
FIPS 203 ML-KEM-768 (NIST ACVP, Go's accumulated test, OpenSSL live),
the WireGuard handshake transcript and the hybrid one against the
unmodified tailscale/wireguard-go responder (`test_wg_hybrid`),
the ts2021 Noise IK transcript (`test_noise_ik`: handshake + transport
records against an OpenSSL-based generator and an in-file responder;
`make mbedtls-ref` re-runs it on the pre-1.3.2 mbedTLS-chachapoly
`noise_ik.c`), DISCO / STUN / DERP codecs.

Still open:

- Cross-check `TS2021_VERIFY` markers in
  `components/tinylink/src/ts2021_client.c` against the live Tailscale
  control plane source (see `PROTOCOL.md` for the exact files).

## Cross-cutting security warnings

Distilled from the protocol research artifact §L.

- **Validate peer public keys.** RFC 7748 §5 lists low-order points that,
  if accepted, leak your private key. The `curve25519_scalarmult` call
  rejects all-zero outputs in constant time; do not bypass that check.
- **Nonce uniqueness across two AEAD contexts.** ts2021 (4 zero bytes
  || BE64 counter — Tailscale controlbase, not the Noise spec's LE64)
  and DISCO (24-byte random) have different nonce schemes. Force a
  rekey on every boot by zeroing all transport keys at startup; never
  reuse a counter across reboots.
- **Secret-key scrubbing — sweep COMPLETE.** Every site that holds
  secret key material now zeroes it with `tl_secure_zero` (memset plus
  an empty asm that takes the buffer as input and clobbers memory — the
  optimizer cannot elide it; inlined, so it runs from IRAM in the AEAD),
  not plain `memset`. This covers the WG session keys and the decrypted
  RX plaintext (`wg_netif.c`), the WG handshake DH / chaining / tau /
  derived keys and `wg_handshake_scrub` (`wg_handshake.c`,
  `wg_proto.c`), the Noise IK chaining key / k / DH outputs
  (`noise_ik.c`), the NaCl-box shared key / keystream / Poly1305 state
  (`nacl_box.c`), and the AEAD/KDF scratch in `salsa20.c`,
  `hkdf_blake2s.c`, `blake2s.c` and `chacha20poly1305.c`. Known residue:
  a `chacha20()` call longer than one block leaves its 208-B frame
  below the caller's stack pointer with the 8 key words GCC spilled for
  the feed-forward add (as 1.3.2 left key-derivable state there too);
  the round-1.3.3 RX/TX tickets scrub their key copy but cannot reach
  that callee frame. The same key lives in `g.transport` for the whole
  session, so the extra exposure is nil against a RAM reader. Public, non-secret values
  (nonces, timestamps, on-wire message buffers) deliberately keep plain
  `memset` — scrubbing them buys nothing. The earlier state where WG
  session/handshake keys were torn down with a dead-code-eliminable
  `memset` is resolved.
- **Hardware RNG.** `esp_random()` is only a true TRNG *after*
  `esp_wifi_start()`. Generate Curve25519 long-term identities only
  after WiFi is up — `tinylink_init()` is called from `app_main()`
  exactly for this reason.
- **Toolchain pinning.** Build with the default ESP-IDF
  `xtensa-esp32-elf-gcc`. LLVM's `select-optimize` pass has been known
  to transform mbedTLS's constant-time-select macros into branchy code.
  Do not switch to Clang without disassembling the crypto primitives.
- **Compile-in fallback control pub** (mitigation available, opt-in).
  TLS-only TOFU on the first `/key?v=<capver>` fetch is the weakest link in
  ts2021 (man-in-the-middle via a corporate TLS root). Set
  `CONFIG_TINYLINK_CONTROL_PUB_FALLBACK_HEX` to the operator's known
  control plane pubkey (64 hex chars): on first boot the device
  installs that value as the NVS pin without any network round-trip, so
  no fetched key can ever override it. Empty (the default) preserves the
  legacy TOFU behavior for development. Production firmware MUST set this;
  logged as a WARN at boot when empty. (The old `control_key_refresh()`
  re-fetch primitive was removed in the 2026-06 audit round — it was
  dead code that also unconditionally clobbered the TOFU pin on every
  call, so deleting it strengthens the pin rather than weakening it.)
- **Replay window.** A 64-bit single-word bitmap is fine for single-peer
  single-flow. If tinylink ever extends to multi-peer, switch to the
  RFC 6479 2000-entry scheme or accept replay risk.
- **Do not invent.** Noise IK, WG `Noise_IKpsk2`, and NaCl-box all have
  subtle state-transition rules (e.g., responder cannot send WG
  transport data until it receives one from initiator — §5.4.5 of the
  WG paper). Follow the papers verbatim.

## Constant-time review (M7-6, post-AEAD-perf-sprint)

Disassembled all crypto primitives (`xtensa-esp-elf-objdump -d -S`)
on the post-#51 build to verify no secret-dependent branches survived
the optimizer, particularly after the AEAD perf sprint that added
`__builtin_memcpy` + aligned-u32 paths. Reviewed:
`chacha20`, `chacha20poly1305`, `blake2s`, `curve25519`, `poly1305_donna`.

**Clean (verified branch-free at the ASM level):**

- **`poly1305_finish` mask select** (the documented high-risk site):
  the `mask = (g4 >> 31) - 1` + `g[0..4] &= mask` + `mask = ~mask` +
  `h[0..4] = (h[i] & mask) | g[i]` block compiled to a straight run of
  `extui` / `addi` / `srai` / `and` / `or` — zero branches in the
  selection region (offsets 0x93–0xc5 in the disasm).
- **`sel25519`** (curve25519 conditional swap): the `c = ~(b - 1)`
  mask compiled to `neg` + `srai 31` (sign-extend) — branch-free —
  followed by 16 iterations of pure `xor`/`and`/`store`. Only branch
  in the function is the `i ≤ 15` loop counter.
- **`chacha20_block`** quarter-round and the post-sprint
  `xor_block_u32`: branches are exclusively the `i < 16` row loop and
  the byte-tail length compare. The fallback path (4× `l8ui` + `xor`
  + 4× `s8i`) is the conservative branch-free shape — slower than the
  aligned-u32 path but the alignment-prove fast path doesn't trigger
  for `uint8_t *` callers, which is fine.
- **`blake2s_compress`** G function: the secret-state mixing (XOR /
  ADD / rotate) is branch-free; the only branches are the fixed-size
  loops (`i < 16`, `i < 8`).
- **`curve25519_scalarmult`** Montgomery ladder body: the bit-by-bit
  ladder uses `sel25519` (verified above) for conditional swaps; the
  ladder iteration count is a fixed loop bound, not a secret bit. The
  final low-order-output reject (`for (i=0;i<32;i++) nonzero |= q[i];
  return nonzero == 0 ? -1 : 0`) does have a branch on `nonzero`, but
  that bit is the result the protocol caller receives — no
  side-channel beyond what the protocol itself reveals.

**Closed in this review pass (was the residual finding):**

- **`poly1305_finish` 64-bit-add carry detection** — fixed by PR replacing
  the four `f = (uint64_t)h[i] + st->pad[i] + (f >> 32)` lines in
  `crypto/poly1305_donna_32.h` with an explicit 32-bit branch-free
  carry chain.

  Pre-fix shape: the chain compiled, on Xtensa LX6, to a 32-bit `add.n`
  followed by `bgeu Aresult, Aoperand, +5` to detect the carry — the LX6
  ISA has no add-with-carry, so GCC fell back to the branched form. The
  branch was data-dependent on secret-derived 32-bit values (`h` from
  message+key, `pad` from key). Net leak: ~4 bits per MAC of
  timing-side-channel information, bounded by WG key rotation (≤ ~22
  MACs per same key per the 110 s proactive rekey window).

  Post-fix: rewrite uses the standard branch-free unsigned-add carry
  identity (Hacker's Delight §2-13):

  ```c
  sum   = a + b + carry_in;
  carry = ((a & b) | ((a | b) & ~sum)) >> 31;
  ```

  which compiles to a straight run of `and`/`or`/`xor`/`srli`/`extui`
  ops — no conditional branches. Verified by disassembling the post-fix
  `poly1305_finish`: zero `bgeu`/`bltu`/`beq` etc. in the final-add
  region (the two remaining branches in the prologue are
  `if (st->leftover)` and the zero-padding loop bound — both gated on
  *public* message-length pattern, not key/message bits). The four
  `extui` ops counted across the function map to: 1× existing
  `(g4 >> 31) - 1` mask select (line ~191, already documented clean
  above) + 3× new carry-out extractions for steps 0..2 (step 3 discards
  carry-out, since the MAC is mod 2^128).

  Correctness re-validated against `tools/test/test_poly1305`
  (RFC 8439 §2.5.2 one-shot + streamed-chunk vectors) — bit-identical
  MAC output. Full downstream KAT (`make test`: chacha20poly1305, WG
  transport encrypt/decrypt, DISCO seal/open, DERP frame codec) passes
  unchanged: 493 OK, 0 FAIL.

  Cost: +48 B flash on the ESP32 build; zero DRAM/IRAM change.

**Round 1.3.3 re-check.** The review above read the X25519 of its time
(TweetNaCl's `sel25519`); the donna that followed it reintroduced carry
branches through int64 arithmetic (S3), closed by the fiat32 field —
see [X25519](#x25519--constant-time-fiat-crypto-field-round-133). The
ChaCha20 rewrite of the same round (C4) keeps the branch set listed
above (lengths and buffer alignment only); its compiled AEAD over 1 500
B executes the same instruction sequence and addresses for any key and
plaintext (instruction-level simulation of the firmware ELF).
