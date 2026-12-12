# Protocol map

tinylink rides on a small subset of the protocols `tailscaled` speaks. This
document is the *cleanroom* reference we use to keep our implementation
honest. None of it is official Tailscale documentation — see the published
`tailscale/tailscale` repo for ground truth.

## Authoritative references

- Tailscale upstream Go source — the wire-format ground truth. Specific
  files cited throughout this doc and inline in the C source via
  `TS2021_VERIFY` comments.
- A maintainer-private research artifact (not in the repository, not
  needed to build or contribute) that indexed the upstream files, gave
  memory/flash budgets and listed the minimum-viable subset for a
  single-peer ESP32. Still cited as `[research §X]` in `docs/ROADMAP.md`
  for provenance; this document is the in-tree successor.

## Layered view (M1 + later)

```
   App: TMP117 telemetry (UDP, JSON)         ← M3
   ────────────────────────────────────────
   MapResponse: JSON, LE32-framed stream     ← M2
   HTTP/2 inside Noise (in-tree, 1.3.4)      ← M2
   ────────────────────────────────────────
   /machine/register: HTTP/1.1 inside Noise  ← M1 (current)
   ts2021: Noise IK + HTTP Upgrade, :80      ← M1 (TLS :443 fallback)
   ────────────────────────────────────────
   DISCO: NaCl-box on WG UDP socket          ← M3
   WireGuard data plane (in-tree initiator;   ← M2
     IKpsk2, or IKhfs + ML-KEM-768 since 1.4.x)
   UDP / IPv4
   WiFi STA
```

## Cryptographic primitive table

| Primitive           | Used by             | Source              | Why                                |
|---------------------|---------------------|---------------------|------------------------------------|
| ChaCha20-Poly1305   | Noise IK, WG, DERP  | mbedTLS (HW-accel)  | ESP32 has accelerator; same impl   |
| Curve25519 (X25519) | Noise IK, WG        | vendored fiat-crypto | constant-time required (see below) |
| BLAKE2s             | Noise IK            | vendored RFC 7693   | small, simple, no IDF builtin      |
| HMAC-BLAKE2s + HKDF | Noise IK            | vendored            | Noise §4.3 KDF                     |
| TLS 1.2/1.3         | ts2021, DERP        | mbedTLS             | already linked                     |
| Salsa20 / XSalsa20  | NaCl-box (DISCO)    | vendored            | tiny dep                           |
| Poly1305            | NaCl-box auth tag   | mbedTLS             | already linked                     |
| ML-KEM-768          | WG hybrid handshake | in-tree (FIPS 203)  | mbedTLS 3.6 has none; keygen + decaps only |
| SHA-3 / SHAKE       | ML-KEM-768          | in-tree (FIPS 202)  | no accelerator on the ESP32; mbedTLS's is compiled out |

> X25519 is fiat-crypto's formally verified 32-bit Curve25519
> (`crypto/curve25519_fiat32.c`, round 1.3.3) with a carry-free field
> multiplication, so the Xtensa build has no secret-dependent branch;
> the TweetNaCl-derived and then donna versions came before it. See
> [`SECURITY-MODEL.md`](SECURITY-MODEL.md).

## ts2021 (M1)

The control connection is plain TCP to `controlplane.tailscale.com:80`
when the control key is pinned, else — and as the fallback on any :80
failure — TLS to port 443 (round 1.3.5, as upstream `controlhttp`: the
Noise IK handshake authenticates the server; SECURITY-MODEL.md). The HTTP
request is `POST /ts2021` with `Upgrade: tailscale-control-protocol`,
`Connection: upgrade`, and `Content-Length: 0`. The Noise IK initiation
bytes do **not** travel in the request body — they ride in an
`X-Tailscale-Handshake: <base64>` header, per
`tailscale/control/controlhttp/client.go` and
`controlhttpcommon.HandshakeHeaderName`. The server replies
`101 Switching Protocols`, after which the same connection carries
controlbase frames.

Two distinct frame layouts (see `tailscale/control/controlbase/messages.go`):

- **Initiation frame** (5-byte header + 96-byte Noise msg1):
  `BE16 protocolVersion || type(1) || BE16 payloadLen`. The base64 of
  the full 101 bytes is what goes in `X-Tailscale-Handshake`.
- **All later frames** (3-byte header):
  `type(1) || BE16 payloadLen`.

Frame types: `1=initiation`, `2=response`, `3=error`, `4=record`. The
post-handshake records (`type=4`) carry ChaCha20-Poly1305 ciphertext
authenticated under the Noise transport keys. `maxMessageSize=4096`,
giving a plaintext cap of `4096 − 3 − 16 = 4077`.

The Noise IK prologue is the **string**
`"Tailscale Control Protocol v152"` (prefix `"Tailscale Control Protocol v"`
+ decimal protocol version, per `controlbase/handshake.go:protocolVersionPrologue`).
The decimal suffix is `TINYLINK_CAPVER` (the single source of truth in
`components/tinylink/include/tinylink.h`, currently `152`); `ts2021_client.c`
builds the prologue with `snprintf(prologue, …, TS2021_PROLOGUE_PREFIX,
TS2021_PROTOCOL_VERSION)` where `TS2021_PROTOCOL_VERSION = TINYLINK_CAPVER`,
and writes the same value into the cleartext BE16 header of the initiation
frame so the server can reconstruct the prologue. (It was hardcoded `1` in M1;
that broke headscale's `earlyNoise` floor of 113 — see below.) The earlier
note in this doc that called the prologue "the single byte `0x01`" was wrong;
that byte appears in the cleartext init header, not in the Noise prologue.

After the upgrade and the optional EarlyPayload, the inner protocol is
**HTTP/2** (per `tailscale/control/ts2021/`). tinylink runs its own
client over the ts2021 records: `components/tinylink/src/h2_core.c`
(frames, flow control, the stream) + `hpack.c`, bound to the conn by
`h2_client.c` (round 1.3.4; nghttp2 until then). Each received record is
decrypted in place in the conn's 4 KiB record buffer and parsed there;
requests are sealed in the same buffer and sent as records of ≤ 2 048 B
(header + ciphertext), one TLS record each (D4). SETTINGS sent by
the client disable HPACK dynamic-table indexing
(`SETTINGS_HEADER_TABLE_SIZE = 0`) and server push
(`SETTINGS_ENABLE_PUSH = 0`) for one-shot request semantics. Since 1.3.2
the client preface + SETTINGS go out and the first request follows
immediately, like the upstream Go client — the server's SETTINGS and its
ACK of ours are processed by that request's receive loop (one RTT less
per control connect than the old wait-for-ACK pump).

After `read_msg2` the connection optionally carries an EarlyPayload
sentinel — `"\xff\xff\xffTS"` (5 B magic) + `BE32 length` + JSON-encoded
`tailcfg.EarlyNoise` (per `tailscale/control/ts2021/conn.go`, `hdrLen=9`).
Its only field is `NodeKeyChallenge`.

The header crosses Noise record boundaries and must be read as a byte
**stream**, not record-by-record. The control plane does *not* pack the
9-byte header into one Noise record: observed in vivo against
`controlplane.tailscale.com` for a capver ≥ 113 client, the **5-byte magic
arrives as its own record**, with the `BE32` length and the JSON in later
records. So `consume_early_payload` (`ts2021_client.c`) decrypts records
into a buffer and consumes them byte-wise until it has all 9 header bytes —
mirroring upstream `readHeader`, which does `io.ReadFull(c.Conn, hdr[:9])`
over the decrypted stream (`control/ts2021/conn.go`). An earlier
record-aligned version assumed the whole header fit in the first record and
mis-stashed the short 5-byte magic record as HTTP/2 data, desyncing the
stream so the server closed the connection (`h2_session_init` → EOF).

The current upstream client reads the payload but no caller of
`GetEarlyPayload` exists in production (`SealToChallenge` / `OpenFrom` from
`types/key/chal.go` are referenced only in tests). tinylink therefore
**drains and discards** the EarlyPayload — it skips the magic, the `BE32`
length, and that many JSON bytes (which themselves may span further
records), leaving whatever follows in the record buffer as the start of
the HTTP/2 stream (no copy since 1.3.4, D5). The `NodeKeyChallenge` is
dropped on the floor.

## /machine/register (M1)

JSON body, fields used today:

| Field               | Notes                                              |
|---------------------|----------------------------------------------------|
| `Version`           | `TINYLINK_CAPVER` (currently `152` = Tailscale v1.106 since 1.4.19; 148 from round 1.3.0, 142 in M15–M16, 138 before) — the Tailscale `CapabilityVersion`, same value as the ts2021 Noise prologue/header (`register_json.h` writes `"Version":<TINYLINK_CAPVER>`). M1 hardcoded `1`, which sits below headscale's `earlyNoise` floor `MinSupportedCapabilityVersion` (`hscontrol/capver/capver_generated.go`; 113 in 2026-07, 115 in 2026-09, **116** as of 2026-10 — it tracks the latest 10 minor releases and keeps climbing) and aborts the `/ts2021` upgrade before any JSON is read. Since 2026-09 the legacy `GET /key?v=<n>` bootstrap sends the same value: headscale `5b6e1e17` gates `/key` on the same floor. Feature gating is keyed on `Hostinfo`, not `Version`. |
| `NodeKey`           | `"nodekey:" + 64-hex` of NodeKey public.           |
| `OldNodeKey`        | `"nodekey:" + 64 zeros` on first registration.     |
| `NLKey`             | `"nlpub:" + 64 zeros` for M1 (TKA disabled). Real Ed25519 NLPrivate generation lands in M7 hardening. The field has no `omitempty` upstream, so it must be present. |
| `Hostinfo.OS`       | `"esp32"`.                                         |
| `Hostinfo.Hostname` | from `CONFIG_TINYLINK_DEVICE_HOSTNAME`.            |
| `Hostinfo.IPNVersion` | `TINYLINK_IPN_VERSION` (currently `"1.0.0-tinylink"`; derived from `TINYLINK_VERSION_{MAJOR,MINOR,PATCH}` in `components/tinylink/include/tinylink.h`). Tailscale parses the `MAJOR.MINOR.PATCH` prefix and labels the node `tsReleaseTrack=stable` when MINOR is even, `unstable` when odd (see `tailscale/version/prop.go::IsUnstableBuild`). |
| `Auth.AuthKey`      | `tskey-auth-...` from NVS `tl_creds/auth_key`. Since round 1.3.3 (B22) the whole `Auth` member is omitted (upstream `json:",omitempty"`) once control has authorized this machine + node key pair — recorded in NVS `tl_state/reg_keys` — the way a restarted tailscaled re-registers; control answers with the node's current state. Any refusal of that request (not authorized, `NodeKeyExpired`, error answer, 4xx/5xx other than 429/503) repeats it with the key on the same connection. The long-poll recovery ladder (node expired / deleted / map rejected) always sends the key. |
| `Timestamp`         | RFC3339 from the device clock.                     |
| `Expiry`            | `"0001-01-01T00:00:00Z"` (no expiry).              |
| `Ephemeral`         | `false`.                                           |

`NodeKeySignature` is intentionally omitted: upstream only sets it for
TKA-wrapped pre-auth flows, which tinylink does not implement. The
EarlyPayload `NodeKeyChallenge` is also ignored — the Tailscale client
itself never responds to it in production code.

Response fields used today:

| Field                | Notes                                              |
|----------------------|----------------------------------------------------|
| `MachineAuthorized`  | `true` → registered. `false` → operator must approve. |
| `Error`              | non-empty on hard failure.                         |

## MapResponse (M2, liveness semantics M13)

**JSON, not protobuf** (an early revision of this doc said protobuf —
wrong; verified on-wire 2026-05-02). Each MapResponse on the
`Stream:true` long-poll is framed `LE32 length || JSON body`, matching
upstream `control/controlclient/direct.go`'s read loop; the same
framing applies to `Stream:false` one-shot responses. tinylink sends
`Compress:""` (no zstd linked) and decodes only the fields it needs
(self node, peer list, DERP map). Packet-filter / ACL fields are
**not** enforced on-device.

Request-side semantics that took real debugging to learn (upstream
`tailcfg.go:1408+1436`, verified against `controlplane.tailscale.com`):

- `Stream:true` requests are **read-only** at `Version ≥ 68` — the
  server silently discards their `Hostinfo` and top-level `Endpoints`.
- The only combination that persists endpoints is
  `Stream:false && OmitPeers:true` (the "lite" update;
  `mapreq_push_endpoints`).
- `KeepAlive:true` in the request asks the server for periodic
  `{"KeepAlive":true}` frames: cadence ~60 s on tailscale.com
  (`direct.go:1051`), 50 s + 0–9 s jitter on headscale (`poll.go:24`).
- Endpoint-propagation caveat (headscale `a5ef3aff`, 2026-07 audit):
  endpoint-only updates whose `EndpointTypes` are all STUN are stored
  but **not eagerly broadcast** to peers — peers learn endpoint churn
  via DISCO/CMM, which is also how upstream behaves. tinylink labels
  its single pushed endpoint `EndpointTypes:[2]` (STUN) honestly and
  relies on the DISCO path for propagation.

Stream-frame handling (`mapreq.c`):

- Full frames (`Node` / `Peers` / `PeersChanged`) replace the whole
  in-memory netmap — no delta merge (single-peer deployments; see
  ROADMAP).
- `{"KeepAlive":true}` frames reset the liveness clocks and are
  otherwise ignored.
- `PeersChangedPatch` (M13): entries touching a peer's `Key` or
  `DiscoKey` — how headscale ≥0.29.2 and tailscale.com deliver a peer
  re-login — force a **stream recycle**: the client stops the stream
  and reconnects, because the first frame of every new stream is
  guaranteed to be a full netmap (headscale `f4eeb94b`). Patches
  touching only `Endpoints`/`DERPRegion`/`Online` are ignored (DISCO
  owns endpoint discovery). `PeersRemoved` is still not honored.

Client liveness (M13, mirrors upstream `direct.go`
`watchdogTimeout = 120 s`): every blocking read/write on the control
conn tolerates at most `CONFIG_TINYLINK_STREAM_IDLE_TIMEOUT_S`
(default 120 s ≈ two missed KeepAlives) of consecutive silence, then
the stream is declared dead and the long-poll reconnects with a **full
fresh Noise handshake** (never resumed), exponential-backoff-capped at
30 s — same recovery shape as upstream `mapRoutine`; after a stream
that stayed up ≥ 10 s the redial goes at once (round 1.3.8, as
upstream's 5–15 ms after a poll that delivered a netmap). Before its
response headers the map stream has a shorter, first-response deadline
(round 1.3.8): 15 s from the request, doubled after each expiry up to
the idle budget, twice the last answer's time after an answer; an
expiry recycles the conn without counting as a transport failure (the
second in a row does). The first poll after a map stream the server
ended cleanly gets the whole idle budget instead, its expiry counting
as nothing; the polls after it the rules above. Every request carries upstream's `Ts-Lb:
nodekey:<hex>` load-balancer hint (`tailcfg.LBHeader`). Persistent HTTP
4xx (non-429) rejections additionally trigger an in-place re-register
with the stored authkey (tinylink-specific: the headless equivalent of
upstream's `NeedsLogin`), and one hour of *total* control silence is a
wedge → `esp_restart()` (see `SECURITY-MODEL.md`).

## WireGuard handshake: classical and hybrid post-quantum (1.4.x)

tinylink only initiates. Two handshakes exist since Tailscale v1.106
(capver 152, 2026-12-02), and which one a pair of nodes uses is decided
from the netmap, never on the wire:

| | Classical | Hybrid |
|---|---|---|
| Noise protocol name | `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` | `Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s` |
| INIT (type 1) | 148 B | 1 348 B |
| Response (type 2) | 92 B | 1 196 B |
| Forward secrecy against | a classical attacker | a classical or a quantum attacker ("harvest now, decrypt later") |
| `tailscale status` on the peer | — | `hybrid-pq`, protocol `wg-v1-ts-pqh-v1` |

**Selection.** A node handshakes hybrid with a peer iff the peer's
`Cap` (its CapabilityVersion, in the netmap) is ≥ 152 and the peer's
`CapMap` lacks `https://tailscale.com/cap/disable-hybrid-handshakes`
(upstream `peerUsesHybridHandshakes`, `ipn/ipnlocal/node_backend.go`).
Only the peer's `CapMap` is read, as upstream does — not our own: the
peer decides from our node as *it* sees it, and headscale delivers a
`nodeAttr` to the node's own map only. The peer applies the rule to
us with the capver *we* advertise, so the capver and the handshake move
together: `TINYLINK_CAPVER` ≥ 152 promises the hybrid handshake, and a
build that advertises less speaks the classical one to everybody. A
responder drops an INIT of the kind it does not expect, silently;
upstream has no fallback (tinylink's initiator probes, below). A change
of a peer's kind applies from the next handshake (a live session keeps
its keys until its rekey); an INIT in flight is replaced at once.
headscale before 0.29.8 sends the viewer's capver as every peer's `Cap`:
there the rule names the hybrid handshake for peers that cannot speak
it, and the probe lands on the classical one an attempt later.

**When the two netmaps disagree.** Each side applies the rule to its
own copy of control's state, and the copies are not the same instant.
Measured on the sensor the day it first advertised capver 152
(2026-12-10, Tailscale's control): for at least 5.5 minutes control
went on handing its peers `Cap: 148` for it, so the peer — a v1.106
node, correctly — expected the classical handshake and dropped all 63
hybrid INITs the device sent on the strength of its own netmap. A node
that also responds rides such a window out from the other side; an
initiator-only node cannot see the peer's netmap, only that nobody
answers. So the initiator does not insist (`wg_path.h`
`wg_init_kind_hybrid`). Until a handshake of the kind its netmap names
has completed with this peer, some attempts speak the other kind:

| | attempt 0 | 1 | 2 | 3 | 4 … |
|---|---|---|---|---|---|
| cold handshake (boot, new peer key) | netmap's | netmap's (2 s later, flagged) | **other** (7 s) | netmap's | **other** … |
| rekey (session up, old keys still good) | netmap's | **other** (5 s later) | netmap's | **other** | netmap's … |

A rekey asks for the netmap's kind first, so a pair held classical by a
lagging netmap turns hybrid at the first rekey after the peer is told
(≤ 2 minutes), and until then every rekey completes 5 s late on the old
keys. Tailscale's control tells a peer when the peer reopens its own map
stream (measured on the sensor's bump: six hours, until the collector's
nightly restart) — or at once when our DiscoKey changes, which since
1.4.21 it does with the capver (below). Once a handshake of the netmap's kind completes, that kind is
confirmed and is the only one sent, as upstream; the confirmation is
withdrawn at start, on a rule change, on a new peer key and when a cold
burst exhausts its budget (it survives a rekey that gives up: after a
bad-path episode the cold burst spends every attempt on the kind known
to work). A build below capver 152 never probes.

**Telling the peers (1.4.21).** What makes Tailscale's control send a
peer our node again, tried on the sensor with a v1.106 peer watching
its own IPN bus (2026-12-11/12, scratch images):

| what changed at the boot | new DiscoKey? | the peer had the new node after |
|---|---|---|
| capver 148 → 152 (2026-12-10) | no | over 2 h (when its own stream reopened); the collector: 6 h |
| capver 152 → 151 | no | 275 s, inside a general refresh |
| a `Hostinfo.Services` entry | no | never (5 min watched) |
| capver 151 → 152 | no | 989 s, inside a general refresh |
| capver 152 → 151 | no | 291 s, inside a general refresh |
| DiscoKey only | yes | 2.8 s |
| DiscoKey only | yes | 2.9 s |
| capver 151 → 152 and DiscoKey | yes | 3.1 s |
| DiscoKey only (back to the NVS key) | yes | about 4 s |
| DiscoKey only (first boot of 1.4.21 over 1.4.20) | yes | 2.9 s |
| 1.4.21 → a 1.4.17 image: capver 152 → 148, DiscoKey derived → NVS | yes | 2.9 s |
| that image → 1.4.21: capver 148 → 152, DiscoKey NVS → derived | yes | 2.9 s |

Seconds from the reset; in these boots the device's first MapRequest
returned 2.5 s after it. A node with a new DiscoKey is passed on whole — `Cap`,
endpoints, key — at once; nothing else tried is. tailscaled makes a
new DiscoKey at every start, so its peers always hear of an upgrade at
once; tinylink keeps one in NVS so that a reboot is not a new node.
Since 1.4.21 the DiscoKey the node shows is derived from the NVS key
and the capver (`keys_disco.h`):

    disco_priv = BLAKE2s-256(key = NVS disco key,
                             "tinylink disco v1" || capver as LE32), clamped

The same firmware shows the same DiscoKey at every boot, a firmware
with another capver another one, and an image older than 1.4.21 the
NVS key itself — an upgrade and a rollback are both announced, and
nothing is written to NVS. The probe above stays for what this does
not cover: a control that delays or withholds the update, headscale
before 0.29.8, a peer whose `Cap` is wrong for another reason.

The last two rows are the firmware change this is for, in both
directions, on the sensor. Down to the capver-148 image (no probe,
its first retry 5 s after the first INIT): the first classical INIT,
2.3 s after the reset, went unanswered — the peer still held 152 for
us — and the second was answered: session up 7.9 s after the reset,
6.3 s after got-ip. Back up to 1.4.21: the first hybrid INIT
unanswered, the quick retry 2 s later answered: session up, hybrid,
4.5 s after the reset, 2.8 s after got-ip, without the probe. On
2026-12-10 the same step up, without a DiscoKey change, had no hybrid
session for six hours.

What the peer does with the new DiscoKey (upstream v1.106.4,
`nodeBackend.discoChanged` → `MarkDevicePeerForHandshake` →
wireguard-go `ScheduleHandshakeOnUserSend`): it takes the change for a
restart of ours, and if it holds session keys for us — it does, those
of the session before our reboot — it sends a handshake INIT of its
own with its next transport packet: its first keepalive, 10 s after
the first data of our new session. It does not drop the session. An
initiator-only node does not answer INITs. The peer retries every 5 s,
and each retry cancels its pending keepalive (wireguard-go deletes
that timer on any authenticated send), so 12 s after its last
keepalive our answer window lapses, the pong puts the path in doubt
and the doubt's test handshake (`wg_path.h`) replaces the session; the
peer's retries stop with it. On the sensor, every boot that showed a
new DiscoKey and got a session — four, classical and hybrid — had
exactly one `doubt test`, 25–31 s after the reset, answered in
50–100 ms; none of the seven boots that kept their DiscoKey had one in
their first 50 s. The samples
of that window go out on the direct path under keys that, by
upstream's code, the peer still holds; they have not been counted on
the collector.

**Wire format** (the classical layout with one field inserted; all
integers little-endian):

```
INIT      type=1 | reserved[3] | sender | ephemeral(32)
          | [ AEAD(ek, 1184+16) ]            ← hybrid only
          | AEAD(static, 32+16) | AEAD(timestamp, 12+16) | mac1 | mac2
Response  type=2 | reserved[3] | sender | receiver | ephemeral(32)
          | [ AEAD(ct, 1088+16) ]            ← hybrid only
          | AEAD(empty, 0+16) | mac1 | mac2
```

**Noise transcript, initiator side** (`wg_handshake.c`; `→` what
changes for the hybrid kind, after wireguard-go `9d8961514`):

1. `C, H` from the protocol name → the hybrid name; `H ← H(H ‖ S_r)`.
2. → `(ek, dk) ← ML-KEM-768.KeyGen()`, a fresh pair per INIT.
3. `C ← KDF1(C, E_i)`, `H ← H(H ‖ E_i)`; `(C, k) ← KDF2(C, DH(e_i, S_r))`.
4. → `AEAD(k, nonce 0, ek, H)`, `H ← H(H ‖ it)`; the static then goes
   under the same `k` at **nonce 1** (nonce 0 in the classical kind).
5. `(C, k) ← KDF2(C, DH(s_i, S_r))`; the timestamp under `k`, nonce 0.
6. Response: `C ← KDF1(C, E_r)`, `H ← H(H ‖ E_r)`; classical:
   `C ← KDF1(C, DH(e_i, E_r))`. → hybrid: `(C, k) ← KDF2(C, DH(e_i, E_r))`,
   `ct ← AEAD-open(k, 0, ·, H)`, `H ← H(H ‖ sealed ct)`,
   `C ← KDF1(C, ML-KEM-768.Decaps(dk, ct))`.
7. `C ← KDF1(C, DH(s_i, E_r))`; `(C, τ, k) ← KDF3(C, PSK)`,
   `H ← H(H ‖ τ)`; the empty AEAD under `k`; transport keys
   `KDF2(C, ε)` — as before.

The session keys depend on both `DH(e_i, E_r)` and the ML-KEM secret:
recovering them from a recording needs X25519 *and* ML-KEM-768 broken.
Authentication (the static keys) and identity hiding (the sealed
static) remain X25519 — see `SECURITY-MODEL.md`.

**Retry flag.** Bit 31 of the little-endian type word (the top bit of
`reserved[2]`), on hybrid messages only (wireguard-go `370747cf8`): set
on an INIT sent because the previous one of the same handshake went
unanswered (not on the first of a handshake, of a new burst after a
give-up, or towards a new peer key), echoed by the responder in its
answer. It is under mac1 and outside the handshake hash — a routing
hint. tailscaled sends flagged messages over DERP as well as direct
(`ee54083f3`: a path whose MTU carries everything else may not carry
1 348 bytes); tinylink does the same with its flagged INITs, and
accepts the flag on a hybrid response. This is also the recovery for a
direct path too narrow for the response: the device does not reassemble
IP fragments, so a fragmented 1 196-byte answer is lost, the flagged
retry follows one REKEY_TIMEOUT later and its answer comes through DERP
too (a rekey keeps the old keys meanwhile).

**ML-KEM-768** (FIPS 203) and the SHA-3 / SHAKE under it (FIPS 202)
are in-tree (`crypto/mlkem768.c`, `crypto/keccak.c`): key generation
and decapsulation only — an initiator never encapsulates.

## DISCO (M3)

UDP datagrams piggy-back on the same socket WireGuard uses. Each datagram
is a NaCl-box with the static DISCO key. The first valid pong upgrades a
peer from "DERP-relayed" to "direct".

## DERP (M5)

A WebSocket-like framing over TLS to a regional DERP node. tinylink uses
DERP only as a fallback for DISCO failures, not as a primary path.
