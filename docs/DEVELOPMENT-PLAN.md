# octorsvpn development plan

This is the development plan for [octorsvpn](https://github.com/seanmcadam/octorsvpn),
the Rust implementation of octovpn. It routes network traffic over multiple
simultaneous paths. The design is driven by the wire protocol. It is not a
port of the Go implementation.

Normative source for this plan:

| Item | Value |
| --- | --- |
| Protocol repository | [seanmcadam/octovpn-protocol](https://github.com/seanmcadam/octovpn-protocol) |
| Pin | annotated tag `v1.0.0-draft.28` |
| Commit | `d6dc3e1d06b3d7f7220f125855f176504c2f6ef9` |
| Tag object | `b85834a08a33ff7bfce9cc0be775f1fca8149d9f` |
| Previous pin | `v1.0.0-draft.25` at `929813d5052e095f20992f889aae2457574abd06` |
| Spec | `spec/octovpn-wire-v1.md` at that tag |
| Hello protocol release | `1.0.0` (the draft tag has no pre-release field) |
| Wire version | 1 |

If this plan and the pinned protocol disagree, the protocol wins.
octorsvpn never edits the protocol submodule. Gaps go in
[Open protocol questions](#open-protocol-questions) for upstream.

Structure reference, not a port: the Go plan is
[`docs/PLAN.md`](https://github.com/seanmcadam/octovpn/blob/cursor/0004-plan-doc/docs/PLAN.md)
on `cursor/0004-plan-doc` (PR #4 into `dev`). Milestone numbers M0–M22,
X, O, and P1 match that plan so the two implementations can be compared
milestone by milestone. Crate layout, runtime, and ownership follow Rust.
Feature PRs target `dev`. Versions `v0.Y.Z` are tagged from `dev` per
milestone. `main` receives releases.

Behavior notes from the old Go tree (`vpndev`) are reference only: a site
owns several paths, the first received copy wins, and liveness is ping
based. That tree uses a different on-wire format. Do not reuse its
channel, chanconn, or packet-signature layout.

## Contents

1. [Goals and non-goals](#1-goals-and-non-goals)
2. [Core data shapes](#2-core-data-shapes)
3. [Crate layout, runtime, unsafe, MSRV](#3-crate-layout-runtime-unsafe-msrv)
4. [Conformance](#4-conformance)
5. [Milestones](#5-milestones)
6. [Config](#6-config)
7. [Versioning and release](#7-versioning-and-release)
8. [Risks, re-pin, and open questions](#8-risks-re-pin-and-open-questions)

## 1. Goals and non-goals

### Goals for v0.x

- Implement wire version 1 from the pinned tag: 32-byte header, frame
  types required by the claimed protocol release, Hello/HelloAck, and the
  state machines in spec section 8.
- Decide compatibility from the wire version and
  `registry/compatibility.json`. The higher declared protocol release
  decides. The lower end adopts the HelloAck verdict.
- Accept the shared config documents allowed by
  `schema/config.schema.json` and `docs/CONFIG.md`, with the same
  defaults. On-disk form is pretty-printed JSON, 2-space indent.
- Serve the HTTP metrics API in `docs/API.md` so one UI can run against
  either implementation. Emit metric names from `registry/metrics.json`
  and catalog codes from `registry/messages.json`.
- UDP underlay first, TCP fallback. Dual-stack IPv4 and IPv6.
- N, N+1, and N+m redundant send. First complete copy wins. Dedup window
  of 4096 Packet IDs, 64-bit Packet ID, Session reset.
- Per-path MTU probe in each direction, floors 1280 (IPv6-capable) and
  576 (IPv4-only).
- Loop, sink, and generator endpoints before TUN, then TUN, then TAP and
  proxy.
- Linux capability preflight. Foreground CLI and systemd `Type=notify`
  share one startup path.
- Tests assert through metrics where the value is a metric. Every
  network, address, MTU, or ICMP test runs on IPv4 and IPv6.

### Non-goals for v0.x

- Editing octovpn-protocol, or treating a TODO as settled behavior.
- Porting the Go package graph, goroutine-per-layer model, or the old
  `vpn*` wire format.
- QUIC underlay (post-1.0, track P1).
- Auth and crypto plug-ins until the protocol assigns scheme numbers and
  payloads (track X, after those tags exist).
- Sending Fragment, LoopProbe, LoopReply, AuthHandshake, or RouteAdv on a
  path whose agreed protocol release does not include them.
- GitHub Releases, unless requested.

## 2. Core data shapes

Name the shapes before the crates. Integer widths and offsets are the
spec byte tables. Registry files at the pin assign the numbers.

### 2.1 Identifiers

| Shape | Rust | Spec / registry |
| --- | --- | --- |
| Wire version | `u8` | spec §3, offset 0. Version 1 in this pin |
| Frame type | `u8` | spec §5, `registry/frame-types.json` codes 1–13 |
| Path ID | `u16` | spec §3, offset 4. Sender-local. Unique within a Session. The two ends need not agree |
| Packet ID | `u64` | spec §2.3. Data Packet ID is a per-Session counter starting at 1 for every endpoint type and is never reused within a Session. Dedup keys on Session plus Packet ID. Control frames MUST carry Packet ID 0; a receiver MUST ignore Packet ID on control frames |
| Session | `u32` | spec §2.4. Random nonzero boot nonce. Session 0 MUST be rejected as malformed `OVPN-W3001` |
| Timestamp | `u64` | spec §2.2. On control frames that start an exchange or stand alone, sender monotonic microseconds. On Pong, MTUProbeAck, and LoopReply, echo the request Timestamp unchanged |
| Site ID | `u32` | Local config `site_id`, sent in Hello offset 12 and HelloAck offset 20. Config missing or `0` is `OVPN-E2001`. Wire `0` is malformed `OVPN-W3001`. Peer site id equal to the local site id is `OVPN-E7008` at handshake (M8). A `sites[].id` equal to local `site_id` is `OVPN-E2011` |
| Node ID | `[u8; 16]` | spec §5.12 offset 24. 16 random bytes, persisted in the state directory, stable across restarts. All-zero is invalid. Persistence is M8 |
| Hello nonce | `u64` | spec §5.12 offset 40. Independent of Session |
| Protocol release | `{ major: u16, minor: u16, patch: u16 }` | spec §5.12. Pin declares `1.0.0` |
| Feature bits | `u64` | spec §5.12, `registry/feature-bits.json`. Bits 0–7 required, 8–63 optional. None required in this pin. Each row has `introduced_in` (release label) and `planned_for` (plain SemVer that MAY exceed the manifest) |
| Catalog code on wire | `u16` | HelloAck reject code and Close catalog code. Four-digit catalog number. Codes introduced after draft.7 use a unique number |
| Implementation id | UTF-8, `1..=32` bytes | spec §5.12. This build sends `octorsvpn` |
| Software version | UTF-8, `1..=64` bytes, no `+` build metadata | spec §5.12. Example `v0.1.0` or `v0.1.0-dev`. A receiver that sees `+` rejects as `OVPN-W3001` |

### 2.2 Common header

Spec §3. Packed, big-endian, 32 bytes. No implicit padding.

```rust
struct Header {
    version: u8,        // offset 0
    frame_type: u8,     // offset 1
    flags: u16,         // offset 2; bit0 extension, bit1 critical, bit2 redundant copy
    path_id: u16,       // offset 4
    header_len: u16,    // offset 6; 32 plus extension bytes
    packet_id: u64,     // offset 8
    timestamp_us: u64,  // offset 16
    session: u32,       // offset 24
    payload_len: u16,   // offset 28
    auth_ext: u16,      // offset 30; 0 = plain
}
```

Flag rules: spec §3.1. Reserved flag bits 3–15: sender zeros, receiver
ignores in version 1 and SHOULD count them in
`wire_reserved_nonzero_total{field}` with `field` `header_flags`. Pin
vector `header-reserved-flag-bit` expects a successful decode. If Flags
bit 0 disagrees with Header length, reject as malformed `OVPN-W3001`.
Flags bit 2 MUST be set on every copy when an inner packet is sent on
more than one path, and clear when it is sent on exactly one. The
receiver MUST NOT use bit 2 for dedup or delivery. Bit 2 is valid only
on Data and Fragment frames.

`auth_ext` MUST be 0 until a later scheme is specified (spec §3.3, OQ-9).
A version 1 receiver that sees a nonzero Auth / ext value with no
negotiated scheme MUST drop the frame and count it as `OVPN-W3005`.

### 2.3 Payloads

| Type | Code | Shape | Spec | In pin `v1.0` contents |
| --- | --- | --- | --- | --- |
| Data | 1 | inner packet bytes; `payload_len` equals inner length | §5.1 | yes |
| Ping | 2 | `sequence: u32`, `reserved: u32` | §5.2 | yes |
| Pong | 3 | echo Ping sequence; header Timestamp equals Ping Timestamp | §5.3 | yes |
| LoopProbe | 4 | `generator_seq: u64`, `send_ts: u64` | §5.4 | no; later MINOR, OQ-20 |
| LoopReply | 5 | echo LoopProbe sequence and send timestamp | §5.5 | no; later MINOR |
| Close | 6 | `catalog: u16`, `reserved: u16` | §5.6 | yes |
| AuthHandshake | 7 | reserved; treat as unknown `OVPN-W3002` until defined | §5.7, OQ-10 | no |
| RouteAdv | 8 | reserved; treat as unknown `OVPN-W3002` until defined | §5.8, OQ-10 | no |
| MTUProbe | 9 | sequence, direction, reserved, probed frame size, zero pad | §5.9 | yes; OQ-28 closed |
| MTUProbeAck | 10 | same layout; echo sequence, direction, size, Timestamp | §5.10 | yes |
| Fragment | 11 | fragment bytes plus type 1 critical TLV, 8-byte value; Header length at least 44 | §5.11 | no; later MINOR |
| Hello | 12 | wire version, min wire version, protocol release, site id, features, node id, nonce, implementation id, software version | §5.12 | yes |
| HelloAck | 13 | Hello fields plus verdict flags, agreed release, agreed features, reject code, site id, reason | §5.13 | yes |

HelloAck flags, spec §5.13: bit 0 reject, bit 1 verdict present, bit 2
defer. Verdict present and defer are mutually exclusive. Agreed fields
are zero on reject or defer. Hello payload Flags (all bits) and HelloAck
Flags bits 3–7 are reserved: the sender MUST zero them; the receiver
MUST ignore a nonzero value, accept the frame, and SHOULD count it in
`wire_reserved_nonzero_total{field}` as `hello_flags` or
`helloack_flags`.

Decoded vector JSON uses the field names in `testdata/wire/manifest.json`
(`timestamp_us`, `node_id_hex`, `implementation_id`, and the nested
`hello` / `helloack` / `ping` objects). The codec test compares those
names. It does not invent a second JSON schema.

### 2.4 Extensions

Spec §6. When `header_len > 32`, the extension area is
`header_len - 32` bytes after the header.

```rust
struct Tlv<'a> {
    ext_type: u8,    // registry/extension-types.json; fragment = 1
    flags: u8,       // bit 0 critical
    length: u16,     // unpadded value length (spec §6.1)
    value: &'a [u8],
    // zero pad so 4 + length + pad is a multiple of 4
}
```

Unknown non-critical TLV: skip. Unknown critical TLV: reject the frame
(`OVPN-E3004`). The fragment extension is a TLV, type 1, critical flag
set, 8-byte value. A Fragment frame has Header length at least 44. Pin
vector `fragment-valid` records that layout.

### 2.5 Path and session state

Spec §8.1 path states: `Down`, `Connecting`, `Hello`, `Up`, `Probing`,
`Closing`.

```rust
enum PathState { Down, Connecting, Hello, Up, Probing, Closing }

struct Path {
    id: u16,                 // Path ID; sender-local, unique within a Session
    name: String,            // config path name; not carried on the wire
    state: PathState,
    underlay: UnderlayKind,  // Udp or Tcp
    session: u32,            // local boot nonce
    peer_session: Option<u32>,
    agreed: Option<Agreed>,  // protocol release and feature bits after accept
    tx_mtu: DirMtu,
    rx_mtu: DirMtu,
    srtt: Duration,
    loss: f64,
}

struct Agreed {
    protocol: ProtocolRelease,
    features: u64,
}

struct DirMtu {
    path_mtu: u16,     // confirmed underlay size in this direction
    payload_mtu: u16,  // path_mtu minus protector overhead, 32-byte header, extensions
}
```

The API path schema enumerates `down`, `connecting`, `up`, `degraded`.
Spec states `Hello`, `Probing`, and `Closing` are not in that enum.
Mapping is an implementation question until the API schema says otherwise.
`degraded` is scheduler policy (loss demotion), not a spec §8.1 state.

Handshake, spec §7 and §8.2:

1. First frames on a path are Hello and HelloAck.
2. Compare protocol release `(MAJOR, MINOR, PATCH)`. Higher release
   decides (OQ-35, now normative).
3. Equal release: larger Hello nonce, then lexicographically larger Node
   ID, then both compute the table verdict (OQ-33, now normative).
4. Decision maker uses the embedded compatibility table: wire version,
   site-id loop (`OVPN-E7008`), deny list (table plus local
   `compat.deny`), implementation row, protocol-release rows, required
   features, agreed release and features (spec §7.3).
5. Lower end sends defer and adopts the verdict (spec §7.5).
6. On equal protocol release, a reject from either side stands (OQ-36,
   now normative).
7. A peer protocol release missing from the deciding end's table is
   rejected with `OVPN-E7006` (OQ-37, now normative).

These handshake rules are normative at pin `v1.0.0-draft.8`. Draft.10
makes the early HelloAck hold normative for the whole handshake
attempt: one slot, Hello retries do not discard it, and the slot is
dropped on `OVPN-E7004` or reconnect. Deny-list and implementation-row
checks cover both ends, peer first. A full tie needs no new catalog
code; the rejecting end's code stands. M8 already implements these
rules.

Liveness defaults, spec §8.3, now normative (OQ-32): Ping interval 1 s,
Pong timeout 3 s, Down after 3 lost Pings. Hello timeout 1 s, 5 retries
(`OVPN-E7004`). Connect backoff 1 s doubling to 30 s. MTU probe timeout
1 s, 3 tries per size, re-probe every 10 min. M8 and later milestones
implement these timers.

Dedup, spec §8.6: sliding window of 4096 Packet IDs per origin Session
across paths. Results: `New`, `Duplicate`, `TooOld`, `SessionReset`.
Packet ID 0 on a Data or Fragment frame is invalid (`OVPN-W3001`).
OQ-22 is closed in draft.10. The window itself is M11. There is no
per-path sequence number. Per-path loss comes from Ping/Pong.

Reassembly, spec §8.5, applies only when Fragment is in the agreed
release: key `(Session, Packet ID, Path ID)`, timeout default 5 s, memory
cap default 8 MiB. Overlap policy is OQ-17. Minimum fragment size is
OQ-18.

### 2.6 Compatibility table

Embedded at build time from the pinned
`registry/compatibility.json`. Authoritative over `docs/COMPATIBILITY.md`.

Pin `v1.0.0-draft.28` did not change `registry/compatibility.json`.
Snapshot `current.recorded_in` remains `v1.0.0-draft.1`. The only
protocol release row is `v1.0.0`, wire version 1,
`min_compatible_protocol` `v1.0.0`, status `draft`. `implementations`
and `deny_list` are empty. Hello still declares protocol release
`1.0.0`. Local `compat.deny` MAY add deny-list rows and MUST NOT
remove table entries.

Two declared releases `A` and `B` are compatible when both appear in the
decision maker's table and:

- `A >= B.min_compatible_protocol`
- `B >= A.min_compatible_protocol`
- both wire versions are implemented locally, and each side's wire
  version is at least the other side's minimum wire version

Comparison is numeric by MAJOR, then MINOR, then PATCH. Software version
decides compatibility only through an implementation row or a deny-list
row. Matching is exact string equality (OQ-6, now normative). An
unlisted build is judged by protocol release alone (OQ-34, now
normative).

### 2.7 Config model

Root object keys, all optional: `sites`, `endpoints`, `scheduler`, `mtu`,
`frag`, `log`, `api`, `protect`, `compat`. Unknown fields are rejected.
Schema: `schema/config.schema.json` (JSON Schema draft 2020-12). Defaults
and semantic checks: `docs/CONFIG.md`.

```rust
struct Config {
    sites: Vec<Site>,
    endpoints: Vec<Endpoint>,
    scheduler: Scheduler,
    mtu: Mtu,
    frag: Frag,
    log: Log,
    api: Api,
    protect: Protect,
    compat: Compat, // deny[] of {implementation, software_version}
}

struct Site {
    name: String,
    id: u32,                  // required; 1..=4294967295; 0 reserved; unique
    prefixes: Vec<IpPrefix>,
    paths: Vec<PathConfig>,
    endpoints: Vec<Endpoint>,
    scheduler: Option<Scheduler>, // replaces the global block as a whole
}

struct PathConfig {
    name: String,
    role: PathRole,           // server binds listen; client dials remote
    underlay: UnderlayKind,   // udp default; tcp allowed; quic rejected
    fallback: Fallback,       // empty or tcp
    listen: Option<SocketAddr>, // required for server; omitted for client
    remote: Option<SocketAddr>, // required for client; omitted for server
}
```

Endpoint types: `loop`, `sink`, `generator`, `tun`, `tap`, `proxy`.
A pre-created TUN or TAP requires a non-empty `device`. A TUN records
`route_table` (default `main`; a name matching
`^[A-Za-z_][A-Za-z0-9_.-]*$` or a number in `0..=4294967295`) and
installs site prefixes there at M21. Only a TUN MAY set `route_table`.
An invalid name or number, or `route_table` on a non-TUN endpoint, is
`OVPN-E2009`. Generator keys `packet_size` (default 128), `rate_pps`
(default 100, minimum 1), `family` (`ipv4`, `ipv6`, or `both`; default
`both`), and `count` (default 0, unlimited) are allowed only on a
generator. `packet_size` minimum is 40 for `ipv4` and 60 for `ipv6` or
`both`; maximum is 1500. Those keys on a non-generator endpoint, or an
out-of-range generator value, are `OVPN-E2010`. A TAP adds no IP routes; MAC keys wait for M22. Scheduler redundancy
`n` / `n+1` / `n+m`: `m` is allowed only with `n+m`. Draft.19 dropped
the old demote, recover, and target defaults. The reserved keys
`demote_loss_ratio`, `recover_loss_ratio`, `adapt_hold`,
`rank_hysteresis`, and `target_loss_ratio` stay rejected
(`OVPN-E2007`). Draft.15 sets the shared rank hysteresis to
`max(10% of incumbent SRTT, 2 ms)` for 3 consecutive samples. A
per-site `scheduler` replaces the global block as a whole.

### 2.8 Metrics, messages, API

- Metrics: every series in `registry/metrics.json` (146 entries at this
  pin) once the corresponding function exists. Names, types, units, and
  labels are append-only. Config load and reload series are
  `config_loads_total{result}`, `config_validation_errors_total{code}`,
  `config_reloads_total{result}`, `config_reload_restart_required_total`,
  and `config_last_reload_success_timestamp_seconds`. Reserved-field
  receives use `wire_reserved_nonzero_total{field}`. Decode failures use
  `wire_decode_errors_total{reason}`. Unknown or reserved types use
  `wire_unknown_type_total{type}`. `octovpn_wire_decode_errors_total` is
  deprecated in `v1.0.0-draft.7` and stays in the registry.
- Messages: every code in `registry/messages.json` (63 entries). Wire
  codes in `registry/error-codes.json` keep the same code and name.
  `OVPN-E7008` is the site-id-loop HelloAck reject. `OVPN-E2011` is
  local-site-id-conflict. `OVPN-E2012` is state-dir-required. Draft.12
  records that `OVPN-E2012` is a startup check, not a load or schema
  error.
  Four-digit numbers are unique for codes introduced after draft.7.
  Collisions published through draft.7 stay, including `E`/`W4001`
  and `E`/`W8002`.
- API responses validate against `schema/api/*.schema.json`. Error body
  is the envelope in `schema/api/error.schema.json`. Catalog code in that
  envelope is an `OVPN-` string, not the `u16` wire encoding.

## 3. Crate layout, runtime, unsafe, MSRV

Workspace, resolver 2 or 3 as required by the edition. One package per
boundary. Dependency arrows point toward crates with less I/O.

```text
octorsvpn/
  crates/wire/          codec only: encode, decode, no sockets, no async
  crates/compat/        embedded compatibility table and verdict
  crates/core/          path, handshake, dedup, scheduler, MTU, frag, site
  crates/config/        load, default, validate against the pinned schema
  crates/metrics/       registry and JSON snapshot
  crates/log/           catalog codes, syslog levels, required fields
  crates/underlay/      UDP and TCP sockets, length prefix, DF, link MTU
  crates/endpoint/      loop, sink, generator; later TUN, TAP, proxy
  crates/api/           HTTP metrics API, allowlist, TLS, history
  crates/priv/          capability preflight
  bins/octorsvpn/       daemon and CLI
  bins/octorsvpncfg/    config init, validate, fmt, cert
  bins/octorsvpn-peer/  standalone loop, sink, or generator peer
  third_party/octovpn-protocol/   submodule pinned to a protocol tag
  docs/DEVELOPMENT-PLAN.md
  CHANGES.md
```

Dependency direction:

- `wire` depends on nothing in this workspace. It may read pin constants
  generated from the submodule at build time.
- `compat` depends on `wire` types for Hello fields only.
- `core` depends on `wire` and `compat`. No sockets.
- `config`, `metrics`, and `log` do not depend on `core`.
- `underlay`, `endpoint`, `api`, and `priv` depend on the shapes they
  need. They do not depend on each other.
- binaries depend on the crates. `octorsvpncfg` depends on `config` only.

Why this split: the codec and the handshake verdict are pure functions
and can be tested from the pin vectors with no runtime. Go puts the same
boundary at `internal/wire` and `internal/hello`. Rust gets a separate
`compat` crate because the table is a build-time embed with its own
tests, and because a re-pin must be able to change the table without
touching socket code.

Why not one crate: a single crate would let TUN and HTTP code call into
decode internals. The wire crate staying free of I/O is the check that
the codec is the spec, not the daemon.

### Async runtime

Tokio, multi-thread runtime, daemon and peer binaries only.

- UDP, TCP, TUN, HTTP, timers, and signals are the I/O set. Tokio covers
  that set on Linux without a second runtime.
- `wire`, `compat`, and the `core` state machines are synchronous.
  `fn step(state, event) -> (state, actions)`. Unit tests of those crates
  do not start a runtime.
- Why not async in `core`: handshake, dedup, and MTU search are driven by
  a fake clock in tests. A runtime would hide timer bugs behind sleeps.

Go uses one read goroutine and one write goroutine per path, with the
site loop owning the scheduler. Rust uses one task per path direction
and a site task that owns scheduling. Same ownership, different
scheduler. Do not copy channel topologies from `vpndev`.

### Unsafe policy

- `#![forbid(unsafe_code)]` on `wire`, `compat`, `core`, `config`,
  `metrics`, and `log`.
- `unsafe` is allowed only in `underlay`, `endpoint` (TUN/TAP ioctls and
  fds), and `priv` (capget), each block with a `SAFETY` comment naming
  the invariant.
- No `unsafe` in the codec to chase speed. Decode from byte slices.

### MSRV

- Edition 2024.
- `rust-version = "1.92"`. Current stable checked 2026-12-29 is 1.101.0.
- CI builds on 1.92 and on stable.
- Why 1.92: edition 2024 needs 1.85; 1.92 leaves a bounded window behind
  stable without pinning the project to a months-old compiler. Raise MSRV
  only in its own PR, with CI updated in the same change.

### Subtract before adding

Do not add, until a milestone names them:

- a second config format
- a plugin ABI beyond the plain protector
- QUIC
- a custom wire encoding
- generated parsers as the source of truth (the spec format is Markdown
  byte tables plus the JSON manifest)
- a global buffer pool

Buffer reuse, if added, is local to a path and counted with
`buffer_pool_*` metrics. Go uses `sync.Pool`. Rust does not need that
type to meet the metric contract.

## 4. Conformance

### 4.1 Wire-vector harness

The harness lives in `crates/wire` tests. It reads only the submodule:

```text
third_party/octovpn-protocol/testdata/wire/manifest.json
third_party/octovpn-protocol/testdata/wire/*.hex
```

Algorithm:

1. Fail if the submodule is missing, or if `git -C third_party/octovpn-protocol rev-parse HEAD` is not the commit recorded in the crate pin. The pin tag is that same record.
2. Load `manifest.json`. For each vector, take bytes from `hex` or from `file`. If both are present, they MUST match, same rule as `tools/check_vectors.py`.
3. Compare labels and the claimed release by SemVer 2.0.0 precedence, ignoring a leading `v`. Order: `v1.0.0-draft.1` < `v1.0.0-draft.2` < `v1.0.0-draft.3` < `v1.0.0-draft.4` < `v1.0.0-draft.5` < `v1.0.0-draft.6` < `v1.0.0-draft.7` < `v1.0.0-draft.8` < `v1.0.0-draft.9` < `v1.0.0-draft.10` < `v1.0.0-draft.11` < `v1.0.0-draft.12` < `v1.0.0-draft.13` < `v1.0.0-draft.14` < `v1.0.0-draft.15` < `v1.0.0-draft.16` < `v1.0.0-draft.17` < `v1.0.0-draft.18` < `v1.0.0-draft.19` < `v1.0.0-draft.20` < `v1.0.0-draft.21` < `v1.0.0-draft.22` < `v1.0.0-draft.23` < `v1.0.0-draft.24` < `v1.0.0-draft.25` < `v1.0.0-draft.26` < `v1.0.0-draft.27` < `v1.0.0-draft.28` < `v1.0.0` < `v1.0.1`. A claim of release `R` runs every vector whose `protocol` label is `<= R`. At this pin the manifest `protocol` is `v1.0.0-draft.28`. Unchanged original vectors stay labelled `v1.0.0-draft.1`; draft.6 vectors stay `v1.0.0-draft.6`; draft.7 vectors stay `v1.0.0-draft.7`; draft.8 vectors stay `v1.0.0-draft.8`. Draft.9 did not change vector bytes or add wire vectors. Draft.10 adds `data-packet-id-zero`, labelled `v1.0.0-draft.10`. Draft.11 adds `close-code-0` and `close-during-hello`, labelled `v1.0.0-draft.11`. Draft.12 through draft.24 did not add wire vectors. A claim of `v1.0.0-draft.11` through `v1.0.0-draft.28` runs the whole corpus of 45 vectors. A claim of `v1.0.0-draft.1` selects the 4 remaining original-label vectors and skips the 41 later vectors. A claim of `v1.0.0-draft.6` selects 20 vectors and skips 25. A claim of `v1.0.0-draft.7` selects 23 vectors and skips the 22 later vectors. A claim of `v1.0.0-draft.8` or `v1.0.0-draft.9` selects 42 vectors and skips the 3 later vectors. A claim of `v1.0.0-draft.10` selects 43 vectors and skips the 2 draft.11 vectors. A claim of `v1.0.0` runs every label. Reject a label that is not valid SemVer, that is a bare pre-release such as `v1.0.0-draft`, or that is greater than the manifest `protocol`. A label MUST be an existing tag or the manifest `protocol`. The same tag-exact rule covers registry release labels such as `introduced_in`. Feature-bit `planned_for` is plain SemVer and MAY exceed the manifest `protocol`. See `docs/VERSIONING.md` at the pin, section "Conformance vector labels", and `docs/TESTING.md`.
4. `expect.decode`: decode and compare every listed field, including nested objects. Integers compare as integers. `node_id_hex` is lowercase hex.
5. `expect.reject`: decode MUST fail with the listed `error_code`.
6. For a decode vector, re-encode and compare bytes when the spec defines a unique encoding. Reserved flag bits that the receiver ignores are re-encoded as zero.

Pin vectors:

| Name | Expect |
| --- | --- |
| `hello-valid` | decode Hello, site id 1 |
| `helloack-accept` | decode HelloAck, verdict present, not reject, site id 1 |
| `helloack-reject` | decode HelloAck, reject code 7003, site id 1 |
| `ping-valid` | decode Ping |
| `header-reserved-flag-bit` | decode succeeds, flags 8 |
| `truncated-frame` | reject `OVPN-W3001` |
| `unknown-frame-type` | reject `OVPN-W3002` |
| `fragment-valid` | decode Fragment |
| `flags-bit0-set-header-length-32` | reject `OVPN-W3001` |
| `flags-bit0-clear-header-length-gt-32` | reject `OVPN-W3001` |
| `session-zero` | reject `OVPN-W3001` |
| `data-valid` | decode Data |
| `data-redundant-copy` | decode Data with bit 2 |
| `close-valid` | decode Close |
| `mtuprobe-valid` | decode MTUProbe |
| `mtuprobeack-valid` | decode MTUProbeAck |
| `pong-valid` | decode Pong |
| `tlv-unknown-noncritical-skipped` | decode, skip unknown non-critical TLV |
| `tlv-unknown-critical-rejected` | reject `OVPN-E3004` |
| `tlv-length-excludes-padding` | decode TLV; Length excludes padding |
| `ping-reserved-nonzero` | decode Ping; ignore reserved bytes |
| `hello-max-bounds` | decode Hello at normative bounds, site id 1 |
| `hello-i-over-bound` | reject `OVPN-W3001` |
| `hello-s-over-bound` | reject `OVPN-W3001` |
| `helloack-max-bounds` | decode HelloAck at normative bounds, site id 1 |
| `helloack-i-over-bound` | reject `OVPN-W3001` |
| `helloack-s-over-bound` | reject `OVPN-W3001` |
| `helloack-r-max-bound` | decode HelloAck reject at `R = 128` |
| `helloack-r-over-bound` | reject `OVPN-W3001` |
| `hello-reserved-flags-nonzero` | decode Hello; ignore payload Flags |
| `helloack-reserved-flag-bit3` | decode HelloAck; ignore Flags bit 3 |
| `loopprobe-valid` | decode LoopProbe layout |
| `loopreply-valid` | decode LoopReply layout |
| `auth-ext-nonzero` | reject `OVPN-W3005` |
| `reserved-type-7` | reject `OVPN-W3002` |
| `reserved-type-8` | reject `OVPN-W3002` |
| `hello-site-id-zero` | reject `OVPN-W3001` |
| `helloack-site-id-zero` | reject `OVPN-W3001` |
| `hello-software-version-plus` | reject `OVPN-W3001` |
| `hello-version-mismatch` | reject `OVPN-W3001` |
| `hello-node-id-zero` | reject `OVPN-W3001` |
| `helloack-site-id-loop` | decode HelloAck reject code 7008; loop check is M8 |
| `data-packet-id-zero` | reject `OVPN-W3001` |
| `close-code-0` | decode Close catalog 0 |
| `close-during-hello` | decode Close catalog 0 during Hello |

Inner packet vectors in `testdata/inner/` (`generator-ipv4`,
`generator-ipv6`, `loop-bounce-ipv4`, `loop-bounce-ipv6`) belong to M6.
The wire harness loads only `testdata/wire`.

The protocol repo checker validates structure. It does not replace this
harness. CI also runs the pin's own checks when Python and `jsonschema`
are available:

```bash
python3 third_party/octovpn-protocol/tools/check_vectors.py
```

That command runs with the submodule as the working tree only if the
tool's root path resolves. Prefer invoking it as
`python3 tools/check_vectors.py` with cwd set to the submodule.

### 4.2 Fuzzing

- `cargo fuzz` target `decode_frame` on `crates/wire`.
- Seed corpus: every pin `.hex` file, plus length-prefix TCP reads.
- Property: decode never panics; a successful decode re-encodes to a
  frame the decoder accepts; truncated input returns `OVPN-W3001`.
- A crasher is added as a local regression test. The protocol repo asks
  that new crashers become rejection vectors. octorsvpn does not edit
  that repo; the crasher is listed in Open protocol questions.

### 4.3 Config, API, metrics, messages

- Config: every `schema/examples/valid-*.json` loads. Every
  `schema/examples/invalid-*.json` is rejected. Semantic checks in
  `docs/CONFIG.md` run after schema checks: real address parse, name
  uniqueness, site `id`, path `role`, reserved adaptive keys,
  `route_table`, generator keys, `compat.deny`, pre-created TUN/TAP
  `device`, scheduler `m`, and history window versus memory cap. Each
  invalid pin example MUST produce the catalog code in
  `schema/config-invalid-codes.json`.
- API: live responses validate against `schema/api/*.schema.json`.
  Fixtures under `schema/api/examples/` are the first schema tests.
- Metrics coverage test: registered series names are a subset of
  `registry/metrics.json`, and every series required by the functions
  the build claims is present.
- Message coverage test: every emitted code exists in
  `registry/messages.json`. Codes are append-only against the previous
  software tag.

### 4.4 Compatibility enforcement

In code:

- `build.rs` in `crates/compat` reads
  `third_party/octovpn-protocol/registry/compatibility.json` and embeds
  the `current` snapshot.
- Hello declares protocol release `1.0.0` for pin `v1.0.0-draft.28`. The draft tag has no pre-release field. The compatibility table is unchanged from `v1.0.0-draft.1`.
- The verdict function implements spec §7.3 in order: wire version,
  site-id loop, deny list (table plus `compat.deny`), implementation
  row, protocol releases, required features, agreed release and
  features. It does not use software version except for
  implementation-row and deny-list matches.
- After accept, the path refuses to send a frame or extension that needs
  a feature bit outside the agreed set.

In tests:

- Table fixtures: compatible `v1.0.0`/`v1.0.0` accept; wire version
  mismatch `OVPN-E7003`; missing release `OVPN-E7006`; deny-list match
  `OVPN-E7005` with a synthetic row or a local `compat.deny` row;
  site-id loop `OVPN-E7008`; listed build whose declared release
  disagrees with the row `OVPN-E7001`.
- Lower end adopts accept and reject.
- Equal-release tie-break: larger Hello nonce, then larger Node ID. A
  reject from either side stands.
- A verdict that selects an unadvertised feature: lower end refuses with
  `OVPN-E7007`.

### 4.5 Interop against Go octovpn

`docs/TESTING.md` at the pin defines the matrix. Each cell runs on IPv4
and IPv6, and in both directions: Go initiator to Rust responder, and
Rust initiator to Go responder.

| Case | Earliest Rust milestone |
| --- | --- |
| Handshake accept, reject, lower end adopts verdict, equal-release tie-break | M8, once a Go build speaks this pin |
| Data path, one path | M10 |
| N+1 redundancy and dedup | M13 |
| MTU probe and floor | M16, M19 |
| Mid-run MTU change and fragmentation | M20, and only if the agreed protocol includes Fragment |
| TCP fallback | M17 |
| API summary and drill-downs | O2 |
| Conformance vectors | M4, family-independent codec, then v4 and v6 peers |

Until a Go build pins the same protocol tag, interop tests are written
and skipped with a recorded reason. They are not replaced by Rust-to-Rust
tests. Rust-to-Rust is necessary and not sufficient.

### 4.6 Dual-stack and metrics rules

From `docs/TESTING.md`:

- A test that touches the network, addresses, MTU, or ICMP runs as
  subtests named `ipv4` and `ipv6`. A missing family fails the run.
- Pure codec, dedup, and scheduler ranking are family-independent and
  listed as such.
- Process tests query the JSON API and assert series by name.
- A coverage check records which family subtests ran.
- Netns tests use two namespaces, veth pairs, and `tc netem`. They skip
  when unprivileged. Whether they are mandatory in public CI is open in
  `docs/TESTING.md`.

## 5. Milestones

Each milestone is one PR that builds and passes CI on its own. Feature
PRs target `dev`. Acceptance includes IPv4 and IPv6 where the milestone
touches the network. While the software major version is 0, `Y` is the
main-track milestone number and `Z` is the iteration. Tags `v0.Y.Z` are
created from `dev`. X and O work ships as a `Z` bump on the current `Y`.
Main track ends at M22. Software `v1.0.0` follows M22. QUIC is after
that. `main` receives releases.

M0 pins the protocol submodule. The Go plan pins it in M4. Rust pins it
in M0 so every later crate reads one tree, and so the vector harness
skeleton has a corpus before the codec exists. The codec itself stays in
M4, matching Go.

| ID | Milestone | Depends on | Version |
| --- | --- | --- | --- |
| M0 | Skeleton: workspace, LICENSE, CI, metrics registry, protocol pin, vector-harness skeleton | none | v0.0.x |
| M1 | Catalog, logging, version, CLI and daemon skeleton | M0 | v0.1.x |
| M2 | Config schema, validation, `octorsvpncfg` | M1 | v0.2.x |
| M3 | Linux privilege preflight | M2, M1 | v0.3.x |
| M4 | Wire codec from the pinned spec, vectors, fuzz | M0, M1 | v0.4.x |
| M5 | Test kit: fake clock, memory path, impairment, metrics asserter | M1, M4 | v0.5.x |
| M6 | Loop, sink, generator endpoints and `octorsvpn-peer` | M0, M2 | v0.6.x |
| M7 | UDP underlay and single path | M4, M5 | v0.7.x |
| M8 | Version handshake | M7, M1 | v0.8.x |
| M9 | Ping, RTT, loss, path events, in-flight limiter | M7 | v0.9.x |
| M10 | Loopback end to end | M2, M6, M8, M9 | v0.10.x |
| M11 | Dedup window | M4 | v0.11.x |
| M12 | Scheduler N / N+1 / N+m | M9 | v0.12.x |
| fauxtun | Unprivileged in-process TUN stand-in | M12 | between M12 and M13 |
| M13 | Multi-path in process | M10, M11, M12 | v0.14.x |
| M14 | Path quality | M13 | v0.15.x |
| M15 | Remote netns harness | M10 | v0.16.x |
| M16 | Per-path MTU discovery | M9 | v0.17.x |
| M17 | TCP underlay and fallback | M7, M15 | v0.17.x |
| fauxtap | Unprivileged in-process TAP stand-in | M17 | before M18 |
| M18 | Site and route table | M13 | v0.18.x |
| M19 | Site MTU and interface MTU | M13, M16 | v0.19.x |
| M20 | Fragmentation and reassembly | M4, M11, M19 | v0.20.x |
| M21 | TUN endpoint | M3, M15, M18, M19 | v0.21.x |
| M22 | TAP and proxy | M21 | v0.22.x |
| P1 | QUIC underlay | M17 | after v1.0.0 |
| X1 | Plain protector at the underlay boundary | M7 | v0.7.x or later |
| X2 | Auth plug-in | X1 | blocked on protocol auth tag |
| X3 | Crypto plug-in | X2 | blocked on protocol crypto tag |
| X4 | WireGuard under or over paths | X1, M15, M16 | v0.16.x or later |
| O1 | Metrics snapshot export | M0 | v0.1.x or later |
| O2 | HTTP metrics API | O1, M2, M3, M9 | v0.9.x or later |
| O3 | Web UI | O2, O5 | v0.9.x or later |
| O4 | API listener on the tunnel IP | O2, M21 | v0.21.x or later |
| O5 | Metrics history | O2 | v0.9.x or later |

Common verification for every milestone, once M0 exists:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Each milestone also updates `CHANGES.md` Unreleased and any docs the
change affects.

### M0 Skeleton, CI, metrics registry, protocol pin

Scope:

- Cargo workspace, edition 2024, `rust-version = 1.92`, GPL-2.0-only
  `LICENSE` (full GPLv2 text, SPDX `GPL-2.0-only`).
- CI: fmt, clippy `-D warnings`, test, on MSRV and stable.
- `crates/metrics` registry with JSON snapshot.
- Submodule `third_party/octovpn-protocol` pinned to tag
  `v1.0.0-draft.28`, commit `d6dc3e1d06b3d7f7220f125855f176504c2f6ef9`.
- Vector-harness skeleton: load `manifest.json`, resolve each vector's
  bytes, check the pin tag, check that each vector label is valid SemVer
  and `<=` the claimed release `v1.0.0-draft.28`, and fail if a required
  vector name is missing. Do not decode yet.
- Root `CHANGES.md` already exists from the plan PR. M0 adds the
  skeleton notes to Unreleased.

Exit:

- Workspace builds.
- Pin check fails if the submodule is absent or not at the recorded commit.
- Snapshot JSON contains `octovpn_build_info`,
  `octovpn_start_time_seconds`, `octovpn_metrics_series`.

```bash
git submodule update --init
git -C third_party/octovpn-protocol rev-parse HEAD
cargo test -p octorsvpn-metrics
cargo test -p octorsvpn-wire --test vector_manifest
```

### M1 Catalog, logging, version, CLI and daemon skeleton

Scope:

- Load `registry/messages.json` from the pin. Immutability test against
  the previous software tag once one exists. Catalog severity `crit`
  maps to syslog `CRIT`. Registry `introduced_in` labels follow
  `docs/VERSIONING.md` and reject a bare pre-release such as
  `v1.0.0-draft`.
- Logging per `docs/LOGGING.md`: eight syslog levels, required fields,
  stack at ERR and above, panic recovered at task boundaries and logged
  at CRIT (`OVPN-E1003`, catalog severity `crit`).
- Version string from `git describe --tags --dirty`, fallback
  `v0.17.0-dev`. Hello sends this string.
- CLI: `run`, `check-config`, `check-privileges` stub, `version`,
  `help`. systemd notify can land here or in a follow-up Z if the
  skeleton would otherwise grow past one PR.
- Divergence from Go: one `octorsvpn` binary with subcommands. Go also
  splits `octovpn-api` into its own process. The protocol allows the
  daemon to serve the API. O2 serves the API from the daemon process
  unless a later measurement shows the split is required. The JSON
  contract does not change.

Exit: `octorsvpn version` prints the embedded string. A log record
contains level, code, msg, subsystem, and version.

```bash
cargo test -p octorsvpn-log
cargo run -p octorsvpn -- version
```

Metrics: `log_messages_total{level,code}`, `octovpn_build_info`.

### M2 Config

Scope: section 6. Embed the pinned schema. Separate `octorsvpncfg`
binary: `init`, `validate`, `fmt`, `cert`. Pretty-printed JSON, 2-space
indent, trailing newline.

Exit: every valid pin example loads; every invalid pin example fails;
`fmt` is idempotent; IPv4 and IPv6 fixtures both run.

```bash
cargo test -p octorsvpn-config
cargo run -p octorsvpncfg -- validate third_party/octovpn-protocol/schema/examples/valid-minimal.json
```

### M3 Privilege preflight

Scope: required caps from config, effective caps, non-zero exit with the
`setcap` fix, metrics `preflight_ok`, `preflight_required_caps{cap}`,
`preflight_effective_caps{cap}`, `preflight_missing_caps`. Loop, sink,
and generator need no caps. TUN/TAP need `CAP_NET_ADMIN` unless
`precreated`. A listener below port 1024 needs `CAP_NET_BIND_SERVICE`.
A path `listen` counts only when `role` is `server`.

Divergence from Go: read capabilities with the `caps` crate or a small
`capget` wrapper, not `golang.org/x/sys/unix`. Same preflight contract.

```bash
cargo test -p octorsvpn-priv
```

Unprivileged integration stays out of the default CI job if the runner
cannot use `setcap`. Record the skip.

### M4 Wire codec, vectors, fuzz

Scope: `crates/wire` encode/decode from the pinned spec for types the
codec can already write: Data, Ping, Pong, Close, MTUProbe, MTUProbeAck,
Hello, HelloAck, and TLV skip rules. Fragment, LoopProbe, and LoopReply
decode from the pin layouts. The fragment extension is a type 1 critical
TLV with an 8-byte value. Run every pin vector. Fuzz `decode_frame`.
M4 owns `crates/wire` decode. This re-pin aligns that codec to draft.8.

Exit: harness passes all 42 pin vectors. Round trip for each decoded
type. Reserved flag bits ignored and counted. Hello payload Flags and
HelloAck Flags bits 3–7 ignored and counted as `hello_flags` or
`helloack_flags`. Nonzero Auth / ext with no negotiated scheme is
`OVPN-W3005`. Types 7 and 8 are unknown (`OVPN-W3002`). HelloAck accept
MAY carry Agreed features 0. Hello and HelloAck carry a nonzero site
id. Site id 0, all-zero Node ID, software version `+`, and header
Version disagreeing with payload Wire version are `OVPN-W3001`.

```bash
cargo test -p octorsvpn-wire
cargo fuzz run decode_frame -- -max_total_time=30
```

Metrics: `wire_decode_errors_total{reason}` and
`wire_unknown_type_total{type}`. `octovpn_wire_decode_errors_total` is
deprecated.

### M5 Test kit

Scope: fake clock, in-memory path pair with optional per-direction MTU
limit, impairment shim (loss, delay, reorder, duplicate, seed), metrics
asserter, family coverage helper.

Divergence from Go: the fake clock is a trait injected into `core`, not a
package-level clock. Same test rule: no sleeps in unit tests.

```bash
cargo test -p octorsvpn-core --test testkit
```

### M6 Loop, sink, generator

Scope: endpoint trait; loop, sink, generator in the daemon and in the
separate `octorsvpn-peer` binary. Generator keys `packet_size`,
`rate_pps`, `family`, and `count` are named in the pin schema and load
as typed config. Inner packet vectors in `testdata/inner/` belong to
this milestone. Loop, sink, and generator exchange inner packets, not
Data frames, so they do not assign Data Packet IDs. Draft.9 requires a
per-Session Data Packet ID counter starting at 1 for every endpoint
type; that framing belongs to later milestones. This re-pin does not
implement endpoint behavior.

```bash
cargo test -p octorsvpn-endpoint
```

Metrics: `endpoint_*`, `sink_discarded_total`, `loop_bounced_total`,
`gen_*`. Inner IPv4 and IPv6 packets both run.

### M7 UDP underlay and single path

Scope: UDP sockets on IPv4 and IPv6, DF bit, link MTU, message-too-big
returned as an error, one frame per datagram, plain protector that copies
bytes and checks length and version. Path ID is sender-local. A receiver
identifies the path by the underlay socket (OQ-21, closed in draft.8).

```bash
cargo test -p octorsvpn-underlay
cargo test -p octorsvpn-core --test path_udp
```

Metrics: `path_tx_frames_total`, `path_rx_frames_total`,
`underlay_msg_too_big_total`, `path_link_mtu_bytes`.

### M8 Version handshake

Scope: Hello and HelloAck first on each path. Embed the pin table.
Implement spec §7 as written in the pin, including the now-normative
rulings from draft.8: higher protocol release decides; equal release
tie-break is larger Hello nonce then larger Node ID; a reject from
either side stands; unknown peer release is `OVPN-E7006`; site-id loop
is `OVPN-E7008` after the wire-version check and before the deny list;
local `compat.deny` adds to the table deny list; Node ID is persisted
in the state directory; timer defaults are normative. Hello site id
comes from config `site_id`. A HelloAck received before the peer Hello
on that path MUST NOT be dropped: hold at most one for the whole
handshake attempt, a later HelloAck replaces it, Hello retries do not
discard it, and the slot is dropped on `OVPN-E7004` or reconnect
(draft.10). Deny-list and implementation-row checks cover both ends,
peer first. A full tie needs no new catalog code. Frames that are
neither Hello nor HelloAck before a completed Hello are dropped and
counted (`OVPN-W3003`), except a valid Close with catalog code 0.
That Close takes the path Down immediately, including during
Connecting or Hello (draft.11). Pin vector `helloack-site-id-loop` is a codec
decode; the loop check itself is this milestone. Pin vectors
`close-code-0` and `close-during-hello` decode at the codec; the
receive rule is M9.

```bash
cargo test -p octorsvpn-compat
cargo test -p octorsvpn-core --test handshake
```

Metrics: `hello_sent_total`, `hello_received_total`,
`hello_accepted_total`, `hello_rejected_total{reason}`,
`hello_timeouts_total`, `path_peer_info{path,version,wire}`,
`path_data_before_hello_total`.

### M9 Ping, stats, limiter

Scope: Ping/Pong on the fake clock, RTT and loss, path events, in-flight
cap. Loss comes from missed Pongs, not from Packet ID gaps. Local
graceful shutdown sends Close catalog 0 once on Up, Hello, or
Connecting paths. A received Close catalog 0 takes the path Down
immediately, including during the handshake.

```bash
cargo test -p octorsvpn-core --test liveness
```

Metrics: `path_rtt_seconds`, `path_loss_ratio`, `path_state`,
`path_pings_sent_total`, `path_pings_lost_total`, `path_inflight`,
`path_limiter_rejects_total`.

### M10 Loopback end to end

Scope: one endpoint, one path, config loaded. Two processes on loopback,
or daemon plus `octorsvpn-peer`. Generator reports loss and RTT.
Operator behaviour for `run --metrics FILE`, signals, `sd_notify`, and
`state_dir` follows the pin
[`docs/OPERATIONS.md`](../third_party/octovpn-protocol/docs/OPERATIONS.md).
Implementation notes are in [`docs/SITE.md`](SITE.md).

```bash
cargo test -p octorsvpn --test loopback -- --ignored
```

Run on `127.0.0.1` and `::1`, with IPv4 and IPv6 inner packets.

Metrics: `site_packets_routed_total`, `site_drops_total{reason}`.

### M11 Dedup window

Scope: 4096-ID window, 64-bit Packet ID, Session reset. Draft.10 makes
this normative (OQ-22 closed): one standalone dedup window per origin
Session, across paths. Do not wire it into the live path until M13.
The window is lock-free and owned by the site loop. Data Packet ID
values come from the sender's per-Session counter starting at 1.
Packet ID 0 on a Data or Fragment frame is dropped and counted in
`dedup_invalid_total`. A jump more than 4096 ahead slides and clears
the window. A Session change resets the window. Dedup keys on Session
plus Packet ID. Draft.18 requires the `site` label on
`dedup_accepted_total`, `dedup_duplicates_total`,
`dedup_too_old_total`, `dedup_session_resets_total`, and
`dedup_invalid_total`. The unlabeled-until-M13 allowance is gone.
The standalone M11 window registers those series with a
caller-supplied site name. The site receive path stays M13.
`testdata/dedup` replay stays pending M13. Notes are in
[`docs/DEDUP.md`](DEDUP.md).

```bash
cargo test -p octorsvpn-core --test dedup
```

Family-independent. Metrics: `dedup_accepted_total{site}`,
`dedup_duplicates_total{site}`, `dedup_too_old_total{site}`,
`dedup_session_resets_total{site}`, `dedup_invalid_total{site}`.

### M12 Scheduler

Scope: rank usable paths by RTT, pick `1+m_extra` paths, stable ties.
Config `n` means `m_extra = 0`, `n+1` means `m_extra = 1`, `n+m` means
`m_extra = m` with `m >= 2`. Eligible paths are Up. Probing reports
`path_state` 3 and is not selectable until the first probe search
completes. Unsampled paths rank last. Ties use the lower path id. A sampled
challenger replaces a sampled incumbent only after winning by
`max(10% of incumbent SRTT, 2 ms)` for 3 consecutive samples. Shortfall
selects every eligible path. The scheduler is lock-free and owned by
the site loop. It is not wired into the site loop until M13. Notes are
in [`docs/SCHED.md`](SCHED.md).

```bash
cargo test -p octorsvpn-core --test sched
python3 third_party/octovpn-protocol/tools/check_sched.py
```

Family-independent. Metrics: `sched_shortfall_total{site}`,
`sched_reselect_total{site}`, `sched_selected_paths{site}`.

### fauxtun

Scope: unprivileged in-process TUN stand-in from spec §14. Config
`device` object `type` `fauxtun` on a `tun` endpoint. Inject, capture,
optional expect, default `mtu` 1500. Invalid injected frames are
counted and dropped (`OVPN-W9004`). Replay every `vectors/faux/`
script for `fauxtun` byte for byte. `tools/check_faux.py` checks those
scripts. Do not implement this device before M12 lands.
  Implemented after M12. Device replay of every `vectors/faux`
  fauxtun script is enabled. fauxtap stays pending.

M13 is complete. The site loop sends copies on the
scheduler selection, dedups on receive, and uses one Session and one
Packet ID counter per remote site. Cross-path `testdata/dedup` replay
is enabled. Notes are in [`MULTIPATH.md`](MULTIPATH.md).

M14 is complete. Path quality bands, adaptive ranking, `site_state`,
and the delay/loss/restore netns CI job are in place. Quality
`testdata/quality` replay is enabled. Notes are in
[`QUALITY.md`](QUALITY.md). Protocol pin is `v1.0.0-draft.21`. The
compatibility table is unchanged.

M15 is complete. The remote netns harness covers baseline delivery,
delay, loss, and restore on dual-stack, IPv4-only, and IPv6-only
links. Notes are in [`NETNS.md`](NETNS.md). Protocol pin stays
`v1.0.0-draft.21`. The compatibility table is unchanged.

M16 is complete. Per-path MTU discovery probes the octovpn frame
length, keeps a Probing path unselectable until the first search
confirms, and re-probes on heartbeat miss, `EMSGSIZE`, link MTU
change, or `mtu.probe_interval`. Notes are in [`MTU.md`](MTU.md).
Protocol pin is `v1.0.0-draft.28`. The compatibility table is
unchanged. Draft.22 CLI and CONFIG adoption is in place for v0.18.0.
TCP underlay stays pending M17.

```bash
cargo test -p octorsvpn-endpoint --test fauxtun
python3 third_party/octovpn-protocol/tools/check_faux.py
```

Metrics: `fauxtun_injected_total`, `fauxtun_captured_total`,
`fauxtun_mismatch_total`, `fauxtun_invalid_total{reason}`.

### M13 Multi-path in process

Scope: send copies on the chosen paths, dedup on receive, count wasted
copies. Mixed IPv4 and IPv6 paths on one site.

```bash
cargo test -p octorsvpn-core --test multipath
```

Metrics: `sched_wasted_copies_total`, `sched_failovers_total{site}`.

### M14 Path quality

Scope: 1000-completed-ping window, quality bands, ping rates, adaptive
ranking, and `site_state`. Adaptive raise of `m` stays deferred. Notes
are in [`docs/QUALITY.md`](QUALITY.md).

```bash
cargo test -p octorsvpn-core --test quality
python3 third_party/octovpn-protocol/tools/check_quality.py
```

Metrics: `path_quality{path}`, `path_quality_changes_total{path,from,to}`,
`path_loss_ratio{path,family}`, `site_state{site}`.

### M15 Netns harness

Scope: two namespaces, dual-stack veth, v4-only and v6-only variants,
baseline delivery, netem delay and loss. Skip when unprivileged.
Notes are in [`docs/NETNS.md`](NETNS.md).

```bash
sudo cargo test -p octorsvpn --test netns -- --test-threads=1
```

### M16 Per-path MTU discovery

Scope: send MTUProbe search, receive MTU learned from the largest peer
probe acknowledged, frame cap from `mtu.max` minus 28 on IPv4 and 48 on
IPv6, heartbeat, and re-probe. OQ-28 is closed: probed size is the
octovpn frame length. Pin vectors `mtuprobe-valid` and
`mtuprobeack-valid` keep their bytes. A Probing path is not selectable
until the first search completes. TCP paths do not run the UDP search
(spec §8.4). `testdata/mtu` replay is enabled.
Implementation notes are in `docs/MTU.md`. MTUProbeAck is sent
unpadded: spec §5.10 does not require the ack frame length to equal
the probed size.

```bash
cargo test -p octorsvpn-core --test mtu
```

Metrics: `path_tx_mtu_bytes`, `path_rx_mtu_bytes`,
`path_tx_payload_mtu_bytes`, `path_rx_payload_mtu_bytes`,
`path_mtu_probes_sent_total`, `path_mtu_probes_acked_total`.

### M17 TCP underlay and fallback

Scope: 2-byte big-endian length prefix counting only the frame bytes
(spec §2.5 and §8.4.1). A TCP frame is at most 65535 bytes. Length 0,
a length above the local TCP frame cap, or EOF mid-frame closes the
connection, logs `OVPN-E4005`, and reconnects. Fallback from UDP to
TCP when config says `fallback: tcp`: after 3 unanswered UDP Hellos,
or after an established UDP path stays Down for 10 s (`OVPN-W4003`,
`path_fallbacks_total`). While on TCP, retry UDP Hello every 60 s and
return after UDP is Up and in the UP band for 30 s (`OVPN-N4006`,
`path_udp_returns_total`). Keep path name, Path ID, Session, and
Packet ID across the switch. TCP frame cap is
`min(mtu.max, link MTU)` minus 28 on IPv4 and 48 on IPv6. TCP paths
do not run MTU probing. One connection per path, `TCP_NODELAY`, and
the server listens for TCP on the same address and port as UDP.
Reconnect uses Hello backoff and `underlay_reconnects_total`.
`path_underlay_info` kind is `udp` or `tcp`. A TCP path that is Up
counts toward N+m and is ranked by SRTT. Tests MUST NOT assert loss
bands on a TCP path. Draft.24 scenarios `tcp-handshake`,
`tcp-single-path-data`, and `udp-blocked-fallback` run on IPv4 and
IPv6 when this milestone lands.

```bash
cargo test -p octorsvpn-underlay --test tcp
cargo test -p octorsvpn --test pending_m17_tcp
```

Metrics: `path_underlay_info{path,kind}`, `path_fallbacks_total`,
`path_udp_returns_total`, `underlay_reconnects_total`.

### fauxtap

Scope: unprivileged in-process TAP stand-in from spec §14. Config
`device` object `type` `fauxtap` on a `tap` endpoint. Optional `mac`.
Invalid injected frames are counted and dropped (`OVPN-W9005`). Replay
every `vectors/faux/` script for `fauxtap` byte for byte.
`tools/check_faux.py` checks those scripts. Land this immediately
before M18.

```bash
cargo test -p octorsvpn-endpoint --test fauxtap
python3 third_party/octovpn-protocol/tools/check_faux.py
```

Metrics: `fauxtap_injected_total`, `fauxtap_captured_total`,
`fauxtap_mismatch_total`, `fauxtap_invalid_total{reason}`.

### M18 Site and route table

Scope: longest-prefix match for IPv4 and IPv6 site prefixes. Several
sites, each with its own path set.

```bash
cargo test -p octorsvpn-core --test route
```

Metrics: `route_entries`, `route_no_route_total{family}`.

### M19 Site MTU and interface MTU

Scope: site MTU is the smallest send payload MTU among usable paths.
Floor 1280 when the endpoint carries IPv6, 576 for IPv4 only. A path
below the floor is unusable and counted. Interface MTU changes use
`mtu.change_min_interval` and `mtu.increase_hold`.

```bash
cargo test -p octorsvpn-core --test site_mtu
```

Metrics: `site_mtu_bytes`, `site_mtu_floor_bytes`,
`path_below_mtu_floor{path}`, `site_paths_below_floor_total`.

### M20 Fragmentation and reassembly

Scope: last-resort fragment when an inner packet exceeds the path send
payload MTU. Reassemble per copy, then dedup.

This pin lists Fragment as a later MINOR (`v1.1.0` draft). The fragment
extension encoding is closed: type 1 critical TLV, 8-byte value, Header
length at least 44. OQ-17 and OQ-18 stay open. M20 does not send Type 11
on a path whose agreed protocol release is `1.0.0`. The milestone can
land codec and reassembly tests behind the `fragmentation` feature bit,
off by default. It becomes a wire feature only after a protocol tag
includes it.

```bash
cargo test -p octorsvpn-core --test frag
```

### M21 TUN

Scope: Linux TUN, MTU from site MTU, ICMP Packet Too Big for packets
above the TUN MTU, preflight, pre-created TUN degraded mode
(`OVPN-W9002`, `tun_mtu_change_failed_total`).

```bash
sudo cargo test -p octorsvpn --test tun -- --ignored
```

Metrics: `tun_read_errors_total`, `tun_write_errors_total`,
`tun_icmp_too_big_sent_total{endpoint,family}`,
`tun_mtu_change_failed_total`.

### M22 TAP and proxy

Scope: TAP endpoint. Proxy listen address is in the schema; proxy
protocol and remaining keys are TODO in `docs/CONFIG.md`. Do not invent
the proxy protocol. TAP can land first; proxy waits on that TODO.

### P1 QUIC

Post-1.0. Spec §2.5: one frame per datagram when specified. Mapping
details are OQ-16. Not started in v0.x.

### X1 to X4

- X1: plain protector at the underlay boundary. Inner layers never seal
  or open. Depends on M7. Can land with M7 if the path would otherwise
  grow a second send path later.
- X2 and X3: blocked on protocol tags that define auth and crypto
  (OQ-9, OQ-10). Config `protect.auth` and `protect.crypto` stay
  disabled.
- X4: WireGuard under or over the paths. Deployment, not a new wire
  type. MTU probe sees the underlay overhead when WireGuard is
  underneath (spec §12.2).

### O1 to O5

- O1: snapshot export. In-process is enough for the daemon to serve O2.
- O2: JSON API paths in `docs/API.md`. Those paths other than
  `/api/v1/metrics` are still marked for confirmation in that document.
  Implement the pin paths. Empty allowlist means loopback only
  (`127.0.0.0/8` and `::1`). Denied client: HTTP 403, `OVPN-E8001`.
  The JSON API MUST NOT serve, embed, or reference branding
  (`docs/WEB.md`, `docs/API.md`).
- O3: web UI reading the same JSON. Not required for wire interop.
  HTML statistics pages use this repository's `art/` per `docs/WEB.md`
  (favicon, logo, wordmark). Draft.24 removed branding from the
  protocol repository. Implementations MAY ship size-optimized
  derivatives generated from those masters. The JSON API never serves
  or references that art.
- O4: listener on the tunnel IP after TUN exists.
- O5: history window or memory cap, not both (`OVPN-E2003`).

API responses validate against the pin schemas. Tests run listeners on
IPv4 and IPv6.

## 6. Config

- One file format: JSON matching `schema/config.schema.json` at the pin.
- Wherever a tool writes config, the output is pretty-printed with a
  2-space indent and a trailing newline. `octorsvpncfg fmt` is
  idempotent.
- Unknown fields are rejected (`OVPN-E2002`).
- Defaults match `docs/CONFIG.md`. Omitted `api.listeners` follows the
  pin default: HTTP on `127.0.0.1:9100` and `[::1]:9100`.
- `SIGHUP` reloads `log` settings, API TLS certificate and key, and the
  API allowlist. Other changes need a restart. The project is Linux-only.
  Loads and reloads record the config metrics named in section 2.8.
- Top-level `site_id` is required, a `u32` in `1..=4294967295`. Missing
  or `0` is `OVPN-E2001`. Site `id` is required and unique. A
  `sites[].id` equal to local `site_id` is `OVPN-E2011`. Top-level
  `state_dir` holds `node.id`. Empty `state_dir` is `OVPN-E2001`. A
  non-root process outside systemd MUST set `state_dir` (`OVPN-E2012`).
  Draft.12 records that `OVPN-E2012` is a startup check that resolves
  the effective `state_dir` from privilege and systemd context. It is
  not a load or schema validation error. `check-config` does not apply
  it. Valid fixtures MAY omit `state_dir`.
  `api.tls.state_dir` defaults to top-level `state_dir`. Path `role` is
  `server` or `client`. Reserved adaptive keys are rejected. TUN
  `route_table` defaults to `main`. A `route_table` name matches
  `^[A-Za-z_][A-Za-z0-9_.-]*$`; a number is in `0..=4294967295`. An
  invalid `route_table` is `OVPN-E2009`.
- IPv6 listen and remote addresses MUST be bracketed. Unbracketed
  `::1:9100` is rejected.
- `octorsvpn check-config` and `octorsvpncfg validate` share the config
  crate. The daemon does not have a second parser.
- Do not add keys that the schema rejects. Generator parameters, proxy
  keys, and Node ID in the config file wait for the schema.

## 7. Versioning and release

Software version, protocol release, and wire version are independent.

- Software tags are annotated `vMAJOR.MINOR.PATCH`. Lightweight tags are
  not releases.
- While major is 0, minor is the main-track milestone and patch is the
  iteration. This matches the Go plan numbering so `v0.10.x` means M10
  on both sides.
- First tag: `v0.0.1` after M0, matching the Go plan start. M0 is
  complete and tagged `v0.0.1`. M1 is complete and tagged `v0.1.0`.
  M2 is complete and tagged `v0.2.0`. M3 is complete and tagged
  `v0.3.0`. M4 is complete and tagged `v0.4.0`. M5 is complete
  and tagged `v0.5.0`. M6 is complete and tagged `v0.6.0`.
  M7 is complete and tagged `v0.7.0`.
  M8 is complete and tagged `v0.8.0`.
  M9 is complete and tagged `v0.9.0`.
  M10 is complete and tagged `v0.10.0`.
  M11 is complete and tagged `v0.11.0`.
  M12 is complete and tagged `v0.12.0`.
  fauxtun is complete and tagged `v0.13.0`.
  M13 is complete and tagged `v0.14.0`.
  M14 is complete and tagged `v0.15.0`.
  M15 is complete and tagged `v0.16.0`.
  M16 is complete and tagged `v0.17.0`.
  Untagged builds report `v0.17.0-dev`.
- Every tag updates the docs the release changes, and moves `CHANGES.md`
  Unreleased into a section named for the tag, with a new Unreleased
  section at the top.
- No GitHub Releases unless requested.
- Hello software version is the software tag string without build
  metadata. Pre-release suffixes are kept. A `+` and anything after it
  MUST be stripped before send (spec §5.12, OQ-29). Compatibility
  compares protocol release, not software version, except for table
  rows.
- Protocol pin changes are their own PR. The PR updates the submodule
  gitlink, the embedded table, `CHANGES.md`, and any code the new tag
  requires.

Branch model, decided by Sean:

- Feature PRs target `dev`. `dev` was created from `main` at `0b6be70`.
- Versions `v0.Y.Z` are annotated tags on `dev`, one series per
  milestone, the same numbering as Go octovpn.
- `main` receives releases. The default branch remains `main`.
- This plan PR targets `dev`.

## 8. Risks, re-pin, and open questions

### Risks

- Draft pin. `v1.0.0-draft.28` has no stability guarantee. Expect
  later drafts and `v1.0.0`. Handshake, MTU, and fragment code must
  stay easy to change.
- Handshake decision rules closed in draft.8 are normative. Keep them
  in `crates/compat`.
- Vector label ordering was resolved in `v1.0.0-draft.2`. Registry
  release labels follow the same tag-exact rule as of `v1.0.0-draft.3`.
  The harness compares labels by SemVer precedence. A bare `-draft`
  label is invalid. Feature-bit `planned_for` is not a release label.
- Fragmentation is in the Go software milestone M20 and in the protocol
  as a later MINOR. Sending Type 11 on protocol `1.0.0` would not
  conform to this pin.
- API path `state` enum does not list every spec §8.1 state.
- Go interop cannot run until a Go build speaks this pin.
- Timer defaults are normative as of `v1.0.0-draft.8` (OQ-32).
- Public CI may be unable to run netns or `setcap` tests.

### Re-pin procedure

A new protocol tag (`v1.0.0-draft.28` or later, or `v1.0.0`) is consumed
only by moving the submodule. octorsvpn does not cherry-pick protocol
files. This plan was re-pinned from `v1.0.0-draft.1` to
`v1.0.0-draft.2` before M0. That re-pin changed vector labels and the
label-ordering rule. It did not change the wire layouts, the
compatibility table, or the open-question text. The workspace was later
re-pinned from `v1.0.0-draft.2` to `v1.0.0-draft.3`. That re-pin set
`OVPN-E1003` catalog severity to `crit`, made registry `introduced_in`
labels tag-exact, added feature-bit `planned_for`, and moved the
manifest `protocol` to `v1.0.0-draft.3`. It did not change the wire
layouts, the compatibility table, or the open-question text. The
workspace was then re-pinned from `v1.0.0-draft.3` to
`v1.0.0-draft.4`. That re-pin closed several CONFIG questions: dual-stack
default API listeners, name uniqueness scope, pre-created TUN/TAP
`device`, per-site scheduler replace, scheduler `m` rules, history
window versus memory cap, TCP fallback on TCP, and Linux-only `SIGHUP`
reload of log settings, TLS cert/key, and API allowlist. Manifest
`protocol` is `v1.0.0-draft.4`. Vector and registry `introduced_in`
labels stay `v1.0.0-draft.1`. Wire layouts and the compatibility table
are unchanged. The workspace was then re-pinned from `v1.0.0-draft.4`
to `v1.0.0-draft.5`. That re-pin closed the remaining CONFIG questions:
site `id`, adaptive scheduler defaults, path `role`, and TUN versus TAP
routes. It added catalog codes `OVPN-E2006`..`OVPN-E2009` and the
config load and reload metrics. Manifest `protocol` is
`v1.0.0-draft.5`. Existing vector and registry `introduced_in` labels
stay `v1.0.0-draft.1`. New metric and catalog labels are
`v1.0.0-draft.5`. Wire layouts and the compatibility table are
unchanged. Spec section 13 adds OQ-38. The workspace was then re-pinned
from `v1.0.0-draft.5` to `v1.0.0-draft.6`. That re-pin closed wire-codec
questions OQ-1, OQ-4, OQ-11, OQ-12, OQ-13, OQ-15, OQ-25, OQ-26, OQ-27,
and OQ-31. Hello payload Flags and HelloAck Flags bits 3–7 are reserved:
receivers ignore nonzero values and SHOULD count them as `hello_flags`
or `helloack_flags`. CONFIG wording for `route_table` now matches the
schema: only a TUN MAY set the key; a name MUST match
`^[A-Za-z_][A-Za-z0-9_.-]*$`; a number is `0..=4294967295`. Manifest
`protocol` is `v1.0.0-draft.6`. Original vector labels stay
`v1.0.0-draft.1`. New vector and metric labels are `v1.0.0-draft.6`.
The compatibility table is unchanged. Wire codec decode stays with M4.
The workspace was then re-pinned from `v1.0.0-draft.6` to
`v1.0.0-draft.7`. That re-pin assigned `OVPN-W3005` to a nonzero Auth /
ext value with no negotiated scheme, treated reserved types 7 and 8 as
unknown (`OVPN-W3002`), allowed HelloAck Agreed features 0 on accept,
added generator config keys and `OVPN-E2010`, and recorded unprefixed
metrics `wire_decode_errors_total{reason}` and
`wire_unknown_type_total{type}` while deprecating
`octovpn_wire_decode_errors_total`. Manifest `protocol` is
`v1.0.0-draft.7`. Original vector labels stay `v1.0.0-draft.1`. Draft.6
vector labels stay `v1.0.0-draft.6`. New vector, metric, and catalog
labels are `v1.0.0-draft.7`. The compatibility table is unchanged.
Inner packet vectors belong to M6. The workspace was then re-pinned
from `v1.0.0-draft.7` to `v1.0.0-draft.8`. That re-pin carried site id
in Hello and HelloAck, closed handshake questions OQ-2, OQ-3, OQ-5,
OQ-6, OQ-7, OQ-8, OQ-14, OQ-19, OQ-21, OQ-29, OQ-30, OQ-32, OQ-33,
OQ-34, OQ-35, OQ-36, OQ-37, and OQ-38, added `compat.deny` and
`OVPN-E7008`, and made string bounds, Node ID, software-version `+`,
and header/payload Version agreement normative for the codec. Manifest
`protocol` is `v1.0.0-draft.8`. Unchanged vector labels stay. Hello
and HelloAck vectors whose bytes changed, and the new vectors, are
labelled `v1.0.0-draft.8`. The compatibility table is unchanged.
Handshake, Node ID persistence, and timer use belong to M8. The
workspace was then re-pinned from `v1.0.0-draft.8` to
`v1.0.0-draft.9`. That re-pin required top-level config `site_id`,
added `OVPN-E2011` when a `sites[].id` equals local `site_id`, recorded
the early HelloAck hold for M8, and recorded that Data Packet ID is a
per-Session counter starting at 1 for every endpoint type. Manifest
`protocol` is `v1.0.0-draft.9`. Vector bytes and labels are unchanged.
The compatibility table is unchanged. Handshake hold belongs to M8.
Data framing belongs to later milestones. The workspace was then
re-pinned from `v1.0.0-draft.9` to `v1.0.0-draft.10`. That re-pin
made the early HelloAck hold, both-end deny-list and
implementation-row checks, top-level `state_dir`, `OVPN-E2012`,
optional `init --site-id`, and the 4096-ID dedup window normative.
Manifest `protocol` is `v1.0.0-draft.10`. New vector
`data-packet-id-zero` is labelled `v1.0.0-draft.10`. The codec
rejects Packet ID 0 on Data and Fragment. The dedup window itself
belongs to M11. The compatibility table is unchanged. The workspace
was then re-pinned from `v1.0.0-draft.10` to `v1.0.0-draft.11`. That
re-pin made Close catalog 0 a graceful close that takes the path Down
immediately, including during the handshake; filled the `path_state`
mapping; recorded informative §8.3 liveness notes; and specified
fauxtun and fauxtap. Manifest `protocol` is `v1.0.0-draft.11`. New
vectors `close-code-0` and `close-during-hello` are labelled
`v1.0.0-draft.11`. Catalog codes `OVPN-E2013`, `OVPN-W9004`, and
`OVPN-W9005` load. Faux config keys validate. The devices themselves
belong between M12 and M13 (`fauxtun`) and immediately before M18
(`fauxtap`). The compatibility table is unchanged. The workspace
was then re-pinned from `v1.0.0-draft.11` to `v1.0.0-draft.12`. That
re-pin added unlabeled `dedup_invalid_total` and recorded that
`OVPN-E2012` is a startup check, not a load or schema error. Manifest
`protocol` is `v1.0.0-draft.12`. Wire vector bytes and labels are
unchanged from draft.11. The compatibility table is unchanged. The
workspace was then re-pinned from `v1.0.0-draft.12` to
`v1.0.0-draft.13`. That re-pin added canonical web branding art in
`art/` and `docs/WEB.md`. Wire and registry content are unchanged
from draft.12 except the `protocol` field. Manifest `protocol` is
`v1.0.0-draft.13`. O3 uses `art/` per `docs/WEB.md` and never via
the JSON API. The compatibility table is unchanged. The workspace
was then re-pinned from `v1.0.0-draft.13` to `v1.0.0-draft.14`. That
re-pin added informative `docs/OPERATIONS.md` for daemon flags,
signals, systemd, capabilities, and `state_dir`. Wire and registry
content are unchanged from draft.13 except the `protocol` field.
Manifest `protocol` is `v1.0.0-draft.14`. The compatibility table is
unchanged. The workspace was then re-pinned from `v1.0.0-draft.14`
to `v1.0.0-draft.20`. Draft.15 specifies M12 scheduler selection.
Draft.16 closes fauxtun capture rules. Draft.17 resolves faux script
paths from the config directory and makes a missing inject file
`OVPN-E2001`. Draft.18 requires the `site` label on `dedup_*` and
`sched_wasted_copies_total`. Draft.19 adds path quality bands.
Draft.20 records netns CI rules. Wire format and the compatibility
table are unchanged. Manifest `protocol` was `v1.0.0-draft.20`.
The workspace was then re-pinned from `v1.0.0-draft.20` to
`v1.0.0-draft.21`. Draft.21 closes OQ-28: probed size is the octovpn
frame length, Direction 1 is reserved, and receive MTU is the largest
peer probe acknowledged. `mtu.max` is the underlay IP MTU. A Probing
path reports `path_state` 3 and is not selectable until the first
search completes. Base 1200 failure logs `OVPN-W5008`. A confirmed MTU
change logs `OVPN-N5007`. `path_mtu_state` is Unknown=0, Probing=1,
Confirmed=2, Revalidating=3, Failed=4. Wire format and the
compatibility table are unchanged. Manifest `protocol` is
`v1.0.0-draft.21`. Scheduler replay follows the Probing-unselectable
rule. Quality testdata replay is M14. MTU testdata replay
landed in M16.
The workspace was then re-pinned from `v1.0.0-draft.21` to
`v1.0.0-draft.22`. Draft.22 specifies the shared CLI and config
rules, required snapshot `labels`, and the protocol conformance
harness. Wire format, registries other than the `protocol` field,
and the compatibility table are unchanged. Manifest `protocol` is
`v1.0.0-draft.22`. Normative CLI and CONFIG adoption landed after
v0.17.0: `--config`, `version --json`, peer `--metrics`,
snapshot `"labels": {}`, exit codes, and the `state_dir` default.
The workspace was then re-pinned from `v1.0.0-draft.22` to
`v1.0.0-draft.23`. Draft.23 changes no wire or CLI rules. It
records the conformance loss-band settle: wait at least 100 s for
the 1000-ping window, then sample until the band matches or 180 s
have passed, with the path staying Up. The octorsvpn netns harness
already waits that way. Wire format, registries other than the
`protocol` field, and the compatibility table are unchanged.
Manifest `protocol` is `v1.0.0-draft.23`. Draft.22 CLI and CONFIG
adoption landed after v0.17.0.
The workspace was then re-pinned from `v1.0.0-draft.23` to
`v1.0.0-draft.24`. Draft.24 makes TCP underlay normative: 2-byte
length prefix, `OVPN-E4005` for an invalid TCP frame, and
`fallback: tcp` with `OVPN-W4003` and `OVPN-N4006`. The TCP frame
cap matches the UDP cap. TCP paths do not run MTU probing.
`path_udp_returns_total` is new. Branding artwork left the protocol
repository; octorsvpn keeps its own `art/`. Wire frame bytes and
the compatibility table are unchanged. Manifest `protocol` is
`v1.0.0-draft.24`. Catalog loads 63 codes. Metrics registry loads
146 entries. TCP underlay stays pending M17. The protocol
repository has no M-numbered milestone list. `docs/VERSIONING.md`
places MTU discovery in draft.21 and TCP underlay in draft.24,
which this plan maps to M16 then M17. Draft.22 CLI and CONFIG
adoption landed after v0.17.0. TCP scenarios stay pending M17.
The workspace was then re-pinned from `v1.0.0-draft.25` to
`v1.0.0-draft.28`. Draft.26 adds `mode: self`. Draft.27 resets the
loss window on reconnect and holds MAJOR_LOSS and DOWN until 100
pings have completed. Draft.28 keeps the usable ping rate until
1000 pings have completed. Manifest `protocol` is
`v1.0.0-draft.28`. The self gate calls
`conformance.yml@v1.0.0-draft.28` and is required. Interop against
octovpn `v0.20.1` stays non-required. TCP scenarios stay pending
M17.

1. Fetch tags in the submodule. Check out the new annotated tag. Confirm
   the commit.
2. Diff the previous pin against the new tag: spec, registries,
   compatibility table, schemas, examples, vectors, CONFIG, API, LOGGING,
   TESTING, VERSIONING, COMPATIBILITY.
3. Classify the diff:
   - Editorial only: update the gitlink and `CHANGES.md`.
   - Vector or reject-rule change: update the harness expectations by
     re-running it. Do not hand-edit expected JSON.
   - Handshake or table change: update `crates/compat` and handshake
     tests in the same PR.
   - Schema or default change: update `crates/config` and re-run every
     pin example.
   - New frame type or feature bit: do not send it until the agreed
     protocol release includes it.
4. Hello still declares the `MAJOR.MINOR.PATCH` of the new tag. A
   `-draft.N` pin continues to declare `1.0.0` until the protocol
   release triple changes.
5. Record the old tag, the new tag, and the new commit in `CHANGES.md`
   and in this plan's pin table.
6. Run the section 4 commands. The re-pin PR is not done until the
   vector harness, config examples, and compatibility tests pass against
   the new tree.
7. If the new tag closes an open question, delete the local provisional
   behavior and follow the closed text.

Do not pin a moving branch in a release build. Do not edit files under
`third_party/octovpn-protocol`.

### TODOs that affect the Rust side

The pin marks items TODO or Open. Implementations MUST NOT treat them as
settled. This table lists the ones that change Rust code, tests, or
milestones. Items that only affect a later protocol MINOR are marked
blocked.

| ID | Where | Rust effect | Milestone |
| --- | --- | --- | --- |
| OQ-1 | spec §5.11, §6.2 | Closed. Fragment extension is a type 1 critical TLV, 8-byte value, Header length at least 44. Do not send Type 11 on protocol `1.0.0` | M20 |
| OQ-2 | spec §5.12, §5.13 | Closed. Hello and HelloAck layouts are confirmed, with Site ID in the former reserved bytes | M4, M8 |
| OQ-3 | spec §5.12; CONFIG | Closed. Node ID is 16 random bytes, persisted in the state directory, stable across restarts. All-zero is invalid. Persistence is M8; no config key | M8 |
| OQ-4 | spec §2.3 | Closed. Control frames carry Packet ID 0; receiver ignores Packet ID on control frames. Stand-alone and request Timestamps are send time; replies echo the request Timestamp | M4 |
| OQ-5 | spec §5.12 | Closed. UTF-8; `1 <= I <= 32`, `1 <= S <= 64`, `R <= 128` | M4 |
| OQ-6 | spec §7.3 | Closed. Exact string equality. Local `compat.deny` MAY add entries and MUST NOT remove table entries | M8 |
| OQ-7 | VERSIONING | Closed. MTU probing is mandatory in `v1.0` and has no feature bit | M16 |
| OQ-8 | feature-bits registry | Closed. Optional feature bits 8–12 are confirmed | M8 |
| OQ-9 | spec §3.3, §6.3 | Auth/ext scheme numbers TODO. Send 0; drop nonzero as `OVPN-W3005` | M4, X3 |
| OQ-10 | spec §5.7, §5.8 | Type 7 and 8 payloads TODO. Do not send them. Treat received type 7 or 8 as unknown `OVPN-W3002` | X2, later |
| OQ-11 | spec §2.4 | Closed. Session 0 MUST be rejected as malformed `OVPN-W3001` | M8, M11 |
| OQ-12 | spec §2.7 | Closed. Nonzero reserved payload bytes MUST be ignored and SHOULD be counted in `wire_reserved_nonzero_total{field}` | M4 |
| OQ-13 | spec §3.1 | Closed. Nonzero reserved header Flag bits 3–15 MUST be ignored and SHOULD be counted as `header_flags` | M4 |
| OQ-14 | spec §5.6, §5.13; LOGGING | Closed. HelloAck and Close carry the four-digit catalog number. New codes use a unique four-digit number | M8 |
| OQ-15 | spec §2.5 | Closed. TCP length prefix counts only the frame bytes; a frame is at most 65535 bytes. Length 0, a length above the local TCP frame cap, or EOF mid-frame closes the connection | M17 |
| OQ-16 | spec §2.5 | QUIC mapping. No Rust work in v0.x | P1 |
| OQ-17 | spec §8.5 | Overlap policy. Do not ship reassembly as a wire feature until closed | M20 |
| OQ-18 | spec §8.5 | Minimum fragment size. Same block as OQ-17 | M20 |
| OQ-19 | spec §3.2, §5.12 | Closed. Header Version disagreeing with Hello or HelloAck payload Wire version is malformed `OVPN-W3001` | M4 |
| OQ-20 | spec §5.4 | LoopProbe not in `v1.0`. Local loop endpoint is unrelated. Do not send Type 4 or 5 | M6, later |
| OQ-21 | spec §3; CONFIG | Closed. Path ID is sender-local. Ends need not agree. Receiver identifies the path by the underlay socket. Unique within a Session | M7 |
| OQ-22 | spec §8.6 | Closed. 4096-ID window per origin Session across paths. Packet ID 0 on Data or Fragment is `OVPN-W3001` | M11, M13 |
| OQ-23 | spec §9 | Error-code numbers are proposals. Use the pin numbers | M1, M8 |
| OQ-25 | spec §6.1 | Closed. TLV Length is the unpadded value length | M4 |
| OQ-26 | spec §3.1 | Closed. If Flags bit 0 disagrees with Header length, reject as malformed `OVPN-W3001` | M4 |
| OQ-27 | spec §3.1 | Closed. Set bit 2 on every copy when sending on more than one path; clear it on a single path. Receiver MUST NOT use bit 2 for dedup. Valid only on Data and Fragment | M13 |
| OQ-28 | spec §5.9 | Closed. Probed size is the octovpn frame length. Direction 1 is reserved. Receive MTU is the largest peer probe acknowledged | M16 |
| OQ-29 | spec §5.12 | Closed. Send software version without build metadata. Keep pre-release suffixes. A receiver that sees `+` rejects as `OVPN-W3001` | M1, M8 |
| OQ-30 | spec §7.3 | Closed. The E7001 / E7003 / E7006 split in spec §7.3 is confirmed | M8 |
| OQ-31 | spec §3.1 | Closed. Count nonzero reserved header Flag bits in `wire_reserved_nonzero_total{field}` with `field` `header_flags` | M4 |
| OQ-32 | spec §8 | Closed. Timer defaults are normative | M8, M9, M16 |
| OQ-33 | spec §7.2 | Closed. Tie-break: equal protocol release, then larger Hello nonce, then larger Node ID | M8 |
| OQ-34 | VERSIONING | Closed. Unlisted build judged by protocol release alone. A listed build MUST declare the protocol release in its table row | M8 |
| OQ-35 | spec §7.2 | Closed. Higher version means the higher protocol release | M8 |
| OQ-36 | spec §7.2 | Closed. On equal protocol release, a reject from either side stands | M8 |
| OQ-37 | spec §7.3 | Closed. Unknown peer protocol release is rejected with `OVPN-E7006` | M8 |
| OQ-38 | spec §13 | Closed. Hello offset 12 and HelloAck offset 20 carry site id. Site id 0 is `OVPN-W3001`. Peer site id equal to local is `OVPN-E7008` | M8 |
| API | API open list | Paths other than `/api/v1/metrics`, site key, history query, latency/loss aggregation, histograms, pagination | O2, O5 |
| LOGGING | LOGGING open list | Subsystem name set, `u16` mapping, `log_messages_total` labels, journal NOTICE versus INFO | M1 |
| TESTING | TESTING open list | Family-helper interface, netns in public CI, interop software-version rows, histogram assertions | M5, M15, interop |

OQ-24 is closed: spec format is Markdown byte tables plus the JSON
manifest and hex vectors.

### Open protocol questions

Send these upstream. octorsvpn does not answer them in the submodule.
Text below is the pin's open question, with the spec or doc section.

Wire spec section 13, tag `v1.0.0-draft.28`. Closed questions are listed
with the pin's closed text. Remaining open questions stay open.

- OQ-1 (spec §5.11, §6.2): Closed. The fragment extension is a TLV, type 1, critical flag set, 8-byte value. A Fragment frame has Header length at least 44.
- OQ-2 (spec §5.12, §5.13): Closed. The Hello and HelloAck payload layouts are confirmed, with the Site ID field in the former reserved bytes.
- OQ-3 (spec §5.12): Closed. Node ID is 16 random bytes, generated on first start, stored as `node.id` in config `state_dir`, and stable across restarts. The file is 16 raw bytes, mode 0600, written atomically. All-zero or wrong length is corrupt. All-zero Node ID is invalid.
- OQ-4 (spec §2.3): Closed. Control frames (Hello, HelloAck, Ping, Pong, Close, MTUProbe, MTUProbeAck, LoopProbe, LoopReply) MUST carry Packet ID 0. A receiver MUST ignore Packet ID on control frames. On control frames that start an exchange or stand alone (Hello, HelloAck, Ping, Close, MTUProbe, LoopProbe), Timestamp is the sender's monotonic send time in microseconds. On reply frames (Pong, MTUProbeAck, LoopReply), Timestamp MUST echo the request's Timestamp unchanged.
- OQ-5 (spec §5.12): Closed. Implementation id, software version, and reject reason are UTF-8. `1 <= I <= 32`, `1 <= S <= 64`, and `R <= 128`.
- OQ-6 (spec §7.3): Closed. Deny-list matching is exact string equality. A local deny list in config MAY add entries beyond the table snapshot. It MUST NOT remove table entries.
- OQ-7 (VERSIONING, spec §8.4): Closed. MTU probing is mandatory in `v1.0` and has no feature bit.
- OQ-8 (`registry/feature-bits.json`): Closed. Optional feature bits 8–12 are confirmed.
- OQ-9 (spec §3.3, §6.3): Auth/crypto scheme numbers for the Auth / ext field, and the extension layout of scheme data.
- OQ-10 (spec §5.7, §5.8): Payload layouts for type 7 Auth handshake and type 8 RouteAdv.
- OQ-11 (spec §2.4): Closed. A frame with Session 0 MUST be rejected as malformed (`OVPN-W3001`).
- OQ-12 (spec §2.7): Closed. Nonzero reserved payload bytes (Ping, Close, MTUProbe, Fragment, Hello payload Flags, HelloAck Flags bits 3–7, and any other reserved payload fields) MUST be ignored and SHOULD be counted in `wire_reserved_nonzero_total{field}`. Hello payload Flags use `hello_flags`. HelloAck reserved Flags bits 3–7 use `helloack_flags`.
- OQ-13 (spec §3.1): Closed. A nonzero reserved header Flag bit (3–15) MUST be ignored. The receiver SHOULD count it in `wire_reserved_nonzero_total{field}` with `field` `header_flags`. The reserved-bit vector expects a successful decode with the bits ignored.
- OQ-14 (spec §5.6, §5.13): Closed. HelloAck and Close `u16` fields carry the four-digit catalog number. Catalog numbers are unique across `W` and `E` severities. Codes published through `v1.0.0-draft.7` that already share a four-digit number keep those numbers. Every code introduced after that release MUST use a four-digit number that no other catalog code uses.
- OQ-15 (spec §2.5): Closed. The TCP length prefix counts only the frame bytes, not the 2 prefix bytes, so a frame is at most 65535 bytes. A sender MUST NOT emit a larger frame.
- OQ-16 (spec §2.5): QUIC is post-1.0. Mapping details beyond "one frame per datagram" remain open until that work starts.
- OQ-17 (spec §8.5): Overlapping fragment policy: reject the copy, accept identical overlap, or accept if bytes match.
- OQ-18 (spec §8.5): Minimum fragment size.
- OQ-19 (spec §3.2, §5.12): Closed. If the common-header Version disagrees with the Hello or HelloAck payload Wire version, the frame is malformed (`OVPN-W3001`).
- OQ-20 (spec §5.4, §5.5): LoopProbe/LoopReply: later MINOR (this Draft) or part of `v1.0`?
- OQ-21 (spec §3): Closed. Path ID is sender-local. The two ends need not agree. A receiver identifies the path by the underlay socket the frame arrived on. Path ID values MUST be unique within a Session.
- OQ-22 (spec §8.6): Closed. The 4096-ID sliding window is per origin Session across paths. Results are New, Duplicate, TooOld, and SessionReset. Packet ID 0 on a Data or Fragment frame is invalid (`OVPN-W3001`).
- OQ-23 (spec §9): Error-code numbers remain proposals until the catalog is frozen.
- OQ-25 (spec §6.1): Closed. TLV Length is the unpadded value length.
- OQ-26 (spec §3.1): Closed. If Flags bit 0 disagrees with Header length (bit set with Header length 32, or bit clear with Header length greater than 32), the receiver MUST reject the frame as malformed (`OVPN-W3001`).
- OQ-27 (spec §3.1): Closed. Flags bit 2 (redundant copy) MUST be set on every copy when the sender transmits an inner packet on more than one path, and clear when it sends on exactly one. The receiver MUST NOT use bit 2 for dedup or delivery; dedup keys on Session plus Packet ID. Bit 2 is used only for metrics. It is valid only on Data and Fragment frames. The sender MUST clear it on control frames, and the receiver ignores it there.
- OQ-28 (spec §5.9): Closed. Probed size is the octovpn frame length. IP and UDP headers are excluded. Direction 1 is reserved. There is no receive probe search. Receive MTU is the largest MTUProbe this side received from the peer and acknowledged.
- OQ-29 (spec §5.12): Closed. The software version is sent without build metadata: the sender strips anything from `+` onward. Pre-release suffixes are kept. A receiver that sees `+` MUST reject the frame as malformed (`OVPN-W3001`).
- OQ-30 (spec §7.3): Closed. The `OVPN-E7001` / `OVPN-E7003` / `OVPN-E7006` split in Section 7.3 is confirmed.
- OQ-31 (spec §3.1): Closed. A receiver of reserved header Flag bits that are nonzero SHOULD count them in `wire_reserved_nonzero_total{field}` with `field` `header_flags`.
- OQ-32 (spec §8): Closed. Timer defaults are normative: Hello timeout 1 s and 5 retries; connect backoff 1 s doubling to 30 s; Pong timeout 3 s; lifecycle Down after 3 s of silence with at least 3 Pings sent, or after 3 consecutive lost Pings at the quality DOWN rate; MTU probe timeout 1 s, 3 tries per size, heartbeat every 30 s, failed-base retry every 30 s, re-probe every 10 min.
- OQ-33 (spec §7.2): Closed. Decision-maker tie-break: equal protocol release, then larger Hello nonce, then larger Node ID, then both compute from the table.
- OQ-34 (VERSIONING): Closed. An unlisted implementation build is judged by protocol release alone. A listed build MUST declare the protocol release in its table row.
- OQ-35 (spec §7.2): Closed. "Higher version" means the higher protocol release.
- OQ-36 (spec §7.2): Closed. When both ends implement the same protocol release, a reject from either side stands.
- OQ-37 (spec §7.3): Closed. An unknown peer protocol release missing from the deciding end's table is rejected (`OVPN-E7006`).
- OQ-38 (spec §13): Closed. Hello offset 12 and HelloAck offset 20 carry the site id as a `u32`. Site id 0 is malformed (`OVPN-W3001`). If the peer site id equals the local site id, the decision maker rejects with `OVPN-E7008`.
- OQ-39 (spec §14.2): Proposed. Faux device default `mtu` is 1500. The floors remain 1280 when IPv6 is carried and 576 for IPv4. The schema default is 1500.
- OQ-40 (spec §14.1): Proposed. Faux capture `t_us` is the inject script offset for a loopback replay. A live capture uses microseconds from device start.
- OQ-41 (spec §5.6): Closed. On a local graceful shutdown, an implementation MUST send Close with catalog code 0 on every path that is Up or in Hello or Connecting, best-effort and once per path, before closing the transport. Catalog code 0 means graceful close, no error. The receiver MUST treat that Close as an immediate path Down, including during the handshake, with no Pong timeout wait, and the scheduler MUST fail over at once. A Close lost on an unreliable underlay leaves the Pong timeout as the fallback. A Close with a nonzero catalog code keeps the existing semantics.

`docs/CONFIG.md` open questions: none. The four earlier questions closed
in `v1.0.0-draft.5`.

Deferred in `docs/CONFIG.md`, not open for this Draft: Path ID,
proxy keys, generator destination selection beyond the `addresses` list,
auth/crypto scheme names, adaptive threshold config keys, and TAP MAC
route keys. Node ID has no config key. Site id is carried on the wire.

`docs/API.md` open questions:

- Confirm paths other than `/api/v1/metrics`.
- Site drill-down keyed by `name` or numeric `id`.
- History query parameter names and whether one request MAY return several series.
- Aggregation of home-page latency and loss.
- Histogram encoding and whether any current metric is a histogram.
- Pagination: none is defined; snapshots are assumed to fit in one response.

`docs/LOGGING.md` open questions:

- Closed set of subsystem names.
- `u16` encoding of catalog codes on the wire.
- One `log_messages_total` series versus two label sets.
- Journal priority mapping for `NOTICE` versus `INFO` if a platform collapses those levels.

`docs/TESTING.md` open questions:

- Exact family-coverage helper interface in each implementation.
- Whether netns tests are mandatory in public CI for both repositories.
- Interop matrix software-version rows.
- Histogram assertions: no histogram metric is registered yet.

Resolved in `v1.0.0-draft.2`: vector labels are exact release tags, and
labels compare with claimed releases by SemVer 2.0.0 precedence.

Resolved in `v1.0.0-draft.3`: `OVPN-E1003` catalog severity is `crit`
and maps to syslog `CRIT`; registry `introduced_in` labels are exact
release tags and reject a bare pre-release; feature-bit `planned_for`
is the plain release that activates the bit and MAY exceed the manifest
`protocol`. Spec section 13, CONFIG, API, LOGGING, and TESTING open
questions are otherwise unchanged.

Resolved in `v1.0.0-draft.4`: default `api.listeners` is HTTP on
`127.0.0.1:9100` and `[::1]:9100`; site names are globally unique; path
and endpoint names are unique within a site; top-level endpoints are
unique among themselves; the same path name MAY appear on two sites; a
pre-created TUN or TAP requires `device`; a per-site scheduler replaces
the global block as a whole; `m` is allowed only with `n+m`;
`api.history` sets exactly one of `window` or `max_bytes` and defaults
to window `1h`; TCP fallback on a TCP underlay is rejected; `SIGHUP`
reloads log settings, API TLS cert/key, and the API allowlist; the
project is Linux-only. Spec section 13 open questions are unchanged.

Resolved in `v1.0.0-draft.5`: site `id` is required, unique, and in
`1..=4294967295`; adaptive scheduler defaults are normative and the
matching config keys are reserved; path `role` is `server` or `client`;
a TUN installs site prefixes into `route_table` (default `main`) and a
TAP adds no IP routes. Catalog codes `OVPN-E2006`..`OVPN-E2009` and
config load/reload metrics were added. Spec section 13 adds OQ-38.

Resolved in `v1.0.0-draft.6`: OQ-1, OQ-4, OQ-11, OQ-12, OQ-13, OQ-15,
OQ-25, OQ-26, OQ-27, and OQ-31. Hello payload Flags and HelloAck Flags
bits 3–7 are reserved; receivers ignore nonzero values and SHOULD count
them as `hello_flags` or `helloack_flags`. CONFIG `route_table` wording
matches the schema: only a TUN MAY set the key; an invalid name is
`OVPN-E2009`. Handshake open questions stay open.

Resolved in `v1.0.0-draft.7`: nonzero Auth / ext with no negotiated
scheme is `OVPN-W3005`; reserved types 7 and 8 are unknown
(`OVPN-W3002`); HelloAck accept MAY carry Agreed features 0; generator
config keys and `OVPN-E2010` are specified; OQ-12 closed text names
Hello payload Flags and HelloAck Flags bits 3–7. Handshake open
questions stay open.

Resolved in `v1.0.0-draft.8`: OQ-2, OQ-3, OQ-5, OQ-6, OQ-7, OQ-8,
OQ-14, OQ-19, OQ-21, OQ-29, OQ-30, OQ-32, OQ-33, OQ-34, OQ-35, OQ-36,
OQ-37, and OQ-38. Hello and HelloAck carry site id. Site id 0 and
all-zero Node ID are `OVPN-W3001`. Software version `+` is
`OVPN-W3001`. Header Version disagreeing with payload Wire version is
`OVPN-W3001`. Local `compat.deny` MAY add deny-list rows. Handshake
implementation of the now-normative rulings belongs to M8.

Resolved in `v1.0.0-draft.9`: required top-level config `site_id`
(`OVPN-E2001` when missing or `0`); `sites[].id` equal to local
`site_id` is `OVPN-E2011`; a HelloAck received before the peer Hello
is held for M8; Data Packet ID is a per-Session counter starting at 1
for every endpoint type.

Resolved in `v1.0.0-draft.10`: early HelloAck hold for the whole
handshake attempt; deny-list and implementation-row checks on both
ends, peer first; top-level `state_dir` and `OVPN-E2012`;
`api.tls.state_dir` defaults to top-level `state_dir`; optional
`init --site-id` with a random non-zero `u32`; OQ-22 closed.

Resolved in `v1.0.0-draft.11`: Close catalog 0 is graceful close and
takes the path Down immediately, including during the handshake;
`path_state` mapping Down=0, Connecting=1, Hello=2, Up=3, Closing=4;
OQ-41 closed. OQ-39 and OQ-40 stay proposed.

Resolved in `v1.0.0-draft.12`: unlabeled `dedup_invalid_total`;
`OVPN-E2012` is a startup check, not a load or schema error.

Resolved in `v1.0.0-draft.13`: canonical web branding art in `art/`
for HTML statistics pages only. The JSON API MUST NOT serve or
reference it.

Resolved in `v1.0.0-draft.14`: informative `docs/OPERATIONS.md` for
daemon flags, signals, systemd, capabilities, and `state_dir`.

Resolved in `v1.0.0-draft.15`: M12 scheduler selection, SRTT rank,
and hysteresis `max(10% of incumbent SRTT, 2 ms)` for 3 samples.

Resolved in `v1.0.0-draft.16`: OQ-40 closed. Fauxtun capture `t_us`
on loopback is the inject offset.

Resolved in `v1.0.0-draft.17`: relative faux script paths resolve
from the config directory. A missing inject file is `OVPN-E2001`.

Resolved in `v1.0.0-draft.18`: per-remote-site Session and Packet ID;
`dedup_*` and `sched_wasted_copies_total` carry `{site}`.

Resolved in `v1.0.0-draft.19`: path quality bands, `site_state`, and
quality testdata. Old demote, recover, and target defaults dropped;
those keys stay `OVPN-E2007`.

Resolved in `v1.0.0-draft.20`: netns CI job rules in `docs/TESTING.md`.

Resolved in `v1.0.0-draft.21`: OQ-28 closed. MTU discovery rules,
frame-size probe search, receive MTU learning, and Probing paths
unselectable until the first search completes.

Resolved in `v1.0.0-draft.22`: shared CLI and config rules, required
snapshot `labels`, and the protocol conformance harness. octorsvpn
records those CLI and CONFIG rules. octorsvpn adopted them after
v0.17.0.

Resolved in `v1.0.0-draft.23`: conformance harness and workflow
fixes, including loss-band settle over the 1000-ping window with
sampling up to 180 s. No wire or CLI rule changed.

Resolved in `v1.0.0-draft.24`: TCP underlay and fallback are
normative, and branding artwork is implementation-owned. TCP
underlay stays pending M17. M16 MTU discovery is complete. Draft.22
CLI and CONFIG adoption is in place.
