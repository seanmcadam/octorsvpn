# Changes

Newest tagged release first. The **Unreleased** section at the top collects
changes that will ship in the next tag. Documentation MUST be updated with
every tag. At release, the Unreleased notes move into a section for that
tag, and a fresh Unreleased section stays at the top.

## Unreleased

- Draft.22 CLI and CONFIG adoption, targeting v0.18.0. `run`,
  `check-config`, and `check-privileges` take `--config FILE` and read
  `/etc/octorsvpn/config.json` when it is omitted. A missing file exits
  1 with `OVPN-E2001` and names the path. `run` accepts `--log-level`.
  `octorsvpncfg validate` and `fmt` take `--config FILE`. `init` writes
  stdout or `--out FILE`. `version --json` returns `implementation`,
  `version`, `protocol`, and `commit`. The peer accepts `--metrics FILE`
  and writes the snapshot on `SIGUSR1`. Every snapshot series includes
  `labels`, with `{}` when empty. The system `state_dir` default is
  `/var/lib/octorsvpn`. Exit codes are 0, 1, and 2. Single-dash long
  flags are accepted with a warning in this release only. TCP scenarios
  stay pending M17.
- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.25` (tag object
  `e40100c712f44e7961658f81d43f1343bc1ac1f0`, commit
  `929813d5052e095f20992f889aae2457574abd06`) to annotated tag
  `v1.0.0-draft.28` (tag object
  `b85834a08a33ff7bfce9cc0be775f1fca8149d9f`, commit
  `d6dc3e1d06b3d7f7220f125855f176504c2f6ef9`). Draft.26 adds
  `mode: self`. Draft.27 resets the 1000-ping loss window when a path
  returns to Up, and reports DEGRADED until 100 pings have completed.
  Draft.28 keeps the ping rate at 10/s until 1000 pings have completed
  since Up. The self gate is required CI. Interop against octovpn
  `v0.20.1` stays non-required. TCP scenarios stay pending M17.
- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.24` (tag object
  `7ddd6b982448350753066db9a8e1441de5336f3a`, commit
  `b0c6538c0b5d738be61c431851c0554f23bbc95e`) to annotated tag
  `v1.0.0-draft.25` (tag object
  `e40100c712f44e7961658f81d43f1343bc1ac1f0`, commit
  `929813d5052e095f20992f889aae2457574abd06`). Draft.25 is
  harness-only: UDP-blocked fallback uses `meta l4proto udp drop`,
  plus an `nft -c` validate check. Wire format and spec are unchanged
  from draft.24. Hello still declares protocol release `1.0.0`.
  Manifest `protocol` is `v1.0.0-draft.25`. The conformance and
  interop workflows call `conformance.yml@v1.0.0-draft.25` and stay
  non-required. `mode: self` arrives in draft.26.
- Wait for IPv6 duplicate address detection before opening a UDP
  path. A freshly configured address stays tentative, bind fails with
  `EADDRNOTAVAIL`, and a client socket connected during DAD does not
  recover. The underlay waits until `/proc/net/if_inet6` has no
  `IFA_F_TENTATIVE` address. The daemon arms `SIGUSR1` before that
  wait, so a conformance snapshot cannot kill the process.
- Bake the protocol tag and commit from the pin record at build time.
  `version --json` reports that tag. The binary build fails when the
  submodule commit differs from the pin. Daemon startup does not run
  `git describe` or read submodule tags, so the conformance workflow's
  depth-1 checkout can start. Tests still check registry labels against
  the tag list.

## v0.17.0 (2026-12-31)

- M16 per-path MTU discovery (PR #55). After HelloAck a UDP path enters
  Probing, reports `path_state` 3, and stays unselectable until the first send
  search confirms. Probed size is the octovpn frame length. The search
  upper bound is `min(mtu.max, link MTU)` minus 28 on IPv4 and 48 on
  IPv6. Receive MTU is the largest Direction 0 probe acknowledged.
  Direction 1 is ignored. Base 1200 failure logs `OVPN-W5008` and
  retries every 30 s. A confirmed path heartbeats every 30 s; three
  misses re-run the search as Revalidating. A confirmed MTU change logs
  `OVPN-N5007`. Probe loss does not count as ping or quality loss.
  `testdata/mtu` vectors replay in `crates/core/tests/mtu.rs`. The
  netns job discovers a 1280-byte veth, checks the IPv6 payload gap,
  and detects a mid-run MTU drop. TCP paths skip probing; TCP underlay
  stays M17. MTUProbeAck is sent unpadded so a short reverse path still
  confirms the forward MTU. Spec §5.10 does not require the ack frame
  length to equal the probed size. Notes are in `docs/MTU.md`.
  Protocol pin is `v1.0.0-draft.24`.
- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.23` (tag object
  `45e611084bb9de64842ebd897cc1ab9730a56128`, commit
  `6caf84a64326b1f47fec6bdafd6455daac7b6f2e`) to annotated tag
  `v1.0.0-draft.24` (tag object
  `7ddd6b982448350753066db9a8e1441de5336f3a`, commit
  `b0c6538c0b5d738be61c431851c0554f23bbc95e`). Hello still declares
  protocol release `1.0.0`. Wire frame bytes and the compatibility
  table are unchanged. Manifest `protocol` is `v1.0.0-draft.24`. The
  vector harness claimed release is `v1.0.0-draft.24` and still runs
  45 vectors (25 decode, 20 reject). Catalog loads 63 codes, including
  `OVPN-E4005` and `OVPN-N4006`. `OVPN-W4003` was already present.
  Metrics registry loads 146 entries, including
  `path_udp_returns_total`. Draft.24 makes TCP underlay normative:
  2-byte length prefix, `OVPN-E4005` on a bad TCP frame, and
  `fallback: tcp` with `OVPN-W4003` / `OVPN-N4006`. The protocol
  repository has no M-numbered milestone list. `docs/VERSIONING.md`
  places MTU discovery in draft.21 and TCP underlay in draft.24.
  octorsvpn maps those to M16 and M17, so TCP handshake, single-path
  data, and UDP-blocked fallback stay pending M17. TCP paths skip MTU
  probing. Branding artwork left the protocol repository. octorsvpn
  already ships its own GPL-2.0-only masters in `art/` and does not
  reference the protocol `art/` directory. Draft.22 CLI and CONFIG
  adoption stays pending Sean approval. The protocol conformance
  workflow is not wired.
- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.22` (tag object
  `83e9db29bcb97ad9f95e42305b1404f05622444b`, commit
  `ab3066f53c7ec45e702fde418989389043fbb0da`) to annotated tag
  `v1.0.0-draft.23` (tag object
  `45e611084bb9de64842ebd897cc1ab9730a56128`, commit
  `6caf84a64326b1f47fec6bdafd6455daac7b6f2e`). Hello still declares
  protocol release `1.0.0`. Wire format, CLI rules, and the
  compatibility table are unchanged. Manifest `protocol` is
  `v1.0.0-draft.23`. The vector harness claimed release is
  `v1.0.0-draft.23` and still runs 45 vectors (25 decode, 20 reject).
  Catalog still loads 61 codes. Metrics registry still loads 145
  entries. Draft.23 records the conformance loss-band settle: wait
  at least 100 s, then sample until 180 s. The netns harness already
  does that. Draft.22 CLI and CONFIG adoption stays pending Sean
  approval. The protocol conformance workflow is not wired.
- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.21` (tag object
  `73d2415aa15d09b0e46dc7434ace162ab8460cf5`, commit
  `7ccb0d50e2dd844997eaaf82b4376341a20fa0cb`) to annotated tag
  `v1.0.0-draft.22` (tag object
  `83e9db29bcb97ad9f95e42305b1404f05622444b`, commit
  `ab3066f53c7ec45e702fde418989389043fbb0da`). Hello still declares
  protocol release `1.0.0`. Wire format and the compatibility table
  are unchanged. Manifest `protocol` is `v1.0.0-draft.22`. The vector
  harness claimed release is `v1.0.0-draft.22` and still runs 45
  vectors (25 decode, 20 reject). Catalog still loads 61 codes.
  Metrics registry still loads 145 entries. Config schema
  descriptions now name `/var/lib/<implementation id>`; shipped
  defaults are unchanged. Draft.22 CLI and CONFIG adoption is
  pending Sean approval and is not implemented here: `--config`,
  `version --json`, peer `--metrics`, snapshot `"labels": {}`,
  exit codes, and the `state_dir` default. The protocol conformance
  workflow is not wired.
- Netns baseline waits for the 10,000-packet generator to stop, then
  drains until `gen_received_total` equals `gen_sent_total`. The
  previous check could sample while packets were still in flight and
  fail a zero-impairment run. Equality stays exact.

## v0.16.0 (2026-12-31)

- M15 netns harness (PR #50): reusable two-namespace veth harness, baseline
  delivery of 10,000 generator packets on dual-stack, IPv4-only, and
  IPv6-only links, `octorsvpn-peer` as the far side, and delay, loss,
  and restore on both underlay families. Loss band checks keep
  `path_state` Up, wait at least 100 s, and sample until 180 s. Local
  runs skip without root, `ip`, or `tc`. The existing sudo netns CI
  job runs the harness. MTU discovery stays M16. Notes are in
  `docs/NETNS.md`. Protocol pin stays `v1.0.0-draft.21`.

## v0.15.0 (2026-12-31)

- M14 path quality (PR #48): 1000-completed-ping window, bands UP /
  MINOR_LOSS / DEGRADED / MAJOR_LOSS / DOWN, ping rates 10/s, 20/s,
  and 1 per 5 s, adaptive ranking band then SRTT then id, and
  `site_state` with `OVPN-W5006`. A Probing path stays unselectable
  and is not counted in `site_state`. Probe loss does not enter the
  ping window. Consecutive-loss accounting follows send order, so a
  later Pong does not reset the streak before an earlier Ping times
  out. `path_loss_ratio` is the window ratio. Default in-flight cap
  is 64 so 20 ping/s fits in the 3 s Pong timeout. Quality vectors
  replay. A sudo netns CI job covers delay, 10% DOWN, 3% MAJOR_LOSS,
  and loss restore on dual-stack, IPv4-only, and IPv6-only veth.
  Adaptive raise of `m` stays deferred. MTU discovery stays M16.
  Notes are in `docs/QUALITY.md`. Protocol pin is `v1.0.0-draft.21`.
- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.20` (tag object
  `8ce3d0f8ee047e527315809128617e46a3643094`, commit
  `e26358879fd79a75aee358dc839dd61745158c29`) to annotated tag
  `v1.0.0-draft.21` (tag object
  `73d2415aa15d09b0e46dc7434ace162ab8460cf5`, commit
  `7ccb0d50e2dd844997eaaf82b4376341a20fa0cb`). Hello still declares
  protocol release `1.0.0`. Wire format and the compatibility table
  are unchanged. Manifest `protocol` is `v1.0.0-draft.21`. The vector
  harness claimed release is `v1.0.0-draft.21` and still runs 45
  vectors (25 decode, 20 reject). Catalog loads 61 codes, including
  `OVPN-N5007` and `OVPN-W5008`. Metrics registry still loads 145
  entries; `path_mtu_state` mapping is Unknown=0, Probing=1,
  Confirmed=2, Revalidating=3, Failed=4. Draft.21 closes OQ-28.
  Scheduler eligibility is lifecycle Up only: a Probing path is not
  selectable until the first probe search completes. Quality testdata
  replay landed in M14. MTU testdata stays pending M16. CI runs
  `tools/check_mtu.py`.

## v0.14.0 (M13) — 2026-12-31

- M13 multipath (PR #45): the site loop sends each inner packet on the
  scheduler's selected `1+m_extra` paths and receives on every path.
  One random nonzero Session and one Packet ID counter are shared by
  every path to a remote site. Copies carry the same Session and
  Packet ID. Dedup keeps one window per configured remote site and
  runs before endpoint delivery. A full path queue skips that copy
  and counts `site_drops_total{site,reason=saturated}`. The five
  `dedup_*` counters and `sched_wasted_copies_total` carry `{site}`.
  `sched_failovers_total{site}` increments when the rank-0 path
  changes after the first selection. A registry-label conformance
  test checks emitted series against `registry/metrics.json`.
  Cross-path `testdata/dedup` vectors replay. A three-path E2E run
  on IPv4 and IPv6 applies 50% loss on one path and requires every
  packet exactly once, with failover within the ping timeout. Notes
  are in `docs/MULTIPATH.md`. Protocol pin stays `v1.0.0-draft.20`.

## v0.13.0 (fauxtun) — 2026-12-31

- fauxtun (PR #43): unprivileged TUN stand-in from spec §14. A `tun`
  endpoint with `device.type: fauxtun` opens in process and needs no
  `CAP_NET_ADMIN`. Inject reads JSON-lines scripts. Invalid frames are
  dropped, counted in `fauxtun_invalid_total{reason}`, and logged
  `OVPN-W9004`. Loopback capture `t_us` is the inject offset of the
  frame that produced the write. Live capture uses microseconds since
  device start. Equal consecutive inject `t_us` values are allowed; a
  decrease is `OVPN-E2013`. Relative `inject`, `capture`, and `expect`
  paths resolve against the config file directory. Every pin
  `vectors/faux` fauxtun script replays. A single-path site loopback
  test runs on IPv4 and IPv6. fauxtap stays pending. Notes are in
  `docs/FAUXTUN.md`. Protocol pin stays `v1.0.0-draft.20`.

## v0.12.0 (M12) — 2026-12-30

- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.14` (tag object
  `a26ba8a316992f37c0bc8760399d3dfc6c914c59`, commit
  `7b4ce4919604d3aa64a91ef8ca3ba5aab0791c77`) to annotated tag
  `v1.0.0-draft.20` (tag object
  `8ce3d0f8ee047e527315809128617e46a3643094`, commit
  `e26358879fd79a75aee358dc839dd61745158c29`) (PR #40). Hello still
  declares protocol release `1.0.0`. Wire format and the
  compatibility table are unchanged. Manifest `protocol` is
  `v1.0.0-draft.20`. The vector harness claimed release is
  `v1.0.0-draft.20` and still runs 45 vectors (25 decode, 20 reject).
- Draft.15 specifies M12 scheduler selection and adds
  `testdata/sched`.
- Draft.16 closes fauxtun capture `t_us` rules and adds faux vectors.
  Device replay stays pending the fauxtun and fauxtap milestones.
- Draft.17 resolves relative faux `inject`, `capture`, and `expect`
  paths against the config directory. A missing inject file is
  `OVPN-E2001`. Pin fixtures `valid-fauxtun.json` and
  `valid-fauxtap.json` load from that directory.
- Draft.18 requires the `site` label on the five `dedup_*` counters
  and on `sched_wasted_copies_total`. The unlabeled-until-M13
  allowance is gone. The standalone M11 window now registers those
  series with a caller-supplied site name. Cross-path testdata
  replay stays pending M13.
- Draft.19 adds path quality bands, `site_state`, and
  `testdata/quality`. Replay stays pending M14. Reserved scheduler
  keys stay `OVPN-E2007`.
- Draft.20 records netns CI rules. This tree does not add a netns
  job yet (M15).
- Catalog loads 59 codes, including `OVPN-W5006`. Metrics registry
  loads 145 entries.
- M12 scheduler (PR #41): standalone `Scheduler` in `crates/core`
  per spec §8.7. `n` / `n+1` / `n+m` select `1+m_extra` paths.
  Rank by SRTT only. Up and Probing are eligible. Unsampled paths
  rank last. Ties use the lower path id. Replacement waits for
  `max(10% of incumbent SRTT, 2 ms)` on 3 consecutive samples.
  Shortfall selects every eligible path. The first selection does
  not increment `sched_reselect_total`. Metrics:
  `sched_shortfall_total{site}`, `sched_reselect_total{site}`,
  `sched_selected_paths{site}`. Invalid redundancy combinations are
  `OVPN-E2001`. Every `testdata/sched` vector passes (12/12). The
  scheduler is not wired into the site loop (M13). Notes are in
  `docs/SCHED.md`.
- `octorsvpn-peer` writes `octorsvpn-peer ready` on stderr after its
  stop signal handlers are installed. Peer tests wait for that line
  before SIGINT/SIGTERM so shutdown and coverage stay deterministic
  (PR #41).

## v0.11.0 (M11) — 2026-12-30

- M11 dedup window (PR #36): one standalone `Window` per origin Session,
  4096 Packet IDs, 64-bit Packet ID starting at 1. Packet ID 0 is
  invalid and counts `dedup_invalid_total`. A Session change resets the
  window. A jump more than 4096 ahead clears the window. Duplicates and
  too-old IDs are dropped. The window has no `Mutex` and is owned by
  the site loop. It is not wired into the site receive path (M13).
  Metrics stay unlabeled: `dedup_accepted_total`,
  `dedup_duplicates_total`, `dedup_too_old_total`,
  `dedup_session_resets_total`, `dedup_invalid_total`.
  Family-independent. Notes are in `docs/DEDUP.md`. Protocol pin stays
  `v1.0.0-draft.14`.

## v0.10.0 (M10) — 2026-12-29

- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.13` (tag object
  `ff50a69ccc33b1d9e80b14329ec9419859ed2cd0`, commit
  `21405e2eb95620864c55635ba038071c5fbb1193`) to annotated tag
  `v1.0.0-draft.14` (tag object
  `a26ba8a316992f37c0bc8760399d3dfc6c914c59`, commit
  `7b4ce4919604d3aa64a91ef8ca3ba5aab0791c77`). Draft.14 adds
  informative `docs/OPERATIONS.md` for `run --metrics FILE`, signals,
  `sd_notify`, and `state_dir`. Hello still declares protocol release
  `1.0.0`. Wire format and the compatibility table are unchanged.
  Manifest `protocol` is `v1.0.0-draft.14`. The vector harness claimed
  release is `v1.0.0-draft.14` and runs 45 vectors (25 decode, 20
  reject).
- M10 loopback end to end (PR #34): `SiteLoop` joins configured
  endpoints to paths. The scheduler stub picks the first path that is
  Up. Real ranking stays M12. Dedup stays M11. `octorsvpn run PATH`
  opens every configured UDP path and every loop, sink, and generator.
  `run` with no config starts with no paths. Top-level endpoints join
  the first site that has paths and no site endpoints of its own. Data
  Packet ID is the per-Session counter starting at 1. Drop reasons are
  `no_path`, `send`, `endpoint`, and `not_data`. Metrics:
  `site_packets_routed_total{site}`, `site_drops_total{site,reason}`.
  Accept tests cover all paths and endpoints and send 10,000 packets
  at `rate_pps` 2000 on `127.0.0.1` and `::1` with IPv4 and IPv6
  inner packets: 0 lost of 10,000 in all 8 combos, worst p99
  38.765 ms. `octorsvpn run --metrics FILE` writes an atomic mode-0644
  snapshot at READY, on SIGUSR1, and at shutdown. Without `--metrics`
  no snapshot is written. SIGHUP reloads log settings live and logs
  restart-required for other changes. SIGTERM and SIGINT send
  `STOPPING=1`, Close catalog 0 once per Up, Hello, or Connecting
  path, drain up to 5 s, write the snapshot, and exit 0. `sd_notify`
  sends `READY=1` after paths and endpoints open. A SIGUSR1 snapshot
  write no longer waits on the packet tick task, so a metrics sample
  during loopback cannot stall forwarding and trip the 50 ms RTT bar.
  Notes are in `docs/SITE.md` and pin `docs/OPERATIONS.md`.
  `octorsvpn-peer` accepts `--listen`, `--remote`, `--site-id`,
  `--peer-site-id`, `--path`, and `--path-role`.

## v0.9.0 (M9) — 2026-12-29

- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.10` (tag object
  `fab2aa46791e0f3ca7dd1b79dead84661c25707a`, commit
  `7a06a9f50c5fa4a6888da8f3a22acc03c4b71ed1`) to annotated tag
  `v1.0.0-draft.13` (tag object
  `ff50a69ccc33b1d9e80b14329ec9419859ed2cd0`, commit
  `21405e2eb95620864c55635ba038071c5fbb1193`). Hello still declares
  protocol release `1.0.0`. The compatibility table is unchanged.
  Manifest `protocol` is `v1.0.0-draft.13`. New wire vectors
  `close-code-0` and `close-during-hello` are labelled
  `v1.0.0-draft.11`. The vector harness claimed release is
  `v1.0.0-draft.13` and runs 45 vectors (25 decode, 20 reject).
  Draft.13 adds pin `art/` branding masters and `docs/WEB.md`.
  HTML statistics pages use that art. The JSON API MUST NOT serve
  or reference it. This PR does not build a web UI.
- Close catalog 0 is graceful close. A receiver takes the path Down
  immediately, including during Connecting or Hello. `OVPN-W3003` does
  not apply to that Close. M9 already sends Close code 0 once on local
  graceful shutdown for Up, Hello, or Connecting paths. Catalog codes
  `OVPN-E2013`, `OVPN-W9004`, and `OVPN-W9005` load (58 codes).
  Metrics registry loads 140 entries, including unlabeled
  `dedup_invalid_total`. `path_state` is Down=0, Connecting=1,
  Hello=2, Up=3, Closing=4. Probing reports Up=3.
- Draft.12 `docs/CONFIG.md`: `OVPN-E2012` is a startup check that
  resolves the effective `state_dir`, not a load or schema error.
  `check-config` and pin valid fixtures MAY omit `state_dir`.
- Config loader accepts faux `device` objects. `fauxtun` belongs on
  `tun`, `fauxtap` on `tap`. A faux device MUST NOT set `precreated`.
  `fauxtun` MUST NOT set `mac`. Default faux `mtu` is 1500, floor 576.
  A readable inject script whose `t_us` decreases is `OVPN-E2013`.
  Pin fixtures: 21 valid examples load; 47 invalid examples fail with
  the named catalog code. fauxtun and fauxtap devices themselves stay
  later milestones.
- M9 ping and path stats: after Up, `LivePath` sends Ping every 1 s and
  expects a Pong that echoes sequence and Timestamp. Pong timeout is 3 s.
  Three consecutive lost Pings go Closing then Down, then reconnect with
  the M8 backoff. Ping sequence starts at 1 and wraps as `u32`, including
  0. Local graceful shutdown sends Close catalog 0 once, best effort,
  on Up, Hello, or Connecting paths, then goes straight to Down. Down
  and Closing send nothing. A peer that receives Close code 0 goes Down
  immediately; 3 lost Pings remain the fallback if the Close is lost.
  Close code 0 on local shutdown is normative in draft.11. RTT is RFC 6298
  SRTT/RTTVAR; RTO is recorded and the Pong timeout stays 3 s. Loss is
  an EWMA of ping hits and misses. One in-flight limiter per path covers
  Pings and Data (default 32, minimum 3). Hello and HelloAck take no
  slots. A Ping holds a slot until Pong or timeout. Data releases its
  slot after the write. A full limiter returns `PathError::Saturated`
  and emits Saturated (`OVPN-W4004`). Bandwidth is a 1 s rate. Late or
  unknown Pongs are dropped. Data Packet ID is a per-Session counter
  starting at 1 and Data sends never emit Packet ID 0. The draft.10
  codec refuses Packet ID 0 on Data and Fragment; Path assigns the
  counter before encode. After `u64::MAX` the next Data send fails.
  Raw paths do not ping. `path_state` keeps Down=0,
  Connecting=1, Hello=2, Up=3 and adds Closing=4. Probing reports Up=3.
  Stats are metrics plus
  `stats()` and `events()`. Latency events wait for M12. Tests:
  `cargo test -p octorsvpn-core --test liveness`. Notes are in
  `docs/LIVENESS.md`.
- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.9` (tag object
  `da4ca8f72cb9a5ab30a62b2f6b3e539ba99e2473`, commit
  `a09897d0e9bdd824be98e97ba0a841126ffb5bb6`) to annotated tag
  `v1.0.0-draft.10` (tag object
  `fab2aa46791e0f3ca7dd1b79dead84661c25707a`, commit
  `7a06a9f50c5fa4a6888da8f3a22acc03c4b71ed1`). Hello still declares
  protocol release `1.0.0`. The compatibility table is unchanged.
  Manifest `protocol` is `v1.0.0-draft.10`. New wire vector
  `data-packet-id-zero` is labelled `v1.0.0-draft.10`. The vector
  harness claimed release is `v1.0.0-draft.10` and runs 43 vectors
  (23 decode, 20 reject).
- Align M8 handshake docs with draft.10: one early HelloAck slot for
  the whole handshake attempt, kept across Hello retries, dropped on
  `OVPN-E7004` or reconnect. Deny-list and implementation-row checks
  cover both ends, peer first. A full tie needs no new catalog code.
- Top-level `state_dir` is a pin schema key. Empty `state_dir` is
  `OVPN-E2001`. A non-root process outside systemd MUST set
  `state_dir` (`OVPN-E2012`). `api.tls.state_dir` defaults to
  top-level `state_dir`. Catalog code `OVPN-E2012` loads (55 codes).
  Config tests load 19 valid pin examples and reject 46 invalid pin
  examples.
- Codec rejects Packet ID 0 on Data and Fragment (`OVPN-W3001`) and
  refuses to encode those frames. The 4096-ID dedup window stays M11.
- Tests: coverage quick wins for underlay errors, log formats, config
  duration/address/pin/cert, wire codec rejects, path API, endpoint
  reject paths, metrics catalog load, capability helpers,
  `octorsvpn-peer` CLI parse errors, M8 handshake/compat/nodeid/
  state_dir/init branches, and auto-discovered crates in the coverage
  report.

## v0.8.0 (M8) — 2026-12-29

- M8 version handshake: `crates/compat` embeds the pin compatibility
  table and feature-bit registry. `decide` runs spec §7.3 in order:
  wire version, site-id loop (`OVPN-E7008`) after the wire check and
  before the deny list, deny list (table plus local `compat.deny[]`;
  config can add rows and cannot remove table entries), implementation
  row, protocol releases, required features, agreed release and
  features. The higher protocol release decides. Equal release
  tie-break is larger Hello nonce, then larger Node ID. A full tie
  means both ends decide from the table. A reject from either side
  stands and keeps the rejecting end's code. Deny-list and
  implementation-row checks run peer first, then local. Unknown peer
  release is `OVPN-E7006`. HelloAck accept may carry Agreed features 0.
  `crates/core` runs the handshake as an explicit `HandshakeState`
  enum. Node ID is 16 raw bytes in `node.id`, mode 0600, written
  atomically. Top-level `state_dir` is accepted as a pre-draft.10
  extension. Root or systemd defaults to `/var/lib/octovpn`. A
  non-root user MUST set `state_dir`; the missing-key error uses
  provisional code `octorsvpn-state-dir-required` until draft.10
  assigns a catalog code. A corrupt Node ID file is an error and is
  not regenerated. Hello timeout is 1 s with 5
  retries (`OVPN-E7004`). Connect backoff starts at 1 s and doubles to
  30 s. Frames that are neither Hello nor HelloAck before accept are
  dropped (`OVPN-W3003`). A HelloAck that arrives before the peer Hello
  is held in one slot for the whole handshake attempt: a later early
  HelloAck replaces it, a Hello retry does not clear it, and the slot
  is cleared only when retries are exhausted or the path reconnects.
  When the peer Hello arrives, local HelloAck is sent first, then the
  held ack is replayed. Local site id is top-level config `site_id`.
  Hello and HelloAck do not take an in-flight limiter slot. Path ID
  stays sender-local. Session 0 is rejected. Handshake tests use
  FakeClock, the memory path, impairment, and UDP loopback on IPv4 and
  IPv6. Metrics: `hello_sent_total`, `hello_received_total`,
  `hello_accepted_total`, `hello_rejected_total{reason}`,
  `hello_timeouts_total`, `path_peer_info{path,version,wire}`,
  `path_data_before_hello_total`. Notes are in `docs/HANDSHAKE.md`.
  `cargo test -p octorsvpn-compat` and
  `cargo test -p octorsvpn-core --test handshake`.
- `octorsvpncfg init` accepts `--site-id <u32>`. The value must be
  non-zero; `0` or out of range is a usage error. If omitted, init
  generates a random non-zero `u32` and writes it into the config so
  it persists. `octorsvpn run` and `check-privileges` with no PATH
  use the same random generation for the built-in document; that id
  is not written to disk.
- CI job `coverage` reports workspace and per-crate source-based
  coverage from `cargo-llvm-cov`. Pull requests get a sticky comment
  with head, base, and delta. The check fails when workspace line
  coverage falls versus the base. HTML is uploaded as a workflow
  artifact. No outside coverage service.
- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.8` (tag object
  `801361f66f849c4744a5f037625a8dd6864187e8`, commit
  `01ecee186cf7c49f43eab9027fcd7574a82aa384`) to annotated tag
  `v1.0.0-draft.9` (tag object
  `da4ca8f72cb9a5ab30a62b2f6b3e539ba99e2473`, commit
  `a09897d0e9bdd824be98e97ba0a841126ffb5bb6`). Hello still declares
  protocol release `1.0.0`. The compatibility table is unchanged.
  Manifest `protocol` is `v1.0.0-draft.9`. Vector bytes and labels
  stay unchanged. Existing registry `introduced_in` labels stay
  unchanged. New catalog label is `v1.0.0-draft.9`. The vector
  harness claimed release is `v1.0.0-draft.9`.
- Align config to draft.9 `docs/CONFIG.md` and the schema: top-level
  `site_id` is required, a `u32` in `1..=4294967295`. Missing or `0`
  is `OVPN-E2001`. A `sites[].id` equal to local `site_id` is
  `OVPN-E2011` local-site-id-conflict. Catalog code `OVPN-E2011`
  loads (54 codes). Pin fixtures carry `site_id` 100. `{}` is no
  longer valid. Config
  tests load all 18 valid pin examples and reject all 45 invalid pin
  examples with the code named in `schema/config-invalid-codes.json`.
- Record draft.9 handshake and Data Packet ID rulings. A HelloAck
  received before the peer Hello is held (at most one, a later one
  replaces it, processed if Hello arrives within the Hello timeout);
  that hold belongs to M8. Data Packet ID is a per-Session counter
  starting at 1 for every endpoint type and is never reused within a
  Session; dedup keys on Session plus Packet ID. M6 loop, sink, and
  generator exchange inner packets and do not assign Data Packet IDs.
  The M7 path test Data frames already use Packet ID 1. This re-pin
  does not implement M8 handshake or M9+ Data framing.

## v0.7.0 (M7) — 2026-12-29

- M7 UDP underlay and single path: `crates/underlay` opens IPv4 and IPv6
  UDP sockets. Role `server` binds `listen` and accepts the first peer
  only. Role `client` dials `remote` only. Each datagram is one frame.
  Don't Fragment is set so an oversize send fails locally. Link MTU is
  read from the local interface. The plain protector copies bytes and
  checks length and version. `crates/core` `Path` encodes and decodes
  frames with no sockets. Path ID is a sender-local `u16` assigned at
  start. A receiver identifies the path by the underlay socket (OQ-21,
  closed in draft.8). M7 carries decoded frames without a Hello gate;
  that drop lands in M8. A live path increments
  `wire_decode_errors_total{reason}`, `wire_unknown_type_total{type}`,
  and `wire_reserved_nonzero_total{field}`. Tests cover UDP loopback,
  oversize send, decode errors, and one path on `127.0.0.1` and `::1`.
  Metrics: `path_tx_frames_total`, `path_rx_frames_total`,
  `underlay_msg_too_big_total`, `path_link_mtu_bytes`. The package
  notes are in `docs/UNDERLAY.md`.
  `cargo test -p octorsvpn-underlay` and
  `cargo test -p octorsvpn-core --test path_udp`.
- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.7` (tag object
  `7b1140c1eb1f2a17005365c500c5cff058459d99`, commit
  `5b68ed13bd8dc1c30c471e9d7b833d32f4911ddd`) to annotated tag
  `v1.0.0-draft.8` (tag object
  `801361f66f849c4744a5f037625a8dd6864187e8`, commit
  `01ecee186cf7c49f43eab9027fcd7574a82aa384`). Hello still declares
  protocol release `1.0.0`. The compatibility table is unchanged.
  Manifest `protocol` is `v1.0.0-draft.8`. Original vector labels that
  did not change stay `v1.0.0-draft.1`. Draft.6 and draft.7 labels stay
  on vectors whose bytes did not change. Hello and HelloAck vectors
  whose bytes now carry site id 1, and the new draft.8 vectors, are
  labelled `v1.0.0-draft.8`. Existing registry `introduced_in` labels
  stay unchanged. New catalog label is `v1.0.0-draft.8`. The vector
  harness claimed release is `v1.0.0-draft.8`.
- Align the M4 wire codec to draft.8: Hello payload offset 12 and
  HelloAck payload offset 20 carry site id as a `u32`. Site id 0 is
  `OVPN-W3001`. Node ID is 16 bytes; all-zero is `OVPN-W3001`.
  Implementation id, software version, and reject reason are UTF-8 with
  normative bounds `1..=32`, `1..=64`, and `R <= 128`. A software
  version that contains `+` is `OVPN-W3001`. Header Version that
  disagrees with the Hello or HelloAck payload Wire version is
  `OVPN-W3001`. The pin vector harness runs all 42 vectors, none
  skipped. New `.hex` files `hello-site-id-zero`,
  `helloack-site-id-zero`, `helloack-site-id-loop`,
  `hello-software-version-plus`, `hello-version-mismatch`, and
  `hello-node-id-zero` are in the `decode_frame` fuzz seed corpus.
  Vector `helloack-site-id-loop` expects a codec decode with reject
  code 7008. The peer site id == local site id check (`OVPN-E7008`) is
  handshake-level and belongs to M8.
- Align config to draft.8 `docs/CONFIG.md` and the schema: top-level
  `compat.deny[]` of `{implementation, software_version}` loads as
  typed config for M8. Those rows add to the compatibility table deny
  list and cannot remove table entries. A missing deny-row field is
  `OVPN-E2001`. Schema `packet_size` minimum is 40 for `ipv4` and 60
  for `ipv6` or `both`; the new fixture
  `invalid-generator-packet-size-ipv6.json` is `OVPN-E2010`. Catalog
  code `OVPN-E7008` loads (53 codes). Four-digit catalog numbers are
  unique for codes introduced after draft.7; collisions published
  through draft.7 stay. Config tests load all 18 valid pin examples
  and reject all 42 invalid pin examples with the code named in
  `schema/config-invalid-codes.json`.
- Record draft.8 handshake rulings as now-normative for M8: Node ID
  persistence in the state dir, timer defaults, decision-maker
  tie-break (nonce then Node ID), and OQ-30, OQ-33, OQ-34, OQ-35,
  OQ-36, and OQ-37. OQ-21 is closed: Path ID is sender-local; a
  receiver identifies the path by the underlay socket. This re-pin
  does not implement handshake or runtime behavior.

## v0.6.0 (M6) — 2026-12-29

- M6 loop, sink, and generator: `crates/endpoint` adds the endpoint
  trait and the three M6 types. Inner packets follow the pinned
  protocol `docs/ENDPOINTS.md` at `v1.0.0-draft.7`. Loop swaps inner
  source and destination, recomputes the IPv4 header checksum, and
  leaves every other byte unchanged. Sink parses and validates the
  20-byte `OVG1` generator header and discards the packet. Generator
  emits that header (sequence from 1, sender monotonic `send_ts_us`)
  with zero padding. Settings come from the typed config endpoint:
  `packet_size` 128, `rate_pps` 100, `family` `both` (alternating IPv4
  then IPv6 on one sequence), and `count` 0. Endpoint MTU is 1500.
  Inner vectors `generator-ipv4`, `generator-ipv6`, `loop-bounce-ipv4`,
  and `loop-bounce-ipv6` pass. `octorsvpn run` starts those endpoints
  from config. `octorsvpn-peer --mode loop|sink|generator` runs the
  same types. LoopProbe and LoopReply stay unsent (OQ-20).
  `cargo test -p octorsvpn-endpoint`.
- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.6` (commit `0ef8cfa1600458ad924357809896d4af26a49c23`)
  to annotated tag `v1.0.0-draft.7` (tag object
  `7b1140c1eb1f2a17005365c500c5cff058459d99`, commit
  `5b68ed13bd8dc1c30c471e9d7b833d32f4911ddd`). Hello still declares
  protocol release `1.0.0`. The compatibility table is unchanged.
  Manifest `protocol` is `v1.0.0-draft.7`. Original vector labels remain
  `v1.0.0-draft.1`. Draft.6 vector labels remain `v1.0.0-draft.6`. New
  vector, metric, and catalog `introduced_in` labels are
  `v1.0.0-draft.7`. Existing registry `introduced_in` labels stay
  unchanged. The vector harness claimed release is `v1.0.0-draft.7`.
- Align the M4 wire codec to draft.7: a nonzero Auth / ext value with
  no negotiated scheme is dropped as `OVPN-W3005`; reserved types 7 and
  8 are unknown (`OVPN-W3002`); HelloAck accept MAY carry Agreed
  features 0. The pin vector harness runs all 36 vectors, none skipped.
  New `.hex` files `auth-ext-nonzero`, `reserved-type-7`, and
  `reserved-type-8` are in the `decode_frame` fuzz seed corpus.
- Keep unprefixed metric names. Load `wire_decode_errors_total{reason}`
  and `wire_unknown_type_total{type}`. `octovpn_wire_decode_errors_total`
  stays in the registry with `deprecated_in` `v1.0.0-draft.7`.
  `wire_reserved_nonzero_total{field}` is unchanged. The registry now
  loads 131 entries.
- Align config to draft.7 `docs/CONFIG.md` and the schema: generator
  keys `packet_size` (default 128, minimum 40 for `ipv4` and 60 for
  `ipv6` or `both`, maximum 1500), `rate_pps` (default 100, minimum 1),
  `family` (`ipv4`, `ipv6`, or `both`; default `both`), and `count`
  (default 0, unlimited). Those keys on a non-generator endpoint, an
  out-of-range `packet_size`, `rate_pps` 0, or an unknown `family` are
  `OVPN-E2010`. Parsed generator settings are typed on the config
  endpoint. Catalog codes `OVPN-W3005` and `OVPN-E2010` load (52
  codes). Config tests load all 17 valid pin examples and reject all 40
  invalid pin examples with the code named in
  `schema/config-invalid-codes.json`.
- Inner packet vectors `generator-ipv4`, `generator-ipv6`,
  `loop-bounce-ipv4`, and `loop-bounce-ipv6` belong to M6. The wire
  harness on `dev` loads only `testdata/wire` and does not auto-load
  `testdata/inner`. Endpoint behavior is not implemented here.

## v0.5.0 (M5) — 2026-12-29

- M5 test kit: `crates/core` injects a `Clock` trait (fake clock in
  tests, `SystemClock` in production). The kit adds an in-memory path
  pair with optional per-direction MTU, an impairment shim (loss, delay,
  reorder, duplicate, seed), a metrics asserter over the registry
  snapshot and its JSON encoding, and a family coverage helper that
  records `ipv4` and `ipv6` and fails when either is missing. Unit tests
  advance the fake clock and do not sleep.
  `cargo test -p octorsvpn-core --test testkit`.

## v0.4.0 (M4) — 2026-12-29

- M4 wire codec: `crates/wire` encodes and decodes wire version 1 from
  the pinned `spec/octovpn-wire-v1.md` at `v1.0.0-draft.6`. Types the
  codec writes: Data, Ping, Pong, Close, MTUProbe, MTUProbeAck, Hello,
  HelloAck, and Fragment. TLV skip rules follow spec §6: unknown
  non-critical TLVs are kept and not acted on; unknown critical TLVs
  are `OVPN-E3004`. Fragment extension is TLV type 1, critical, 8-byte
  value, Header length at least 44. LoopProbe and LoopReply decode from
  the pin layouts. AuthHandshake and RouteAdv keep the payload opaque
  (OQ-10). Session 0 is `OVPN-W3001`. Flags bit 0 that disagrees with
  Header length is `OVPN-W3001`. Reserved header Flag bits 3–15, Hello
  payload Flags, HelloAck Flags bits 3–7, and reserved payload bytes
  are ignored and recorded with `wire_reserved_nonzero_total{field}`
  labels. Control-frame Packet ID is written as 0. Reply constructors
  echo the request Timestamp. The pin vector harness runs all 33
  vectors. `cargo-fuzz` target `decode_frame` stays out of required CI.
  Decode errors expose a `reason` label for
  `octovpn_wire_decode_errors_total{reason}`.
- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.5` (commit `867ab36344e9787103c2642ba567883d3ea14bdc`)
  to annotated tag `v1.0.0-draft.6` (commit
  `0ef8cfa1600458ad924357809896d4af26a49c23`). Hello still declares
  protocol release `1.0.0`. The compatibility table is unchanged.
  Manifest `protocol` is `v1.0.0-draft.6`. Original vector labels remain
  `v1.0.0-draft.1`. New vector and metric `introduced_in` labels are
  `v1.0.0-draft.6`. Existing registry `introduced_in` labels stay
  unchanged. The vector harness claimed release is `v1.0.0-draft.6`.
  The re-pin skeleton harness loaded all 33 pin vectors. M4 decodes them.
- Align config to draft.6 `docs/CONFIG.md` and the schema: a TUN
  `route_table` name MUST match `^[A-Za-z_][A-Za-z0-9_.-]*$`, a numeric
  table is `0..=4294967295`, and an invalid name is `OVPN-E2009`.
  Config tests load all 16 valid pin examples and reject all 37 invalid
  pin examples with the code named in `schema/config-invalid-codes.json`.
- Load catalog code set unchanged (50 codes). Load the new metric
  `wire_reserved_nonzero_total{field}` (129 registry entries).
- Record the draft.6 reserved-field ruling: Hello payload Flags and
  HelloAck Flags bits 3–7 are reserved; receivers ignore nonzero values
  and SHOULD count them as `hello_flags` or `helloack_flags`. Wire-codec
  behavior for that ruling lands with M4.
- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.4` (commit `3de88fed65be3946f6402a003af3ed556f84de8d`)
  to annotated tag `v1.0.0-draft.5` (commit
  `867ab36344e9787103c2642ba567883d3ea14bdc`). Hello still declares
  protocol release `1.0.0`. The compatibility table is unchanged.
  Manifest `protocol` is `v1.0.0-draft.5`. Vector and existing registry
  `introduced_in` labels remain `v1.0.0-draft.1`. New metric and
  catalog `introduced_in` labels are `v1.0.0-draft.5`. The vector
  harness claimed release is `v1.0.0-draft.5`.
- Align config to draft.5 `docs/CONFIG.md`: site `id` is required
  (`1..=4294967295`, `0` reserved, unique); path `role` is `server`
  or `client`; adaptive scheduler defaults are normative and their
  config keys are reserved (`OVPN-E2007`); a TUN records `route_table`
  (default `main`) and a TAP MUST NOT set that key. Catalog codes
  `OVPN-E2006`..`OVPN-E2009` are loaded. Config tests load all 16
  valid pin examples and reject all 36 invalid pin examples with the
  code named in `schema/config-invalid-codes.json`.
- Record `config_loads_total{result}`,
  `config_validation_errors_total{code}`,
  `config_reloads_total{result}`,
  `config_reload_restart_required_total`, and
  `config_last_reload_success_timestamp_seconds` on load, check-config,
  and `SIGHUP`.
- Privilege preflight requires `CAP_NET_BIND_SERVICE` for a path
  `listen` below port 1024 only when `role` is `server`.

## v0.3.0 (M3) — 2026-12-29

- M3 privilege preflight: `crates/priv` computes required Linux
  capabilities from config, reads the effective set with `capget`, and
  records `preflight_ok`, `preflight_required_caps{cap}`,
  `preflight_effective_caps{cap}`, and `preflight_missing_caps`. Loop,
  sink, and generator need no capabilities. TUN or TAP needs
  `CAP_NET_ADMIN` unless `precreated`. A listener below port 1024 needs
  `CAP_NET_BIND_SERVICE`. `octorsvpn check-privileges [PATH]` replaces
  the M1 stub and exits non-zero with a `setcap` fix when a required
  capability is missing (`OVPN-E6001`). `octorsvpn run` uses the same
  preflight. Tests inject capability state so CI stays unprivileged;
  the real-capability TUN check is `#[ignore]` and skipped in CI.

## v0.2.0 (M2) — 2026-12-29

- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.3` (commit `279b30cac3677f851d6c2b69b4296db2bd688f91`)
  to annotated tag `v1.0.0-draft.4` (commit
  `3de88fed65be3946f6402a003af3ed556f84de8d`). Hello still declares
  protocol release `1.0.0`. The compatibility table is unchanged.
  Manifest `protocol` is `v1.0.0-draft.4`. Vector and registry
  `introduced_in` labels remain `v1.0.0-draft.1`. The vector harness
  claimed release is `v1.0.0-draft.4`.
- Align M2 config to draft.4 `docs/CONFIG.md`: default API listeners
  HTTP on `127.0.0.1:9100` and `[::1]:9100`; name uniqueness as the pin
  states; pre-created TUN/TAP requires `device`; per-site scheduler
  replaces the global block as a whole; `m` only with `n+m`; history
  exactly one of `window` or `max_bytes` with default window `1h`.
  Config tests load all 13 valid pin examples and reject all 24 invalid
  pin examples.
- `SIGHUP` reloads log settings (`level`, `format`, `ring_size`,
  `subsystems`), API TLS certificate and key paths, and the API
  allowlist. Binding those TLS and allowlist values waits for the O2
  API listener. Other config changes need a restart. Reload is
  Linux-only `SIGHUP`.
- M2 config: `crates/config` loads pretty-printed JSON against the pinned
  `schema/config.schema.json`, applies `docs/CONFIG.md` defaults, and runs
  semantic address, prefix, and uniqueness checks. Unknown fields are
  `OVPN-E2002`. `bins/octorsvpncfg` adds `init`, `validate`, `fmt`, and
  `cert`. `octorsvpn check-config` uses the same loader. `octorsvpn run
  [PATH]` loads config when a path is given.
- Re-pin `third_party/octovpn-protocol` from annotated tag
  `v1.0.0-draft.2` (commit `7caf80aab26a87f0065397616cad6ebbd9621b39`)
  to annotated tag `v1.0.0-draft.3` (commit
  `279b30cac3677f851d6c2b69b4296db2bd688f91`). Hello still declares
  protocol release `1.0.0`. The compatibility table is unchanged.
- Catalog severity `crit` maps to syslog `CRIT`. Recovered panics
  (`OVPN-E1003`) use that catalog severity and log at `CRIT`.
- Catalog and registry parsing reject a bare pre-release label such as
  `v1.0.0-draft`. `introduced_in` follows the tag-exact rule in
  `docs/VERSIONING.md`. Feature-bit `planned_for` is parsed as plain
  SemVer and MAY exceed the manifest `protocol`.
- Vector harness claimed release is `v1.0.0-draft.3`. Manifest
  `protocol` is `v1.0.0-draft.3`. Current vector labels remain
  `v1.0.0-draft.1`.

## v0.1.0 (M1) — 2026-12-29

- M1 catalog, logging, version, and CLI: load `registry/messages.json`
  from the pin (append-only `OVPN-xxxx` codes), structured logging per
  `docs/LOGGING.md` (eight syslog levels, required fields, stack at ERR
  and above, panic recovered at task boundaries and logged at CRIT),
  version from `git describe --tags --dirty` with fallback `v0.1.0-dev`,
  and one `octorsvpn` binary with `run`, `check-config` (stub until M2),
  `check-privileges` (stub until M3), `version`, and `help`. Metrics:
  `log_messages_total{level,code}` and `octovpn_build_info`. systemd
  notify is deferred. `octorsvpncfg` and `octorsvpn-peer` stay out until
  M2 and M6.

## v0.0.1 (M0) — 2026-12-29

- M0 skeleton: Cargo workspace (edition 2024, `rust-version = 1.92`),
  GPL-2.0-only `LICENSE`, `crates/wire` and `crates/metrics`, and GitHub
  Actions CI on MSRV 1.92 and stable (`fmt`, `clippy -D warnings`,
  `test`). Later crates and binaries stay out until their milestones.
- Pin `third_party/octovpn-protocol` to annotated tag `v1.0.0-draft.2`
  (commit `7caf80aab26a87f0065397616cad6ebbd9621b39`). The pin check
  fails if the submodule is absent or not at that tag.
- Vector-harness skeleton in `crates/wire`: load `manifest.json`, resolve
  each vector's bytes, validate labels as SemVer 2.0.0 (leading `v`
  ignored), and select every vector whose label is `<=` the claimed
  release `v1.0.0-draft.2`. Decode is pending until M4.
- Metrics registry in `crates/metrics`, loaded from the pin
  `registry/metrics.json`. JSON snapshot includes `octovpn_build_info`,
  `octovpn_start_time_seconds`, and `octovpn_metrics_series`.
- Add `docs/DEVELOPMENT-PLAN.md`, the Rust implementation development plan
  for octorsvpn. The plan is driven by octovpn-protocol tag
  `v1.0.0-draft.2` (commit `7caf80aab26a87f0065397616cad6ebbd9621b39`):
  goals, data shapes, crate layout, conformance, milestones comparable to
  the Go plan, config, versioning, re-pin procedure, and open protocol
  questions. Feature PRs target `dev`; `v0.Y.Z` tags are taken from
  `dev`; `main` receives releases.
- Re-pin the plan from `v1.0.0-draft.1` to `v1.0.0-draft.2`. The harness
  now compares vector labels with the claimed release by SemVer 2.0.0
  precedence. Current vector labels are `v1.0.0-draft.1`. Manifest
  protocol is `v1.0.0-draft.2`. The draft.1 vector-label ordering gap is
  resolved. Open-question text and the compatibility table are unchanged.
- Logo art already merged under `art/`: wordmark logo, logo without text,
  and round favicon (PR #1).
