# Site loop and loopback end to end

Normative rules are the pinned protocol
[`spec/octovpn-wire-v1.md`](../third_party/octovpn-protocol/spec/octovpn-wire-v1.md)
and `registry/metrics.json`. Operator behaviour for `run --metrics FILE`,
signals, `sd_notify`, and `state_dir` follows the informative pin
[`docs/OPERATIONS.md`](../third_party/octovpn-protocol/docs/OPERATIONS.md).
This file records how octorsvpn implements M10. It does not define a
local wire layout.

## Data shapes

| Shape | Role |
| --- | --- |
| `SiteLoop` | Owns one remote site's paths and endpoints and moves inner packets. |
| `RouteDecision` | `Send { path }` or `Drop(reason)`. |
| `DropReason` | `no_path`, `send`, `endpoint`, `not_data`. Labels of `site_drops_total{site,reason}`. |
| `SchedulerStub` | First path that is Up, in config order. M12 ranking lives in `Scheduler` and is not wired until M13. |
| `SiteMetrics` | `site_packets_routed_total{site}` and the four drop series. |
| Metrics snapshot | Pretty JSON written only when `--metrics FILE` is given. |

`octorsvpn run --metrics FILE` writes the snapshot at READY (right after
`sd_notify` `READY=1`), on `SIGUSR1`, and at shutdown after the drain.
Writes are atomic (temp file in the same directory, then rename) with
mode 0644. The JSON includes `version`. Without `--metrics`, no file is
written and `SIGUSR1` is a no-op. `state_dir` is not used for the
snapshot. See pin
[`docs/OPERATIONS.md`](../third_party/octovpn-protocol/docs/OPERATIONS.md)
for `--metrics FILE`, signals, `sd_notify`, and `state_dir`. There is
no CLI status command. The HTTP metrics API is O2.

## Implementation

| Piece | Behaviour |
| --- | --- |
| `octorsvpn run [--metrics FILE] [PATH]` | Opens every configured UDP path and every loop, sink, generator, and fauxtun. |
| `octorsvpn run` | No config: starts with no paths. |
| `sd_notify` | If `NOTIFY_SOCKET` is set, send `READY=1` after paths and endpoints open and `STOPPING=1` on shutdown. Abstract `@` sockets are supported. |
| `SIGHUP` | Reload config. Log settings apply live. TLS and allowlist changes are logged only. Any other change logs that a restart is required. A bad config logs the error and keeps the old config. |
| `SIGUSR1` | Write the snapshot when `--metrics` is set. The write runs beside the site loop so packet forwarding keeps going. A second `SIGUSR1` while a write is in flight is coalesced until that write finishes. |
| `SIGTERM` / `SIGINT` | `STOPPING=1`, Close catalog 0, drain up to 5 s, snapshot if `--metrics`, exit 0. |
| `SIGUSR2` | Not handled. |
| Top-level endpoints | Join the first site that has paths and no site endpoints of its own. Otherwise they stay loose, as in M6. |
| Handshake hold | Endpoint reads wait while a started path is still Connecting or Hello, so generator packets are not dropped as `no_path` during handshake. |
| No path Up | A packet read while every path is Down, or when the site has no paths, is dropped as `no_path`. |
| Send | Data Packet ID is the path's per-Session counter starting at 1. A hard send error is `send`. A full limiter keeps the packet and retries on the next poll. |
| Receive | Data frames go to the first endpoint that accepts them. Any other delivered frame is `not_data`. An endpoint refusal is `endpoint`. |
| Close | SIGTERM and SIGINT drive M9 Close catalog 0 once on each Up, Hello, or Connecting path. |
| TCP | A TCP path is refused until M17. |

## Peer

```text
octorsvpn-peer --mode loop|sink|generator --listen ADDR --site-id N --peer-site-id N [--path NAME]
octorsvpn-peer --mode loop|sink|generator --remote ADDR --site-id N --peer-site-id N [--path NAME]
```

`--path-role server|client` defaults to server when `--listen` is set.

## Tests

```bash
cargo test -p octorsvpn-core --test site
cargo test -p octorsvpn
```

Site tests use FakeClock and the memory path. Loopback accept sends
10,000 generator packets at `rate_pps` 2000 on `127.0.0.1` and `::1`,
with IPv4 and IPv6 inner packets, in process and as two processes. The
pass bar is 0 lost and RTT under 50 ms.

## Metrics

`site_packets_routed_total{site}`, `site_drops_total{site,reason}`.
The `site` label is the config site name. Registry labels win.
