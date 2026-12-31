# Multipath send and receive

Normative rules are the pinned protocol
[`spec/octovpn-wire-v1.md`](../third_party/octovpn-protocol/spec/octovpn-wire-v1.md)
§2.3, §2.4, §3.1, §8.6, and §8.7, plus `registry/metrics.json`. This file
records how octorsvpn implements M13. It does not define a local wire
layout.

## Data shapes

| Shape | Role |
| --- | --- |
| `SiteLoop` | One remote site: paths, endpoints, scheduler, dedup window, Session, Packet ID counter. |
| Session | Random nonzero `u32` chosen at sender start. Shared by every path to that site. |
| Packet ID | Per-site `u64` counter starting at 1. Every copy of one inner packet carries the same value. |
| `Window` | One dedup window per configured remote site. Tracks that peer's current Session. |
| `Scheduler` | Selects `1+m_extra` paths. The site sends one copy on each selected path. |

The window is not keyed by Hello Node ID.

## Send

1. Observe path state and SRTT, then read the scheduler selection.
2. Assign the next Packet ID for this site.
3. Send one Data copy on each selected path. Every copy carries the site
   Session and that Packet ID.
4. Flags bit 2 is set on every copy when the packet goes out on more than
   one path, and clear when it goes out on exactly one.
5. If a selected path's write queue is full, skip that copy and count
   `site_drops_total{site,reason=saturated}`. Remaining copies still go
   out. The endpoint reader is not blocked.

Packet IDs stay contiguous per (sender, remote site, Session).

## Receive

Every path of the site is received. A completed Data copy goes to the
site window before endpoint delivery. `New` and `SessionReset` are
delivered. A duplicate increments `dedup_duplicates_total{site}` and
`sched_wasted_copies_total{site}`. A Session change from the same peer
resets the window.

## Failover

`sched_failovers_total{site}` increments when the rank-0 selected path
changes after the first selection. A path that goes Down leaves the
eligible set at once, and the scheduler fills the vacancy from the
current rank.

## Operator notes

- Default scheduler redundancy is `n` (one path). `n+1` sends two copies.
  `n+m` sends `1+m` copies.
- A per-site `scheduler` block replaces the global block as a whole.
- Mixed IPv4 and IPv6 paths on one site are allowed. Ranking is
  family-independent.
- `--metrics FILE` includes the site-labeled dedup and scheduler series
  once the site has opened.

## Tests

```bash
cargo test -p octorsvpn-core --test multipath
python3 third_party/octovpn-protocol/tools/check_dedup.py
```

Memory-path cases use FakeClock. UDP cases open three loopback paths on
IPv4 and IPv6, apply 50% loss on one path after the paths are Up, and
require every packet exactly once. Failover waits for
`sched_failovers_total` within the ping timeout. Loss is set before the
sender runs and is not changed while packets are in flight.

## Metrics

- `dedup_accepted_total{site}`
- `dedup_duplicates_total{site}`
- `dedup_too_old_total{site}`
- `dedup_session_resets_total{site}`
- `dedup_invalid_total{site}`
- `sched_wasted_copies_total{site}`
- `sched_failovers_total{site}`
- `sched_shortfall_total{site}`
- `sched_reselect_total{site}`
- `sched_selected_paths{site}`
- `site_packets_routed_total{site}`
- `site_drops_total{site,reason}`
