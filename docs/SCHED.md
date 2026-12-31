# Scheduler selection

Normative rules are the pinned protocol
[`spec/octovpn-wire-v1.md`](../third_party/octovpn-protocol/spec/octovpn-wire-v1.md)
§8.7 and `testdata/sched/`. This file records how octorsvpn implements
M12. It does not define a local wire layout.

## Data shapes

| Shape | Role |
| --- | --- |
| `Scheduler` | Selects `1+m_extra` eligible paths. |
| `SchedPath` | Path id, lifecycle state, optional SRTT in milliseconds. |
| `Redundancy` | `n`, `n+1`, or `n+m`. |
| `SchedMetrics` | `sched_shortfall_total{site}`, `sched_reselect_total{site}`, `sched_selected_paths{site}`. |

`n` maps to `m_extra` 0, `n+1` to 1, and `n+m` to `m` (`m >= 2`).
Invalid combinations are `OVPN-E2001`: `n` or `n+1` with `m` set,
`n+m` without `m`, or `m < 2`.

## Implementation

| Piece | Behaviour |
| --- | --- |
| Eligible | Lifecycle Up. When `adaptive` is true, MAJOR_LOSS and quality DOWN are not eligible. Probing reports `path_state` 3 and is not selectable until the first probe search completes. |
| Rank | When `adaptive` is true: usable band (UP, MINOR_LOSS, DEGRADED), then sampled before unsampled, then lower SRTT, then lower path id. When `adaptive` is false: sampled, SRTT, id. |
| First selection | Fill immediately. Does not increment `sched_reselect_total`. |
| Vacancy | Fill immediately from the current rank. No hysteresis on an empty slot. |
| Challenger | Best eligible path that is not selected. |
| Incumbent | Worst currently selected path. |
| Hysteresis | A sampled challenger replaces a sampled incumbent only after winning by `max(10% of incumbent SRTT, 2 ms)` on 3 consecutive samples. A difference equal to the margin counts. A miss resets the streak. When `adaptive` is true, that SRTT rule applies within a band only. A better band replaces a worse band immediately. |
| Unsampled incumbent | A sampled path replaces it immediately. |
| Shortfall | Select every eligible path and increment `sched_shortfall_total`. |
| Re-rank | Every RTT sample and every eligibility change. No ticker. |
| Ownership | The site loop owns the scheduler. `Scheduler` has no `Mutex`. |
| Site loop | M13 observes path state and SRTT, then sends copies on the selected paths. |
| Failover | `sched_failovers_total{site}` increments when the rank-0 path changes after the first selection. |

M14 applies quality-band ranking when `scheduler.adaptive` is true.
`testdata/sched` still ranks by SRTT because those vectors do not
carry loss samples. Adaptive raise of `m` stays deferred.

## Tests

```bash
cargo test -p octorsvpn-core --test sched
python3 third_party/octovpn-protocol/tools/check_sched.py
```

Ranking is family-independent. The pin vectors also run under `ipv4`
and `ipv6` labels.

## Metrics

- `sched_shortfall_total{site}`
- `sched_reselect_total{site}`
- `sched_selected_paths{site}`
- `sched_failovers_total{site}`
- `sched_wasted_copies_total{site}`
