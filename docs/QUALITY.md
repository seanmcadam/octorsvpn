# Path quality

Normative rules are the pinned protocol
[`spec/octovpn-wire-v1.md`](../third_party/octovpn-protocol/spec/octovpn-wire-v1.md)
§8.3, §8.7, and §8.8, plus `testdata/quality/` and
`registry/metrics.json`. This file records how octorsvpn implements
M14. It does not define a local wire layout.

## Implementation

| Piece | Behaviour |
| --- | --- |
| Window | Last 1000 completed pings. In-flight pings are excluded. Unsampled paths are UP. Lifecycle Down then Up resets the window, the 100-ping minimum sample, and the 1000-ping rate count. In-flight pings from the previous Up period do not enter the new window. |
| Bands | UP `L <= 0.002`, MINOR_LOSS `< 0.007`, DEGRADED `< 0.020`, MAJOR_LOSS `< 0.050`, DOWN `>= 0.050`. First three are usable. Until 100 pings have completed since Up, `L >= 0.020` reports DEGRADED. |
| Lifecycle | Quality applies while Up or Probing. Any other lifecycle reports DOWN. |
| Ping rate | 10/s until 1000 pings have completed since Up. After that, 20/s in MAJOR_LOSS and 1 every 5 s in quality DOWN. |
| Down | Until 1000 pings have completed since Up, the path uses the 3 s total-silence rule even when the band is DOWN. After that, quality DOWN uses 3 consecutive lost pings. |
| Send order | Completions update the window and consecutive-loss streak in send order. A later Pong does not reset the streak before an earlier lost Ping times out. |
| `path_loss_ratio` | Window ratio, not the old EWMA. |
| Adaptive | `scheduler.adaptive` true ranks usable band, then SRTT, then id. False still measures bands and ranks by SRTT. |
| `site_state` | OK / DEGRADED / DOWN from usable path count versus `1+m_extra`. Transitions log `OVPN-W5006`. When adaptive is false, every lifecycle-Up path counts. |
| Probing | `path_state` 3, unselectable, not counted in `site_state` until the first MTU search completes. M16 discovery is in place. |
| Reserved keys | `demote_loss_ratio`, `recover_loss_ratio`, `target_loss_ratio`, `adapt_hold`, and `rank_hysteresis` stay `OVPN-E2007`. |
| In-flight cap | Default 64 so 20 ping/s fits in the 3 s Pong timeout. |

## Tests

```bash
cargo test -p octorsvpn-core --test quality
python3 third_party/octovpn-protocol/tools/check_quality.py
sudo cargo test -p octorsvpn --test netns -- --test-threads=1
```

Local netns runs skip without root, `ip`, or `tc`. CI runs a separate
sudo job. The M15 harness notes are in [`NETNS.md`](NETNS.md).

## Metrics

- `path_quality{path}`
- `path_quality_changes_total{path,from,to}`
- `path_loss_ratio{path,family}`
- `site_state{site}`
