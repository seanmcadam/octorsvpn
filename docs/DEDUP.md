# Dedup window

Normative rules are the pinned protocol
[`spec/octovpn-wire-v1.md`](../third_party/octovpn-protocol/spec/octovpn-wire-v1.md)
§2.3, §2.4, and §8.6, plus `registry/metrics.json`. This file records how
octorsvpn implements M11. It does not define a local wire layout.

## Data shapes

| Shape | Role |
| --- | --- |
| `Window` | Sliding bitmap of 4096 Packet IDs for one origin Session. |
| `Verdict` | `New`, `Duplicate`, `TooOld`, `Invalid`, `SessionReset`. |
| `DedupMetrics` | `dedup_*` counters labeled `{site}` from the pin registry. |
| `WINDOW_SIZE` | 4096. |

One `Window` tracks one Session. The site loop keeps one window per
configured remote site and tracks that peer's current Session. The
window is not keyed by Hello Node ID. The window covers the highest
accepted ID and the 4095 IDs below it.

## Implementation

| Piece | Behaviour |
| --- | --- |
| Packet ID | Per-Session `u64` counter starting at 1. Wrap-around is not expected. The window does not wrap comparisons. |
| Packet ID 0 | Invalid. Drop, count `dedup_invalid_total`, leave the window unchanged. The codec already rejects Packet ID 0 on Data and Fragment (`OVPN-W3001`). |
| First packet | Accept as `New`. The first Session is not a reset. |
| Session change | Clear the window, count `dedup_session_resets_total` and `dedup_accepted_total`, accept the new Packet ID as `SessionReset`. |
| In-window ID | First copy is `New`. Later copies are `Duplicate` and count `dedup_duplicates_total`. Out-of-order IDs inside the window are accepted. |
| Too old | Packet ID 4096 or more below the highest accepted ID is `TooOld` and counts `dedup_too_old_total`. |
| Jump of 4096 | Slide the window by 4096. The previous highest ID becomes too old. |
| Jump more than 4096 | Clear the window and accept the new ID. |
| Ownership | The site loop owns the window. `Window` has no `Mutex`. `check` takes `&mut self`. |
| Site receive path | M13 calls the window on every completed Data copy before endpoint delivery. |

Flags bit 2 is not a dedup key. Dedup keys on Session plus Packet ID.
Pin vectors `data-valid`, `data-redundant-copy`, and `fragment-valid`
carry Packet ID 1. Pin vector `data-packet-id-zero` is a codec reject.

## Tests

```bash
cargo test -p octorsvpn-core --test dedup
cargo test -p octorsvpn-core --test multipath
python3 third_party/octovpn-protocol/tools/check_dedup.py
```

Family-independent.

## Metrics

Draft.18 requires the `site` label. The site receive path registers
each series with the configured remote site name.

- `dedup_accepted_total{site}`
- `dedup_duplicates_total{site}`
- `dedup_too_old_total{site}`
- `dedup_session_resets_total{site}`
- `dedup_invalid_total{site}`
