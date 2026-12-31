# Ping, stats, and the in-flight limiter

Normative rules are the pinned protocol
[`spec/octovpn-wire-v1.md`](../third_party/octovpn-protocol/spec/octovpn-wire-v1.md)
§5.2, §5.3, and §8.3, plus `registry/metrics.json`. This file records how
octorsvpn implements M9. It does not define a local wire layout.

## Implementation

| Piece | Behaviour |
| --- | --- |
| Raw `Path` | M7 framing only. Does not ping. |
| `LivePath` | Handshake path plus ping, stats, events, and one shared limiter. |
| Ping / Pong | After Up, ping rate follows the quality band: 10/s usable, 20/s MAJOR_LOSS, 1 every 5 s quality DOWN. Sequence counter starts at 0 so the first Ping is 1. The counter wraps as `u32` and 0 after wrap is sent and accepted. Pong echoes sequence and Timestamp. Packet ID is 0. |
| Pong timeout | 3 s. A Pong at exactly 3 s is on time. A miss counts `path_pings_lost_total` and emits Loss. |
| Down | Usable or MAJOR_LOSS: every ping in the last fully timed-out 3 s is lost, at least 3 such pings, and no Pong in the last 3 s. Quality DOWN: 3 consecutive lost Pings in send order. Reconnect uses the M8 backoff (1 s doubling to 30 s). |
| Close | Local graceful shutdown sends Close catalog 0 once, best effort, on a path in Up, Hello, or Connecting, then goes straight to Down. Down and Closing send nothing. Encode or send failure is ignored and not retried. A peer that receives Close code 0 goes Down immediately, including during Connecting or Hello. `OVPN-W3003` does not apply to that Close. A nonzero Close after Hello closes the path. A nonzero Close before Hello completes is `OVPN-W3003`. If the Close is lost, the peer goes Down after 3 lost Pings. Pin vectors `close-code-0` and `close-during-hello` decode at the codec; the receive rule is this milestone. |
| RTT | RFC 6298 SRTT and RTTVAR. First sample: SRTT=`R`, RTTVAR=`R/2`. Later samples use α=1/8 and β=1/4. RTO is recorded; the Pong timeout stays the spec 3 s default. |
| Loss | Sliding window of the last 1000 completed pings. Completions apply in send order. See [`QUALITY.md`](QUALITY.md). |
| Limiter | One cap per path for Pings and Data. Default 64, minimum 3. `0` selects the default. Hello and HelloAck take no slots. A Ping holds a slot until Pong or timeout. Data releases its slot after the write. A full limiter returns `PathError::Saturated` (`OVPN-W4004`) and emits Saturated. Saturation does not take the path Down. |
| Bandwidth | 1 s send and receive rates from frame bytes. |
| Late Pong | Unknown, duplicate, timestamp-mismatched, or late Pongs are dropped. The pin registry has no late-Pong counter. |
| Data Packet ID | Per-Session counter starting at 1, never reused. Data sends never emit Packet ID 0. Path assigns the counter before encode so the draft.10 codec, which refuses Packet ID 0 on Data and Fragment, accepts the frame. After `u64::MAX` the next Data send fails. |
| `path_state` | Down=0, Connecting=1, Hello=2, Up=3, Closing=4. Probing reports Up=3. |
| API | `stats()` and `events()`. No HTTP API in this milestone. Latency events wait for M12. |
| Config | The pin schema has no in-flight key. The cap is a `LivenessConfig` field. |

## Tests

```bash
cargo test -p octorsvpn-core --test liveness
```

Liveness tests use FakeClock, the memory path, and impairment. UDP
loopback runs on `127.0.0.1` and `::1`. Unit tests advance the fake
clock and do not sleep.

## Metrics

`path_rtt_seconds{path,family}`, `path_loss_ratio{path,family}`,
`path_state{path}`, `path_pings_sent_total{path,family}`,
`path_pings_lost_total{path,family}`, `path_inflight{path}`,
`path_inflight_cap{path}`, `path_limiter_rejects_total{path}`,
`path_tx_bytes_total{path,family}`, `path_rx_bytes_total{path,family}`,
`path_tx_bits_per_second{path,family}`,
`path_rx_bits_per_second{path,family}`,
`path_events_total{path,kind}`.
