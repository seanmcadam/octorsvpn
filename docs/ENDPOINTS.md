# Loop, sink, and generator endpoints

Normative inner-packet rules are the pinned protocol
[`docs/ENDPOINTS.md`](../third_party/octovpn-protocol/docs/ENDPOINTS.md).
Configuration keys are in the pinned
[`docs/CONFIG.md`](../third_party/octovpn-protocol/docs/CONFIG.md).
Inner vectors are in
[`testdata/inner/`](../third_party/octovpn-protocol/testdata/inner/).

This file records how octorsvpn implements those rules. It does not
define a local packet layout.

## Implementation

| Type | Behaviour |
| --- | --- |
| `loop` | Swap inner source and destination. Recompute the IPv4 header checksum. Leave every other byte unchanged. Count `loop_bounced_total`. |
| `sink` | Parse and validate a generator packet, then discard it. Count `sink_discarded_total`. |
| `generator` | Emit `OVG1` packets and score looped replies by sequence plus swapped addresses. |

Loop, sink, and generator use MTU 1500. Generator defaults are
`packet_size` 128, `rate_pps` 100, `family` `both`, `count` 0.
Until the config crate exposes the typed generator keys from the
re-pin, `crates/endpoint` carries those values in `GeneratorSettings`.

LoopProbe and LoopReply stay unsent on protocol `1.0.0` (OQ-20).

## Daemon and peer

`octorsvpn run [PATH]` opens every loop, sink, and generator in the
loaded config and logs `OVPN-N9001`. TUN, TAP, and proxy stay closed
until their milestones. Paths are M7 and later.

`octorsvpn-peer --mode loop|sink|generator [--config PATH]` starts the
same endpoint types.

## Metrics

`endpoint_*`, `sink_discarded_total`, `loop_bounced_total`,
`gen_sent_total`, `gen_received_total`, `gen_out_of_order_total`,
`gen_rtt_seconds`. Family labels are `ipv4` and `ipv6`.
