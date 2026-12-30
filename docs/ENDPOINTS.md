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

Loop, sink, and generator use MTU 1500. Generator settings are the
typed config endpoint keys `packet_size`, `rate_pps`, `family`, and
`count`. Defaults are 128, 100, `both`, and 0.

These endpoints exchange inner packets. They do not assign Data Packet
IDs. Draft.10 requires a per-Session Data Packet ID counter starting at
1 for every endpoint type when Data frames are sent, and treats Packet
ID 0 on Data or Fragment as malformed (`OVPN-W3001`). That framing is a
later milestone.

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
