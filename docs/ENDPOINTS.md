# Loop, sink, generator, and fauxtun endpoints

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
| `fauxtun` | Config `device.type: fauxtun` on a `tun` endpoint. Inject, capture, and optional expect follow spec §14. See [`docs/FAUXTUN.md`](FAUXTUN.md). |

Loop, sink, and generator use MTU 1500. Generator settings are the
typed config endpoint keys `packet_size`, `rate_pps`, `family`, and
`count`. Defaults are 128, 100, `both`, and 0.

These endpoints exchange inner packets. They do not assign Data Packet
IDs. The site loop assigns the per-Session Data Packet ID starting at 1
when it sends a Data frame (M10). Packet ID 0 on Data or Fragment is
malformed (`OVPN-W3001`).

LoopProbe and LoopReply stay unsent on protocol `1.0.0` (OQ-20).

## Daemon and peer

`octorsvpn run [PATH]` opens every loop, sink, generator, and fauxtun
in the loaded config and logs `OVPN-N9001`. OS TUN, TAP, and proxy
stay closed until their milestones. M10 also opens every configured UDP path and
joins endpoints to the site loop (`docs/SITE.md`).

`octorsvpn-peer --mode loop|sink|generator [--config PATH]` starts the
same endpoint types. Path flags `--listen`, `--remote`, `--site-id`,
`--peer-site-id`, and `--path` join a UDP path for loopback tests.
After the stop handlers are installed, the peer writes
`octorsvpn-peer ready` on stderr. SIGINT or SIGTERM then exits 0.

## Metrics

`endpoint_*`, `sink_discarded_total`, `loop_bounced_total`,
`gen_sent_total`, `gen_received_total`, `gen_out_of_order_total`,
`gen_rtt_seconds`. Family labels are `ipv4` and `ipv6`.
