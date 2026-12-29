# Loop, sink, and generator endpoints

M6 local endpoints. Shared config still names only `name` and `type` for
`loop`, `sink`, and `generator` (`docs/CONFIG.md` at the protocol pin).
Generator packet size, interval, and payload family keys are deferred.
This tree does not add those keys. The values below are local defaults
for tests, the daemon, and `octorsvpn-peer`. They are not written back
into the shared schema.

## Roles

| Type | Behaviour |
| --- | --- |
| `loop` | Accept an inner IPv4 or IPv6 packet, swap source and destination, queue the packet for read. Count `loop_bounced_total`. |
| `sink` | Accept an inner packet and discard it. Count `sink_discarded_total`. |
| `generator` | Emit sequenced, timestamped inner packets. Score replies for receive count, out-of-order, and RTT. |

Inner packets are opaque to the wire protocol (spec §5.1). LoopProbe and
LoopReply (types 4 and 5) are not sent on this pin (OQ-20).

The loop swaps addresses so the bounced packet is a return packet. The
generator payload is left unchanged, so the generator can compute RTT
from the echoed send timestamp.

## Local generator defaults

| Parameter | Default | Notes |
| --- | --- | --- |
| Interval | `10ms` | Time between emit ticks. Each tick sends one packet per family. Tests inject the interval and advance `FakeClock`. |
| Packet size | `64` bytes | Must fit the IP header plus a 16-byte payload. |
| Families | IPv4 and IPv6 | One packet of each family per tick. |
| IPv4 addresses | `192.0.2.1` → `192.0.2.2` | TEST-NET-1. |
| IPv6 addresses | `2001:db8::1` → `2001:db8::2` | Documentation prefix. |
| Payload | `seq: u64`, `send_ts_us: u64` | Big-endian, immediately after the IP header. `send_ts_us` is the generator clock in monotonic microseconds. |
| Endpoint MTU | config `mtu.max` (default 1500) | Standalone constructors use 1500. |

## Bandwidth

`endpoint_tx_bits_per_second` and `endpoint_rx_bits_per_second` use a
one-second window on the injected clock. The gauge updates when the
window elapses.

## Daemon and peer

`octorsvpn run [PATH]` opens every loop, sink, and generator in the
loaded config (top-level and per-site) and logs `OVPN-N9001`. TUN, TAP,
and proxy stay closed until their milestones. Paths are M7 and later, so
M6 endpoints do not yet exchange packets across a process boundary.

`octorsvpn-peer --mode loop|sink|generator [--config PATH]` starts the
same endpoint types. Without `--config`, the peer uses `loop0`, `sink0`,
or `gen0`. UDP underlay for the peer is M7.

## Metrics

`endpoint_packets_read_total`, `endpoint_packets_written_total`,
`endpoint_bytes_read_total`, `endpoint_bytes_written_total`,
`endpoint_tx_bits_per_second`, `endpoint_rx_bits_per_second`,
`endpoint_discards_total`, `endpoint_mtu_bytes`, `sink_discarded_total`,
`loop_bounced_total`, `gen_sent_total`, `gen_received_total`,
`gen_out_of_order_total`, `gen_rtt_seconds`.

Family labels are `ipv4` and `ipv6`. Tests run both.
