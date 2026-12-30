# UDP underlay and single path

Normative framing is the pinned protocol
[`spec/octovpn-wire-v1.md`](../third_party/octovpn-protocol/spec/octovpn-wire-v1.md)
§2.5, §2.6, and §3.2. Path roles and addresses are
[`docs/CONFIG.md`](../third_party/octovpn-protocol/docs/CONFIG.md).
Dual-stack test rules are
[`docs/TESTING.md`](../third_party/octovpn-protocol/docs/TESTING.md).

This file records how octorsvpn implements M7. It does not define a local
wire layout.

## Implementation

| Piece | Behaviour |
| --- | --- |
| `crates/underlay` | One UDP socket per path. Role `server` binds `listen` and accepts the first peer only. Role `client` dials `remote` only. Each send or receive is one datagram. |
| DF | IPv4 `IP_MTU_DISCOVER=IP_PMTUDISC_DO` and IPv6 `IPV6_MTU_DISCOVER=IPV6_PMTUDISC_DO`. |
| Link MTU | Read from the interface that holds the bound local address. Loopback may report 65536, so the stored value is a `u32`. Recorded as `path_link_mtu_bytes{path,family}`. |
| Too big | A payload longer than `link MTU` minus IP/UDP overhead, or a kernel `EMSGSIZE`, is `UnderlayError::TooBig`. The path counts `underlay_msg_too_big_total{path,family}`. |
| Plain protector | Copies bytes. Checks frame length (spec §2.6) and Version (spec §3.2). Overhead is 0. Inner layers never seal or open. |
| `crates/core` `Path` | Encodes and decodes frames. No sockets. Path ID is a sender-local `u16` assigned at start and unique within a Session. The two ends need not agree. A receiver identifies the path by the underlay socket the frame arrived on (OQ-21, closed in `v1.0.0-draft.8`). |

M7 `Path` still encodes and decodes frames without a Hello gate. M8
handshake wraps that path: frames that are neither Hello nor HelloAck
before accept are dropped (`OVPN-W3003`). Ping and MTU probe wait for
later milestones. The daemon still starts loop, sink, and generator
only.

## Tests

```bash
cargo test -p octorsvpn-underlay
cargo test -p octorsvpn-core --test path_udp
```

Both run as `ipv4` and `ipv6` subtests on loopback with unprivileged high
ports. Assertions use the metrics snapshot.

## Metrics

`path_tx_frames_total{path,family}`, `path_rx_frames_total{path,family}`,
`underlay_msg_too_big_total{path,family}`,
`path_link_mtu_bytes{path,family}`. A live path also increments
`wire_decode_errors_total{reason}`, `wire_unknown_type_total{type}`, and
`wire_reserved_nonzero_total{field}`.
