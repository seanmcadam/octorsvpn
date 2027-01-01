# Version handshake

Normative rules are the pinned protocol
[`spec/octovpn-wire-v1.md`](../third_party/octovpn-protocol/spec/octovpn-wire-v1.md)
§7 and §8.2, [`docs/VERSIONING.md`](../third_party/octovpn-protocol/docs/VERSIONING.md),
and [`docs/COMPATIBILITY.md`](../third_party/octovpn-protocol/docs/COMPATIBILITY.md).
This file records how octorsvpn implements M8. It does not define a local
wire layout.

## Implementation

| Piece | Behaviour |
| --- | --- |
| `crates/compat` | Embeds `registry/compatibility.json` and `registry/feature-bits.json` at build time. `decide` runs spec §7.3 in order: wire version, site-id loop (`OVPN-E7008`), deny list (table plus local `compat.deny[]`), implementation row, protocol releases, required features, agreed release and features. Deny-list and implementation-row checks run peer first, then local. Higher protocol release decides. Equal release: larger Hello nonce, then larger Node ID. A full tie means both ends decide. A reject keeps the rejecting end's code. |
| `HandshakeState` | Explicit enum: `Idle`, `AwaitHello`, `AwaitHelloAck`, `Accepted`, `Rejected`, `TimedOut`. Distinct from spec §8.1 `PathState`. |
| `crates/core` handshake | First frames on a path are Hello and HelloAck. Data and other non-Hello, non-HelloAck frames before accept are dropped (`OVPN-W3003`), except a valid Close with catalog code 0. That Close takes the path Down immediately, including during Connecting or Hello (draft.11). A nonzero Close before Hello completes is still `OVPN-W3003`. A HelloAck that arrives before the peer Hello is held in one slot for the whole handshake attempt (draft.10). A later early HelloAck replaces it. A Hello retry does not clear the slot. The slot is cleared when retries are exhausted (`OVPN-E7004`) or the path reconnects. When the peer Hello arrives, local HelloAck is sent first, then the held ack is replayed. |
| Node ID | 16 raw bytes in `node.id`, mode 0600, written atomically. Directory is top-level config `state_dir`. Root or systemd defaults to `/var/lib/octorsvpn`. A non-root process outside systemd MUST set `state_dir` (`OVPN-E2012`). Draft.12 records that `OVPN-E2012` is a startup check that resolves the effective `state_dir`, not a load or schema error. All-zero or wrong length is corrupt and returns an error; the file is not regenerated. |
| Local site id | Hello offset 12 and HelloAck offset 20 carry top-level config `site_id`. |
| Timers | Hello timeout 1 s, 5 retries, then `OVPN-E7004` and Down. Connect backoff starts at 1 s and doubles to 30 s. |
| Limiter | Hello and HelloAck do not take an in-flight limiter slot. The limiter itself is M9. |
| `path_state` | Down=0, Connecting=1, Hello=2, Up=3, Closing=4. Probing has no separate value and reports Up=3. |

M8 does not start ping or the daemon loopback. Ping and stats are M9.
Notes are in [`LIVENESS.md`](LIVENESS.md). Daemon loopback is M10.

## Tests

```bash
cargo test -p octorsvpn-compat
cargo test -p octorsvpn-core --test handshake
```

Handshake tests use FakeClock, the memory path, and impairment (loss,
reorder, duplicate), including HelloAck delivered before Hello. UDP
loopback runs on `127.0.0.1` and `::1`. Handshake-related pin vectors are
decoded and, for `helloack-site-id-loop`, applied at the handshake level.

## Metrics

`hello_sent_total{path}`, `hello_received_total{path}`,
`hello_accepted_total{path}`, `hello_rejected_total{reason}`,
`hello_timeouts_total{path}`, `path_peer_info{path,version,wire}`,
`path_data_before_hello_total{path}`.
