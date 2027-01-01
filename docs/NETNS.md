# Network namespace harness

Normative rules are the pinned protocol
[`docs/TESTING.md`](../third_party/octovpn-protocol/docs/TESTING.md).
This file records how octorsvpn implements M15. It does not define a
local wire layout.

The harness in `bins/octorsvpn/tests/netns.rs` creates two namespaces
joined by one veth. Variants are dual-stack, IPv4-only, and IPv6-only.
The far side is a daemon or `octorsvpn-peer`. Assertions read the
daemon `--metrics` snapshot after `SIGUSR1`.

## Local run

A local run skips the harness when root, `ip`, or `tc` is missing.

```bash
sudo cargo test -p octorsvpn --test netns -- --test-threads=1
```

Set `OCTO_NETNS_REQUIRED=1` to fail instead of skip when a prerequisite
is missing.

## CI

Public CI runs the existing sudo `netns` job. That job installs
`iproute2`, checks that netem works, and fails if the harness would
skip.

## Scenarios

| Scenario | Check |
| --- | --- |
| Baseline | 10,000 generator packets, sender stopped, drain until `gen_received_total` equals `gen_sent_total`, 0 lost |
| Delay | `tc netem` 80 ms one way; `path_rtt_seconds` in `[0.060, 0.150]` |
| Loss DOWN | 10% loss on client veth egress; `path_loss_ratio >= 0.050` and `path_quality` 4 |
| Loss MAJOR | 3% loss on client veth egress; `path_loss_ratio` in `[0.020, 0.050)` and `path_quality` 3 |
| Restore | 100% loss on client veth egress, then delete the qdisc; `path_state` Down then Up |
| MTU 1280 | Veth MTU 1280; IPv4 `path_tx_mtu_bytes` 1252, IPv6 1232 |
| MTU family gap | Same 1280 link; IPv6 payload MTU is 20 bytes below IPv4 |
| MTU mid-run drop | Lower the veth MTU to 1280 after confirm; send MTU falls to 1252 or 1232 |

Loss band checks wait at least 100 s, then keep sampling until 180 s
for the spec band and ratio. MAJOR_LOSS still requires `path_state` Up.
A 10% DOWN check may see lifecycle Down and reconnect; the pass
condition is reported quality DOWN. Until 1000 pings have completed
since Up, the path keeps pinging at 10 per second.

The harness waits for `path_tx_mtu_bytes` before it treats a path as
ready. `path_state` 3 alone can still be Probing. Floor tests and
fragmentation stay later milestones. TCP handshake, TCP single-path data, and UDP-blocked
fallback stay pending M17. Draft.24 adds those scenarios on IPv4 and
IPv6. The protocol repository has no M-numbered milestone list;
`docs/VERSIONING.md` places MTU discovery in draft.21 and TCP
underlay in draft.24, which this plan maps to M16 and M17. The HTTP
JSON API stays O2; process-level tests use the metrics snapshot until
then.
