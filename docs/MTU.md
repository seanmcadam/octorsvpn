# Per-path MTU discovery

Normative rules are the pinned protocol
[`spec/octovpn-wire-v1.md`](../third_party/octovpn-protocol/spec/octovpn-wire-v1.md)
§5.9, §5.10, and §8.4, plus
[`testdata/mtu/manifest.json`](../third_party/octovpn-protocol/testdata/mtu/manifest.json).
This file records how octorsvpn implements M16.

## Search

Probed size is the octovpn frame length. IP and UDP headers are not part
of that size. `mtu.max` is the underlay IP MTU. The frame cap is
`mtu.max` minus 28 on IPv4 and minus 48 on IPv6. The search upper bound
is the minimum of that cap and the local link MTU minus the same
overhead.

After HelloAck, a UDP path enters Probing and reports `path_state` 3.
It is not selectable, and `site_state` does not count it, until the
first search confirms a send MTU. The scheduler already selects only
lifecycle Up. The base size is 1200. Each size is tried at most 3 times
with a 1 s acknowledgement timeout. If the upper bound is below 1200,
or the base fails, the path logs `OVPN-W5008`, sets send
`path_mtu_state` to Failed, stays unselectable, and retries every 30 s.

Receive MTU is the largest Direction 0 MTUProbe this side acknowledged.
Direction 1 is ignored. There is no receive search.

## Heartbeat and re-probe

A confirmed path sends one probe at the current send MTU every 30 s.
Three consecutive heartbeat misses while the path is still operational
set send `path_mtu_state` to Revalidating and re-run the search. The
path stays selectable at the last confirmed send MTU while
Revalidating. A local `EMSGSIZE`, a local link MTU change, or
`mtu.probe_interval` also re-runs the search.

Lost probes do not enter the ping loss window.

## Metrics and logs

`path_mtu_state{direction}` is Unknown=0, Probing=1, Confirmed=2,
Revalidating=3, Failed=4. Direction is `tx` or `rx`. A confirmed send
or receive MTU change logs `OVPN-N5007` and increments
`path_mtu_changes_total`.

Payload MTU is the confirmed frame MTU minus 32 with the plain
protector: no protector overhead and no extensions.

## Acknowledgement padding

Spec §5.9 pads an MTUProbe so the frame length equals the probed size.
Spec §5.10 says MTUProbeAck uses the same payload layout and echoes
sequence, direction, and probed size. It does not say the ack frame
length equals the probed size. The pin vector `mtuprobeack-valid` is
padded, and that vector keeps its bytes.

octorsvpn sends an unpadded MTUProbeAck. A short ack can cross a
smaller reverse path and still confirm the forward send MTU. That
matches the octovpn implementation note. The probe itself stays padded
to the probed frame size, as §5.9 requires.

## TCP

TCP paths do not run this search. Spec §8.4 gives a TCP path the same
frame cap and lets it be selected when lifecycle is Up. TCP underlay
itself stays M17. The skip is the underlay check on the path: a TCP
path confirms the frame cap and becomes Up without probes.

## Tests

```bash
cargo test -p octorsvpn-core --test mtu
python3 third_party/octovpn-protocol/tools/check_mtu.py
sudo cargo test -p octorsvpn --test netns -- --test-threads=1
```

The netns job discovers a 1280-byte veth on IPv4 and IPv6, checks that
the IPv6 payload MTU is 20 bytes smaller, and lowers the veth MTU
mid-run. Floor and fragmentation stay later milestones.
