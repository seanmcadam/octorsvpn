# fauxtun

Normative rules are the pinned protocol
[`spec/octovpn-wire-v1.md`](../third_party/octovpn-protocol/spec/octovpn-wire-v1.md)
section 14 and
[`docs/CONFIG.md`](../third_party/octovpn-protocol/docs/CONFIG.md).
This file records how octorsvpn implements the fauxtun milestone. It
does not define a local script format.

## Config

A `tun` endpoint selects fauxtun only through config:

```json
{
  "name": "ft0",
  "type": "tun",
  "device": {
    "type": "fauxtun",
    "inject": "inject.jsonl",
    "capture": "capture.jsonl",
    "expect": "expect.jsonl",
    "match": "ordered",
    "mtu": 1500
  }
}
```

`inject` and `capture` are required. `expect` is optional. `match` is
`ordered` (default) or `set`. Default `mtu` is 1500. Schema floor is
576.

Relative `inject`, `capture`, and `expect` paths resolve against the
directory that contains the config file. Absolute paths are used as
written. The process working directory is never consulted. A missing
`inject` file is `OVPN-E2001`. Pin fixtures `valid-fauxtun.json` and
`valid-fauxtap.json` load from that directory.

A fauxtun needs no `CAP_NET_ADMIN`. OS TUN still waits for M21.
fauxtap stays pending its later milestone.

## Inject, capture, and expect

Each inject line is `{"t_us": <offset>, "hex": "<frame>"}`. `hex` is
lowercase hexadecimal with no `0x` prefix. Consecutive `t_us` values
MAY be equal. A decrease is `OVPN-E2013`.

An accepted frame is delivered as a device read once its `t_us` is due.
An invalid frame is dropped, counted, logged `OVPN-W9004`, and is not
captured. `fauxtun_invalid_total{reason}` uses `empty`, `short`,
`header`, `length`, `ipv4_checksum`, `version`, `mtu_floor`, or
`oversize`.

Capture writes every frame the site writes, as JSON lines, to the
capture file and in memory.

- Loopback replay, including the pin scripts: capture `t_us` is the
  inject offset of the frame that produced that write.
- Live capture: `t_us` is microseconds since the device started.

`ordered` compares each capture line with the expect line at the same
index, including `t_us` and `hex`. `set` compares the multiset of
`hex` values and ignores `t_us`. A mismatch increments
`fauxtun_mismatch_total`.

## Metrics

`fauxtun_injected_total`, `fauxtun_captured_total`,
`fauxtun_mismatch_total`, `fauxtun_invalid_total{reason}`, plus the
shared `endpoint_*` series.

## Tests

```bash
cargo test -p octorsvpn-endpoint --test fauxtun
cargo test -p octorsvpn-endpoint --test pending_faux
cargo test -p octorsvpn --test cli fauxtun_site_loopback
python3 third_party/octovpn-protocol/tools/check_faux.py
python3 third_party/octovpn-protocol/tools/check_faux_paths.py
```

The site loopback test sends one injected frame through one UDP path
to a loop peer and waits for `fauxtun_captured_total`. It runs on
IPv4 and IPv6.
