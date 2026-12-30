// SPDX-License-Identifier: GPL-2.0-only

//! Address, prefix, and listen parsing beyond the dual-stack load fixtures.

use octorsvpn_config::{Family, IpPrefix, ListenAddr, parse_ip};

#[test]
fn family_labels() {
    assert_eq!(Family::Ipv4.as_str(), "ipv4");
    assert_eq!(Family::Ipv6.as_str(), "ipv6");
}

#[test]
fn prefix_requires_slash_and_valid_length() {
    let missing = IpPrefix::parse("sites.prefixes", "10.77.1.0").unwrap_err();
    assert_eq!(missing.code, "OVPN-E2004");
    let text = missing.to_string();
    assert!(text.contains("invalid address or prefix"), "{text}");
    assert!(text.contains("family="), "{text}");
    assert!(missing.reason.contains("missing /length"), "{missing}");
    assert_eq!(missing.family.as_deref(), Some("ipv4"));

    let missing_v6 = IpPrefix::parse("sites.prefixes", "fd77::1").unwrap_err();
    assert_eq!(missing_v6.family.as_deref(), Some("ipv6"));

    let bad_len = IpPrefix::parse("sites.prefixes", "10.77.1.0/xx").unwrap_err();
    assert!(
        bad_len.reason.contains("prefix length is invalid"),
        "{bad_len}"
    );

    let too_big = IpPrefix::parse("sites.prefixes", "10.77.1.0/33").unwrap_err();
    assert!(too_big.reason.contains("0..=32"), "{too_big}");

    let v6 = IpPrefix::parse("sites.prefixes", "fd77::/64").unwrap();
    assert_eq!(v6.family, Family::Ipv6);
    assert_eq!(v6.prefix_len, 64);
}

#[test]
fn parse_ip_accepts_bare_addresses() {
    let (v4, family) = parse_ip("addr", "192.0.2.10").unwrap();
    assert_eq!(family, Family::Ipv4);
    assert_eq!(v4.to_string(), "192.0.2.10");

    let (v6, family) = parse_ip("addr", "2001:db8::10").unwrap();
    assert_eq!(family, Family::Ipv6);
    assert_eq!(v6.to_string(), "2001:db8::10");

    let bad = parse_ip("addr", "999.0.0.1").unwrap_err();
    assert_eq!(bad.code, "OVPN-E2004");
}

#[test]
fn ipv6_zone_and_mapped_text_are_rejected() {
    let zone = parse_ip("addr", "fe80::1%eth0").unwrap_err();
    assert!(zone.reason.contains("zone index"), "{zone}");

    let mapped = parse_ip("addr", "::ffff:192.0.2.1").unwrap_err();
    assert!(mapped.reason.contains("IPv4-mapped"), "{mapped}");
}

#[test]
fn listen_rejects_port_zero_and_unbracketed_ipv6() {
    let zero = ListenAddr::parse("listen", "127.0.0.1:0").unwrap_err();
    assert!(zero.reason.contains("port must be"), "{zero}");

    let unbracketed = ListenAddr::parse("listen", "::1:4500").unwrap_err();
    assert!(unbracketed.reason.contains("bracketed"), "{unbracketed}");

    let v6_zero = ListenAddr::parse("listen", "[::1]:0").unwrap_err();
    assert!(v6_zero.reason.contains("port must be"), "{v6_zero}");

    let v6_bad_port = ListenAddr::parse("listen", "[::1]:notaport").unwrap_err();
    assert!(v6_bad_port.reason.contains("port must be"), "{v6_bad_port}");

    let ok = ListenAddr::parse("listen", "[::1]:4500").unwrap();
    assert_eq!(ok.family, Family::Ipv6);
    assert_eq!(ok.socket.to_string(), "[::1]:4500");
}
