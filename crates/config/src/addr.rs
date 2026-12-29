// SPDX-License-Identifier: GPL-2.0-only

//! Address, prefix, and socket parsing. Schema regexes are looser than these
//! checks (`docs/CONFIG.md` "Addresses and prefixes").

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use crate::error::ConfigError;

/// Address family used in dual-stack tests and error context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Family {
    Ipv4,
    Ipv6,
}

impl Family {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }
}

/// Parsed IPv4 or IPv6 CIDR prefix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IpPrefix {
    pub addr: IpAddr,
    pub prefix_len: u8,
    pub family: Family,
}

impl IpPrefix {
    pub fn parse(key: &str, value: &str) -> Result<Self, ConfigError> {
        let Some((addr_text, len_text)) = value.split_once('/') else {
            return Err(ConfigError::invalid_address(
                key,
                value,
                family_guess(value),
                "prefix is missing /length",
            ));
        };
        if addr_text.contains(':') {
            let addr = parse_ipv6(key, addr_text)?;
            let prefix_len = parse_prefix_len(key, value, len_text, 128, Family::Ipv6)?;
            Ok(Self {
                addr: IpAddr::V6(addr),
                prefix_len,
                family: Family::Ipv6,
            })
        } else {
            let addr = parse_ipv4(key, addr_text)?;
            let prefix_len = parse_prefix_len(key, value, len_text, 32, Family::Ipv4)?;
            Ok(Self {
                addr: IpAddr::V4(addr),
                prefix_len,
                family: Family::Ipv4,
            })
        }
    }
}

/// Parsed listen or remote socket. IPv6 is stored from `[addr]:port`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenAddr {
    pub socket: SocketAddr,
    pub family: Family,
}

impl ListenAddr {
    pub fn parse(key: &str, value: &str) -> Result<Self, ConfigError> {
        if value.starts_with('[') {
            return parse_bracketed_ipv6(key, value);
        }
        if value.contains("::") || value.matches(':').count() > 1 {
            return Err(ConfigError::invalid_address(
                key,
                value,
                "ipv6",
                "IPv6 socket addresses MUST be bracketed as [addr]:port",
            ));
        }
        let socket = SocketAddr::from_str(value).map_err(|_| {
            ConfigError::invalid_address(key, value, "ipv4", "IPv4 socket address is invalid")
        })?;
        if !socket.is_ipv4() {
            return Err(ConfigError::invalid_address(
                key,
                value,
                "ipv6",
                "IPv6 socket addresses MUST be bracketed as [addr]:port",
            ));
        }
        if socket.port() == 0 {
            return Err(ConfigError::invalid_address(
                key,
                value,
                "ipv4",
                "port must be in 1..=65535",
            ));
        }
        Ok(Self {
            socket,
            family: Family::Ipv4,
        })
    }
}

/// Parse a bare IPv4 or IPv6 address (no port, no brackets).
pub fn parse_ip(key: &str, value: &str) -> Result<(IpAddr, Family), ConfigError> {
    if value.contains(':') {
        let addr = parse_ipv6(key, value)?;
        Ok((IpAddr::V6(addr), Family::Ipv6))
    } else {
        let addr = parse_ipv4(key, value)?;
        Ok((IpAddr::V4(addr), Family::Ipv4))
    }
}

fn parse_ipv4(key: &str, value: &str) -> Result<Ipv4Addr, ConfigError> {
    Ipv4Addr::from_str(value)
        .map_err(|_| ConfigError::invalid_address(key, value, "ipv4", "IPv4 address is invalid"))
}

fn parse_ipv6(key: &str, value: &str) -> Result<Ipv6Addr, ConfigError> {
    if value.contains('%') {
        return Err(ConfigError::invalid_address(
            key,
            value,
            "ipv6",
            "IPv6 zone index is not allowed",
        ));
    }
    if value.contains('.') {
        return Err(ConfigError::invalid_address(
            key,
            value,
            "ipv6",
            "IPv4-mapped IPv6 text is not accepted in this field",
        ));
    }
    Ipv6Addr::from_str(value)
        .map_err(|_| ConfigError::invalid_address(key, value, "ipv6", "IPv6 address is invalid"))
}

fn parse_bracketed_ipv6(key: &str, value: &str) -> Result<ListenAddr, ConfigError> {
    let Some(rest) = value.strip_prefix('[') else {
        return Err(ConfigError::invalid_address(
            key,
            value,
            "ipv6",
            "IPv6 socket addresses MUST be bracketed as [addr]:port",
        ));
    };
    let Some((addr_text, port_text)) = rest.split_once("]:") else {
        return Err(ConfigError::invalid_address(
            key,
            value,
            "ipv6",
            "IPv6 socket addresses MUST be bracketed as [addr]:port",
        ));
    };
    let addr = parse_ipv6(key, addr_text)?;
    let port: u16 = port_text.parse().map_err(|_| {
        ConfigError::invalid_address(key, value, "ipv6", "port must be in 1..=65535")
    })?;
    if port == 0 {
        return Err(ConfigError::invalid_address(
            key,
            value,
            "ipv6",
            "port must be in 1..=65535",
        ));
    }
    Ok(ListenAddr {
        socket: SocketAddr::from((addr, port)),
        family: Family::Ipv6,
    })
}

fn parse_prefix_len(
    key: &str,
    value: &str,
    len_text: &str,
    max: u8,
    family: Family,
) -> Result<u8, ConfigError> {
    let prefix_len: u8 = len_text.parse().map_err(|_| {
        ConfigError::invalid_address(key, value, family.as_str(), "prefix length is invalid")
    })?;
    if prefix_len > max {
        return Err(ConfigError::invalid_address(
            key,
            value,
            family.as_str(),
            format!("prefix length must be 0..={max}"),
        ));
    }
    Ok(prefix_len)
}

fn family_guess(value: &str) -> &'static str {
    if value.contains(':') { "ipv6" } else { "ipv4" }
}
