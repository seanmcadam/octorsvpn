// SPDX-License-Identifier: GPL-2.0-only

//! Typed configuration after defaults from `docs/CONFIG.md`.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::addr::{IpPrefix, ListenAddr};

/// Root configuration object. Every key is optional on disk.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Config {
    pub sites: Vec<Site>,
    pub endpoints: Vec<Endpoint>,
    pub scheduler: Scheduler,
    pub mtu: Mtu,
    pub frag: Frag,
    pub log: Log,
    pub api: Api,
    pub protect: Protect,
}

/// Remote peer group.
#[derive(Clone, Debug, PartialEq)]
pub struct Site {
    pub name: String,
    pub id: Option<u32>,
    pub prefixes: Vec<IpPrefix>,
    pub paths: Vec<PathConfig>,
    pub endpoints: Vec<Endpoint>,
    /// Per-site override. Scope versus the global scheduler is open.
    pub scheduler: Option<Scheduler>,
}

/// One underlay connection.
#[derive(Clone, Debug, PartialEq)]
pub struct PathConfig {
    pub name: String,
    pub underlay: UnderlayKind,
    pub fallback: Fallback,
    pub listen: Option<ListenAddr>,
    pub remote: ListenAddr,
}

/// Underlay protocol. QUIC is rejected by the schema.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnderlayKind {
    Udp,
    Tcp,
}

impl UnderlayKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
}

/// Optional fallback when `underlay` is UDP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fallback {
    None,
    Tcp,
}

impl Fallback {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Tcp => "tcp",
        }
    }
}

/// Local packet source or sink.
#[derive(Clone, Debug, PartialEq)]
pub struct Endpoint {
    pub name: String,
    pub kind: EndpointKind,
    pub addresses: Vec<IpPrefix>,
    pub device: String,
    pub precreated: bool,
    pub listen: Option<ListenAddr>,
}

/// Endpoint type from the schema enum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointKind {
    Loop,
    Sink,
    Generator,
    Tun,
    Tap,
    Proxy,
}

impl EndpointKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loop => "loop",
            Self::Sink => "sink",
            Self::Generator => "generator",
            Self::Tun => "tun",
            Self::Tap => "tap",
            Self::Proxy => "proxy",
        }
    }
}

/// Redundancy mode and extra copies.
#[derive(Clone, Debug, PartialEq)]
pub struct Scheduler {
    pub redundancy: Redundancy,
    pub m: u32,
    pub adaptive: bool,
}

/// `n`, `n+1`, or `n+m`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Redundancy {
    N,
    NPlus1,
    NPlusM,
}

impl Redundancy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::N => "n",
            Self::NPlus1 => "n+1",
            Self::NPlusM => "n+m",
        }
    }
}

/// Path and interface MTU settings.
#[derive(Clone, Debug, PartialEq)]
pub struct Mtu {
    pub max: u32,
    pub probe_interval: Duration,
    pub change_min_interval: Duration,
    pub increase_hold: Duration,
    pub floor_ipv6: u32,
    pub floor_ipv4: u32,
}

/// Reassembly limits.
#[derive(Clone, Debug, PartialEq)]
pub struct Frag {
    pub reassembly_timeout: Duration,
    pub reassembly_max_bytes: u64,
}

/// Logging settings.
#[derive(Clone, Debug, PartialEq)]
pub struct Log {
    pub level: String,
    pub format: String,
    pub ring_size: u64,
    pub subsystems: BTreeMap<String, String>,
}

/// HTTP metrics API settings.
#[derive(Clone, Debug, PartialEq)]
pub struct Api {
    pub listeners: Vec<ApiListener>,
    pub allow: Vec<IpPrefix>,
    pub tls: ApiTls,
    pub history: ApiHistory,
}

/// One API bind address.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiListener {
    pub address: ListenAddr,
    pub tls: bool,
}

/// Certificate material or self-signed generation.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiTls {
    pub cert_file: String,
    pub key_file: String,
    pub state_dir: String,
    pub self_signed_hosts: Vec<String>,
}

/// History depth: time window or memory cap.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiHistory {
    pub interval: Duration,
    pub window: Duration,
    pub max_bytes: u64,
    pub persist: bool,
    pub disk_dir: String,
    pub disk_max_bytes: u64,
}

/// Auth and crypto plug-in placeholders.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Protect {
    pub auth: PluginPlaceholder,
    pub crypto: PluginPlaceholder,
}

/// Disabled plug-in placeholder. Scheme names are TODO in CONFIG.md.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PluginPlaceholder {
    pub enabled: bool,
    pub scheme: String,
}

impl Default for Scheduler {
    fn default() -> Self {
        Self {
            redundancy: Redundancy::N,
            m: 0,
            adaptive: true,
        }
    }
}

impl Default for Mtu {
    fn default() -> Self {
        Self {
            max: 1500,
            probe_interval: Duration::from_secs(600),
            change_min_interval: Duration::from_secs(10),
            increase_hold: Duration::from_secs(60),
            floor_ipv6: 1280,
            floor_ipv4: 576,
        }
    }
}

impl Default for Frag {
    fn default() -> Self {
        Self {
            reassembly_timeout: Duration::from_secs(5),
            reassembly_max_bytes: 8_388_608,
        }
    }
}

impl Default for Log {
    fn default() -> Self {
        Self {
            level: "INFO".to_string(),
            format: "auto".to_string(),
            ring_size: 10_000,
            subsystems: BTreeMap::new(),
        }
    }
}

impl Default for ApiTls {
    fn default() -> Self {
        Self {
            cert_file: String::new(),
            key_file: String::new(),
            state_dir: "/var/lib/octovpn".to_string(),
            self_signed_hosts: Vec::new(),
        }
    }
}

impl Default for ApiHistory {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(1),
            window: Duration::from_secs(3600),
            max_bytes: 0,
            persist: false,
            disk_dir: "/var/lib/octovpn/metrics".to_string(),
            disk_max_bytes: 268_435_456,
        }
    }
}

impl Default for Api {
    fn default() -> Self {
        Self {
            listeners: vec![ApiListener {
                address: ListenAddr::parse("api.listeners[0].address", "127.0.0.1:9100")
                    .expect("default API listener"),
                tls: false,
            }],
            allow: Vec::new(),
            tls: ApiTls::default(),
            history: ApiHistory::default(),
        }
    }
}
