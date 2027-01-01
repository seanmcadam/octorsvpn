// SPDX-License-Identifier: GPL-2.0-only

//! Typed configuration after defaults from `docs/CONFIG.md`.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::addr::{IpPrefix, ListenAddr};

/// Root configuration object. `site_id` is required on disk.
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    /// Local site id sent in Hello offset 12 and HelloAck offset 20.
    /// Unsigned 32-bit integer in `1..=4294967295`. `0` is reserved.
    pub site_id: u32,
    /// Node ID directory. `None` means the key was omitted.
    pub state_dir: Option<String>,
    pub sites: Vec<Site>,
    pub endpoints: Vec<Endpoint>,
    pub scheduler: Scheduler,
    pub mtu: Mtu,
    pub frag: Frag,
    pub log: Log,
    pub api: Api,
    pub protect: Protect,
    pub compat: Compat,
}

/// Local compatibility overrides from `docs/CONFIG.md`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Compat {
    /// Additional deny-list rows. These add to the embedded table and
    /// MUST NOT remove table entries.
    pub deny: Vec<CompatDeny>,
}

/// One local deny-list row. Matching is exact string equality.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompatDeny {
    pub implementation: String,
    pub software_version: String,
}

/// Remote peer group.
#[derive(Clone, Debug, PartialEq)]
pub struct Site {
    pub name: String,
    /// Unsigned 32-bit site id. `0` is reserved. Unique across sites.
    pub id: u32,
    pub prefixes: Vec<IpPrefix>,
    pub paths: Vec<PathConfig>,
    pub endpoints: Vec<Endpoint>,
    /// Per-site scheduler. When present, replaces the global block as a whole.
    pub scheduler: Option<Scheduler>,
}

/// Path role. `server` binds `listen` and accepts only. `client` dials `remote`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathRole {
    Server,
    Client,
}

impl PathRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Client => "client",
        }
    }
}

/// One underlay connection.
#[derive(Clone, Debug, PartialEq)]
pub struct PathConfig {
    pub name: String,
    pub role: PathRole,
    pub underlay: UnderlayKind,
    pub fallback: Fallback,
    pub listen: Option<ListenAddr>,
    pub remote: Option<ListenAddr>,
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
    /// OS device name. Empty when the implementation chooses or a faux
    /// device object is set.
    pub device: String,
    /// Unprivileged in-process TUN or TAP stand-in. Spec §14.
    pub faux: Option<FauxDevice>,
    pub precreated: bool,
    pub listen: Option<ListenAddr>,
    /// TUN routing table. Default `main`. TAP and other types leave this unset.
    pub route_table: Option<RouteTable>,
    /// Generator settings. Present only when `kind` is `generator`.
    pub generator: Option<GeneratorSettings>,
}

/// Faux device kind from spec §14.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FauxKind {
    Tun,
    Tap,
}

impl FauxKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tun => "fauxtun",
            Self::Tap => "fauxtap",
        }
    }
}

/// How a faux expect file is compared.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FauxMatch {
    Ordered,
    Set,
}

impl FauxMatch {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ordered => "ordered",
            Self::Set => "set",
        }
    }
}

/// Endpoint `device` object for `fauxtun` or `fauxtap`. Spec §14.
#[derive(Clone, Debug, PartialEq)]
pub struct FauxDevice {
    pub kind: FauxKind,
    pub inject: String,
    pub capture: String,
    pub expect: Option<String>,
    pub match_mode: FauxMatch,
    /// Default 1500. Schema floor 576.
    pub mtu: u32,
    /// fauxtap MAC. Absent means generate and persist later.
    pub mac: Option<String>,
}

/// Generator inner-packet family from `docs/CONFIG.md`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GeneratorFamily {
    Ipv4,
    Ipv6,
    Both,
}

impl GeneratorFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Both => "both",
        }
    }

    /// Minimum `packet_size`: IP header plus the 20-byte generator header.
    pub fn min_packet_size(self) -> u32 {
        match self {
            Self::Ipv4 => 40,
            Self::Ipv6 | Self::Both => 60,
        }
    }
}

/// Parsed generator keys after `docs/CONFIG.md` defaults.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeneratorSettings {
    /// Inner packet bytes including the IP header. Default 128.
    pub packet_size: u32,
    /// Packets per second. Default 100. Minimum 1.
    pub rate_pps: u64,
    /// `ipv4`, `ipv6`, or `both`. Default `both`.
    pub family: GeneratorFamily,
    /// Total packets to send. Default 0 means unlimited.
    pub count: u64,
}

impl Default for GeneratorSettings {
    fn default() -> Self {
        Self {
            packet_size: 128,
            rate_pps: 100,
            family: GeneratorFamily::Both,
            count: 0,
        }
    }
}

impl GeneratorSettings {
    /// Loop, sink, and generator endpoints use MTU 1500 in this Draft.
    pub const MTU: u32 = 1500;
}

/// Linux routing table name or number used when a TUN installs site prefixes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteTable {
    Name(String),
    Id(u32),
}

impl Default for RouteTable {
    fn default() -> Self {
        Self::Name("main".to_string())
    }
}

impl RouteTable {
    pub fn as_display(&self) -> String {
        match self {
            Self::Name(name) => name.clone(),
            Self::Id(id) => id.to_string(),
        }
    }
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

impl Scheduler {
    /// Normative adaptive defaults from `docs/CONFIG.md`. The matching
    /// config keys are reserved and rejected in this Draft.
    pub const DEMOTE_LOSS_RATIO: f64 = 0.05;
    pub const RECOVER_LOSS_RATIO: f64 = 0.02;
    pub const ADAPT_HOLD: Duration = Duration::from_secs(30);
    pub const RANK_HYSTERESIS: Duration = Duration::from_millis(5);
    pub const TARGET_LOSS_RATIO: f64 = 0.01;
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

/// History depth: exactly one of a time window or a memory cap.
#[derive(Clone, Debug, PartialEq)]
pub struct ApiHistory {
    pub interval: Duration,
    /// Time-based depth. `Some` when `max_bytes` is `None`. Default `1h`.
    pub window: Option<Duration>,
    /// Memory cap. `Some` only when `window` is omitted.
    pub max_bytes: Option<u64>,
    pub persist: bool,
    pub disk_dir: String,
    pub disk_max_bytes: u64,
}

/// Fields `SIGHUP` reloads. Every other config change needs a restart.
#[derive(Clone, Debug, PartialEq)]
pub struct HangupReload {
    pub log: Log,
    pub allow: Vec<IpPrefix>,
    pub tls_cert_file: String,
    pub tls_key_file: String,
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
            state_dir: "/var/lib/octorsvpn".to_string(),
            self_signed_hosts: Vec::new(),
        }
    }
}

impl Default for ApiHistory {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(1),
            window: Some(Duration::from_secs(3600)),
            max_bytes: None,
            persist: false,
            disk_dir: "/var/lib/octorsvpn/metrics".to_string(),
            disk_max_bytes: 268_435_456,
        }
    }
}

impl Default for Api {
    fn default() -> Self {
        Self {
            listeners: vec![
                ApiListener {
                    address: ListenAddr::parse("api.listeners[0].address", "127.0.0.1:9100")
                        .expect("default IPv4 API listener"),
                    tls: false,
                },
                ApiListener {
                    address: ListenAddr::parse("api.listeners[1].address", "[::1]:9100")
                        .expect("default IPv6 API listener"),
                    tls: false,
                },
            ],
            allow: Vec::new(),
            tls: ApiTls::default(),
            history: ApiHistory::default(),
        }
    }
}

impl Config {
    /// Scheduler that applies to `site`: the per-site block when present,
    /// otherwise the global block. There is no field-level merge.
    pub fn scheduler_for_site<'a>(&'a self, site: &'a Site) -> &'a Scheduler {
        site.scheduler.as_ref().unwrap_or(&self.scheduler)
    }

    /// Subset of this config that `SIGHUP` reloads.
    pub fn hangup_reload(&self) -> HangupReload {
        HangupReload {
            log: self.log.clone(),
            allow: self.api.allow.clone(),
            tls_cert_file: self.api.tls.cert_file.clone(),
            tls_key_file: self.api.tls.key_file.clone(),
        }
    }
}
