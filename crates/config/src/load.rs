// SPDX-License-Identifier: GPL-2.0-only

//! Load JSON, apply defaults, and run semantic checks.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use crate::addr::{IpPrefix, ListenAddr};
use crate::duration::parse_duration;
use crate::error::ConfigError;
use crate::model::{
    Api, ApiHistory, ApiListener, ApiTls, Compat, CompatDeny, Config, Endpoint, EndpointKind,
    Fallback, FauxDevice, FauxKind, FauxMatch, Frag, GeneratorFamily, GeneratorSettings, Log, Mtu,
    PathConfig, PathRole, PluginPlaceholder, Protect, Redundancy, RouteTable, Scheduler, Site,
    UnderlayKind,
};
use crate::schema::validate_schema;

/// Load, default, and validate a config file.
pub fn load_path(path: impl AsRef<Path>) -> Result<Config, ConfigError> {
    let path = path.as_ref();
    let text = fs::read_to_string(path).map_err(|err| {
        ConfigError::invalid(format!("read {}: {err}", path.display()))
            .key(path.display().to_string())
    })?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|err| ConfigError::invalid(format!("JSON parse failed: {err}")))?;
    load_value_with_base(&value, path.parent())
}

/// Load, default, and validate a config document.
pub fn load_str(text: &str) -> Result<Config, ConfigError> {
    let value: Value = serde_json::from_str(text)
        .map_err(|err| ConfigError::invalid(format!("JSON parse failed: {err}")))?;
    load_value(&value)
}

/// Load, default, and validate a parsed JSON value.
pub fn load_value(value: &Value) -> Result<Config, ConfigError> {
    load_value_with_base(value, None)
}

fn load_value_with_base(value: &Value, base: Option<&Path>) -> Result<Config, ConfigError> {
    if !value.is_object() {
        return Err(ConfigError::invalid("config root MUST be a JSON object"));
    }
    validate_schema(value)?;
    let raw: RawConfig = serde_json::from_value(value.clone())
        .map_err(|err| ConfigError::invalid(format!("config decode failed: {err}")))?;
    let mut config = apply_defaults(raw)?;
    semantic_checks(&config, base)?;
    if let Some(base) = base {
        resolve_faux_paths(&mut config, base);
    }
    Ok(config)
}

/// Validate without returning the typed config.
pub fn validate_path(path: impl AsRef<Path>) -> Result<(), ConfigError> {
    load_path(path).map(|_| ())
}

/// Validate a document without returning the typed config.
pub fn validate_str(text: &str) -> Result<(), ConfigError> {
    load_str(text).map(|_| ())
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    site_id: u32,
    state_dir: Option<String>,
    #[serde(default)]
    sites: Vec<RawSite>,
    #[serde(default)]
    endpoints: Vec<RawEndpoint>,
    scheduler: Option<RawScheduler>,
    mtu: Option<RawMtu>,
    frag: Option<RawFrag>,
    log: Option<RawLog>,
    api: Option<RawApi>,
    protect: Option<RawProtect>,
    compat: Option<RawCompat>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCompat {
    deny: Option<Vec<RawCompatDeny>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCompatDeny {
    implementation: String,
    software_version: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSite {
    name: String,
    id: u32,
    #[serde(default)]
    prefixes: Vec<String>,
    #[serde(default)]
    paths: Vec<RawPath>,
    #[serde(default)]
    endpoints: Vec<RawEndpoint>,
    scheduler: Option<RawScheduler>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPath {
    name: String,
    role: String,
    underlay: Option<String>,
    fallback: Option<String>,
    listen: Option<String>,
    remote: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEndpoint {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    addresses: Vec<String>,
    device: Option<RawDevice>,
    precreated: Option<bool>,
    listen: Option<String>,
    route_table: Option<serde_json::Value>,
    packet_size: Option<u64>,
    rate_pps: Option<u64>,
    family: Option<String>,
    count: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawDevice {
    Name(String),
    Faux(RawFauxDevice),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFauxDevice {
    #[serde(rename = "type")]
    kind: String,
    inject: String,
    capture: String,
    expect: Option<String>,
    #[serde(rename = "match")]
    match_mode: Option<String>,
    mtu: Option<u32>,
    mac: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScheduler {
    redundancy: Option<String>,
    m: Option<u32>,
    adaptive: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMtu {
    max: Option<u32>,
    probe_interval: Option<String>,
    change_min_interval: Option<String>,
    increase_hold: Option<String>,
    floor_ipv6: Option<u32>,
    floor_ipv4: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFrag {
    reassembly_timeout: Option<String>,
    reassembly_max_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLog {
    level: Option<String>,
    format: Option<String>,
    ring_size: Option<u64>,
    subsystems: Option<std::collections::BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApi {
    listeners: Option<Vec<RawListener>>,
    allow: Option<Vec<String>>,
    tls: Option<RawTls>,
    history: Option<RawHistory>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawListener {
    address: String,
    tls: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTls {
    cert_file: Option<String>,
    key_file: Option<String>,
    state_dir: Option<String>,
    self_signed_hosts: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHistory {
    interval: Option<String>,
    window: Option<String>,
    max_bytes: Option<u64>,
    persist: Option<bool>,
    disk_dir: Option<String>,
    disk_max_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProtect {
    auth: Option<RawPlugin>,
    crypto: Option<RawPlugin>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPlugin {
    enabled: Option<bool>,
    scheme: Option<String>,
}

fn apply_defaults(raw: RawConfig) -> Result<Config, ConfigError> {
    let mut sites = Vec::new();
    for (index, site) in raw.sites.into_iter().enumerate() {
        sites.push(apply_site(index, site)?);
    }
    let mut endpoints = Vec::new();
    for (index, endpoint) in raw.endpoints.into_iter().enumerate() {
        endpoints.push(apply_endpoint(&format!("endpoints[{index}]"), endpoint)?);
    }
    let state_dir = raw.state_dir;
    let api = apply_api(raw.api, state_dir.as_deref())?;
    Ok(Config {
        site_id: raw.site_id,
        state_dir,
        sites,
        endpoints,
        scheduler: apply_scheduler("scheduler", raw.scheduler)?,
        mtu: apply_mtu(raw.mtu)?,
        frag: apply_frag(raw.frag)?,
        log: apply_log(raw.log),
        api,
        protect: apply_protect(raw.protect),
        compat: apply_compat(raw.compat)?,
    })
}

fn apply_compat(raw: Option<RawCompat>) -> Result<Compat, ConfigError> {
    let Some(raw) = raw else {
        return Ok(Compat::default());
    };
    let mut deny = Vec::new();
    for (index, row) in raw.deny.unwrap_or_default().into_iter().enumerate() {
        if row.implementation.is_empty() {
            return Err(ConfigError::invalid(
                "compat.deny implementation MUST be a non-empty string",
            )
            .key(format!("compat.deny[{index}].implementation")));
        }
        if row.software_version.is_empty() {
            return Err(ConfigError::invalid(
                "compat.deny software_version MUST be a non-empty string",
            )
            .key(format!("compat.deny[{index}].software_version")));
        }
        deny.push(CompatDeny {
            implementation: row.implementation,
            software_version: row.software_version,
        });
    }
    Ok(Compat { deny })
}

fn apply_site(index: usize, raw: RawSite) -> Result<Site, ConfigError> {
    let key = format!("sites[{index}]");
    let mut prefixes = Vec::new();
    for (pindex, prefix) in raw.prefixes.iter().enumerate() {
        prefixes.push(IpPrefix::parse(
            &format!("{key}.prefixes[{pindex}]"),
            prefix,
        )?);
    }
    let mut paths = Vec::new();
    for (pindex, path) in raw.paths.into_iter().enumerate() {
        paths.push(apply_path(&format!("{key}.paths[{pindex}]"), path)?);
    }
    let mut endpoints = Vec::new();
    for (eindex, endpoint) in raw.endpoints.into_iter().enumerate() {
        endpoints.push(apply_endpoint(
            &format!("{key}.endpoints[{eindex}]"),
            endpoint,
        )?);
    }
    let scheduler = match raw.scheduler {
        Some(scheduler) => Some(apply_scheduler(
            &format!("{key}.scheduler"),
            Some(scheduler),
        )?),
        None => None,
    };
    Ok(Site {
        name: raw.name,
        id: raw.id,
        prefixes,
        paths,
        endpoints,
        scheduler,
    })
}

fn apply_path(key: &str, raw: RawPath) -> Result<PathConfig, ConfigError> {
    let role = match raw.role.as_str() {
        "server" => PathRole::Server,
        "client" => PathRole::Client,
        other => {
            return Err(ConfigError::invalid_path_role(format!(
                "path role {other:?} is not allowed"
            ))
            .key(format!("{key}.role")));
        }
    };
    let underlay = match raw.underlay.as_deref().unwrap_or("udp") {
        "udp" => UnderlayKind::Udp,
        "tcp" => UnderlayKind::Tcp,
        other => {
            return Err(
                ConfigError::invalid(format!("underlay {other:?} is not allowed")).key(key),
            );
        }
    };
    let fallback = match raw.fallback.as_deref().unwrap_or("") {
        "" => Fallback::None,
        "tcp" => Fallback::Tcp,
        other => {
            return Err(
                ConfigError::invalid(format!("fallback {other:?} is not allowed")).key(key),
            );
        }
    };
    let listen = match raw.listen {
        Some(listen) => Some(ListenAddr::parse(&format!("{key}.listen"), &listen)?),
        None => None,
    };
    let remote = match raw.remote {
        Some(remote) => Some(ListenAddr::parse(&format!("{key}.remote"), &remote)?),
        None => None,
    };
    match role {
        PathRole::Server if listen.is_none() => {
            return Err(
                ConfigError::invalid_path_role("server path requires listen")
                    .key(format!("{key}.listen")),
            );
        }
        PathRole::Server if remote.is_some() => {
            return Err(
                ConfigError::invalid_path_role("server path MUST NOT set remote")
                    .key(format!("{key}.remote")),
            );
        }
        PathRole::Client if remote.is_none() => {
            return Err(
                ConfigError::invalid_path_role("client path requires remote")
                    .key(format!("{key}.remote")),
            );
        }
        PathRole::Client if listen.is_some() => {
            return Err(
                ConfigError::invalid_path_role("client path MUST NOT set listen")
                    .key(format!("{key}.listen")),
            );
        }
        _ => {}
    }
    Ok(PathConfig {
        name: raw.name,
        role,
        underlay,
        fallback,
        listen,
        remote,
    })
}

fn apply_endpoint(key: &str, raw: RawEndpoint) -> Result<Endpoint, ConfigError> {
    let kind = match raw.kind.as_str() {
        "loop" => EndpointKind::Loop,
        "sink" => EndpointKind::Sink,
        "generator" => EndpointKind::Generator,
        "tun" => EndpointKind::Tun,
        "tap" => EndpointKind::Tap,
        "proxy" => EndpointKind::Proxy,
        other => {
            return Err(
                ConfigError::invalid(format!("endpoint type {other:?} is not allowed")).key(key),
            );
        }
    };
    let mut addresses = Vec::new();
    for (index, address) in raw.addresses.iter().enumerate() {
        addresses.push(IpPrefix::parse(
            &format!("{key}.addresses[{index}]"),
            address,
        )?);
    }
    let generator = apply_generator(key, kind, &raw)?;
    let listen = match raw.listen {
        Some(listen) => Some(ListenAddr::parse(&format!("{key}.listen"), &listen)?),
        None => None,
    };
    let route_table = apply_route_table(key, kind, raw.route_table)?;
    let (device, faux) = apply_device(key, kind, raw.device)?;
    Ok(Endpoint {
        name: raw.name,
        kind,
        addresses,
        device,
        faux,
        precreated: raw.precreated.unwrap_or(false),
        listen,
        route_table,
        generator,
    })
}

fn apply_device(
    key: &str,
    kind: EndpointKind,
    raw: Option<RawDevice>,
) -> Result<(String, Option<FauxDevice>), ConfigError> {
    match raw {
        None => Ok((String::new(), None)),
        Some(RawDevice::Name(name)) => Ok((name, None)),
        Some(RawDevice::Faux(faux)) => {
            let faux_kind = match faux.kind.as_str() {
                "fauxtun" => FauxKind::Tun,
                "fauxtap" => FauxKind::Tap,
                other => {
                    return Err(ConfigError::invalid(format!(
                        "faux device type {other:?} is not allowed"
                    ))
                    .key(format!("{key}.device.type")));
                }
            };
            if faux_kind == FauxKind::Tun && kind != EndpointKind::Tun {
                return Err(ConfigError::invalid("fauxtun requires endpoint type tun")
                    .key(format!("{key}.device")));
            }
            if faux_kind == FauxKind::Tap && kind != EndpointKind::Tap {
                return Err(ConfigError::invalid("fauxtap requires endpoint type tap")
                    .key(format!("{key}.device")));
            }
            let match_mode = match faux.match_mode.as_deref() {
                None | Some("ordered") => FauxMatch::Ordered,
                Some("set") => FauxMatch::Set,
                Some(other) => {
                    return Err(ConfigError::invalid(format!(
                        "faux match {other:?} is not ordered or set"
                    ))
                    .key(format!("{key}.device.match")));
                }
            };
            let mtu = faux.mtu.unwrap_or(1500);
            if mtu < 576 {
                return Err(ConfigError::invalid("faux mtu is below the 576 floor")
                    .key(format!("{key}.device.mtu"))
                    .value(mtu.to_string()));
            }
            Ok((
                String::new(),
                Some(FauxDevice {
                    kind: faux_kind,
                    inject: faux.inject,
                    capture: faux.capture,
                    expect: faux.expect,
                    match_mode,
                    mtu,
                    mac: faux.mac,
                }),
            ))
        }
    }
}

fn apply_generator(
    key: &str,
    kind: EndpointKind,
    raw: &RawEndpoint,
) -> Result<Option<GeneratorSettings>, ConfigError> {
    let present = raw.packet_size.is_some()
        || raw.rate_pps.is_some()
        || raw.family.is_some()
        || raw.count.is_some();
    if kind != EndpointKind::Generator {
        if present {
            return Err(ConfigError::invalid_generator(
                "generator keys are valid only on a generator endpoint",
            )
            .key(key.to_string()));
        }
        return Ok(None);
    }
    let defaults = GeneratorSettings::default();
    let family = match raw.family.as_deref() {
        None => defaults.family,
        Some("ipv4") => GeneratorFamily::Ipv4,
        Some("ipv6") => GeneratorFamily::Ipv6,
        Some("both") => GeneratorFamily::Both,
        Some(other) => {
            return Err(
                ConfigError::invalid_generator("family is not ipv4, ipv6, or both")
                    .key(format!("{key}.family"))
                    .value(other),
            );
        }
    };
    let packet_size = match raw.packet_size {
        None => defaults.packet_size,
        Some(value) => u32::try_from(value).map_err(|_| {
            ConfigError::invalid_generator("packet_size is out of range")
                .key(format!("{key}.packet_size"))
                .value(value.to_string())
        })?,
    };
    let minimum = u64::from(family.min_packet_size());
    if u64::from(packet_size) < minimum || packet_size > GeneratorSettings::MTU {
        return Err(ConfigError::invalid_generator(
            "packet_size is outside the family minimum and endpoint MTU",
        )
        .key(format!("{key}.packet_size"))
        .value(packet_size.to_string()));
    }
    let rate_pps = raw.rate_pps.unwrap_or(defaults.rate_pps);
    if rate_pps < 1 {
        return Err(
            ConfigError::invalid_generator("rate_pps MUST be at least 1")
                .key(format!("{key}.rate_pps"))
                .value(rate_pps.to_string()),
        );
    }
    Ok(Some(GeneratorSettings {
        packet_size,
        rate_pps,
        family,
        count: raw.count.unwrap_or(defaults.count),
    }))
}

fn apply_route_table(
    key: &str,
    kind: EndpointKind,
    raw: Option<serde_json::Value>,
) -> Result<Option<RouteTable>, ConfigError> {
    match (kind, raw) {
        (EndpointKind::Tun, None) => Ok(Some(RouteTable::default())),
        (EndpointKind::Tun, Some(value)) => {
            parse_route_table(&format!("{key}.route_table"), &value).map(Some)
        }
        (_, None) => Ok(None),
        (_, Some(_)) => Err(ConfigError::invalid_route_table(
            "route_table is valid only on a tun endpoint",
        )
        .key(format!("{key}.route_table"))),
    }
}

fn parse_route_table(key: &str, value: &serde_json::Value) -> Result<RouteTable, ConfigError> {
    match value {
        serde_json::Value::Number(number) => {
            let Some(id) = number.as_u64() else {
                return Err(
                    ConfigError::invalid_route_table("route_table number is out of range")
                        .key(key.to_string()),
                );
            };
            if id > u64::from(u32::MAX) {
                return Err(
                    ConfigError::invalid_route_table("route_table number is out of range")
                        .key(key.to_string())
                        .value(id.to_string()),
                );
            }
            Ok(RouteTable::Id(id as u32))
        }
        serde_json::Value::String(name) if route_table_name_valid(name) => {
            Ok(RouteTable::Name(name.clone()))
        }
        other => Err(ConfigError::invalid_route_table(
            "route_table is not a Linux table name or number",
        )
        .key(key.to_string())
        .value(other.to_string())),
    }
}

fn route_table_name_valid(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-'))
}

fn apply_scheduler(key: &str, raw: Option<RawScheduler>) -> Result<Scheduler, ConfigError> {
    let Some(raw) = raw else {
        return Ok(Scheduler::default());
    };
    let redundancy = match raw.redundancy.as_deref().unwrap_or("n") {
        "n" => Redundancy::N,
        "n+1" => Redundancy::NPlus1,
        "n+m" => Redundancy::NPlusM,
        other => {
            return Err(
                ConfigError::invalid(format!("redundancy {other:?} is not allowed")).key(key),
            );
        }
    };
    // `m` is allowed only with `n+m`, where it is required. `n` implies 0.
    // `n+1` implies 1. Supplying `m` with `n` or `n+1` is an error.
    let m = match (raw.m, redundancy) {
        (Some(_), Redundancy::N | Redundancy::NPlus1) => {
            return Err(ConfigError::invalid(format!(
                "m is allowed only with redundancy n+m, not {}",
                redundancy.as_str()
            ))
            .key(format!("{key}.m")));
        }
        (Some(m), Redundancy::NPlusM) => m,
        (None, Redundancy::N) => 0,
        (None, Redundancy::NPlus1) => 1,
        (None, Redundancy::NPlusM) => {
            return Err(ConfigError::invalid("redundancy n+m requires m").key(format!("{key}.m")));
        }
    };
    Ok(Scheduler {
        redundancy,
        m,
        adaptive: raw.adaptive.unwrap_or(true),
    })
}

fn apply_mtu(raw: Option<RawMtu>) -> Result<Mtu, ConfigError> {
    let defaults = Mtu::default();
    let Some(raw) = raw else {
        return Ok(defaults);
    };
    Ok(Mtu {
        max: raw.max.unwrap_or(defaults.max),
        probe_interval: parse_optional_duration(
            "mtu.probe_interval",
            raw.probe_interval.as_deref(),
            defaults.probe_interval,
        )?,
        change_min_interval: parse_optional_duration(
            "mtu.change_min_interval",
            raw.change_min_interval.as_deref(),
            defaults.change_min_interval,
        )?,
        increase_hold: parse_optional_duration(
            "mtu.increase_hold",
            raw.increase_hold.as_deref(),
            defaults.increase_hold,
        )?,
        floor_ipv6: raw.floor_ipv6.unwrap_or(defaults.floor_ipv6),
        floor_ipv4: raw.floor_ipv4.unwrap_or(defaults.floor_ipv4),
    })
}

fn apply_frag(raw: Option<RawFrag>) -> Result<Frag, ConfigError> {
    let defaults = Frag::default();
    let Some(raw) = raw else {
        return Ok(defaults);
    };
    Ok(Frag {
        reassembly_timeout: parse_optional_duration(
            "frag.reassembly_timeout",
            raw.reassembly_timeout.as_deref(),
            defaults.reassembly_timeout,
        )?,
        reassembly_max_bytes: raw
            .reassembly_max_bytes
            .unwrap_or(defaults.reassembly_max_bytes),
    })
}

fn apply_log(raw: Option<RawLog>) -> Log {
    let defaults = Log::default();
    let Some(raw) = raw else {
        return defaults;
    };
    Log {
        level: raw.level.unwrap_or(defaults.level),
        format: raw.format.unwrap_or(defaults.format),
        ring_size: raw.ring_size.unwrap_or(defaults.ring_size),
        subsystems: raw.subsystems.unwrap_or(defaults.subsystems),
    }
}

fn apply_api(raw: Option<RawApi>, top_state_dir: Option<&str>) -> Result<Api, ConfigError> {
    let mut defaults = Api::default();
    defaults.tls.state_dir = tls_state_dir_default(top_state_dir);
    let Some(raw) = raw else {
        return Ok(defaults);
    };
    let listeners = match raw.listeners {
        Some(listeners) => {
            let mut out = Vec::new();
            for (index, listener) in listeners.into_iter().enumerate() {
                out.push(ApiListener {
                    address: ListenAddr::parse(
                        &format!("api.listeners[{index}].address"),
                        &listener.address,
                    )?,
                    tls: listener.tls.unwrap_or(false),
                });
            }
            out
        }
        None => defaults.listeners,
    };
    let allow = match raw.allow {
        Some(allow) => {
            let mut out = Vec::new();
            for (index, prefix) in allow.iter().enumerate() {
                out.push(IpPrefix::parse(&format!("api.allow[{index}]"), prefix)?);
            }
            out
        }
        None => defaults.allow,
    };
    Ok(Api {
        listeners,
        allow,
        tls: apply_tls(raw.tls, top_state_dir)?,
        history: apply_history(raw.history)?,
    })
}

fn tls_state_dir_default(top_state_dir: Option<&str>) -> String {
    top_state_dir
        .unwrap_or(crate::statedir::SYSTEM_STATE_DIR)
        .to_string()
}

fn apply_tls(raw: Option<RawTls>, top_state_dir: Option<&str>) -> Result<ApiTls, ConfigError> {
    let defaults = ApiTls::default();
    let default_dir = tls_state_dir_default(top_state_dir);
    let Some(raw) = raw else {
        return Ok(ApiTls {
            state_dir: default_dir,
            ..defaults
        });
    };
    let state_dir = raw.state_dir.unwrap_or(default_dir);
    Ok(ApiTls {
        cert_file: raw.cert_file.unwrap_or(defaults.cert_file),
        key_file: raw.key_file.unwrap_or(defaults.key_file),
        state_dir,
        self_signed_hosts: raw.self_signed_hosts.unwrap_or(defaults.self_signed_hosts),
    })
}

fn apply_history(raw: Option<RawHistory>) -> Result<ApiHistory, ConfigError> {
    let defaults = ApiHistory::default();
    let Some(raw) = raw else {
        return Ok(defaults);
    };
    if raw.window.is_some() && raw.max_bytes.is_some() {
        return Err(ConfigError::history_window_and_cap(
            raw.window.as_deref().unwrap_or(""),
            raw.max_bytes.unwrap_or(0),
        ));
    }
    let (window, max_bytes) = if let Some(max_bytes) = raw.max_bytes {
        (None, Some(max_bytes))
    } else if let Some(window) = raw.window.as_deref() {
        (Some(parse_duration("api.history.window", window)?), None)
    } else {
        (defaults.window, None)
    };
    Ok(ApiHistory {
        interval: parse_optional_duration(
            "api.history.interval",
            raw.interval.as_deref(),
            defaults.interval,
        )?,
        window,
        max_bytes,
        persist: raw.persist.unwrap_or(defaults.persist),
        disk_dir: raw.disk_dir.unwrap_or(defaults.disk_dir),
        disk_max_bytes: raw.disk_max_bytes.unwrap_or(defaults.disk_max_bytes),
    })
}

fn apply_protect(raw: Option<RawProtect>) -> Protect {
    let defaults = Protect::default();
    let Some(raw) = raw else {
        return defaults;
    };
    Protect {
        auth: apply_plugin(raw.auth, defaults.auth),
        crypto: apply_plugin(raw.crypto, defaults.crypto),
    }
}

fn apply_plugin(raw: Option<RawPlugin>, defaults: PluginPlaceholder) -> PluginPlaceholder {
    let Some(raw) = raw else {
        return defaults;
    };
    PluginPlaceholder {
        enabled: raw.enabled.unwrap_or(defaults.enabled),
        scheme: raw.scheme.unwrap_or(defaults.scheme),
    }
}

fn parse_optional_duration(
    key: &str,
    value: Option<&str>,
    default: std::time::Duration,
) -> Result<std::time::Duration, ConfigError> {
    match value {
        Some(value) => parse_duration(key, value),
        None => Ok(default),
    }
}

fn semantic_checks(config: &Config, base: Option<&Path>) -> Result<(), ConfigError> {
    unique_names("sites", config.sites.iter().map(|site| site.name.as_str()))?;
    unique_site_ids(config)?;
    local_site_id_conflicts(config)?;
    unique_names(
        "endpoints",
        config
            .endpoints
            .iter()
            .map(|endpoint| endpoint.name.as_str()),
    )?;
    for (index, site) in config.sites.iter().enumerate() {
        if site.id == 0 {
            return Err(ConfigError::invalid_site_id("site id 0 is reserved")
                .key(format!("sites[{index}].id")));
        }
        unique_names(
            &format!("sites[{index}].paths"),
            site.paths.iter().map(|path| path.name.as_str()),
        )?;
        unique_names(
            &format!("sites[{index}].endpoints"),
            site.endpoints.iter().map(|endpoint| endpoint.name.as_str()),
        )?;
        check_scheduler(
            &format!("sites[{index}].scheduler"),
            site.scheduler.as_ref(),
        )?;
        for (pindex, path) in site.paths.iter().enumerate() {
            if path.underlay == UnderlayKind::Tcp && path.fallback == Fallback::Tcp {
                return Err(ConfigError::invalid(
                    "fallback tcp is only valid when underlay is udp",
                )
                .key(format!("sites[{index}].paths[{pindex}].fallback")));
            }
        }
        for (eindex, endpoint) in site.endpoints.iter().enumerate() {
            let key = format!("sites[{index}].endpoints[{eindex}]");
            check_precreated_device(&key, endpoint)?;
            check_faux_device(&key, endpoint, base)?;
        }
    }
    for (index, endpoint) in config.endpoints.iter().enumerate() {
        let key = format!("endpoints[{index}]");
        check_precreated_device(&key, endpoint)?;
        check_faux_device(&key, endpoint, base)?;
    }
    check_scheduler("scheduler", Some(&config.scheduler))?;
    check_history(&config.api.history)?;
    if config.api.tls.cert_file.is_empty() != config.api.tls.key_file.is_empty() {
        return Err(ConfigError::tls_mismatch(
            &config.api.tls.cert_file,
            &config.api.tls.key_file,
        ));
    }
    Ok(())
}

fn check_precreated_device(key: &str, endpoint: &Endpoint) -> Result<(), ConfigError> {
    if !endpoint.precreated {
        return Ok(());
    }
    if endpoint.faux.is_some() {
        return Err(ConfigError::invalid("faux device must not set precreated")
            .key(format!("{key}.device")));
    }
    if !matches!(endpoint.kind, EndpointKind::Tun | EndpointKind::Tap) {
        return Ok(());
    }
    if endpoint.device.is_empty() {
        return Err(
            ConfigError::invalid("pre-created TUN or TAP requires a non-empty device")
                .key(format!("{key}.device")),
        );
    }
    Ok(())
}

fn check_faux_device(
    key: &str,
    endpoint: &Endpoint,
    base: Option<&Path>,
) -> Result<(), ConfigError> {
    let Some(faux) = &endpoint.faux else {
        return Ok(());
    };
    check_faux_inject(
        &format!("{key}.device.inject"),
        &faux.inject,
        base,
        faux.kind,
        faux.match_mode,
    )
}

fn check_faux_inject(
    key: &str,
    inject: &str,
    base: Option<&Path>,
    kind: FauxKind,
    match_mode: FauxMatch,
) -> Result<(), ConfigError> {
    let path = resolve_inject_path(inject, base).ok_or_else(|| {
        ConfigError::invalid(format!("missing {} inject file {inject}", kind.as_str()))
            .key(key)
            .value(inject)
    })?;
    let text = fs::read_to_string(&path).map_err(|err| {
        ConfigError::invalid(format!(
            "read {} inject {}: {err}",
            kind.as_str(),
            path.display()
        ))
        .key(key)
    })?;
    let mut last = None;
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let row: Value = serde_json::from_str(line).map_err(|err| {
            ConfigError::invalid(format!(
                "{} inject line {} ({}): {err}",
                kind.as_str(),
                index + 1,
                match_mode.as_str()
            ))
            .key(key)
        })?;
        let Some(t_us) = row.get("t_us").and_then(Value::as_u64) else {
            return Err(
                ConfigError::invalid("faux inject t_us MUST be a non-negative integer").key(key),
            );
        };
        if last.is_some_and(|prev| t_us < prev) {
            return Err(ConfigError::faux_script_order(key, index));
        }
        last = Some(t_us);
    }
    Ok(())
}

fn resolve_inject_path(inject: &str, base: Option<&Path>) -> Option<std::path::PathBuf> {
    let given = Path::new(inject);
    let path = if given.is_absolute() {
        given.to_path_buf()
    } else {
        // Relative paths resolve against the config directory only.
        // The process working directory is never consulted.
        base?.join(inject)
    };
    path.is_file().then_some(path)
}

/// Rewrite relative faux `inject`, `capture`, and `expect` paths.
/// Absolute paths stay as written. The process working directory is not used.
fn resolve_faux_paths(config: &mut Config, base: &Path) {
    resolve_endpoint_faux_paths(&mut config.endpoints, base);
    for site in &mut config.sites {
        resolve_endpoint_faux_paths(&mut site.endpoints, base);
    }
}

fn resolve_endpoint_faux_paths(endpoints: &mut [crate::model::Endpoint], base: &Path) {
    for endpoint in endpoints {
        let Some(faux) = endpoint.faux.as_mut() else {
            continue;
        };
        faux.inject = resolve_faux_path(base, &faux.inject);
        faux.capture = resolve_faux_path(base, &faux.capture);
        if let Some(expect) = faux.expect.as_mut() {
            *expect = resolve_faux_path(base, expect);
        }
    }
}

fn resolve_faux_path(base: &Path, path: &str) -> String {
    if path.is_empty() || Path::new(path).is_absolute() {
        return path.to_string();
    }
    base.join(path).to_string_lossy().into_owned()
}

fn check_history(history: &ApiHistory) -> Result<(), ConfigError> {
    match (history.window, history.max_bytes) {
        (Some(_), None) | (None, Some(_)) => Ok(()),
        (Some(_), Some(max_bytes)) => Err(ConfigError::history_window_and_cap("window", max_bytes)),
        (None, None) => Err(ConfigError::invalid(
            "api.history requires exactly one of window or max_bytes",
        )
        .key("api.history")),
    }
}

fn check_scheduler(key: &str, scheduler: Option<&Scheduler>) -> Result<(), ConfigError> {
    let Some(scheduler) = scheduler else {
        return Ok(());
    };
    let ok = match scheduler.redundancy {
        Redundancy::N => scheduler.m == 0,
        Redundancy::NPlus1 => scheduler.m == 1,
        Redundancy::NPlusM => scheduler.m >= 2,
    };
    if ok {
        Ok(())
    } else {
        Err(ConfigError::invalid(format!(
            "redundancy {} is incompatible with m {}",
            scheduler.redundancy.as_str(),
            scheduler.m
        ))
        .key(key))
    }
}

fn local_site_id_conflicts(config: &Config) -> Result<(), ConfigError> {
    for (index, site) in config.sites.iter().enumerate() {
        if site.id == config.site_id {
            return Err(ConfigError::local_site_id_conflict(format!(
                "sites[{index}].id equals local site_id {}",
                config.site_id
            ))
            .key(format!("sites[{index}].id"))
            .value(site.id.to_string()));
        }
    }
    Ok(())
}

fn unique_site_ids(config: &Config) -> Result<(), ConfigError> {
    let mut seen = BTreeSet::new();
    for (index, site) in config.sites.iter().enumerate() {
        if !seen.insert(site.id) {
            return Err(
                ConfigError::invalid_site_id(format!("duplicate site id {}", site.id))
                    .key(format!("sites[{index}].id"))
                    .value(site.id.to_string()),
            );
        }
    }
    Ok(())
}

fn unique_names<'a>(key: &str, names: impl Iterator<Item = &'a str>) -> Result<(), ConfigError> {
    let mut seen = BTreeSet::new();
    for name in names {
        if !seen.insert(name.to_string()) {
            return Err(
                ConfigError::invalid(format!("duplicate name {name:?}")).key(key.to_string())
            );
        }
    }
    Ok(())
}
