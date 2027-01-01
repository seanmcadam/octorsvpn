// SPDX-License-Identifier: GPL-2.0-only

//! Open configured paths and endpoints and pump the M10 site loop.
//!
//! Tokio stays in the binary. This module is synchronous: the daemon
//! calls [`Runtime::tick`] from its signal loop.

use std::sync::Arc;

use octorsvpn_compat::DenyRow;
use octorsvpn_config::{
    Config, Endpoint as ConfigEndpoint, PathRole, Redundancy as ConfigRedundancy, UnderlayKind,
    load_str,
};
use octorsvpn_core::{
    Clock, Family, Handshake, HandshakeConfig, HandshakePath, LivePath, LivenessConfig, Path,
    PathError, PathIds, Redundancy, SiteEndpoint, SiteLoop, load_or_create, random_session,
    random_u64,
};
use octorsvpn_endpoint::{Endpoint, OpenedEndpoint, open_config_endpoints};
use octorsvpn_metrics::Registry;
use octorsvpn_underlay::{PathRole as UnderlayRole, PlainProtector, UdpUnderlay};

/// Adapter from the M6 endpoint trait to the site loop.
struct LiveEndpoint {
    inner: Box<dyn Endpoint>,
}

impl SiteEndpoint for LiveEndpoint {
    fn read_packet(&mut self) -> Option<Vec<u8>> {
        self.inner.read_packet()
    }

    fn write_packet(&mut self, packet: &[u8]) -> bool {
        self.inner.write_packet(packet).is_ok()
    }

    fn finish(&mut self) -> Result<(), String> {
        self.inner.finish()
    }
}

struct BoundPath {
    underlay: UdpUnderlay,
    site: usize,
    index: usize,
}

/// Opened sites, loose endpoints, and UDP sockets.
pub struct Runtime {
    sites: Vec<SiteLoop>,
    paths: Vec<BoundPath>,
    loose: Vec<OpenedEndpoint>,
    clock: Arc<dyn Clock>,
    registry: Arc<Registry>,
    state_dir: Option<String>,
    logger: Option<octorsvpn_log::Logger>,
}

impl Runtime {
    /// Empty runtime. `run` with no config uses this: no paths.
    pub fn empty(
        registry: Arc<Registry>,
        clock: Arc<dyn Clock>,
        _version: impl Into<String>,
    ) -> Self {
        Self {
            sites: Vec::new(),
            paths: Vec::new(),
            loose: Vec::new(),
            clock,
            registry,
            state_dir: None,
            logger: None,
        }
    }

    /// Open every configured path and endpoint.
    ///
    /// Top-level endpoints join the first site that has paths and no
    /// site endpoints of its own. Otherwise they stay loose, matching M6.
    pub fn open(
        config: &Config,
        registry: Arc<Registry>,
        clock: Arc<dyn Clock>,
        version: impl Into<String>,
        state_dir: Option<String>,
    ) -> Result<Self, String> {
        Self::open_with_logger(config, registry, clock, version, state_dir, None)
    }

    /// Open paths and endpoints, attaching `logger` to devices that emit
    /// catalog records (`OVPN-W9004` for fauxtun).
    pub fn open_with_logger(
        config: &Config,
        registry: Arc<Registry>,
        clock: Arc<dyn Clock>,
        version: impl Into<String>,
        state_dir: Option<String>,
        logger: Option<octorsvpn_log::Logger>,
    ) -> Result<Self, String> {
        let version = version.into();
        let mut runtime = Self::empty(Arc::clone(&registry), Arc::clone(&clock), version.clone());
        runtime.state_dir = state_dir.clone();
        runtime.logger = logger.clone();

        let needs_paths = config.sites.iter().any(|site| !site.paths.is_empty());
        let node_id = if needs_paths {
            let dir = state_dir
                .as_deref()
                .ok_or_else(|| "runtime: state_dir is required to open paths".to_string())?;
            load_or_create(dir)?
        } else {
            [1u8; 16]
        };

        let deny: Vec<DenyRow> = config
            .compat
            .deny
            .iter()
            .map(|row| DenyRow {
                implementation: row.implementation.clone(),
                software_version: row.software_version.clone(),
            })
            .collect();

        let mut ids = PathIds::new();
        let mut claimed_top = false;
        for site_cfg in &config.sites {
            let mut live_paths = Vec::new();
            let site_index = runtime.sites.len();
            let session = if site_cfg.paths.is_empty() {
                1
            } else {
                random_session()?
            };
            for path_cfg in &site_cfg.paths {
                if path_cfg.underlay != UnderlayKind::Udp {
                    return Err(format!(
                        "path {}: TCP underlay waits for M17",
                        path_cfg.name
                    ));
                }
                let listen = path_cfg.listen.as_ref().map(|addr| addr.socket);
                let remote = path_cfg.remote.as_ref().map(|addr| addr.socket);
                let role = match path_cfg.role {
                    PathRole::Server => UnderlayRole::Server,
                    PathRole::Client => UnderlayRole::Client,
                };
                let underlay = UdpUnderlay::open(role, listen, remote)
                    .map_err(|err| format!("path {}: {err}", path_cfg.name))?;
                underlay
                    .set_nonblocking(true)
                    .map_err(|err| format!("path {}: {err}", path_cfg.name))?;
                underlay
                    .set_buffer_bytes(1 << 20)
                    .map_err(|err| format!("path {}: {err}", path_cfg.name))?;
                let family = match underlay.family() {
                    octorsvpn_underlay::Family::Ipv4 => Family::Ipv4,
                    octorsvpn_underlay::Family::Ipv6 => Family::Ipv6,
                };
                let path_id = ids.assign();
                let path = Path::new(
                    &registry,
                    path_id,
                    path_cfg.name.clone(),
                    session,
                    family,
                    underlay.link_mtu(),
                )?;
                let mut hs_cfg = HandshakeConfig::new(
                    config.site_id,
                    node_id,
                    random_u64()?,
                    session,
                    path_id,
                    version.clone(),
                )?;
                hs_cfg.deny = deny.clone();
                let handshake = Handshake::with_embedded_table(hs_cfg)?;
                let hp = HandshakePath::new(&registry, path, handshake)?;
                let live_cfg = LivenessConfig {
                    mtu_max: config.mtu.max,
                    probe_interval: config.mtu.probe_interval,
                    ..LivenessConfig::default()
                };
                let live = LivePath::new(&registry, hp, live_cfg)?;
                let index = live_paths.len();
                live_paths.push(live);
                runtime.paths.push(BoundPath {
                    underlay,
                    site: site_index,
                    index,
                });
            }

            let mut endpoint_cfgs = site_cfg.endpoints.clone();
            if endpoint_cfgs.is_empty()
                && !claimed_top
                && !config.endpoints.is_empty()
                && !live_paths.is_empty()
            {
                endpoint_cfgs = config.endpoints.clone();
                claimed_top = true;
            }
            let endpoints = open_site_endpoints(
                &endpoint_cfgs,
                Arc::clone(&clock),
                &registry,
                logger.clone(),
            )?;
            let sched = config.scheduler_for_site(site_cfg);
            let (redundancy, m) = site_redundancy(sched.redundancy, sched.m);
            let site = SiteLoop::open_adaptive(
                &registry,
                site_cfg.name.clone(),
                live_paths,
                endpoints,
                redundancy,
                m,
                sched.adaptive,
            )?;
            runtime.sites.push(site);
        }

        if !claimed_top {
            let mut loose_cfg = config.clone();
            loose_cfg.sites.clear();
            runtime.loose = open_config_endpoints(&loose_cfg, clock, &registry)?;
            if let Some(logger) = logger {
                for item in &mut runtime.loose {
                    item.endpoint.attach_logger(logger.clone());
                }
            }
        }

        Ok(runtime)
    }

    /// Start client paths. Server paths start on the first datagram.
    pub fn start_clients(&mut self) -> Result<(), String> {
        for i in 0..self.paths.len() {
            if self.paths[i].underlay.role() != UnderlayRole::Client {
                continue;
            }
            let site = self.paths[i].site;
            let index = self.paths[i].index;
            if let Some(io) = self.sites[site]
                .start_path(index, self.clock.as_ref())
                .map_err(|err| format!("start path: {err:?}"))?
            {
                send_all(&self.paths[i].underlay, &io.datagrams)?;
            }
        }
        Ok(())
    }

    /// One poll: receive, timers, endpoint packets, sends.
    pub fn tick(&mut self) -> Result<(), String> {
        for i in 0..self.paths.len() {
            let site = self.paths[i].site;
            let index = self.paths[i].index;
            loop {
                let datagram = match self.paths[i].underlay.try_recv() {
                    Ok(item) => item,
                    Err(octorsvpn_underlay::UnderlayError::Io(err))
                        if err.kind() == std::io::ErrorKind::ConnectionRefused
                            || err.kind() == std::io::ErrorKind::ConnectionReset =>
                    {
                        None
                    }
                    Err(err) => return Err(format!("recv: {err}")),
                };
                let Some(raw) = datagram else {
                    break;
                };
                let opened = match PlainProtector.open(&raw) {
                    Ok(bytes) => bytes,
                    Err(_) => continue,
                };
                if self.paths[i].underlay.role() == UnderlayRole::Server
                    && !self.sites[site].started(index)
                    && let Some(io) = self.sites[site]
                        .start_path(index, self.clock.as_ref())
                        .map_err(|err| format!("start server: {err:?}"))?
                {
                    send_all(&self.paths[i].underlay, &io.datagrams)?;
                }
                match self.sites[site].on_datagram(
                    &self.registry,
                    self.clock.as_ref(),
                    index,
                    &opened,
                ) {
                    Ok(io) => self.send_path(i, &io.datagrams)?,
                    Err(PathError::Decode(_)) => {}
                    Err(err) => return Err(format!("path datagram: {err:?}")),
                }
                self.log_path_events(site);
                self.log_site_state(site);
            }
        }
        for path_index in 0..self.paths.len() {
            if let Ok(Some(link_mtu)) = self.paths[path_index].underlay.refresh_link_mtu() {
                let site = self.paths[path_index].site;
                let index = self.paths[path_index].index;
                let datagrams = self.sites[site].paths_mut()[index]
                    .note_link_mtu(&self.registry, self.clock.as_ref(), link_mtu)
                    .map_err(|err| format!("link mtu: {err:?}"))?;
                self.send_path(path_index, &datagrams)?;
            }
        }
        for site_index in 0..self.sites.len() {
            let ios = self.sites[site_index]
                .poll(&self.registry, self.clock.as_ref())
                .map_err(|err| format!("site poll: {err:?}"))?;
            for io in ios {
                if let Some(path_index) = self
                    .paths
                    .iter()
                    .position(|item| item.site == site_index && item.index == io.path)
                {
                    self.send_path(path_index, &io.datagrams)?;
                }
            }
            self.log_path_events(site_index);
            self.log_site_state(site_index);
        }
        Ok(())
    }

    /// Send already-built datagrams on one path. Tests use this to force
    /// the too-big branch without waiting for the next poll.
    pub fn send_path_datagrams(
        &mut self,
        path_index: usize,
        datagrams: &[Vec<u8>],
    ) -> Result<(), String> {
        if path_index >= self.paths.len() {
            return Err("path index out of range".to_string());
        }
        self.send_path(path_index, datagrams)
    }

    /// Lower only the underlay send cap. The next oversized send reports
    /// `EMSGSIZE` and re-probes.
    pub fn shrink_underlay_mtu(&mut self, path_index: usize, link_mtu: u32) -> Result<(), String> {
        if path_index >= self.paths.len() {
            return Err("path index out of range".to_string());
        }
        let _ = self.paths[path_index].underlay.apply_link_mtu(link_mtu);
        Ok(())
    }

    /// Apply a local link MTU and re-probe. Tests use this when the
    /// interface MTU changes under a running path.
    pub fn apply_path_link_mtu(&mut self, path_index: usize, link_mtu: u32) -> Result<(), String> {
        if path_index >= self.paths.len() {
            return Err("path index out of range".to_string());
        }
        let _ = self.paths[path_index].underlay.apply_link_mtu(link_mtu);
        let site = self.paths[path_index].site;
        let index = self.paths[path_index].index;
        let datagrams = self.sites[site].paths_mut()[index]
            .note_link_mtu(&self.registry, self.clock.as_ref(), link_mtu)
            .map_err(|err| format!("link mtu: {err:?}"))?;
        self.send_path(path_index, &datagrams)
    }

    fn send_path(&mut self, path_index: usize, datagrams: &[Vec<u8>]) -> Result<(), String> {
        for datagram in datagrams {
            let sealed = PlainProtector
                .seal(datagram)
                .map_err(|err| format!("seal: {err:?}"))?;
            match self.paths[path_index].underlay.send(&sealed) {
                Ok(()) => {}
                Err(octorsvpn_underlay::UnderlayError::TooBig { .. }) => {
                    let site = self.paths[path_index].site;
                    let index = self.paths[path_index].index;
                    let retry = self.sites[site].paths_mut()[index]
                        .note_too_big(&self.registry, self.clock.as_ref())
                        .map_err(|err| format!("too big: {err:?}"))?;
                    for probe in retry {
                        if let Ok(sealed_probe) = PlainProtector.seal(&probe) {
                            let _ = self.paths[path_index].underlay.send(&sealed_probe);
                        }
                    }
                }
                Err(_) => {}
            }
        }
        Ok(())
    }

    fn log_path_events(&mut self, site_index: usize) {
        let Some(logger) = self.logger.clone() else {
            for path in self.sites[site_index].paths_mut() {
                let _ = path.events();
            }
            return;
        };
        for path in self.sites[site_index].paths_mut() {
            let name = path.handshake_path().path().name().to_string();
            for event in path.events() {
                match event.kind {
                    octorsvpn_core::PathEventKind::MtuChanged => {
                        let (direction, mtu) = path.last_mtu_change().unwrap_or(("tx", 0));
                        let _ = logger.emit_catalog(
                            octorsvpn_log::Level::Notice,
                            "OVPN-N5007",
                            octorsvpn_log::Fields::new()
                                .path(name.clone())
                                .extra("direction", direction)
                                .extra("mtu", mtu.to_string()),
                        );
                    }
                    octorsvpn_core::PathEventKind::MtuProbeFailed => {
                        let _ = logger.emit_catalog(
                            octorsvpn_log::Level::Warning,
                            "OVPN-W5008",
                            octorsvpn_log::Fields::new().path(name.clone()),
                        );
                    }
                    _ => {}
                }
            }
        }
    }

    fn log_site_state(&mut self, site_index: usize) {
        let Some(change) = self.sites[site_index].take_site_state_change() else {
            return;
        };
        let Some(logger) = &self.logger else {
            return;
        };
        let site = self.sites[site_index].name().to_string();
        let _ = logger.emit_catalog(
            octorsvpn_log::Level::Warning,
            "OVPN-W5006",
            octorsvpn_log::Fields::new()
                .site(site)
                .extra("from", change.from)
                .extra("to", change.to),
        );
    }

    /// Close catalog 0 once per Up, Hello, or Connecting path.
    pub fn shutdown(&mut self) -> Result<(), String> {
        for site_index in 0..self.sites.len() {
            let ios = self.sites[site_index]
                .close(&self.registry, self.clock.as_ref())
                .map_err(|err| format!("site close: {err:?}"))?;
            for io in ios {
                if let Some(bound) = self
                    .paths
                    .iter()
                    .find(|item| item.site == site_index && item.index == io.path)
                {
                    send_underlay_best_effort(&bound.underlay, &io.datagrams);
                }
            }
        }
        self.finish_endpoints()
    }

    /// Flush fauxtun capture files and check optional expect files.
    pub fn finish_endpoints(&mut self) -> Result<(), String> {
        for site in &mut self.sites {
            site.finish_endpoints()?;
        }
        for item in &mut self.loose {
            item.endpoint.finish()?;
        }
        Ok(())
    }

    /// Directory used for `node.id`.
    pub fn state_dir(&self) -> Option<&str> {
        self.state_dir.as_deref()
    }

    /// True when every opened path is Down.
    pub fn all_paths_down(&self) -> bool {
        self.sites.iter().all(|site| {
            site.paths()
                .iter()
                .all(|path| path.state() == octorsvpn_core::PathState::Down)
        })
    }

    /// Opened site loops.
    pub fn sites(&self) -> &[SiteLoop] {
        &self.sites
    }

    /// Loose endpoints opened when no site claimed them.
    pub fn loose(&self) -> &[OpenedEndpoint] {
        &self.loose
    }
}

fn site_redundancy(redundancy: ConfigRedundancy, m: u32) -> (Redundancy, Option<u32>) {
    match redundancy {
        ConfigRedundancy::N => (Redundancy::N, None),
        ConfigRedundancy::NPlus1 => (Redundancy::NPlus1, None),
        ConfigRedundancy::NPlusM => (Redundancy::NPlusM, Some(m)),
    }
}

fn open_site_endpoints(
    list: &[ConfigEndpoint],
    clock: Arc<dyn Clock>,
    registry: &Registry,
    logger: Option<octorsvpn_log::Logger>,
) -> Result<Vec<Box<dyn SiteEndpoint>>, String> {
    if list.is_empty() {
        return Ok(Vec::new());
    }
    let mut config = load_str(r#"{"site_id":1}"#).map_err(|err| err.to_string())?;
    config.endpoints = list.to_vec();
    let opened = open_config_endpoints(&config, clock, registry)?;
    Ok(opened
        .into_iter()
        .map(|mut item| {
            if let Some(logger) = logger.clone() {
                item.endpoint.attach_logger(logger);
            }
            Box::new(LiveEndpoint {
                inner: item.endpoint,
            }) as Box<dyn SiteEndpoint>
        })
        .collect())
}

fn send_all(underlay: &UdpUnderlay, datagrams: &[Vec<u8>]) -> Result<(), String> {
    for datagram in datagrams {
        let sealed = PlainProtector
            .seal(datagram)
            .map_err(|err| format!("seal: {err:?}"))?;
        underlay
            .send(&sealed)
            .map_err(|err| format!("send: {err}"))?;
    }
    Ok(())
}

fn send_underlay_best_effort(underlay: &UdpUnderlay, datagrams: &[Vec<u8>]) {
    for datagram in datagrams {
        if let Ok(sealed) = PlainProtector.seal(datagram) {
            let _ = underlay.send(&sealed);
        }
    }
}

/// Pretty JSON snapshot at `path`, written atomically with mode 0644.
pub fn write_metrics_file(registry: &Registry, version: &str, path: &str) -> Result<(), String> {
    let mut snap = registry.snapshot();
    snap.version = version.to_string();
    let json = snap.to_pretty_json()?;
    let path = std::path::Path::new(path);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|err| format!("metrics dir: {err}"))?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json.as_bytes()).map_err(|err| format!("metrics write: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))
            .map_err(|err| format!("metrics chmod: {err}"))?;
    }
    std::fs::rename(&tmp, path).map_err(|err| format!("metrics rename: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))
            .map_err(|err| format!("metrics chmod: {err}"))?;
    }
    Ok(())
}
