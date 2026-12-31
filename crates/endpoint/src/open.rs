// SPDX-License-Identifier: GPL-2.0-only

//! Open loop, sink, generator, and fauxtun endpoints from a loaded config.

use std::sync::Arc;

use octorsvpn_config::{Config, Endpoint as ConfigEndpoint, EndpointKind, FauxKind};
use octorsvpn_core::Clock;
use octorsvpn_metrics::Registry;

use crate::Endpoint;
use crate::fauxtun::FauxTun;
use crate::generate::Generator;
use crate::r#loop::Loop;
use crate::sink::Sink;

/// One opened endpoint. OS TUN, TAP, and proxy stay closed until later
/// milestones. A `tun` with `device.type: fauxtun` opens here.
pub struct OpenedEndpoint {
    /// Config name.
    pub name: String,
    /// Config type.
    pub kind: EndpointKind,
    /// Live endpoint.
    pub endpoint: Box<dyn Endpoint>,
}

/// Open every loop, sink, generator, and fauxtun in `config`. Other types
/// are skipped.
pub fn open_config_endpoints(
    config: &Config,
    clock: Arc<dyn Clock>,
    registry: &Registry,
) -> Result<Vec<OpenedEndpoint>, String> {
    let mtu = crate::DEFAULT_MTU;
    let mut opened = Vec::new();
    for endpoint in config_endpoints(config) {
        if let Some(live) = open_one(endpoint, mtu, Arc::clone(&clock), registry)? {
            opened.push(live);
        }
    }
    Ok(opened)
}

fn config_endpoints(config: &Config) -> Vec<&ConfigEndpoint> {
    let mut endpoints: Vec<&ConfigEndpoint> = config.endpoints.iter().collect();
    for site in &config.sites {
        endpoints.extend(site.endpoints.iter());
    }
    endpoints
}

fn open_one(
    endpoint: &ConfigEndpoint,
    mtu: u16,
    clock: Arc<dyn Clock>,
    registry: &Registry,
) -> Result<Option<OpenedEndpoint>, String> {
    let live: Box<dyn Endpoint> = match endpoint.kind {
        EndpointKind::Loop => Box::new(Loop::new(&endpoint.name, mtu, clock, registry)?),
        EndpointKind::Sink => Box::new(Sink::new(&endpoint.name, mtu, clock, registry)?),
        EndpointKind::Generator => {
            let settings = endpoint.generator.clone().unwrap_or_default();
            let addresses: Vec<_> = endpoint
                .addresses
                .iter()
                .map(|prefix| prefix.addr)
                .collect();
            Box::new(Generator::new(
                &endpoint.name,
                mtu,
                settings,
                &addresses,
                clock,
                registry,
            )?)
        }
        EndpointKind::Tun => {
            let Some(faux) = endpoint.faux.as_ref() else {
                return Ok(None);
            };
            if faux.kind != FauxKind::Tun {
                return Ok(None);
            }
            Box::new(FauxTun::open(&endpoint.name, faux, clock, registry)?)
        }
        EndpointKind::Tap | EndpointKind::Proxy => return Ok(None),
    };
    Ok(Some(OpenedEndpoint {
        name: endpoint.name.clone(),
        kind: endpoint.kind,
        endpoint: live,
    }))
}
