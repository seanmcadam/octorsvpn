// SPDX-License-Identifier: GPL-2.0-only

//! Required capabilities derived from a loaded config.

use octorsvpn_config::{Config, Endpoint, EndpointKind, Family, ListenAddr, PathRole, Site};

use crate::PRIVILEGED_PORT_LIMIT;
use crate::cap::Capability;

/// Why one capability is required.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Requirement {
    /// Capability the config needs.
    pub cap: Capability,
    /// Endpoint, path, or API listener name.
    pub subject: String,
    /// Short reason for logs and CLI output.
    pub reason: String,
    /// Address family when a listener caused the requirement.
    pub family: Option<Family>,
}

/// Pre-created TUN or TAP that may start without `CAP_NET_ADMIN`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DegradedEndpoint {
    /// Endpoint name.
    pub name: String,
}

/// Capabilities required by `config`, plus pre-created TUN/TAP names.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Required {
    /// Unique requirements, first occurrence kept.
    pub requirements: Vec<Requirement>,
    /// Pre-created TUN or TAP endpoints.
    pub degraded_candidates: Vec<DegradedEndpoint>,
}

impl Required {
    /// Unique capability set.
    pub fn caps(&self) -> Vec<Capability> {
        let mut caps: Vec<Capability> = self.requirements.iter().map(|item| item.cap).collect();
        caps.sort();
        caps.dedup();
        caps
    }
}

/// Compute required capabilities from `config`.
pub fn required_from_config(config: &Config) -> Required {
    let mut required = Required::default();
    for endpoint in &config.endpoints {
        consider_endpoint(&mut required, endpoint);
    }
    for site in &config.sites {
        consider_site(&mut required, site);
    }
    for (index, listener) in config.api.listeners.iter().enumerate() {
        consider_listen(
            &mut required,
            format!("api.listeners[{index}]"),
            &listener.address,
        );
    }
    required
}

fn consider_site(required: &mut Required, site: &Site) {
    for path in &site.paths {
        // Only server paths bind `listen`. Client paths dial `remote` only.
        if path.role == PathRole::Server
            && let Some(listen) = &path.listen
        {
            consider_listen(
                required,
                format!("site {} path {}", site.name, path.name),
                listen,
            );
        }
    }
    for endpoint in &site.endpoints {
        consider_endpoint(required, endpoint);
    }
}

fn consider_endpoint(required: &mut Required, endpoint: &Endpoint) {
    match endpoint.kind {
        EndpointKind::Loop | EndpointKind::Sink | EndpointKind::Generator => {}
        EndpointKind::Tun | EndpointKind::Tap => {
            // Spec §14: fauxtun and fauxtap need no CAP_NET_ADMIN.
            if endpoint.faux.is_none() && endpoint.precreated {
                required.degraded_candidates.push(DegradedEndpoint {
                    name: endpoint.name.clone(),
                });
            } else if endpoint.faux.is_none() {
                required.requirements.push(Requirement {
                    cap: Capability::NetAdmin,
                    subject: endpoint.name.clone(),
                    reason: format!(
                        "{} endpoint {} needs CAP_NET_ADMIN",
                        endpoint.kind.as_str(),
                        endpoint.name
                    ),
                    family: None,
                });
            }
        }
        EndpointKind::Proxy => {
            if let Some(listen) = &endpoint.listen {
                consider_listen(required, endpoint.name.clone(), listen);
            }
        }
    }
}

fn consider_listen(required: &mut Required, subject: String, listen: &ListenAddr) {
    if listen.socket.port() >= PRIVILEGED_PORT_LIMIT {
        return;
    }
    required.requirements.push(Requirement {
        cap: Capability::NetBindService,
        subject,
        reason: format!(
            "listener {} port {} needs CAP_NET_BIND_SERVICE",
            listen.socket,
            listen.socket.port()
        ),
        family: Some(listen.family),
    });
}
