// SPDX-License-Identifier: GPL-2.0-only

//! Sink endpoint: count inner packets and discard them.

use std::sync::Arc;

use octorsvpn_config::EndpointKind;
use octorsvpn_core::Clock;
use octorsvpn_metrics::{Counter, Registry};

use crate::defaults::DEFAULT_MTU;
use crate::metrics::{EndpointMetrics, NAME_SINK_DISCARDED, endpoint_only};
use crate::packet::{classify, parse_generator_packet};
use crate::{Endpoint, EndpointError};

/// Sink that discards every written packet.
pub struct Sink {
    name: String,
    mtu: u16,
    clock: Arc<dyn Clock>,
    metrics: EndpointMetrics,
    discarded: Counter,
}

impl Sink {
    /// Sink named `name` with `mtu`.
    pub fn new(
        name: impl Into<String>,
        mtu: u16,
        clock: Arc<dyn Clock>,
        registry: &Registry,
    ) -> Result<Self, String> {
        let name = name.into();
        let metrics = EndpointMetrics::register(registry, clock.as_ref(), &name, mtu)?;
        let discarded = registry.counter(NAME_SINK_DISCARDED, endpoint_only(&name))?;
        Ok(Self {
            name,
            mtu,
            clock,
            metrics,
            discarded,
        })
    }

    /// Sink with [`DEFAULT_MTU`].
    pub fn with_defaults(
        name: impl Into<String>,
        clock: Arc<dyn Clock>,
        registry: &Registry,
    ) -> Result<Self, String> {
        Self::new(name, DEFAULT_MTU, clock, registry)
    }
}

impl Endpoint for Sink {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> EndpointKind {
        EndpointKind::Sink
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn set_mtu(&mut self, mtu: u16) -> Result<(), EndpointError> {
        if mtu < 576 {
            return Err(EndpointError::MtuTooSmall { mtu });
        }
        self.mtu = mtu;
        self.metrics.mtu.set(f64::from(mtu));
        Ok(())
    }

    fn read_packet(&mut self) -> Option<Vec<u8>> {
        None
    }

    fn write_packet(&mut self, packet: &[u8]) -> Result<(), EndpointError> {
        if packet.len() > usize::from(self.mtu) {
            self.metrics.discards.inc();
            return Err(EndpointError::TooBig {
                len: packet.len(),
                mtu: self.mtu,
            });
        }
        let Some(family) = classify(packet) else {
            self.metrics.discards.inc();
            return Err(EndpointError::NotIp);
        };
        if let Err(err) = parse_generator_packet(packet) {
            self.metrics.discards.inc();
            return Err(err);
        }
        self.metrics
            .written
            .observe(self.clock.as_ref(), family, packet.len())
            .map_err(|_| EndpointError::NotIp)?;
        self.discarded.inc();
        self.metrics.discards.inc();
        Ok(())
    }
}
