// SPDX-License-Identifier: GPL-2.0-only

//! Loop endpoint: bounce inner packets by swapping addresses.

use std::collections::VecDeque;
use std::sync::Arc;

use octorsvpn_config::EndpointKind;
use octorsvpn_core::Clock;
use octorsvpn_metrics::{Counter, Registry};

use crate::defaults::DEFAULT_MTU;
use crate::metrics::{EndpointMetrics, NAME_LOOP_BOUNCED, endpoint_only};
use crate::packet::{classify, swap_addresses};
use crate::{Endpoint, EndpointError};

/// Loop that queues bounced packets for [`Endpoint::read_packet`].
pub struct Loop {
    name: String,
    mtu: u16,
    clock: Arc<dyn Clock>,
    metrics: EndpointMetrics,
    bounced: Counter,
    pending: VecDeque<(crate::packet::Family, Vec<u8>)>,
}

impl Loop {
    /// Loop named `name` with `mtu`.
    pub fn new(
        name: impl Into<String>,
        mtu: u16,
        clock: Arc<dyn Clock>,
        registry: &Registry,
    ) -> Result<Self, String> {
        let name = name.into();
        let metrics = EndpointMetrics::register(registry, clock.as_ref(), &name, mtu)?;
        let bounced = registry.counter(NAME_LOOP_BOUNCED, endpoint_only(&name))?;
        Ok(Self {
            name,
            mtu,
            clock,
            metrics,
            bounced,
            pending: VecDeque::new(),
        })
    }

    /// Loop with [`DEFAULT_MTU`].
    pub fn with_defaults(
        name: impl Into<String>,
        clock: Arc<dyn Clock>,
        registry: &Registry,
    ) -> Result<Self, String> {
        Self::new(name, DEFAULT_MTU, clock, registry)
    }
}

impl Endpoint for Loop {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> EndpointKind {
        EndpointKind::Loop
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
        let (family, packet) = self.pending.pop_front()?;
        let _ = self
            .metrics
            .read
            .observe(self.clock.as_ref(), family, packet.len());
        Some(packet)
    }

    fn write_packet(&mut self, packet: &[u8]) -> Result<(), EndpointError> {
        if packet.len() > usize::from(self.mtu) {
            self.metrics.discards.inc();
            return Err(EndpointError::TooBig {
                len: packet.len(),
                mtu: self.mtu,
            });
        }
        if classify(packet).is_none() {
            self.metrics.discards.inc();
            return Err(EndpointError::NotIp);
        }
        let mut bounced = packet.to_vec();
        let family = swap_addresses(&mut bounced)?;
        self.metrics
            .written
            .observe(self.clock.as_ref(), family, packet.len())
            .map_err(|_| EndpointError::NotIp)?;
        self.bounced.inc();
        self.pending.push_back((family, bounced));
        Ok(())
    }
}
