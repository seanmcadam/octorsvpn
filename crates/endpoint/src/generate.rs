// SPDX-License-Identifier: GPL-2.0-only

//! Generator endpoint: sequenced, timestamped IPv4 and IPv6 inner packets.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use octorsvpn_config::EndpointKind;
use octorsvpn_core::Clock;
use octorsvpn_metrics::{Counter, Gauge, Registry};

use crate::defaults::{DEFAULT_GENERATOR_INTERVAL, DEFAULT_GENERATOR_PACKET_SIZE, DEFAULT_MTU};
use crate::metrics::{
    EndpointMetrics, NAME_GEN_OUT_OF_ORDER, NAME_GEN_RECEIVED, NAME_GEN_RTT, NAME_GEN_SENT,
    endpoint_family, endpoint_only,
};
use crate::packet::{Family, build_generator_packet, parse_generator_payload};
use crate::{Endpoint, EndpointError};

/// Local generator parameters. Not config keys.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeneratorParams {
    /// Time between emit ticks. Each tick sends one packet per family.
    pub interval: Duration,
    /// Inner packet size in bytes.
    pub packet_size: usize,
    /// Families emitted on each tick.
    pub families: Vec<Family>,
}

impl Default for GeneratorParams {
    fn default() -> Self {
        Self {
            interval: DEFAULT_GENERATOR_INTERVAL,
            packet_size: DEFAULT_GENERATOR_PACKET_SIZE,
            families: Family::ALL.to_vec(),
        }
    }
}

/// Generator that emits on the injected clock and scores replies.
pub struct Generator {
    name: String,
    mtu: u16,
    clock: Arc<dyn Clock>,
    metrics: EndpointMetrics,
    params: GeneratorParams,
    next_emit_us: u64,
    next_seq: u64,
    pending: VecDeque<Vec<u8>>,
    sent: BTreeMap<Family, Counter>,
    received: BTreeMap<Family, Counter>,
    out_of_order: Counter,
    rtt: Gauge,
    seen: BTreeSet<u64>,
    max_seq: u64,
}

impl Generator {
    /// Generator named `name` with `mtu` and `params`.
    pub fn new(
        name: impl Into<String>,
        mtu: u16,
        params: GeneratorParams,
        clock: Arc<dyn Clock>,
        registry: &Registry,
    ) -> Result<Self, String> {
        let name = name.into();
        if params.packet_size > usize::from(mtu) {
            return Err(format!(
                "generator packet size {} exceeds MTU {mtu}",
                params.packet_size
            ));
        }
        for family in &params.families {
            let min = family.header_len() + crate::defaults::GEN_PAYLOAD_LEN;
            if params.packet_size < min {
                return Err(format!(
                    "generator packet size {} is below {} minimum {min}",
                    params.packet_size,
                    family.as_str()
                ));
            }
        }
        let metrics = EndpointMetrics::register(registry, clock.as_ref(), &name, mtu)?;
        let mut sent = BTreeMap::new();
        let mut received = BTreeMap::new();
        for family in Family::ALL {
            sent.insert(
                family,
                registry.counter(NAME_GEN_SENT, endpoint_family(&name, family))?,
            );
            received.insert(
                family,
                registry.counter(NAME_GEN_RECEIVED, endpoint_family(&name, family))?,
            );
        }
        let out_of_order = registry.counter(NAME_GEN_OUT_OF_ORDER, endpoint_only(&name))?;
        let rtt = registry.gauge(NAME_GEN_RTT, endpoint_only(&name))?;
        let next_emit_us = clock.now_us();
        Ok(Self {
            name,
            mtu,
            clock,
            metrics,
            params,
            next_emit_us,
            next_seq: 1,
            pending: VecDeque::new(),
            sent,
            received,
            out_of_order,
            rtt,
            seen: BTreeSet::new(),
            max_seq: 0,
        })
    }

    /// Generator with local defaults.
    pub fn with_defaults(
        name: impl Into<String>,
        clock: Arc<dyn Clock>,
        registry: &Registry,
    ) -> Result<Self, String> {
        Self::new(
            name,
            DEFAULT_MTU,
            GeneratorParams::default(),
            clock,
            registry,
        )
    }

    fn emit_due(&mut self) {
        let now = self.clock.now_us();
        let interval_us = u64::try_from(self.params.interval.as_micros()).unwrap_or(u64::MAX);
        while now >= self.next_emit_us {
            for family in self.params.families.clone() {
                let seq = self.next_seq;
                self.next_seq = self.next_seq.saturating_add(1);
                if let Ok(packet) =
                    build_generator_packet(family, self.params.packet_size, seq, now)
                {
                    if let Some(counter) = self.sent.get(&family) {
                        counter.inc();
                    }
                    let _ = self
                        .metrics
                        .read
                        .observe(self.clock.as_ref(), family, packet.len());
                    self.pending.push_back(packet);
                }
            }
            if interval_us == 0 {
                break;
            }
            self.next_emit_us = self.next_emit_us.saturating_add(interval_us);
        }
    }
}

impl Endpoint for Generator {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> EndpointKind {
        EndpointKind::Generator
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn set_mtu(&mut self, mtu: u16) -> Result<(), EndpointError> {
        if mtu < 576 {
            return Err(EndpointError::MtuTooSmall { mtu });
        }
        if self.params.packet_size > usize::from(mtu) {
            return Err(EndpointError::TooBig {
                len: self.params.packet_size,
                mtu,
            });
        }
        self.mtu = mtu;
        self.metrics.mtu.set(f64::from(mtu));
        Ok(())
    }

    fn read_packet(&mut self) -> Option<Vec<u8>> {
        self.emit_due();
        self.pending.pop_front()
    }

    fn write_packet(&mut self, packet: &[u8]) -> Result<(), EndpointError> {
        if packet.len() > usize::from(self.mtu) {
            self.metrics.discards.inc();
            return Err(EndpointError::TooBig {
                len: packet.len(),
                mtu: self.mtu,
            });
        }
        let (family, seq, send_ts) = match parse_generator_payload(packet) {
            Ok(parsed) => parsed,
            Err(err) => {
                self.metrics.discards.inc();
                return Err(err);
            }
        };
        self.metrics
            .written
            .observe(self.clock.as_ref(), family, packet.len())
            .map_err(|_| EndpointError::NotIp)?;
        if !self.seen.insert(seq) {
            return Ok(());
        }
        if self.max_seq != 0 && seq < self.max_seq {
            self.out_of_order.inc();
        }
        if seq > self.max_seq {
            self.max_seq = seq;
        }
        if let Some(counter) = self.received.get(&family) {
            counter.inc();
        }
        let now = self.clock.now_us();
        let rtt_us = now.saturating_sub(send_ts);
        self.rtt.set(rtt_us as f64 / 1_000_000.0);
        Ok(())
    }
}
