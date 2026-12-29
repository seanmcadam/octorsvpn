// SPDX-License-Identifier: GPL-2.0-only

//! Generator endpoint: sequenced, timestamped IPv4 and IPv6 inner packets.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

use octorsvpn_config::{EndpointKind, GeneratorFamily, GeneratorSettings};
use octorsvpn_core::Clock;
use octorsvpn_metrics::{Counter, Gauge, Registry};

use crate::defaults::DEFAULT_MTU;
use crate::metrics::{
    EndpointMetrics, NAME_GEN_OUT_OF_ORDER, NAME_GEN_RECEIVED, NAME_GEN_RTT, NAME_GEN_SENT,
    endpoint_family, endpoint_only,
};
use crate::packet::{Family, addrs_from_config, build_generator_packet, parse_generator_packet};
use crate::{Endpoint, EndpointError};

/// Generator that emits on the injected clock and scores replies.
pub struct Generator {
    name: String,
    mtu: u16,
    clock: Arc<dyn Clock>,
    metrics: EndpointMetrics,
    settings: GeneratorSettings,
    next_emit_us: u64,
    next_seq: u64,
    sent_count: u64,
    next_family: Family,
    pending: VecDeque<Vec<u8>>,
    sent: BTreeMap<Family, Counter>,
    received: BTreeMap<Family, Counter>,
    out_of_order: Counter,
    rtt: Gauge,
    seen: BTreeSet<u64>,
    max_seq: u64,
    local_src: BTreeMap<Family, IpAddr>,
    local_dst: BTreeMap<Family, IpAddr>,
}

impl Generator {
    /// Generator named `name` with `mtu`, typed config `settings`, and
    /// optional config `addresses`.
    pub fn new(
        name: impl Into<String>,
        mtu: u16,
        settings: GeneratorSettings,
        addresses: &[IpAddr],
        clock: Arc<dyn Clock>,
        registry: &Registry,
    ) -> Result<Self, String> {
        let name = name.into();
        check_settings(&settings, mtu)?;
        let metrics = EndpointMetrics::register(registry, clock.as_ref(), &name, mtu)?;
        let mut sent = BTreeMap::new();
        let mut received = BTreeMap::new();
        let mut local_src = BTreeMap::new();
        let mut local_dst = BTreeMap::new();
        for family in Family::ALL {
            sent.insert(
                family,
                registry.counter(NAME_GEN_SENT, endpoint_family(&name, family))?,
            );
            received.insert(
                family,
                registry.counter(NAME_GEN_RECEIVED, endpoint_family(&name, family))?,
            );
            let (src, dst) = addrs_from_config(family, addresses);
            local_src.insert(family, src);
            local_dst.insert(family, dst);
        }
        let out_of_order = registry.counter(NAME_GEN_OUT_OF_ORDER, endpoint_only(&name))?;
        let rtt = registry.gauge(NAME_GEN_RTT, endpoint_only(&name))?;
        let next_emit_us = clock.now_us();
        let next_family = match settings.family {
            GeneratorFamily::Ipv6 => Family::Ipv6,
            GeneratorFamily::Ipv4 | GeneratorFamily::Both => Family::Ipv4,
        };
        Ok(Self {
            name,
            mtu,
            clock,
            metrics,
            settings,
            next_emit_us,
            next_seq: 1,
            sent_count: 0,
            next_family,
            pending: VecDeque::new(),
            sent,
            received,
            out_of_order,
            rtt,
            seen: BTreeSet::new(),
            max_seq: 0,
            local_src,
            local_dst,
        })
    }

    /// Generator with draft.7 defaults.
    pub fn with_defaults(
        name: impl Into<String>,
        clock: Arc<dyn Clock>,
        registry: &Registry,
    ) -> Result<Self, String> {
        Self::new(
            name,
            DEFAULT_MTU,
            GeneratorSettings::default(),
            &[],
            clock,
            registry,
        )
    }

    fn emit_due(&mut self) {
        if self.settings.count != 0 && self.sent_count >= self.settings.count {
            return;
        }
        let now = self.clock.now_us();
        let interval_us = interval_us(self.settings.rate_pps);
        while now >= self.next_emit_us {
            if self.settings.count != 0 && self.sent_count >= self.settings.count {
                break;
            }
            let family = self.next_family;
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            let source = self.local_src[&family];
            let destination = self.local_dst[&family];
            if let Ok(packet) = build_generator_packet(
                family,
                self.settings.packet_size as usize,
                seq,
                now,
                source,
                destination,
            ) {
                if let Some(counter) = self.sent.get(&family) {
                    counter.inc();
                }
                let _ = self
                    .metrics
                    .read
                    .observe(self.clock.as_ref(), family, packet.len());
                self.pending.push_back(packet);
                self.sent_count = self.sent_count.saturating_add(1);
            }
            self.next_family = match self.settings.family {
                GeneratorFamily::Ipv4 => Family::Ipv4,
                GeneratorFamily::Ipv6 => Family::Ipv6,
                GeneratorFamily::Both => match family {
                    Family::Ipv4 => Family::Ipv6,
                    Family::Ipv6 => Family::Ipv4,
                },
            };
            self.next_emit_us = self.next_emit_us.saturating_add(interval_us.max(1));
        }
    }
}

fn check_settings(settings: &GeneratorSettings, mtu: u16) -> Result<(), String> {
    if settings.rate_pps < 1 {
        return Err("generator rate_pps must be at least 1".to_string());
    }
    let min = settings.family.min_packet_size();
    if settings.packet_size < min {
        return Err(format!(
            "generator packet_size {} is below {} minimum {min}",
            settings.packet_size,
            settings.family.as_str()
        ));
    }
    if settings.packet_size > u32::from(mtu) {
        return Err(format!(
            "generator packet_size {} exceeds MTU {mtu}",
            settings.packet_size
        ));
    }
    Ok(())
}

fn interval_us(rate_pps: u64) -> u64 {
    1_000_000 / rate_pps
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
        if self.settings.packet_size > u32::from(mtu) {
            return Err(EndpointError::TooBig {
                len: self.settings.packet_size as usize,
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
        let parsed = match parse_generator_packet(packet) {
            Ok(parsed) => parsed,
            Err(err) => {
                self.metrics.discards.inc();
                return Err(err);
            }
        };
        let expect_src = self.local_dst[&parsed.family];
        let expect_dst = self.local_src[&parsed.family];
        if parsed.addrs.source != expect_src || parsed.addrs.destination != expect_dst {
            self.metrics.discards.inc();
            return Err(EndpointError::NotReply);
        }
        self.metrics
            .written
            .observe(self.clock.as_ref(), parsed.family, packet.len())
            .map_err(|_| EndpointError::NotIp)?;
        if !self.seen.insert(parsed.sequence) {
            return Ok(());
        }
        if self.max_seq != 0 && parsed.sequence < self.max_seq {
            self.out_of_order.inc();
        }
        if parsed.sequence > self.max_seq {
            self.max_seq = parsed.sequence;
        }
        if let Some(counter) = self.received.get(&parsed.family) {
            counter.inc();
        }
        let now = self.clock.now_us();
        let rtt_us = now.saturating_sub(parsed.timestamp_us);
        self.rtt.set(rtt_us as f64 / 1_000_000.0);
        Ok(())
    }
}
