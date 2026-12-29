// SPDX-License-Identifier: GPL-2.0-only

//! Register `endpoint_*` series named by `registry/metrics.json`.

use octorsvpn_core::Clock;
use octorsvpn_metrics::{Counter, Gauge, Labels, Registry};

use crate::packet::Family;
use crate::stats::{Bandwidth, FamilyMeters};

pub const NAME_PACKETS_READ: &str = "endpoint_packets_read_total";
pub const NAME_PACKETS_WRITTEN: &str = "endpoint_packets_written_total";
pub const NAME_BYTES_READ: &str = "endpoint_bytes_read_total";
pub const NAME_BYTES_WRITTEN: &str = "endpoint_bytes_written_total";
pub const NAME_TX_BPS: &str = "endpoint_tx_bits_per_second";
pub const NAME_RX_BPS: &str = "endpoint_rx_bits_per_second";
pub const NAME_DISCARDS: &str = "endpoint_discards_total";
pub const NAME_MTU: &str = "endpoint_mtu_bytes";
pub const NAME_SINK_DISCARDED: &str = "sink_discarded_total";
pub const NAME_LOOP_BOUNCED: &str = "loop_bounced_total";
pub const NAME_GEN_SENT: &str = "gen_sent_total";
pub const NAME_GEN_RECEIVED: &str = "gen_received_total";
pub const NAME_GEN_OUT_OF_ORDER: &str = "gen_out_of_order_total";
pub const NAME_GEN_RTT: &str = "gen_rtt_seconds";

/// Shared endpoint series for one named endpoint.
pub struct EndpointMetrics {
    pub read: FamilyMeters,
    pub written: FamilyMeters,
    pub discards: Counter,
    pub mtu: Gauge,
}

impl EndpointMetrics {
    pub fn register(
        registry: &Registry,
        clock: &dyn Clock,
        name: &str,
        mtu: u16,
    ) -> Result<Self, String> {
        let mut read_packets = std::collections::BTreeMap::new();
        let mut read_bytes = std::collections::BTreeMap::new();
        let mut read_bw = std::collections::BTreeMap::new();
        let mut written_packets = std::collections::BTreeMap::new();
        let mut written_bytes = std::collections::BTreeMap::new();
        let mut written_bw = std::collections::BTreeMap::new();
        for family in Family::ALL {
            let labels = endpoint_family(name, family);
            read_packets.insert(family, registry.counter(NAME_PACKETS_READ, labels.clone())?);
            read_bytes.insert(family, registry.counter(NAME_BYTES_READ, labels.clone())?);
            read_bw.insert(
                family,
                Bandwidth::new(clock, registry.gauge(NAME_RX_BPS, labels.clone())?),
            );
            written_packets.insert(
                family,
                registry.counter(NAME_PACKETS_WRITTEN, labels.clone())?,
            );
            written_bytes.insert(
                family,
                registry.counter(NAME_BYTES_WRITTEN, labels.clone())?,
            );
            written_bw.insert(
                family,
                Bandwidth::new(clock, registry.gauge(NAME_TX_BPS, labels)?),
            );
        }
        let discards = registry.counter(NAME_DISCARDS, endpoint_only(name))?;
        let mtu_gauge = registry.gauge(NAME_MTU, endpoint_only(name))?;
        mtu_gauge.set(f64::from(mtu));
        Ok(Self {
            read: FamilyMeters {
                packets: read_packets,
                bytes: read_bytes,
                bandwidth: read_bw,
            },
            written: FamilyMeters {
                packets: written_packets,
                bytes: written_bytes,
                bandwidth: written_bw,
            },
            discards,
            mtu: mtu_gauge,
        })
    }
}

pub fn endpoint_family(name: &str, family: Family) -> Labels {
    let mut labels = Labels::new();
    labels.insert("endpoint".to_string(), name.to_string());
    labels.insert("family".to_string(), family.as_str().to_string());
    labels
}

pub fn endpoint_only(name: &str) -> Labels {
    let mut labels = Labels::new();
    labels.insert("endpoint".to_string(), name.to_string());
    labels
}
