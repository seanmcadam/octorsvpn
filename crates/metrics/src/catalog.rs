// SPDX-License-Identifier: GPL-2.0-only

//! Load the pinned protocol metrics catalog.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::pin::{PROTOCOL_PIN_TAG, check_protocol_pin, protocol_root};

/// Metric type from `registry/metrics.json`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetricType {
    Counter,
    Gauge,
    Histogram,
}

impl MetricType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
            Self::Histogram => "histogram",
        }
    }

    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "counter" => Ok(Self::Counter),
            "gauge" => Ok(Self::Gauge),
            "histogram" => Ok(Self::Histogram),
            other => Err(format!("unknown metric type {other:?}")),
        }
    }
}

/// One catalog entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetricDef {
    pub name: String,
    pub kind: MetricType,
    pub unit: String,
    pub labels: Vec<String>,
    /// Empty when the series is current. Set to the release that deprecated it.
    pub deprecated_in: String,
}

/// Allowed series loaded from the pin.
#[derive(Clone, Debug)]
pub struct Catalog {
    entries: BTreeMap<String, MetricDef>,
}

#[derive(Debug, Deserialize)]
struct CatalogFile {
    protocol: String,
    entries: Vec<CatalogEntry>,
}

#[derive(Debug, Deserialize)]
struct CatalogEntry {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    unit: String,
    labels: Vec<String>,
    introduced_in: String,
    #[serde(default)]
    deprecated_in: String,
}

impl Catalog {
    /// Load `registry/metrics.json` from the pinned submodule.
    pub fn load_pinned() -> Result<Self, String> {
        check_protocol_pin()?;
        Self::load_from(&protocol_root().join("registry/metrics.json"))
    }

    /// Load a catalog file from `path`.
    pub fn load_from(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path)
            .map_err(|err| format!("read metrics catalog {}: {err}", path.display()))?;
        let file: CatalogFile = serde_json::from_str(&text)
            .map_err(|err| format!("parse metrics catalog {}: {err}", path.display()))?;
        if file.protocol != PROTOCOL_PIN_TAG {
            return Err(format!(
                "metrics catalog protocol is {}, pin is {}",
                file.protocol, PROTOCOL_PIN_TAG
            ));
        }

        let tags = octorsvpn_wire::protocol_tags(&protocol_root())?;
        // A shallow checkout has the pinned commit and no tags. Label
        // membership is checked when tags are present.
        let known = if tags.is_empty() { None } else { Some(&tags) };
        octorsvpn_wire::check_release_label(
            "metrics catalog protocol",
            &file.protocol,
            Some(PROTOCOL_PIN_TAG),
            known,
        )?;

        let mut entries = BTreeMap::new();
        for entry in file.entries {
            if entry.name.is_empty() {
                return Err("metrics catalog contains an empty name".to_string());
            }
            octorsvpn_wire::check_release_label(
                &format!("{} introduced_in", entry.name),
                &entry.introduced_in,
                Some(PROTOCOL_PIN_TAG),
                known,
            )?;
            if !entry.deprecated_in.is_empty() {
                octorsvpn_wire::check_release_label(
                    &format!("{} deprecated_in", entry.name),
                    &entry.deprecated_in,
                    Some(PROTOCOL_PIN_TAG),
                    known,
                )?;
            }
            let def = MetricDef {
                name: entry.name.clone(),
                kind: MetricType::parse(&entry.kind)?,
                unit: entry.unit,
                labels: entry.labels,
                deprecated_in: entry.deprecated_in,
            };
            if entries.insert(entry.name.clone(), def).is_some() {
                return Err(format!("duplicate metric name {}", entry.name));
            }
        }
        if entries.is_empty() {
            return Err("metrics catalog is empty".to_string());
        }
        Ok(Self { entries })
    }

    pub fn get(&self, name: &str) -> Option<&MetricDef> {
        self.entries.get(name)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }
}
