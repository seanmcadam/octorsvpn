// SPDX-License-Identifier: GPL-2.0-only

//! Counter and gauge registry with a pretty JSON snapshot.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::catalog::{Catalog, MetricType};
use crate::timefmt::rfc3339_utc;

/// Process metric names from `registry/metrics.json`.
pub const NAME_BUILD_INFO: &str = "octovpn_build_info";
pub const NAME_START_TIME: &str = "octovpn_start_time_seconds";
pub const NAME_SERIES: &str = "octovpn_metrics_series";

/// Label set for one series.
pub type Labels = BTreeMap<String, String>;

/// In-process registry. Series must exist in the loaded catalog.
pub struct Registry {
    catalog: Catalog,
    inner: Mutex<Inner>,
}

struct Inner {
    series: BTreeMap<String, Arc<Series>>,
}

#[derive(Debug)]
struct Series {
    name: String,
    kind: MetricType,
    labels: Labels,
    bits: AtomicU64,
}

/// Handle to a monotonically increasing counter.
#[derive(Clone, Debug)]
pub struct Counter {
    series: Arc<Series>,
}

/// Handle to a gauge that can move up or down.
#[derive(Clone, Debug)]
pub struct Gauge {
    series: Arc<Series>,
}

/// One series in a snapshot.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Sample {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: Labels,
    pub value: f64,
}

/// Point-in-time copy of every registered series.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub generated_at: SystemTime,
    pub version: String,
    pub series: Vec<Sample>,
}

#[derive(Serialize)]
struct SnapshotJson<'a> {
    generated_at: String,
    version: &'a str,
    series: &'a [Sample],
}

impl Registry {
    /// Empty registry bound to the pinned protocol catalog.
    pub fn from_pinned_catalog() -> Result<Self, String> {
        Ok(Self::new(Catalog::load_pinned()?))
    }

    /// Empty registry bound to `catalog`.
    pub fn new(catalog: Catalog) -> Self {
        Self {
            catalog,
            inner: Mutex::new(Inner {
                series: BTreeMap::new(),
            }),
        }
    }

    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// Register or return the counter for `name` and `labels`.
    pub fn counter(&self, name: &str, labels: Labels) -> Result<Counter, String> {
        let series = self.register(name, MetricType::Counter, labels)?;
        Ok(Counter { series })
    }

    /// Register or return the gauge for `name` and `labels`.
    pub fn gauge(&self, name: &str, labels: Labels) -> Result<Gauge, String> {
        let series = self.register(name, MetricType::Gauge, labels)?;
        Ok(Gauge { series })
    }

    fn register(
        &self,
        name: &str,
        kind: MetricType,
        labels: Labels,
    ) -> Result<Arc<Series>, String> {
        if name.is_empty() {
            return Err("metrics: empty series name".to_string());
        }
        let def = self
            .catalog
            .get(name)
            .ok_or_else(|| format!("metrics: {name} is not in registry/metrics.json"))?;
        if def.kind != kind {
            return Err(format!(
                "metrics: {name} is registered in the catalog as {}",
                def.kind.as_str()
            ));
        }
        if !labels_match(&def.labels, &labels) {
            return Err(format!(
                "metrics: {name} labels {:?} do not match catalog {:?}",
                labels.keys().collect::<Vec<_>>(),
                def.labels
            ));
        }

        let key = series_key(name, &labels);
        let mut inner = self.inner.lock().expect("metrics registry lock");
        if let Some(existing) = inner.series.get(&key) {
            if existing.kind != kind {
                return Err(format!(
                    "metrics: {name} already registered as {}",
                    existing.kind.as_str()
                ));
            }
            return Ok(Arc::clone(existing));
        }

        let series = Arc::new(Series {
            name: name.to_string(),
            kind,
            labels,
            bits: AtomicU64::new(0),
        });
        inner.series.insert(key, Arc::clone(&series));
        refresh_series_count_locked(&inner);
        Ok(series)
    }

    /// Snapshot every registered series, sorted by name then labels.
    pub fn snapshot(&self) -> Snapshot {
        let inner = self.inner.lock().expect("metrics registry lock");
        let mut series: Vec<Sample> = inner
            .series
            .values()
            .map(|item| Sample {
                name: item.name.clone(),
                kind: item.kind.as_str().to_string(),
                labels: item.labels.clone(),
                value: item.value(),
            })
            .collect();
        series.sort_by(|a, b| a.name.cmp(&b.name).then(a.labels.cmp(&b.labels)));
        Snapshot {
            generated_at: SystemTime::now(),
            version: String::new(),
            series,
        }
    }
}

impl Counter {
    pub fn inc(&self) {
        self.add(1);
    }

    pub fn add(&self, n: u64) {
        self.series.bits.fetch_add(n, Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.series.bits.load(Ordering::Relaxed)
    }
}

impl Gauge {
    pub fn set(&self, value: f64) {
        self.series.bits.store(value.to_bits(), Ordering::Relaxed);
    }

    pub fn add(&self, delta: f64) {
        loop {
            let old = self.series.bits.load(Ordering::Relaxed);
            let next = (f64::from_bits(old) + delta).to_bits();
            if self
                .series
                .bits
                .compare_exchange(old, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
        }
    }

    pub fn get(&self) -> f64 {
        f64::from_bits(self.series.bits.load(Ordering::Relaxed))
    }
}

impl Series {
    fn value(&self) -> f64 {
        let bits = self.bits.load(Ordering::Relaxed);
        match self.kind {
            MetricType::Counter => bits as f64,
            MetricType::Gauge | MetricType::Histogram => f64::from_bits(bits),
        }
    }
}

impl Snapshot {
    /// Pretty-printed JSON matching the protocol metrics snapshot shape.
    pub fn to_pretty_json(&self) -> Result<String, String> {
        if self.version.is_empty() {
            return Err("metrics: snapshot version is empty".to_string());
        }
        let generated_at = rfc3339_utc(self.generated_at);
        let payload = SnapshotJson {
            generated_at,
            version: &self.version,
            series: &self.series,
        };
        let mut json = serde_json::to_string_pretty(&payload)
            .map_err(|err| format!("metrics: encode snapshot: {err}"))?;
        json.push('\n');
        Ok(json)
    }
}

/// Register the M0 process gauges and set their values.
pub fn register_process(
    registry: &Registry,
    version: &str,
    commit: &str,
    start: SystemTime,
) -> Result<(), String> {
    let mut build_labels = Labels::new();
    build_labels.insert("version".to_string(), version.to_string());
    build_labels.insert("commit".to_string(), commit.to_string());
    registry.gauge(NAME_BUILD_INFO, build_labels)?.set(1.0);

    let start_secs = start
        .duration_since(UNIX_EPOCH)
        .map_err(|err| format!("metrics: start time is before Unix epoch: {err}"))?
        .as_secs() as f64;
    registry
        .gauge(NAME_START_TIME, Labels::new())?
        .set(start_secs);
    registry.gauge(NAME_SERIES, Labels::new())?;
    Ok(())
}

fn refresh_series_count_locked(inner: &Inner) {
    let key = series_key(NAME_SERIES, &Labels::new());
    if let Some(series) = inner.series.get(&key)
        && series.kind == MetricType::Gauge
    {
        series
            .bits
            .store((inner.series.len() as f64).to_bits(), Ordering::Relaxed);
    }
}

fn labels_match(expected: &[String], got: &Labels) -> bool {
    if expected.len() != got.len() {
        return false;
    }
    expected.iter().all(|key| got.contains_key(key))
}

fn series_key(name: &str, labels: &Labels) -> String {
    let mut key = String::from(name);
    key.push('\u{1f}');
    for (i, (label, value)) in labels.iter().enumerate() {
        if i > 0 {
            key.push(',');
        }
        key.push_str(label);
        key.push('=');
        key.push_str(value);
    }
    key
}
