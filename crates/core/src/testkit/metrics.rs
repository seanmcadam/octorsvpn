// SPDX-License-Identifier: GPL-2.0-only

//! Metrics asserter over a registry snapshot and its JSON encoding.
//!
//! `docs/TESTING.md`: unit tests read the snapshot wherever the value is a
//! metric. A missing or misnamed series fails the assertion.

use octorsvpn_metrics::{Labels, Registry, Sample, Snapshot};
use serde_json::Value;

/// Reads series by name from a [`Registry`].
pub struct MetricsAsserter<'a> {
    registry: &'a Registry,
}

impl<'a> MetricsAsserter<'a> {
    /// Asserter bound to `registry`.
    pub fn new(registry: &'a Registry) -> Self {
        Self { registry }
    }

    /// Snapshot of every registered series.
    pub fn snapshot(&self) -> Snapshot {
        self.registry.snapshot()
    }

    /// Pretty JSON snapshot. `version` must be non-empty.
    pub fn json(&self, version: &str) -> Result<Value, String> {
        let mut snap = self.registry.snapshot();
        snap.version = version.to_string();
        let text = snap.to_pretty_json()?;
        serde_json::from_str(&text).map_err(|err| format!("metrics JSON: {err}"))
    }

    /// Value of `name` with `labels`. Missing series is an error.
    pub fn value(&self, name: &str, labels: &[(&str, &str)]) -> Result<f64, String> {
        let want = labels_from(labels);
        self.snapshot()
            .series
            .iter()
            .find(|sample| sample.name == name && sample.labels == want)
            .map(|sample| sample.value)
            .ok_or_else(|| format!("metric {name}{want:?} is missing"))
    }

    /// JSON value of `name` with `labels`. Missing series is an error.
    pub fn json_value(
        &self,
        version: &str,
        name: &str,
        labels: &[(&str, &str)],
    ) -> Result<f64, String> {
        let json = self.json(version)?;
        let want = labels_from(labels);
        let series = json["series"]
            .as_array()
            .ok_or_else(|| "metrics JSON series is not an array".to_string())?;
        series
            .iter()
            .find(|sample| sample["name"] == name && json_labels(sample.get("labels")) == want)
            .and_then(|sample| sample["value"].as_f64())
            .ok_or_else(|| format!("metric {name}{want:?} is missing from JSON"))
    }

    /// Fail unless `name` with `labels` equals `want`.
    pub fn assert_eq(&self, name: &str, labels: &[(&str, &str)], want: f64) {
        let got = self
            .value(name, labels)
            .unwrap_or_else(|err| panic!("{err}"));
        assert!(
            (got - want).abs() < f64::EPSILON || got == want,
            "metric {name}{labels:?}: got {got}, want {want}"
        );
    }

    /// Fail unless the JSON encoding of `name` with `labels` equals `want`.
    pub fn assert_json_eq(&self, version: &str, name: &str, labels: &[(&str, &str)], want: f64) {
        let got = self
            .json_value(version, name, labels)
            .unwrap_or_else(|err| panic!("{err}"));
        assert!(
            (got - want).abs() < f64::EPSILON || got == want,
            "JSON metric {name}{labels:?}: got {got}, want {want}"
        );
    }

    /// Fail unless a series named `name` is registered.
    pub fn assert_present(&self, name: &str) {
        let found = self
            .snapshot()
            .series
            .iter()
            .any(|sample| sample.name == name);
        assert!(found, "metric {name} is missing");
    }

    /// Sample for `name` and `labels`, if present.
    pub fn sample(&self, name: &str, labels: &[(&str, &str)]) -> Option<Sample> {
        let want = labels_from(labels);
        self.snapshot()
            .series
            .into_iter()
            .find(|sample| sample.name == name && sample.labels == want)
    }
}

fn labels_from(pairs: &[(&str, &str)]) -> Labels {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

fn json_labels(value: Option<&Value>) -> Labels {
    match value {
        None | Some(Value::Null) => Labels::new(),
        Some(Value::Object(map)) => map
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
            .collect(),
        Some(_) => Labels::new(),
    }
}
