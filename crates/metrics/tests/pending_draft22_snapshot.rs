// SPDX-License-Identifier: GPL-2.0-only

//! Draft.22 snapshot labels. Adoption waits for Sean.

use octorsvpn_metrics::Registry;
use serde_json::Value;

const PENDING: &str = "draft.22 CLI adoption (pending Sean approval)";

#[test]
#[ignore = "draft.22 CLI adoption (pending Sean approval)"]
fn draft22_snapshot_labels_pending_sean_approval() {
    let registry = Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}"));
    registry
        .gauge("octovpn_metrics_series", Default::default())
        .unwrap_or_else(|err| panic!("{err}"))
        .set(1.0);
    let json = registry
        .snapshot()
        .to_pretty_json()
        .unwrap_or_else(|err| panic!("{err}"));
    let snap: Value = serde_json::from_str(&json).expect("snapshot JSON");
    let series = snap["series"].as_array().expect("series");
    let unlabeled = series
        .iter()
        .find(|sample| sample["name"] == "octovpn_metrics_series")
        .expect("unlabeled series");
    assert_eq!(
        unlabeled.get("labels"),
        Some(&Value::Object(Default::default())),
        "{PENDING}: unlabeled series must write \"labels\": {{}}: {unlabeled}"
    );
}
