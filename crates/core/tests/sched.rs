// SPDX-License-Identifier: GPL-2.0-only

//! M12 scheduler selection. Ranking is family-independent
//! (`docs/TESTING.md`); the pin vectors run under both family labels.

use std::fs;

use octorsvpn_core::{
    MetricsAsserter, NAME_RESELECT, NAME_SELECTED, NAME_SHORTFALL, PathState, Redundancy,
    SchedPath, Scheduler, m_extra,
};
use octorsvpn_metrics::Registry;
use octorsvpn_wire::protocol_root;
use serde_json::Value;

const TEST_SITE: &str = "lab";

fn registry() -> Registry {
    Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}"))
}

fn path(id: u16, state: PathState, srtt_ms: Option<f64>) -> SchedPath {
    SchedPath::new(id, state, srtt_ms)
}

fn parse_state(value: &str) -> PathState {
    match value {
        "Down" => PathState::Down,
        "Connecting" => PathState::Connecting,
        "Hello" => PathState::Hello,
        "Up" => PathState::Up,
        "Probing" => PathState::Probing,
        "Closing" => PathState::Closing,
        other => panic!("unknown state {other}"),
    }
}

fn load_manifest() -> Value {
    let path = protocol_root().join("testdata/sched/manifest.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    serde_json::from_str(&text).expect("sched manifest JSON")
}

fn paths_from(value: &Value) -> Vec<SchedPath> {
    value
        .as_array()
        .expect("paths")
        .iter()
        .map(|row| {
            SchedPath::new(
                row["id"].as_u64().expect("id") as u16,
                parse_state(row["state"].as_str().expect("state")),
                match &row["srtt_ms"] {
                    Value::Null => None,
                    other => Some(other.as_f64().expect("srtt_ms")),
                },
            )
        })
        .collect()
}

fn expect_u64(expect: &Value, key: &str) -> u64 {
    expect[key]
        .as_u64()
        .unwrap_or_else(|| panic!("expect {key}"))
}

fn check_expect(name: &str, where_: &str, sched: &Scheduler, expect: &Value) {
    if let Some(extra) = expect.get("m_extra") {
        assert_eq!(
            sched.m_extra() as u64,
            extra.as_u64().expect("m_extra"),
            "{name} {where_} m_extra"
        );
    }
    if let Some(selected) = expect.get("selected") {
        let want: Vec<u16> = selected
            .as_array()
            .expect("selected")
            .iter()
            .map(|id| id.as_u64().expect("id") as u16)
            .collect();
        assert_eq!(sched.selected(), want, "{name} {where_} selected");
    }
    if expect.get("shortfall").is_some() {
        assert_eq!(
            sched.shortfall(),
            expect_u64(expect, "shortfall"),
            "{name} {where_} shortfall"
        );
    }
    if expect.get("reselect").is_some() {
        assert_eq!(
            sched.reselect(),
            expect_u64(expect, "reselect"),
            "{name} {where_} reselect"
        );
    }
    if expect.get("selected_paths").is_some() {
        assert_eq!(
            sched.selected_paths() as u64,
            expect_u64(expect, "selected_paths"),
            "{name} {where_} selected_paths"
        );
    }
}

fn replay_vector(vector: &Value) {
    let name = vector["name"].as_str().expect("name");
    let redundancy = Redundancy::parse(vector["redundancy"].as_str().expect("redundancy"))
        .unwrap_or_else(|err| panic!("{name}: {err}"));
    let m = vector.get("m").and_then(Value::as_u64).map(|v| v as u32);
    let mut sched = Scheduler::new(redundancy, m, paths_from(&vector["paths"]))
        .unwrap_or_else(|err| panic!("{name}: {err}"));
    check_expect(name, "initial", &sched, &vector["expect"]);
    for (index, step) in vector["steps"].as_array().into_iter().flatten().enumerate() {
        let where_ = format!("step {index}");
        if let Some(sample) = step.get("sample") {
            sched
                .sample(
                    sample["id"].as_u64().expect("id") as u16,
                    sample["srtt_ms"].as_f64().expect("srtt_ms"),
                )
                .unwrap_or_else(|err| panic!("{name} {where_}: {err}"));
        } else if let Some(change) = step.get("state") {
            sched
                .set_state(
                    change["id"].as_u64().expect("id") as u16,
                    parse_state(change["state"].as_str().expect("state")),
                )
                .unwrap_or_else(|err| panic!("{name} {where_}: {err}"));
        } else {
            panic!("{name} {where_}: need sample or state");
        }
        check_expect(name, &where_, &sched, &step["expect"]);
    }
}

fn replay_all() {
    let manifest = load_manifest();
    assert_eq!(manifest["protocol"], "v1.0.0-draft.28");
    let vectors = manifest["vectors"].as_array().expect("vectors");
    assert_eq!(vectors.len(), 12);
    for vector in vectors {
        replay_vector(vector);
    }
}

#[test]
fn family_independent_sched() {
    replay_all();
}

#[test]
fn sched_vectors_ipv4() {
    replay_all();
}

#[test]
fn sched_vectors_ipv6() {
    replay_all();
}

#[test]
fn invalid_redundancy_combos_are_e2001() {
    assert_eq!(m_extra(Redundancy::N, None).unwrap(), 0);
    assert_eq!(m_extra(Redundancy::NPlus1, None).unwrap(), 1);
    assert_eq!(m_extra(Redundancy::NPlusM, Some(2)).unwrap(), 2);
    for (redundancy, m) in [
        (Redundancy::N, Some(1)),
        (Redundancy::NPlus1, Some(1)),
        (Redundancy::NPlusM, None),
        (Redundancy::NPlusM, Some(1)),
        (Redundancy::NPlusM, Some(0)),
    ] {
        let err = m_extra(redundancy, m).expect_err("invalid combo");
        assert_eq!(err.code, "OVPN-E2001", "{err}");
        let built = Scheduler::new(redundancy, m, vec![path(1, PathState::Up, Some(10.0))]);
        assert_eq!(built.unwrap_err().code, "OVPN-E2001");
    }
}

#[test]
fn empty_path_set_is_shortfall() {
    let sched = Scheduler::new(Redundancy::N, None, Vec::new()).expect("empty");
    assert!(sched.selected().is_empty());
    assert_eq!(sched.selected_paths(), 0);
    assert_eq!(sched.shortfall(), 1);
    assert_eq!(sched.reselect(), 0);
    assert_eq!(sched.want(), 1);
}

#[test]
fn all_unsampled_ranks_by_lower_path_id() {
    let sched = Scheduler::new(
        Redundancy::NPlus1,
        None,
        vec![
            path(3, PathState::Up, None),
            path(1, PathState::Up, None),
            path(2, PathState::Probing, None),
        ],
    )
    .expect("unsampled");
    assert_eq!(sched.selected(), vec![1, 3]);
    assert_eq!(sched.shortfall(), 0);
}

#[test]
fn probing_path_is_not_eligible() {
    let sched = Scheduler::new(
        Redundancy::N,
        None,
        vec![
            path(1, PathState::Probing, Some(10.0)),
            path(2, PathState::Up, Some(40.0)),
        ],
    )
    .expect("probing");
    assert_eq!(sched.selected(), vec![2]);
    assert_eq!(sched.shortfall(), 0);
}

#[test]
fn exact_hysteresis_boundary_and_streak_reset() {
    let mut sched = Scheduler::new(
        Redundancy::N,
        None,
        vec![
            path(1, PathState::Up, Some(20.0)),
            path(2, PathState::Up, Some(30.0)),
        ],
    )
    .expect("hysteresis");
    sched.sample(2, 18.0).unwrap();
    sched.sample(2, 18.0).unwrap();
    assert_eq!(sched.selected(), vec![1]);
    assert_eq!(sched.reselect(), 0);
    // A sample that misses the margin resets the streak.
    sched.sample(2, 18.1).unwrap();
    assert_eq!(sched.selected(), vec![1]);
    sched.sample(2, 18.0).unwrap();
    sched.sample(2, 18.0).unwrap();
    assert_eq!(sched.selected(), vec![1]);
    sched.sample(2, 18.0).unwrap();
    assert_eq!(sched.selected(), vec![2]);
    assert_eq!(sched.reselect(), 1);
}

#[test]
fn shortfall_selects_every_eligible_path() {
    let mut sched = Scheduler::new(
        Redundancy::NPlusM,
        Some(2),
        vec![
            path(1, PathState::Up, Some(12.0)),
            path(2, PathState::Hello, Some(8.0)),
        ],
    )
    .expect("shortfall");
    assert_eq!(sched.selected(), vec![1]);
    assert_eq!(sched.shortfall(), 1);
    sched.set_state(2, PathState::Up).unwrap();
    assert_eq!(sched.selected(), vec![2, 1]);
    assert_eq!(sched.reselect(), 1);
}

#[test]
fn metrics_use_registry_names_and_site_label() {
    let registry = registry();
    let mut sched = Scheduler::with_metrics(
        &registry,
        TEST_SITE,
        Redundancy::NPlus1,
        None,
        vec![path(1, PathState::Up, Some(12.0))],
    )
    .unwrap_or_else(|err| panic!("{err}"));
    let metrics = MetricsAsserter::new(&registry);
    let labels = [("site", TEST_SITE)];
    metrics.assert_eq(NAME_SHORTFALL, &labels, 1.0);
    metrics.assert_eq(NAME_RESELECT, &labels, 0.0);
    metrics.assert_eq(NAME_SELECTED, &labels, 1.0);
    sched.sample(1, 11.0).unwrap_or_else(|err| panic!("{err}"));
    metrics.assert_eq(NAME_SHORTFALL, &labels, 2.0);
    metrics.assert_eq(NAME_SELECTED, &labels, 1.0);
}

#[test]
fn unknown_path_and_bad_srtt_are_rejected() {
    let mut sched = Scheduler::new(
        Redundancy::N,
        None,
        vec![path(1, PathState::Up, Some(10.0))],
    )
    .expect("one path");
    assert_eq!(sched.sample(9, 10.0).unwrap_err().code, "OVPN-E2001");
    assert_eq!(
        sched.set_state(9, PathState::Down).unwrap_err().code,
        "OVPN-E2001"
    );
    assert_eq!(sched.sample(1, -1.0).unwrap_err().code, "OVPN-E2001");
    assert_eq!(sched.sample(1, f64::NAN).unwrap_err().code, "OVPN-E2001");
    let dup = Scheduler::new(
        Redundancy::N,
        None,
        vec![
            path(1, PathState::Up, Some(10.0)),
            path(1, PathState::Up, Some(11.0)),
        ],
    )
    .unwrap_err();
    assert_eq!(dup.code, "OVPN-E2001");
}

#[test]
fn unsampled_challenger_does_not_replace_sampled_incumbent() {
    let mut sched = Scheduler::new(
        Redundancy::N,
        None,
        vec![
            path(1, PathState::Up, Some(20.0)),
            path(2, PathState::Up, None),
        ],
    )
    .expect("mixed sample");
    assert_eq!(sched.selected(), vec![1]);
    sched.sample(1, 21.0).unwrap();
    assert_eq!(sched.selected(), vec![1]);
    assert_eq!(sched.reselect(), 0);
}

#[test]
fn metrics_count_reselect_after_vacancy() {
    let registry = registry();
    let mut sched = Scheduler::with_metrics(
        &registry,
        TEST_SITE,
        Redundancy::N,
        None,
        vec![
            path(1, PathState::Up, Some(10.0)),
            path(2, PathState::Up, Some(20.0)),
        ],
    )
    .unwrap_or_else(|err| panic!("{err}"));
    sched.set_state(1, PathState::Down).unwrap();
    let metrics = MetricsAsserter::new(&registry);
    let labels = [("site", TEST_SITE)];
    metrics.assert_eq(NAME_RESELECT, &labels, 1.0);
    metrics.assert_eq(NAME_SELECTED, &labels, 1.0);
    metrics.assert_eq("sched_failovers_total", &labels, 1.0);
    assert_eq!(sched.selected(), vec![2]);
    assert!(sched.failovers() >= 1);
    sched.observe(2, PathState::Up, Some(20.0)).unwrap();
    let err = sched.observe(9, PathState::Up, None).unwrap_err();
    assert!(err.to_string().contains("unknown path"));
}

#[test]
fn hysteresis_replaces_only_the_worst_selected_path() {
    let mut sched = Scheduler::new(
        Redundancy::NPlus1,
        None,
        vec![
            path(1, PathState::Up, Some(10.0)),
            path(2, PathState::Up, Some(20.0)),
            path(3, PathState::Up, Some(30.0)),
        ],
    )
    .expect("n+1");
    assert_eq!(sched.selected(), vec![1, 2]);
    for _ in 0..3 {
        sched.sample(3, 17.0).unwrap();
    }
    assert_eq!(sched.selected(), vec![1, 3]);
    assert_eq!(sched.reselect(), 1);
}

#[test]
fn ineligible_states_are_not_selected() {
    let sched = Scheduler::new(
        Redundancy::N,
        None,
        vec![
            path(1, PathState::Down, Some(1.0)),
            path(2, PathState::Connecting, Some(2.0)),
            path(3, PathState::Closing, Some(3.0)),
            path(4, PathState::Hello, Some(4.0)),
        ],
    )
    .expect("none eligible");
    assert!(sched.selected().is_empty());
    assert_eq!(sched.shortfall(), 1);
}
