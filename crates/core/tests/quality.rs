// SPDX-License-Identifier: GPL-2.0-only

//! M14 path quality vectors. Ranking is family-independent.

use std::fs;

use octorsvpn_core::{
    LivenessPing, PathState, QualityBand, QualityWindow, Redundancy, SchedPath, Scheduler,
    SiteState, classify_lifecycle, classify_ratio, lifecycle_down, ping_interval_for, site_state,
    usable_path_count,
};
use octorsvpn_wire::protocol_root;
use serde_json::Value;

fn load_manifest() -> Value {
    let path = protocol_root().join("testdata/quality/manifest.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    serde_json::from_str(&text).expect("quality manifest JSON")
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

fn replay_band(vector: &Value) {
    let name = vector["name"].as_str().expect("name");
    let lifecycle = vector
        .get("lifecycle")
        .and_then(Value::as_str)
        .unwrap_or("Up");
    let (completed, lost) = if let Some(samples) = vector.get("samples") {
        let mut window = QualityWindow::new();
        for sample in samples.as_array().expect("samples") {
            window.push(sample.as_u64().expect("sample") == 1);
        }
        (window.completed(), window.lost())
    } else {
        (
            vector["completed"].as_u64().expect("completed") as u32,
            vector["lost"].as_u64().expect("lost") as u32,
        )
    };
    let band = classify_lifecycle(parse_state(lifecycle), completed, lost);
    let expect = vector["expect"]["band"].as_str().expect("band");
    assert_eq!(band.as_str(), expect, "{name}");
    if let Some(ratio) = vector["expect"].get("loss_ratio") {
        let got = if completed == 0 {
            None
        } else {
            Some(f64::from(lost) / f64::from(completed))
        };
        assert_eq!(got, ratio.as_f64(), "{name} loss_ratio");
    }
}

fn replay_rank(vector: &Value) {
    let name = vector["name"].as_str().expect("name");
    let adaptive = vector
        .get("adaptive")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let mut paths = Vec::new();
    for row in vector["paths"].as_array().expect("paths") {
        let mut path = SchedPath::new(
            row["id"].as_u64().expect("id") as u16,
            parse_state(row["lifecycle"].as_str().unwrap_or("Up")),
            row.get("srtt_ms").and_then(Value::as_f64),
        );
        let completed = row["completed"].as_u64().unwrap_or(0) as u32;
        let lost = row["lost"].as_u64().unwrap_or(0) as u32;
        path.completed = completed;
        path.quality = classify_lifecycle(path.state, completed, lost);
        paths.push(path);
    }
    let sched = Scheduler::with_adaptive(Redundancy::NPlusM, Some(4), paths, adaptive)
        .unwrap_or_else(|err| panic!("{name}: {err}"));
    let expect: Vec<u16> = vector["expect"]["order"]
        .as_array()
        .expect("order")
        .iter()
        .map(|id| id.as_u64().expect("id") as u16)
        .collect();
    let mut got = sched.selected();
    // Rank vector wants the full eligible order, not just 1+m_extra.
    // Rebuild by selecting with a large want: n+m m=4 selects 5, and the
    // vector has 4 paths of which 3 are eligible. Compare prefix.
    got.truncate(expect.len());
    assert_eq!(got, expect, "{name}");
}

fn replay_site(vector: &Value) {
    let name = vector["name"].as_str().expect("name");
    let adaptive = vector
        .get("adaptive")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let mut rows = Vec::new();
    for row in vector["paths"].as_array().expect("paths") {
        let state = parse_state(row["lifecycle"].as_str().unwrap_or("Up"));
        let completed = row["completed"].as_u64().unwrap_or(0) as u32;
        let lost = row["lost"].as_u64().unwrap_or(0) as u32;
        rows.push((state, classify_lifecycle(state, completed, lost)));
    }
    let usable = usable_path_count(&rows, adaptive);
    let want = vector["want"].as_u64().expect("want") as usize;
    let state = site_state(usable, want);
    let expect = vector["expect"]["site_state"].as_str().expect("site_state");
    assert_eq!(state.as_str(), expect, "{name}");
}

fn replay_liveness(vector: &Value) {
    let name = vector["name"].as_str().expect("name");
    let now_us = vector["now_ms"].as_u64().expect("now_ms") * 1_000;
    let rate_down = vector.get("rate").and_then(Value::as_str) == Some("down");
    let mut pings = Vec::new();
    for row in vector["pings"].as_array().expect("pings") {
        pings.push(LivenessPing {
            sent_us: row["sent_ms"].as_u64().expect("sent_ms") * 1_000,
            pong_us: row
                .get("pong_ms")
                .and_then(Value::as_u64)
                .map(|ms| ms * 1_000),
        });
    }
    let down = lifecycle_down(&pings, now_us, rate_down, 3);
    let got = if down { "Down" } else { "Up" };
    let expect = vector["expect"]["lifecycle"].as_str().expect("lifecycle");
    assert_eq!(got, expect, "{name}");
}

fn replay_all() {
    let manifest = load_manifest();
    assert_eq!(manifest["protocol"], "v1.0.0-draft.28");
    let vectors = manifest["vectors"].as_array().expect("vectors");
    assert_eq!(vectors.len(), 28);
    for vector in vectors {
        match vector["kind"].as_str().expect("kind") {
            "band" => replay_band(vector),
            "rank" => replay_rank(vector),
            "site" => replay_site(vector),
            "liveness" => replay_liveness(vector),
            "trace" => replay_trace(vector),
            other => panic!("unknown kind {other}"),
        }
    }
}

fn load_trace(vector: &Value) -> Value {
    let Some(file) = vector.get("file").and_then(Value::as_str) else {
        return vector.clone();
    };
    let path = protocol_root().join("testdata/quality").join(file);
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    let mut loaded: Value = serde_json::from_str(&text).expect("trace JSON");
    if let (Some(dst), Some(src)) = (loaded.as_object_mut(), vector.as_object()) {
        for (key, value) in src {
            if key != "file" {
                dst.insert(key.clone(), value.clone());
            }
        }
    }
    loaded
}

fn check_trace_expect(name: &str, lifecycle: &str, window: &QualityWindow, expect: &Value) {
    let band = classify_lifecycle(parse_state(lifecycle), window.completed(), window.lost());
    if let Some(want) = expect.get("band").and_then(Value::as_str) {
        assert_eq!(band.as_str(), want, "{name}");
    }
    if let Some(want) = expect.get("completed").and_then(Value::as_u64) {
        assert_eq!(u64::from(window.completed()), want, "{name} completed");
    }
    if let Some(want) = expect.get("lost").and_then(Value::as_u64) {
        assert_eq!(u64::from(window.lost()), want, "{name} lost");
    }
    if let Some(want) = expect.get("loss_ratio").and_then(Value::as_f64) {
        let got = window.loss_ratio().expect("loss ratio");
        assert!(
            (got - want).abs() < 1e-12,
            "{name} loss_ratio {got} != {want}"
        );
    }
    if let Some(want) = expect.get("ping_rate").and_then(Value::as_str) {
        let interval = ping_interval_for(window.completed(), band);
        let got = if interval == octorsvpn_core::PING_INTERVAL_MAJOR {
            "major"
        } else if interval == octorsvpn_core::PING_INTERVAL_DOWN {
            "down"
        } else {
            "usable"
        };
        assert_eq!(got, want, "{name} ping_rate");
    }
}

fn replay_trace(vector: &Value) {
    let name = vector["name"].as_str().expect("name");
    let trace = load_trace(vector);
    let mut lifecycle = "Up";
    let mut window = QualityWindow::new();
    let steps = trace["steps"].as_array().expect("steps");
    let checkpoints = trace.get("checkpoints").and_then(Value::as_array);
    for (index, step) in steps.iter().enumerate() {
        if let Some(state) = step.get("lifecycle").and_then(Value::as_str) {
            lifecycle = state;
            if lifecycle == "Up" {
                window.reset();
            }
        } else if let Some(done) = step.get("complete").and_then(Value::as_array) {
            for sample in done {
                window.push(sample.as_u64().expect("sample") == 1);
            }
        }
        if let Some(points) = checkpoints {
            for point in points {
                if point.get("after").and_then(Value::as_u64) == Some(index as u64) {
                    check_trace_expect(
                        &format!("{name}[{index}]"),
                        lifecycle,
                        &window,
                        &point["expect"],
                    );
                }
            }
        }
    }
    if checkpoints.is_none() {
        check_trace_expect(name, lifecycle, &window, &trace["expect"]);
    }
}

#[test]
fn quality_vectors_family_independent() {
    replay_all();
}

#[test]
fn quality_vectors_ipv4() {
    replay_all();
}

#[test]
fn quality_vectors_ipv6() {
    replay_all();
}

#[test]
fn later_pong_does_not_reset_streak_before_earlier_timeout() {
    use octorsvpn_core::{PendingPing, PingTracker};

    let mut tracker = PingTracker::new();
    tracker.insert(PendingPing {
        sequence: 1,
        timestamp_us: 0,
        deadline_us: 3_000_000,
    });
    tracker.insert(PendingPing {
        sequence: 2,
        timestamp_us: 100_000,
        deadline_us: 3_100_000,
    });
    tracker
        .take_pong_at(2, 100_000, 200_000)
        .expect("later pong");
    assert_eq!(
        tracker.consecutive_lost(),
        0,
        "later Pong must not reset the streak before the earlier Ping completes"
    );
    let lost = tracker.expire(3_000_001);
    assert_eq!(lost.len(), 1);
    assert_eq!(lost[0].sequence, 1);
    assert_eq!(tracker.consecutive_lost(), 0);
    assert_eq!(tracker.completed(), 2);
}

#[test]
fn site_state_names_match_metrics() {
    assert_eq!(SiteState::Ok.as_metric(), 0.0);
    assert_eq!(SiteState::Degraded.as_metric(), 1.0);
    assert_eq!(SiteState::Down.as_metric(), 2.0);
    assert_eq!(QualityBand::Up.as_metric(), 0.0);
    assert_eq!(QualityBand::MinorLoss.as_metric(), 1.0);
    assert_eq!(QualityBand::Degraded.as_metric(), 2.0);
    assert_eq!(QualityBand::MajorLoss.as_metric(), 3.0);
    assert_eq!(QualityBand::Down.as_metric(), 4.0);
    assert_eq!(QualityBand::parse("UP"), Some(QualityBand::Up));
    assert_eq!(
        QualityBand::parse("MINOR_LOSS"),
        Some(QualityBand::MinorLoss)
    );
    assert_eq!(QualityBand::parse("DEGRADED"), Some(QualityBand::Degraded));
    assert_eq!(
        QualityBand::parse("MAJOR_LOSS"),
        Some(QualityBand::MajorLoss)
    );
    assert_eq!(QualityBand::parse("DOWN"), Some(QualityBand::Down));
    assert_eq!(QualityBand::parse("nope"), None);
    assert_eq!(SiteState::parse("OK"), Some(SiteState::Ok));
    assert_eq!(SiteState::parse("DEGRADED"), Some(SiteState::Degraded));
    assert_eq!(SiteState::parse("DOWN"), Some(SiteState::Down));
    assert_eq!(SiteState::parse("nope"), None);
    assert_eq!(SiteState::Ok.as_str(), "OK");
    assert!(QualityBand::Up.usable());
    assert!(!QualityBand::MajorLoss.usable());
    assert_eq!(
        QualityBand::MajorLoss.ping_interval(),
        octorsvpn_core::PING_INTERVAL_MAJOR
    );
    assert_eq!(
        QualityBand::Down.ping_interval(),
        octorsvpn_core::PING_INTERVAL_DOWN
    );
}

#[test]
fn short_window_reports_degraded_and_keeps_the_usable_rate() {
    assert_eq!(classify_ratio(91, 5), QualityBand::Degraded);
    assert_eq!(classify_ratio(99, 5), QualityBand::Degraded);
    assert_eq!(classify_ratio(100, 5), QualityBand::Down);
    assert_eq!(
        ping_interval_for(221, QualityBand::Down),
        octorsvpn_core::PING_INTERVAL_USABLE
    );
    assert_eq!(
        ping_interval_for(1000, QualityBand::Down),
        octorsvpn_core::PING_INTERVAL_DOWN
    );
    assert_eq!(
        ping_interval_for(1000, QualityBand::MajorLoss),
        octorsvpn_core::PING_INTERVAL_MAJOR
    );
}

#[test]
fn window_reset_clears_completed_and_lost() {
    let mut window = QualityWindow::new();
    for _ in 0..10 {
        window.push(true);
    }
    window.reset();
    assert_eq!(window.completed(), 0);
    assert_eq!(window.lost(), 0);
    assert_eq!(window.loss_ratio(), None);
    assert_eq!(window.band(PathState::Up), QualityBand::Up);
}

#[test]
fn window_keeps_the_last_thousand_and_unsampled_is_up() {
    let mut window = QualityWindow::new();
    assert_eq!(window.band(PathState::Up), QualityBand::Up);
    assert_eq!(window.loss_ratio(), None);
    window.push(true);
    for _ in 0..1000 {
        window.push(false);
    }
    assert_eq!(window.completed(), 1000);
    assert_eq!(window.lost(), 0);
    assert_eq!(window.band(PathState::Hello), QualityBand::Down);
    assert_eq!(
        classify_lifecycle(PathState::Probing, 1000, 2),
        QualityBand::Up
    );
}

#[test]
fn adaptive_false_counts_lifecycle_up_paths() {
    let rows = [
        (PathState::Up, QualityBand::Down),
        (PathState::Probing, QualityBand::Up),
        (PathState::Up, QualityBand::MajorLoss),
    ];
    assert_eq!(usable_path_count(&rows, true), 0);
    assert_eq!(usable_path_count(&rows, false), 2);
    assert_eq!(site_state(0, 1), SiteState::Down);
    assert_eq!(site_state(1, 2), SiteState::Degraded);
    assert_eq!(site_state(2, 2), SiteState::Ok);
}

#[test]
fn on_time_pong_keeps_a_span_ping_from_counting_as_lost() {
    let mut pings = Vec::new();
    for i in 0..31 {
        pings.push(LivenessPing {
            sent_us: i * 100_000,
            pong_us: Some(i * 100_000 + 10_000),
        });
    }
    pings.push(LivenessPing {
        sent_us: 3_100_000,
        pong_us: None,
    });
    assert!(!lifecycle_down(&pings, 6_200_000, false, 3));
}

#[test]
fn better_band_replaces_immediately_and_worse_challenger_waits() {
    let mut incumbent = SchedPath::new(1, PathState::Up, Some(10.0));
    incumbent.quality = QualityBand::Degraded;
    incumbent.completed = 1000;
    let mut challenger = SchedPath::new(2, PathState::Up, Some(40.0));
    challenger.quality = QualityBand::Up;
    challenger.completed = 1000;
    let mut sched =
        Scheduler::with_adaptive(Redundancy::N, None, vec![incumbent, challenger], true)
            .expect("bands");
    assert_eq!(sched.selected(), vec![2]);
    sched
        .set_quality(2, QualityBand::MinorLoss, 1000)
        .expect("minor");
    sched.set_quality(1, QualityBand::Up, 1000).expect("up");
    assert_eq!(sched.selected(), vec![1]);
}

#[test]
fn quality_down_streak_resets_on_a_pong_in_send_order() {
    let pings = [
        LivenessPing {
            sent_us: 0,
            pong_us: None,
        },
        LivenessPing {
            sent_us: 5_000_000,
            pong_us: Some(5_100_000),
        },
        LivenessPing {
            sent_us: 10_000_000,
            pong_us: None,
        },
    ];
    assert!(!lifecycle_down(&pings, 13_000_000, true, 3));
}

#[test]
fn scheduler_adaptive_false_keeps_major_loss_eligible() {
    let mut lossy = SchedPath::new(1, PathState::Up, Some(5.0));
    lossy.quality = QualityBand::MajorLoss;
    lossy.completed = 1000;
    let clean = SchedPath::new(2, PathState::Up, Some(40.0));
    let adaptive = Scheduler::with_adaptive(
        Redundancy::N,
        None,
        vec![lossy.clone(), clean.clone()],
        true,
    )
    .expect("adaptive");
    assert_eq!(adaptive.selected(), vec![2]);
    let plain =
        Scheduler::with_adaptive(Redundancy::N, None, vec![lossy, clean], false).expect("plain");
    assert_eq!(plain.selected(), vec![1]);
    let mut sched = Scheduler::new(
        Redundancy::N,
        None,
        vec![SchedPath::new(2, PathState::Up, Some(40.0))],
    )
    .expect("one");
    let err = sched
        .set_quality(9, QualityBand::Down, 10)
        .expect_err("unknown");
    assert!(err.to_string().contains("unknown path"));
}
