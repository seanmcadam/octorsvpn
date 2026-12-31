// SPDX-License-Identifier: GPL-2.0-only

//! M11 dedup window. Family-independent (`docs/TESTING.md`).

use std::collections::BTreeSet;
use std::fs;

use octorsvpn_core::{
    DedupMetrics, MetricsAsserter, NAME_ACCEPTED, NAME_DUPLICATES, NAME_INVALID,
    NAME_SESSION_RESETS, NAME_TOO_OLD, Verdict, WINDOW_SIZE, Window,
};
use octorsvpn_metrics::{Catalog, Registry};
use octorsvpn_wire::{CODE_MALFORMED, decode, protocol_root};

fn registry() -> Registry {
    Registry::from_pinned_catalog().unwrap_or_else(|err| panic!("{err}"))
}

fn window() -> Window {
    Window::new()
}

const TEST_SITE: &str = "lab";

fn site_labels() -> [(&'static str, &'static str); 1] {
    [("site", TEST_SITE)]
}

fn metered() -> (Registry, Window) {
    let registry = registry();
    let window = Window::with_metrics(&registry, TEST_SITE).unwrap_or_else(|err| panic!("{err}"));
    (registry, window)
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    let hex = hex.trim();
    assert!(hex.len().is_multiple_of(2), "odd hex length");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

fn vector_bytes(name: &str) -> Vec<u8> {
    let path = protocol_root()
        .join("testdata/wire")
        .join(format!("{name}.hex"));
    let hex = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    hex_bytes(&hex)
}

#[test]
fn family_independent_dedup() {
    // Pure dedup tests have no address family (`docs/TESTING.md`).
    assert_eq!(WINDOW_SIZE, 4096);
}

#[test]
fn first_packet_is_new_and_repeat_is_duplicate() {
    let mut w = window();
    assert_eq!(w.session(), None);
    assert_eq!(w.highest(), None);
    assert_eq!(w.check(1, 7), Verdict::New);
    assert_eq!(w.session(), Some(1));
    assert_eq!(w.highest(), Some(7));
    assert_eq!(w.check(1, 7), Verdict::Duplicate);
}

#[test]
fn packet_id_starts_at_one() {
    let mut w = window();
    assert_eq!(w.check(9, 1), Verdict::New);
    assert_eq!(w.check(9, 1), Verdict::Duplicate);
    assert_eq!(w.check(9, 2), Verdict::New);
}

#[test]
fn packet_id_zero_is_invalid_and_does_not_reset() {
    let (registry, mut w) = metered();
    let metrics = MetricsAsserter::new(&registry);
    assert_eq!(w.check(1, 0), Verdict::Invalid);
    assert_eq!(w.session(), None);
    assert_eq!(w.check(1, 4), Verdict::New);
    assert_eq!(w.check(2, 0), Verdict::Invalid);
    assert_eq!(w.check(1, 4), Verdict::Duplicate);
    assert_eq!(w.session(), Some(1));
    let labels = site_labels();
    metrics.assert_eq(NAME_INVALID, &labels, 2.0);
    metrics.assert_eq(NAME_SESSION_RESETS, &labels, 0.0);
    metrics.assert_eq(NAME_ACCEPTED, &labels, 1.0);
}

#[test]
fn window_edges_4095_4096_4097() {
    let mut w = window();
    assert_eq!(w.check(1, 10_000), Verdict::New);
    assert_eq!(w.check(1, 10_000 - 4095), Verdict::New);
    assert_eq!(w.check(1, 10_000 - 4095), Verdict::Duplicate);
    assert_eq!(w.check(1, 10_000 - 4096), Verdict::TooOld);
    assert_eq!(w.check(1, 10_000 - 4097), Verdict::TooOld);
}

#[test]
fn jump_of_exactly_4096_slides() {
    let mut w = window();
    assert_eq!(w.check(1, 100), Verdict::New);
    assert_eq!(w.check(1, 100 + 4096), Verdict::New);
    assert_eq!(w.check(1, 100), Verdict::TooOld);
    assert_eq!(w.check(1, 100 + 4096 - 4095), Verdict::New);
}

#[test]
fn jump_more_than_4096_clears() {
    let mut w = window();
    assert_eq!(w.check(1, 100), Verdict::New);
    assert_eq!(w.check(1, 50), Verdict::New);
    assert_eq!(w.check(1, 100 + 4097), Verdict::New);
    assert_eq!(w.check(1, 100), Verdict::TooOld);
    assert_eq!(w.check(1, 50), Verdict::TooOld);
}

#[test]
fn out_of_order_within_window() {
    let mut w = window();
    for id in [10, 12, 11, 9] {
        assert_eq!(w.check(1, id), Verdict::New, "id {id}");
    }
    assert_eq!(w.check(1, 11), Verdict::Duplicate);
}

#[test]
fn slide_keeps_seen_bits() {
    let mut w = window();
    assert_eq!(w.check(1, 100), Verdict::New);
    assert_eq!(w.check(1, 80), Verdict::New);
    assert_eq!(w.check(1, 130), Verdict::New);
    assert_eq!(w.check(1, 100), Verdict::Duplicate);
    assert_eq!(w.check(1, 80), Verdict::Duplicate);
    assert_eq!(w.check(1, 90), Verdict::New);
}

#[test]
fn slide_across_word_and_bit_boundaries() {
    let mut w = window();
    assert_eq!(w.check(1, 200), Verdict::New);
    assert_eq!(w.check(1, 140), Verdict::New);
    assert_eq!(w.check(1, 200 + 64), Verdict::New);
    assert_eq!(w.check(1, 140), Verdict::Duplicate);
    assert_eq!(w.check(1, 200), Verdict::Duplicate);

    let mut w = window();
    assert_eq!(w.check(1, 200), Verdict::New);
    assert_eq!(w.check(1, 140), Verdict::New);
    assert_eq!(w.check(1, 200 + 3), Verdict::New);
    assert_eq!(w.check(1, 140), Verdict::Duplicate);
    assert_eq!(w.check(1, 200), Verdict::Duplicate);

    let mut w = window();
    assert_eq!(w.check(1, 200), Verdict::New);
    assert_eq!(w.check(1, 140), Verdict::New);
    assert_eq!(w.check(1, 200 + 67), Verdict::New);
    assert_eq!(w.check(1, 140), Verdict::Duplicate);
    assert_eq!(w.check(1, 200), Verdict::Duplicate);
}

#[test]
fn session_change_resets_window() {
    let (registry, mut w) = metered();
    let metrics = MetricsAsserter::new(&registry);
    assert_eq!(w.check(1, 5), Verdict::New);
    assert_eq!(w.check(1, 6), Verdict::New);
    assert_eq!(w.check(2, 1), Verdict::SessionReset);
    assert_eq!(w.session(), Some(2));
    assert_eq!(w.check(2, 1), Verdict::Duplicate);
    assert_eq!(w.check(2, 5), Verdict::New);
    let labels = site_labels();
    metrics.assert_eq(NAME_SESSION_RESETS, &labels, 1.0);
    metrics.assert_eq(NAME_ACCEPTED, &labels, 4.0);
}

#[test]
fn u64_near_max_does_not_wrap() {
    let mut w = window();
    assert_eq!(w.check(1, u64::MAX - 1), Verdict::New);
    assert_eq!(w.check(1, u64::MAX), Verdict::New);
    assert_eq!(w.check(1, u64::MAX), Verdict::Duplicate);
    assert_eq!(w.check(1, u64::MAX - 4095), Verdict::New);
    assert_eq!(w.check(1, u64::MAX - 4096), Verdict::TooOld);
    assert_eq!(w.check(1, 1), Verdict::TooOld);

    let mut w = window();
    assert_eq!(w.check(1, 1), Verdict::New);
    assert_eq!(w.check(1, u64::MAX), Verdict::New);
    assert_eq!(w.check(1, 1), Verdict::TooOld);
    assert_eq!(w.highest(), Some(u64::MAX));
}

#[test]
fn metrics_count_every_verdict() {
    let (registry, mut w) = metered();
    let metrics = MetricsAsserter::new(&registry);
    assert_eq!(w.check(1, 1), Verdict::New);
    assert_eq!(w.check(1, 1), Verdict::Duplicate);
    assert_eq!(w.check(1, 1 + WINDOW_SIZE), Verdict::New);
    assert_eq!(w.check(1, 1), Verdict::TooOld);
    assert_eq!(w.check(1, 0), Verdict::Invalid);
    assert_eq!(w.check(2, 3), Verdict::SessionReset);
    let labels = site_labels();
    metrics.assert_eq(NAME_ACCEPTED, &labels, 3.0);
    metrics.assert_eq(NAME_DUPLICATES, &labels, 1.0);
    metrics.assert_eq(NAME_TOO_OLD, &labels, 1.0);
    metrics.assert_eq(NAME_INVALID, &labels, 1.0);
    metrics.assert_eq(NAME_SESSION_RESETS, &labels, 1.0);
    metrics.assert_json_eq("v0.13.0-dev", NAME_ACCEPTED, &labels, 3.0);
}

#[test]
fn verdict_names_and_default_window() {
    assert_eq!(Verdict::New.as_str(), "new");
    assert_eq!(Verdict::Duplicate.as_str(), "duplicate");
    assert_eq!(Verdict::TooOld.as_str(), "too_old");
    assert_eq!(Verdict::Invalid.as_str(), "invalid");
    assert_eq!(Verdict::SessionReset.as_str(), "session_reset");
    let mut w = Window::default();
    assert_eq!(w.check(3, 8), Verdict::New);
    let cloned = w.clone();
    assert_eq!(cloned.highest(), Some(8));
}

#[test]
fn metric_names_match_the_registry() {
    let catalog = Catalog::load_pinned().unwrap_or_else(|err| panic!("{err}"));
    for name in [
        NAME_ACCEPTED,
        NAME_DUPLICATES,
        NAME_TOO_OLD,
        NAME_SESSION_RESETS,
        NAME_INVALID,
    ] {
        let def = catalog.get(name).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(def.labels, vec!["site".to_string()], "{name} requires site");
    }
    let registry = registry();
    DedupMetrics::register(&registry, TEST_SITE).unwrap_or_else(|err| panic!("{err}"));
}

#[test]
fn with_metrics_fails_when_a_series_is_missing() {
    let src = protocol_root().join("registry/metrics.json");
    let text = fs::read_to_string(&src).expect("metrics.json");
    let dir = std::env::temp_dir().join("octorsvpn-m11-dedup-catalog");
    fs::create_dir_all(&dir).expect("temp dir");
    for missing in [
        NAME_ACCEPTED,
        NAME_DUPLICATES,
        NAME_TOO_OLD,
        NAME_SESSION_RESETS,
        NAME_INVALID,
    ] {
        let mut value: serde_json::Value = serde_json::from_str(&text).expect("json");
        let entries = value["entries"].as_array_mut().expect("entries");
        entries.retain(|entry| entry["name"] != missing);
        let path = dir.join(format!("{missing}.json"));
        fs::write(&path, serde_json::to_vec_pretty(&value).expect("encode")).expect("write");
        let catalog = Catalog::load_from(&path).unwrap_or_else(|err| panic!("{err}"));
        let registry = Registry::new(catalog);
        let err = Window::with_metrics(&registry, TEST_SITE).expect_err("missing series");
        assert!(err.contains(missing), "{err}");
        let _ = fs::remove_file(&path);
    }
}

#[test]
fn pin_vectors_feed_the_window() {
    let data = decode(&vector_bytes("data-valid")).expect("data-valid");
    let copy = decode(&vector_bytes("data-redundant-copy")).expect("data-redundant-copy");
    let frag = decode(&vector_bytes("fragment-valid")).expect("fragment-valid");
    assert_eq!(data.header.packet_id, 1);
    assert_eq!(copy.header.packet_id, 1);
    assert_eq!(frag.header.packet_id, 1);
    assert_eq!(data.header.session, copy.header.session);
    assert_eq!(data.header.session, frag.header.session);

    let mut w = window();
    assert_eq!(
        w.check(data.header.session, data.header.packet_id),
        Verdict::New
    );
    // Bit 2 is not a dedup key. The second complete copy is a duplicate.
    assert_eq!(
        w.check(copy.header.session, copy.header.packet_id),
        Verdict::Duplicate
    );
    assert_eq!(
        w.check(frag.header.session, frag.header.packet_id),
        Verdict::Duplicate
    );

    let zero = decode(&vector_bytes("data-packet-id-zero")).expect_err("packet id 0");
    assert_eq!(zero.code(), Some(CODE_MALFORMED));
    assert_eq!(w.check(data.header.session, 0), Verdict::Invalid);
}

#[test]
fn sequential_fill_then_too_old() {
    let mut w = window();
    for id in 1..=WINDOW_SIZE {
        assert_eq!(w.check(1, id), Verdict::New, "id {id}");
    }
    assert_eq!(w.check(1, 1), Verdict::Duplicate);
    assert_eq!(w.check(1, WINDOW_SIZE + 1), Verdict::New);
    assert_eq!(w.check(1, 1), Verdict::TooOld);
    assert_eq!(w.check(1, 2), Verdict::Duplicate);
}

#[test]
fn property_window_matches_reference_model() {
    let mut rng = Rng::new(0x4D31_1DED_D00D_5EED);
    for round in 0..64 {
        let mut window = Window::new();
        let mut reference = RefWindow::new();
        let steps = 80 + (rng.next_u64() % 40) as usize;
        for _ in 0..steps {
            let session = match rng.next_u64() % 8 {
                0 => 2,
                1 => 3,
                _ => 1,
            };
            let packet_id = match rng.next_u64() % 12 {
                0 => 0,
                1 => 1,
                2 => u64::MAX,
                3 => u64::MAX - (rng.next_u64() % 8),
                4 => rng.next_u64() % 32,
                5 => 10_000 + (rng.next_u64() % 9_000),
                _ => 1 + (rng.next_u64() % 200),
            };
            let got = window.check(session, packet_id);
            let want = reference.check(session, packet_id);
            assert_eq!(
                got, want,
                "round {round} session {session} id {packet_id}: {got:?} != {want:?}"
            );
        }
    }
}

struct RefWindow {
    session: u32,
    have: bool,
    highest: u64,
    seen: BTreeSet<u64>,
}

impl RefWindow {
    fn new() -> Self {
        Self {
            session: 0,
            have: false,
            highest: 0,
            seen: BTreeSet::new(),
        }
    }

    fn check(&mut self, session: u32, id: u64) -> Verdict {
        if id == 0 {
            return Verdict::Invalid;
        }
        if !self.have {
            self.session = session;
            self.have = true;
            self.highest = id;
            self.seen.insert(id);
            return Verdict::New;
        }
        if session != self.session {
            self.session = session;
            self.seen.clear();
            self.highest = id;
            self.seen.insert(id);
            return Verdict::SessionReset;
        }
        if id > self.highest {
            if id - self.highest > WINDOW_SIZE {
                self.seen.clear();
            } else {
                self.seen.retain(|seen| id - *seen < WINDOW_SIZE);
            }
            self.highest = id;
            self.seen.insert(id);
            return Verdict::New;
        }
        if self.highest - id >= WINDOW_SIZE {
            return Verdict::TooOld;
        }
        if !self.seen.insert(id) {
            return Verdict::Duplicate;
        }
        Verdict::New
    }
}

struct Rng {
    state: u64,
}

impl Rng {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}
