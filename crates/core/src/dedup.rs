// SPDX-License-Identifier: GPL-2.0-only

//! M11 per-Session dedup window.
//!
//! One [`Window`] tracks one origin Session. The site loop owns the
//! window: [`Window::check`] takes `&mut self` and uses no lock. The
//! M13 keeps one window per configured remote site and calls it on
//! receive before endpoint delivery.

use octorsvpn_metrics::{Counter, Labels, Registry};

/// Sliding window length in Packet IDs. Spec §8.6.
pub const WINDOW_SIZE: u64 = 4096;

const WORDS: usize = (WINDOW_SIZE as usize) / 64;

/// Registry name: complete packets accepted by the dedup window.
pub const NAME_ACCEPTED: &str = "dedup_accepted_total";
/// Registry name: complete copies dropped as duplicates.
pub const NAME_DUPLICATES: &str = "dedup_duplicates_total";
/// Registry name: packets dropped because the Packet ID was too old.
pub const NAME_TOO_OLD: &str = "dedup_too_old_total";
/// Registry name: window resets caused by a Session change.
pub const NAME_SESSION_RESETS: &str = "dedup_session_resets_total";
/// Registry name: packets with Packet ID 0 dropped as invalid.
pub const NAME_INVALID: &str = "dedup_invalid_total";

/// Result of one [`Window::check`]. Spec §8.6.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// Packet ID was accepted and had not been seen.
    New,
    /// This Session already accepted the Packet ID.
    Duplicate,
    /// Packet ID is 4096 or more below the highest accepted ID.
    TooOld,
    /// Packet ID 0, which is not a valid Data or Fragment identifier.
    Invalid,
    /// Session changed, the window was cleared, and this Packet ID was accepted.
    SessionReset,
}

impl Verdict {
    /// Stable name for logs and tests.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Duplicate => "duplicate",
            Self::TooOld => "too_old",
            Self::Invalid => "invalid",
            Self::SessionReset => "session_reset",
        }
    }
}

/// Dedup counters from `registry/metrics.json`. Draft.18 requires the
/// `site` label on every `dedup_*` series.
#[derive(Clone, Debug)]
pub struct DedupMetrics {
    accepted: Counter,
    duplicates: Counter,
    too_old: Counter,
    resets: Counter,
    invalid: Counter,
}

impl DedupMetrics {
    /// Register the five `dedup_*` series for one remote site name.
    pub fn register(registry: &Registry, site: &str) -> Result<Self, String> {
        let labels = site_labels(site);
        Ok(Self {
            accepted: registry.counter(NAME_ACCEPTED, labels.clone())?,
            duplicates: registry.counter(NAME_DUPLICATES, labels.clone())?,
            too_old: registry.counter(NAME_TOO_OLD, labels.clone())?,
            resets: registry.counter(NAME_SESSION_RESETS, labels.clone())?,
            invalid: registry.counter(NAME_INVALID, labels)?,
        })
    }

    fn count(&self, verdict: Verdict) {
        match verdict {
            Verdict::New => self.accepted.inc(),
            Verdict::Duplicate => self.duplicates.inc(),
            Verdict::TooOld => self.too_old.inc(),
            Verdict::Invalid => self.invalid.inc(),
            Verdict::SessionReset => {
                self.resets.inc();
                self.accepted.inc();
            }
        }
    }
}

/// Sliding bitmap of [`WINDOW_SIZE`] Packet IDs for one Session.
///
/// The window covers the highest accepted ID and the 4095 IDs below it.
/// [`Window`] has no internal lock. The site loop owns it.
#[derive(Clone, Debug)]
pub struct Window {
    session: u32,
    have: bool,
    highest: u64,
    bits: [u64; WORDS],
    metrics: Option<DedupMetrics>,
}

impl Default for Window {
    fn default() -> Self {
        Self::new()
    }
}

impl Window {
    /// Empty window. [`Window::check`] does not count metrics.
    pub fn new() -> Self {
        Self {
            session: 0,
            have: false,
            highest: 0,
            bits: [0; WORDS],
            metrics: None,
        }
    }

    /// Empty window that counts the `dedup_*` series for `site`.
    pub fn with_metrics(registry: &Registry, site: &str) -> Result<Self, String> {
        let mut window = Self::new();
        window.metrics = Some(DedupMetrics::register(registry, site)?);
        Ok(window)
    }

    /// Session currently tracked, if any Packet ID has been accepted.
    pub fn session(&self) -> Option<u32> {
        self.have.then_some(self.session)
    }

    /// Highest accepted Packet ID, if any.
    pub fn highest(&self) -> Option<u64> {
        self.have.then_some(self.highest)
    }

    /// Classify one completed copy. Packet ID 0 is [`Verdict::Invalid`] and
    /// does not change the window. A Session change clears the window,
    /// counts a reset, and accepts the new Packet ID.
    pub fn check(&mut self, session: u32, packet_id: u64) -> Verdict {
        let verdict = self.classify(session, packet_id);
        if let Some(metrics) = &self.metrics {
            metrics.count(verdict);
        }
        verdict
    }

    fn classify(&mut self, session: u32, packet_id: u64) -> Verdict {
        if packet_id == 0 {
            return Verdict::Invalid;
        }
        if !self.have {
            self.session = session;
            self.have = true;
            self.accept_fresh(packet_id);
            return Verdict::New;
        }
        if session != self.session {
            self.session = session;
            self.clear();
            self.accept_fresh(packet_id);
            return Verdict::SessionReset;
        }
        if packet_id > self.highest {
            let delta = packet_id - self.highest;
            if delta > WINDOW_SIZE {
                self.clear();
            } else {
                self.slide(delta);
            }
            self.highest = packet_id;
            self.set(0);
            return Verdict::New;
        }
        let back = self.highest - packet_id;
        if back >= WINDOW_SIZE {
            return Verdict::TooOld;
        }
        if self.get(back) {
            return Verdict::Duplicate;
        }
        self.set(back);
        Verdict::New
    }

    fn accept_fresh(&mut self, packet_id: u64) {
        self.highest = packet_id;
        self.set(0);
    }

    fn clear(&mut self) {
        self.bits = [0; WORDS];
        self.highest = 0;
    }

    fn slide(&mut self, delta: u64) {
        if delta >= WINDOW_SIZE {
            self.bits = [0; WORDS];
            return;
        }
        let delta = delta as usize;
        let word_shift = delta / 64;
        let bit_shift = (delta % 64) as u32;
        let mut next = [0u64; WORDS];
        for dest in (0..WORDS).rev() {
            let src = dest as isize - word_shift as isize;
            let mut word = 0u64;
            if src >= 0 {
                word = if bit_shift == 0 {
                    self.bits[src as usize]
                } else {
                    self.bits[src as usize] << bit_shift
                };
            }
            if bit_shift != 0 && src > 0 {
                word |= self.bits[(src - 1) as usize] >> (64 - bit_shift);
            }
            next[dest] = word;
        }
        self.bits = next;
    }

    fn get(&self, off: u64) -> bool {
        let off = off as usize;
        self.bits[off / 64] & (1 << (off % 64)) != 0
    }

    fn set(&mut self, off: u64) {
        let off = off as usize;
        self.bits[off / 64] |= 1 << (off % 64);
    }
}

fn site_labels(site: &str) -> Labels {
    let mut labels = Labels::new();
    labels.insert("site".to_string(), site.to_string());
    labels
}
