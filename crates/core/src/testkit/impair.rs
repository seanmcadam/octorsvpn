// SPDX-License-Identifier: GPL-2.0-only

//! Impairment shim: loss, delay, reorder, duplicate, seed.

use std::sync::Mutex;
use std::time::Duration;

use crate::clock::Clock;
use crate::testkit::rng::Rng;

/// Per-direction impairment. Probabilities are in `0.0..=1.0`.
#[derive(Clone, Debug, PartialEq)]
pub struct ImpairmentConfig {
    /// Drop probability.
    pub loss: f64,
    /// Delivery delay. Tests advance the fake clock; they do not sleep.
    pub delay: Duration,
    /// Probability of swapping delivery order with the previous queued datagram.
    pub reorder: f64,
    /// Probability of enqueueing a second copy.
    pub duplicate: f64,
    /// Seed for the deterministic generator.
    pub seed: u64,
}

impl Default for ImpairmentConfig {
    fn default() -> Self {
        Self {
            loss: 0.0,
            delay: Duration::ZERO,
            reorder: 0.0,
            duplicate: 0.0,
            seed: 1,
        }
    }
}

impl ImpairmentConfig {
    /// Reject probabilities outside `0.0..=1.0`.
    pub fn validate(&self) -> Result<(), String> {
        check_prob("loss", self.loss)?;
        check_prob("reorder", self.reorder)?;
        check_prob("duplicate", self.duplicate)?;
        Ok(())
    }
}

/// One direction of impairment in front of a receive queue.
///
/// Loss and the other probabilities live behind the same lock as the
/// send path. A caller that changes loss does so only while no sender
/// is running, matching the M13 test rule.
pub struct ImpairmentShim<C: Clock> {
    clock: C,
    inner: Mutex<Inner>,
}

struct Inner {
    config: ImpairmentConfig,
    rng: Rng,
    next_seq: u64,
    queue: Vec<Queued>,
    dropped: u64,
    duplicated: u64,
    reordered: u64,
}

struct Queued {
    deliver_at_us: u64,
    seq: u64,
    bytes: Vec<u8>,
}

impl<C: Clock> ImpairmentShim<C> {
    /// Shim bound to `clock`.
    pub fn new(clock: C, config: ImpairmentConfig) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            clock,
            inner: Mutex::new(Inner {
                rng: Rng::new(config.seed),
                config,
                next_seq: 1,
                queue: Vec::new(),
                dropped: 0,
                duplicated: 0,
                reordered: 0,
            }),
        })
    }

    /// Replace the send-loss probability. Call this only while no sender
    /// is running. The value is read under the same lock as [`Self::send`].
    pub fn set_loss(&self, loss: f64) -> Result<(), String> {
        check_prob("loss", loss)?;
        self.inner.lock().expect("impairment lock").config.loss = loss;
        Ok(())
    }

    /// Current send-loss probability.
    pub fn loss(&self) -> f64 {
        self.inner.lock().expect("impairment lock").config.loss
    }

    /// Offer one datagram. Loss drops it. Delay holds it until the clock
    /// reaches `now + delay`. Duplicate may enqueue a second copy. Reorder
    /// may swap delivery order with the previous queued datagram.
    pub fn send(&self, datagram: &[u8]) {
        let now = self.clock.now_us();
        let mut inner = self.inner.lock().expect("impairment lock");
        let delay_us = duration_us(inner.config.delay);
        let loss = inner.config.loss;
        let duplicate = inner.config.duplicate;
        let reorder = inner.config.reorder;
        if inner.rng.chance(loss) {
            inner.dropped += 1;
            return;
        }
        inner.enqueue(datagram, now, delay_us, reorder);
        if inner.rng.chance(duplicate) {
            inner.duplicated += 1;
            inner.enqueue(datagram, now, delay_us, reorder);
        }
    }

    /// Datagrams whose delay has elapsed, in delivery order.
    pub fn try_recv(&self) -> Option<Vec<u8>> {
        let now = self.clock.now_us();
        let mut inner = self.inner.lock().expect("impairment lock");
        inner
            .queue
            .iter()
            .enumerate()
            .filter(|(_, item)| item.deliver_at_us <= now)
            .min_by_key(|(_, item)| (item.deliver_at_us, item.seq))
            .map(|(index, _)| index)
            .map(|index| inner.queue.remove(index).bytes)
    }

    /// Drain every datagram whose delay has elapsed.
    pub fn recv_ready(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(item) = self.try_recv() {
            out.push(item);
        }
        out
    }

    /// Datagrams dropped by loss.
    pub fn dropped(&self) -> u64 {
        self.inner.lock().expect("impairment lock").dropped
    }

    /// Extra copies enqueued by duplicate.
    pub fn duplicated(&self) -> u64 {
        self.inner.lock().expect("impairment lock").duplicated
    }

    /// Times reorder swapped a datagram with the previous queued one.
    pub fn reordered(&self) -> u64 {
        self.inner.lock().expect("impairment lock").reordered
    }

    /// Datagrams still held for delay.
    pub fn queued(&self) -> usize {
        self.inner.lock().expect("impairment lock").queue.len()
    }
}

impl Inner {
    fn enqueue(&mut self, datagram: &[u8], now: u64, delay_us: u64, reorder: f64) {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.queue.push(Queued {
            deliver_at_us: now.saturating_add(delay_us),
            seq,
            bytes: datagram.to_vec(),
        });
        if self.rng.chance(reorder) && self.queue.len() >= 2 {
            let last = self.queue.len() - 1;
            let prev_seq = self.queue[last - 1].seq;
            self.queue[last - 1].seq = self.queue[last].seq;
            self.queue[last].seq = prev_seq;
            self.reordered += 1;
        }
    }
}

fn check_prob(name: &str, value: f64) -> Result<(), String> {
    if !(0.0..=1.0).contains(&value) {
        Err(format!("impairment {name} {value} is outside 0.0..=1.0"))
    } else {
        Ok(())
    }
}

fn duration_us(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}
