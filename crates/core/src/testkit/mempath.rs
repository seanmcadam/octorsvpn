// SPDX-License-Identifier: GPL-2.0-only

//! In-memory path pair with optional per-direction MTU and impairment.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use crate::testkit::clock::FakeClock;
use crate::testkit::impair::{ImpairmentConfig, ImpairmentShim};

/// Optional MTU and impairment for each direction of a [`MemPathPair`].
#[derive(Clone, Debug, Default)]
pub struct MemPathConfig {
    /// Maximum datagram size from A to B. `None` means no limit.
    pub mtu_ab: Option<u16>,
    /// Maximum datagram size from B to A. `None` means no limit.
    pub mtu_ba: Option<u16>,
    /// Impairment from A to B.
    pub impair_ab: Option<ImpairmentConfig>,
    /// Impairment from B to A.
    pub impair_ba: Option<ImpairmentConfig>,
}

/// Why a memory-path send failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MemSendError {
    /// Datagram longer than the direction MTU. The datagram is dropped.
    TooBig { len: usize, mtu: u16 },
}

/// Two connected in-memory ends.
pub struct MemPathPair;

impl MemPathPair {
    /// Pair with no MTU limit and no impairment.
    pub fn open() -> (MemEnd, MemEnd) {
        Self::open_with(MemPathConfig::default(), FakeClock::new()).expect("default memory path")
    }

    /// Pair with `config`. Delay uses `clock`.
    pub fn open_with(config: MemPathConfig, clock: FakeClock) -> Result<(MemEnd, MemEnd), String> {
        let ab = hop(config.impair_ab, clock.clone())?;
        let ba = hop(config.impair_ba, clock)?;
        let shared = Arc::new(Shared {
            a_to_b: Mutex::new(VecDeque::new()),
            b_to_a: Mutex::new(VecDeque::new()),
            mtu_ab: config.mtu_ab,
            mtu_ba: config.mtu_ba,
            hop_ab: ab,
            hop_ba: ba,
        });
        Ok((
            MemEnd {
                shared: Arc::clone(&shared),
                side: Side::A,
            },
            MemEnd {
                shared,
                side: Side::B,
            },
        ))
    }
}

/// One end of a [`MemPathPair`].
pub struct MemEnd {
    shared: Arc<Shared>,
    side: Side,
}

#[derive(Clone, Copy)]
enum Side {
    A,
    B,
}

struct Shared {
    a_to_b: Mutex<VecDeque<Vec<u8>>>,
    b_to_a: Mutex<VecDeque<Vec<u8>>>,
    mtu_ab: Option<u16>,
    mtu_ba: Option<u16>,
    hop_ab: Option<ImpairmentShim<FakeClock>>,
    hop_ba: Option<ImpairmentShim<FakeClock>>,
}

impl MemEnd {
    /// Send one datagram to the peer. Oversize datagrams are dropped.
    pub fn send(&self, datagram: &[u8]) -> Result<(), MemSendError> {
        let (mtu, hop, queue) = match self.side {
            Side::A => (
                self.shared.mtu_ab,
                self.shared.hop_ab.as_ref(),
                &self.shared.a_to_b,
            ),
            Side::B => (
                self.shared.mtu_ba,
                self.shared.hop_ba.as_ref(),
                &self.shared.b_to_a,
            ),
        };
        if let Some(mtu) = mtu
            && datagram.len() > usize::from(mtu)
        {
            return Err(MemSendError::TooBig {
                len: datagram.len(),
                mtu,
            });
        }
        if let Some(hop) = hop {
            hop.send(datagram);
            flush(hop, queue);
        } else {
            queue
                .lock()
                .expect("memory path lock")
                .push_back(datagram.to_vec());
        }
        Ok(())
    }

    /// Receive one datagram, if one is ready.
    pub fn try_recv(&self) -> Option<Vec<u8>> {
        let (hop, queue) = match self.side {
            Side::A => (self.shared.hop_ba.as_ref(), &self.shared.b_to_a),
            Side::B => (self.shared.hop_ab.as_ref(), &self.shared.a_to_b),
        };
        if let Some(hop) = hop {
            flush(hop, queue);
        }
        queue.lock().expect("memory path lock").pop_front()
    }

    /// Drain every ready datagram.
    pub fn recv_ready(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(item) = self.try_recv() {
            out.push(item);
        }
        out
    }
}

fn hop(
    config: Option<ImpairmentConfig>,
    clock: FakeClock,
) -> Result<Option<ImpairmentShim<FakeClock>>, String> {
    match config {
        Some(config) => Ok(Some(ImpairmentShim::new(clock, config)?)),
        None => Ok(None),
    }
}

fn flush(hop: &ImpairmentShim<FakeClock>, queue: &Mutex<VecDeque<Vec<u8>>>) {
    let ready = hop.recv_ready();
    if ready.is_empty() {
        return;
    }
    let mut queue = queue.lock().expect("memory path lock");
    queue.extend(ready);
}
