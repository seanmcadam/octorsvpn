// SPDX-License-Identifier: GPL-2.0-only

//! Core crate for octorsvpn.
//!
//! Path, handshake, dedup, scheduler, MTU, fragment, and site state live
//! here. M5 adds the injected [`Clock`] trait and the test kit. M7 adds
//! the single [`Path`] that encodes and decodes frames. M8 adds the
//! version handshake and Node ID persistence. The crate has no sockets
//! and no async runtime.

#![forbid(unsafe_code)]

pub mod clock;
pub mod handshake;
pub mod nodeid;
pub mod path;
pub mod testkit;

pub use clock::{Clock, SystemClock};
pub use handshake::{
    CODE_E7004, CODE_W3003, CONNECT_BACKOFF_CAP, CONNECT_BACKOFF_START, HELLO_RETRIES,
    HELLO_TIMEOUT, Handshake, HandshakeAction, HandshakeConfig, HandshakeEvent, HandshakePath,
    HandshakeState, next_backoff,
};
pub use nodeid::{DEFAULT_STATE_DIR, NODE_ID_FILE, load_or_create, random_session, random_u64};
pub use path::{Agreed, DirMtu, Path, PathError, PathIds, PathState, PathUnderlay};
pub use testkit::{
    FakeClock, Family, FamilyCoverage, ImpairmentConfig, ImpairmentShim, MemEnd, MemPathConfig,
    MemPathPair, MemSendError, MetricsAsserter,
};
