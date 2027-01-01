// SPDX-License-Identifier: GPL-2.0-only

//! Core crate for octorsvpn.
//!
//! Path, handshake, dedup, scheduler, MTU, fragment, and site state live
//! here. M5 adds the injected [`Clock`] trait and the test kit. M7 adds
//! the single [`Path`] that encodes and decodes frames. M8 adds the
//! version handshake and Node ID persistence. M9 adds Ping/Pong, RTT,
//! loss, path events, and the in-flight limiter. M10 adds the site loop
//! and the scheduler stub. M11 adds the per-Session [`dedup::Window`].
//! M12 adds the standalone [`sched::Scheduler`]. M13 wires the scheduler
//! and the dedup window into the site loop. The crate has no sockets and
//! no async runtime.

#![forbid(unsafe_code)]

pub mod clock;
pub mod dedup;
pub mod handshake;
pub mod limiter;
pub mod liveness;
pub mod mtu;
pub mod nodeid;
pub mod path;
pub mod quality;
pub mod sched;
pub mod site;
pub mod testkit;

pub use clock::{Clock, SystemClock};
pub use dedup::{
    DedupMetrics, NAME_ACCEPTED, NAME_DUPLICATES, NAME_INVALID, NAME_SESSION_RESETS, NAME_TOO_OLD,
    Verdict, WINDOW_SIZE, Window,
};
pub use handshake::{
    CODE_E7004, CODE_W3003, CONNECT_BACKOFF_CAP, CONNECT_BACKOFF_START, HELLO_RETRIES,
    HELLO_TIMEOUT, Handshake, HandshakeAction, HandshakeConfig, HandshakeEvent, HandshakePath,
    HandshakeState, next_backoff,
};
pub use limiter::{DEFAULT_INFLIGHT_CAP, InFlightLimiter, LimiterError, MIN_INFLIGHT_CAP};
pub use liveness::{
    BANDWIDTH_WINDOW, CODE_E4001, CODE_N4001, CODE_N5007, CODE_W4001, CODE_W4004, CODE_W5008,
    LOSS_ALPHA, LOST_PING_LIMIT, LiveIo, LivePath, LivenessConfig, PING_INTERVAL, PONG_TIMEOUT,
    PathEvent, PathEventKind, PathStats, PendingPing, PingTracker, RTO_G, RTO_MAX, RTO_MIN,
    RTT_ALPHA, RTT_BETA, RTT_K, compute_rto,
};
pub use mtu::{
    DEFAULT_PROBE_INTERVAL_US, HEARTBEAT_US, MTU_BASE, MtuEngine, MtuState, MtuStep,
    PAYLOAD_OVERHEAD, PROBE_TIMEOUT_US, PROBE_TRIES, ProbeSend, overhead, payload_mtu,
    search_sizes, upper_bound,
};
pub use nodeid::{
    DEFAULT_STATE_DIR, NODE_ID_FILE, OsUrandom, RngSource, generate, generate_from, load_or_create,
    load_or_create_from, random_session, random_u64,
};
pub use path::{Agreed, DirMtu, Path, PathError, PathIds, PathState, PathUnderlay};
pub use quality::{
    LivenessPing, PING_INTERVAL_DOWN, PING_INTERVAL_MAJOR, PING_INTERVAL_USABLE,
    QUALITY_MIN_SAMPLE, QUALITY_WINDOW, QualityBand, QualityWindow, SiteState, classify_lifecycle,
    classify_ratio, lifecycle_down, ping_interval_for, site_state, usable_path_count,
};
pub use sched::{
    NAME_FAILOVERS, NAME_RESELECT, NAME_SELECTED, NAME_SHORTFALL, NAME_WASTED, Redundancy,
    SchedError, SchedMetrics, SchedPath, Scheduler, m_extra,
};
pub use site::{
    DropReason, NAME_DROPS, NAME_ROUTED, PathIo, RouteDecision, SchedulerStub, SiteEndpoint,
    SiteLoop, SiteMetrics, SiteStateChange,
};
pub use testkit::{
    FakeClock, Family, FamilyCoverage, ImpairmentConfig, ImpairmentShim, MemEnd, MemPathConfig,
    MemPathPair, MemSendError, MetricsAsserter,
};
