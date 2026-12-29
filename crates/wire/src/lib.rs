// SPDX-License-Identifier: GPL-2.0-only

//! Wire crate for octorsvpn.
//!
//! Encode and decode follow the pinned `spec/octovpn-wire-v1.md`. The crate
//! has no sockets and no async runtime.

#![forbid(unsafe_code)]

pub mod codec;
pub mod error;
pub mod frame;
pub mod header;
pub mod json;
pub mod pin;
pub mod semver;
pub mod tlv;
pub mod vectors;

pub use codec::{decode, encode};
pub use error::{
    CODE_AUTH_EXT, CODE_MALFORMED, CODE_UNKNOWN_CRITICAL_EXT, CODE_UNKNOWN_TYPE, DecodeError,
    EncodeError,
};
pub use frame::{
    Close, Fragment, Frame, FrameType, Hello, HelloAck, LoopProbe, MtuProbe, Payload, Ping,
    ProtocolRelease, is_control_frame,
};
pub use header::{
    FLAG_CRITICAL, FLAG_EXTENSION, FLAG_REDUNDANT, FLAG_RESERVED_MASK, HEADER_LEN, Header,
    WIRE_VERSION,
};
pub use json::{compare_decode_json, frame_to_decode_json};
pub use pin::{
    PROTOCOL_PIN_COMMIT, PROTOCOL_PIN_TAG, PROTOCOL_SUBMODULE, check_protocol_pin,
    check_protocol_pin_at, protocol_root, protocol_tags, workspace_root,
};
pub use semver::{check_release_label, parse_planned_for};
pub use tlv::{EXT_FRAGMENT, TLV_FLAG_CRITICAL, Tlv};
pub use vectors::{
    CLAIMED_RELEASE, DecodeHarnessReport, HarnessReport, REQUIRED_VECTORS, run_decode_harness,
    run_harness,
};
