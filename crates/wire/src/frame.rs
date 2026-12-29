// SPDX-License-Identifier: GPL-2.0-only

//! Frame types and payload shapes. Spec §5 and `registry/frame-types.json`.

use crate::header::Header;

/// Assigned frame type. Codes follow `registry/frame-types.json`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum FrameType {
    Data = 1,
    Ping = 2,
    Pong = 3,
    LoopProbe = 4,
    LoopReply = 5,
    Close = 6,
    AuthHandshake = 7,
    RouteAdv = 8,
    MtuProbe = 9,
    MtuProbeAck = 10,
    Fragment = 11,
    Hello = 12,
    HelloAck = 13,
}

impl FrameType {
    /// Parse an assigned type code.
    pub fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Data,
            2 => Self::Ping,
            3 => Self::Pong,
            4 => Self::LoopProbe,
            5 => Self::LoopReply,
            6 => Self::Close,
            7 => Self::AuthHandshake,
            8 => Self::RouteAdv,
            9 => Self::MtuProbe,
            10 => Self::MtuProbeAck,
            11 => Self::Fragment,
            12 => Self::Hello,
            13 => Self::HelloAck,
            _ => return None,
        })
    }

    /// Registry name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Data => "Data",
            Self::Ping => "Ping",
            Self::Pong => "Pong",
            Self::LoopProbe => "LoopProbe",
            Self::LoopReply => "LoopReply",
            Self::Close => "Close",
            Self::AuthHandshake => "AuthHandshake",
            Self::RouteAdv => "RouteAdv",
            Self::MtuProbe => "MTUProbe",
            Self::MtuProbeAck => "MTUProbeAck",
            Self::Fragment => "Fragment",
            Self::Hello => "Hello",
            Self::HelloAck => "HelloAck",
        }
    }

    /// Numeric code.
    pub fn code(self) -> u8 {
        self as u8
    }
}

/// Protocol release triple carried in Hello and HelloAck.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolRelease {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

/// Hello payload. Spec §5.12.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hello {
    pub wire_version: u8,
    pub min_wire_version: u8,
    pub flags: u8,
    pub reserved: u8,
    pub protocol: ProtocolRelease,
    /// Local site id. `0` is invalid.
    pub site_id: u32,
    pub features: u64,
    pub node_id: [u8; 16],
    pub nonce: u64,
    pub implementation_id: String,
    pub software_version: String,
}

/// HelloAck payload. Spec §5.13.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HelloAck {
    pub wire_version: u8,
    pub min_wire_version: u8,
    pub flags: u8,
    pub protocol: ProtocolRelease,
    pub agreed: ProtocolRelease,
    pub reject_code: u16,
    /// Local site id. `0` is invalid.
    pub site_id: u32,
    pub features: u64,
    pub agreed_features: u64,
    pub node_id: [u8; 16],
    pub nonce: u64,
    pub implementation_id: String,
    pub software_version: String,
    pub reason: String,
}

impl HelloAck {
    /// Flags bit 0.
    pub fn reject(&self) -> bool {
        self.flags & 0x01 != 0
    }

    /// Flags bit 1.
    pub fn verdict_present(&self) -> bool {
        self.flags & 0x02 != 0
    }

    /// Flags bit 2.
    pub fn defer(&self) -> bool {
        self.flags & 0x04 != 0
    }
}

/// Ping or Pong payload. Spec §5.2 and §5.3.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ping {
    pub sequence: u32,
    pub reserved: u32,
}

/// Close payload. Spec §5.6.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Close {
    pub catalog: u16,
    pub reserved: u16,
}

/// MTUProbe or MTUProbeAck payload. Spec §5.9 and §5.10.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MtuProbe {
    pub sequence: u32,
    pub direction: u8,
    pub reserved: u8,
    pub probed_size: u16,
    pub padding: Vec<u8>,
}

/// LoopProbe or LoopReply payload. Spec §5.4 and §5.5.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoopProbe {
    pub generator_seq: u64,
    pub send_ts: u64,
}

/// Fragment extension value plus fragment payload bytes. Spec §5.11.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Fragment {
    pub offset: u16,
    pub original_length: u16,
    pub flags: u8,
    pub reserved: u8,
    pub reserved2: u16,
    pub bytes: Vec<u8>,
}

impl Fragment {
    /// Fragment flags bit 0.
    pub fn more_fragments(&self) -> bool {
        self.flags & 0x01 != 0
    }
}

/// One decoded frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Frame {
    pub header: Header,
    /// TLV list when the extension area was parsed as TLVs.
    pub extensions: Vec<crate::tlv::Tlv>,
    /// Raw extension bytes.
    pub extension_bytes: Vec<u8>,
    pub payload: Payload,
    /// Nonzero reserved payload bytes were present. Decode still succeeds.
    pub reserved_payload_nonzero: bool,
    /// `wire_reserved_nonzero_total{field}` labels for ignored reserved fields.
    pub reserved_fields: Vec<&'static str>,
}

impl Frame {
    /// Header for a reply that echoes `request` Timestamp. Packet ID is 0.
    pub fn reply_header(request: &Header, frame_type: FrameType, session: u32) -> Header {
        Header {
            version: crate::header::WIRE_VERSION,
            frame_type: frame_type.code(),
            flags: 0,
            path_id: request.path_id,
            header_len: crate::header::HEADER_LEN,
            packet_id: 0,
            timestamp_us: request.timestamp_us,
            session,
            payload_len: 0,
            auth_ext: 0,
        }
    }
}

/// Decoded payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Payload {
    Data(Vec<u8>),
    Ping(Ping),
    Pong(Ping),
    LoopProbe(LoopProbe),
    LoopReply(LoopProbe),
    Close(Close),
    /// Layout is TODO (OQ-10). Bytes are stored opaque.
    AuthHandshake(Vec<u8>),
    /// Layout is TODO (OQ-10). Bytes are stored opaque.
    RouteAdv(Vec<u8>),
    MtuProbe(MtuProbe),
    MtuProbeAck(MtuProbe),
    Fragment(Fragment),
    Hello(Hello),
    HelloAck(HelloAck),
}

/// Control frames listed by spec §2.3. Packet ID is 0; receivers ignore it.
pub fn is_control_frame(frame_type: FrameType) -> bool {
    !matches!(frame_type, FrameType::Data | FrameType::Fragment)
}

/// Normative bounds in spec §5.12 and §5.13.
pub const MAX_IMPLEMENTATION_ID: usize = 32;
pub const MAX_SOFTWARE_VERSION: usize = 64;
pub const MAX_REJECT_REASON: usize = 128;
pub const HELLO_FIXED_LEN: usize = 48;
pub const HELLOACK_FIXED_LEN: usize = 64;
