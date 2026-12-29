// SPDX-License-Identifier: GPL-2.0-only

//! Underlay errors. Message-too-big is a distinct send failure.

use std::fmt;
use std::io;

/// Why a UDP underlay operation failed.
#[derive(Debug)]
pub enum UnderlayError {
    /// Datagram exceeded the local link MTU or the kernel returned `EMSGSIZE`.
    TooBig { len: usize, max: usize },
    /// Server send before the first peer datagram.
    NoPeer,
    /// Socket is closed.
    Closed,
    /// Path role, listen, or remote does not match `docs/CONFIG.md`.
    Role(&'static str),
    /// Other I/O or socket-option failure.
    Io(io::Error),
}

impl UnderlayError {
    /// True when this is a message-too-big send failure.
    pub fn is_too_big(&self) -> bool {
        matches!(self, Self::TooBig { .. })
    }
}

impl fmt::Display for UnderlayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooBig { len, max } => {
                write!(f, "underlay: message too big ({len} > {max})")
            }
            Self::NoPeer => write!(f, "underlay: peer not accepted"),
            Self::Closed => write!(f, "underlay: closed"),
            Self::Role(reason) => write!(f, "underlay: {reason}"),
            Self::Io(err) => write!(f, "underlay: {err}"),
        }
    }
}

impl std::error::Error for UnderlayError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for UnderlayError {
    fn from(err: io::Error) -> Self {
        if err.raw_os_error() == Some(libc::EMSGSIZE) {
            Self::TooBig { len: 0, max: 0 }
        } else {
            Self::Io(err)
        }
    }
}
