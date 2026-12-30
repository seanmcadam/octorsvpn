// SPDX-License-Identifier: GPL-2.0-only

//! Read the calling thread's effective capabilities with `capget(2)`.

use crate::cap::{CapSet, Capability, EffectiveCaps};

/// `_LINUX_CAPABILITY_VERSION_3`. Two 32-bit data words.
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Source of the two `capget` effective words.
///
/// Production uses [`LiveCapReader`]. Tests inject a fake that can fail.
pub trait CapReader {
    /// Effective capability words from the kernel, low word first.
    fn effective_words(&self) -> Result<[u32; 2], String>;
}

/// Live `capget(2)` reader. The unsafe syscall stays in this impl.
#[derive(Clone, Copy, Debug, Default)]
pub struct LiveCapReader;

impl CapReader for LiveCapReader {
    fn effective_words(&self) -> Result<[u32; 2], String> {
        let mut header = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [
            CapUserData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
            CapUserData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];

        // SAFETY: `header` and `data` are live, aligned, and sized for
        // LINUX_CAPABILITY_VERSION_3, which writes two `CapUserData` words.
        // `pid` 0 names the calling thread. The kernel writes only those
        // words and does not retain the pointers after `capget` returns.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_capget,
                std::ptr::from_mut(&mut header),
                data.as_mut_ptr(),
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("capget failed: {err}"));
        }
        Ok([data[0].effective, data[1].effective])
    }
}

/// Live process capabilities from `capget`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxCaps;

impl EffectiveCaps for LinuxCaps {
    fn effective_caps(&self) -> Result<CapSet, String> {
        read_effective()
    }
}

/// Read the effective set of the calling thread.
pub fn read_effective() -> Result<CapSet, String> {
    caps_from_reader(&LiveCapReader)
}

/// Map injected `capget` words onto the capabilities M3 inspects.
pub fn caps_from_reader(reader: &dyn CapReader) -> Result<CapSet, String> {
    let words = reader.effective_words()?;
    let mut caps = CapSet::empty();
    for cap in Capability::ALL {
        if cap_held(words[0], cap) {
            caps.insert(cap);
        }
    }
    Ok(caps)
}

fn cap_held(effective_low: u32, cap: Capability) -> bool {
    let bit = cap.bit();
    debug_assert!(bit < 32, "M3 capabilities sit in the first capget word");
    effective_low & (1u32 << bit) != 0
}
