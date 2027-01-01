// SPDX-License-Identifier: GPL-2.0-only

//! Persist the 16-byte Hello Node ID in the state directory.
//!
//! Spec §5.12 and OQ-3: 16 random bytes, generated on first start, stable
//! across restarts. All-zero is invalid. There is no config key.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Node ID file name inside the state directory.
pub const NODE_ID_FILE: &str = "node.id";

/// System-level default state directory. Non-root callers pass an
/// explicit directory from config `state_dir`.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/octorsvpn";

/// Fill a buffer with random bytes. Production uses [`OsUrandom`].
pub trait RngSource {
    /// Write random bytes into `buf`.
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), String>;
}

/// Live `/dev/urandom` source.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsUrandom;

impl RngSource for OsUrandom {
    fn fill_random(&mut self, buf: &mut [u8]) -> Result<(), String> {
        fill_random(buf)
    }
}

/// Load the persisted Node ID, creating it on first start.
pub fn load_or_create(state_dir: impl AsRef<Path>) -> Result<[u8; 16], String> {
    load_or_create_from(state_dir, &mut OsUrandom)
}

/// Same load with an injected [`RngSource`].
pub fn load_or_create_from(
    state_dir: impl AsRef<Path>,
    rng: &mut dyn RngSource,
) -> Result<[u8; 16], String> {
    let state_dir = state_dir.as_ref();
    if state_dir.as_os_str().is_empty() {
        return Err("nodeid: state dir is empty".to_string());
    }
    fs::create_dir_all(state_dir).map_err(|err| format!("nodeid: state dir: {err}"))?;
    let path = state_dir.join(NODE_ID_FILE);
    match fs::read(&path) {
        Ok(raw) => parse(&raw),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let id = generate_from(rng)?;
            write_atomic(&path, &id)?;
            Ok(id)
        }
        Err(err) => Err(format!("nodeid: read: {err}")),
    }
}

fn parse(raw: &[u8]) -> Result<[u8; 16], String> {
    if raw.len() != 16 {
        return Err(format!("nodeid: corrupt file length {}", raw.len()));
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(raw);
    if id == [0u8; 16] {
        return Err("nodeid: corrupt all-zero id".to_string());
    }
    Ok(id)
}

/// 16 random bytes from `/dev/urandom`. All-zero is redrawn.
pub fn generate() -> Result<[u8; 16], String> {
    generate_from(&mut OsUrandom)
}

/// Same generate with an injected [`RngSource`]. All-zero is redrawn.
pub fn generate_from(rng: &mut dyn RngSource) -> Result<[u8; 16], String> {
    loop {
        let mut id = [0u8; 16];
        rng.fill_random(&mut id)?;
        if id != [0u8; 16] {
            return Ok(id);
        }
    }
}

/// Random `u64` for a Hello nonce or Session. Session 0 is redrawn by the caller.
pub fn random_u64() -> Result<u64, String> {
    let mut buf = [0u8; 8];
    fill_random(&mut buf)?;
    Ok(u64::from_be_bytes(buf))
}

/// Random nonzero Session.
pub fn random_session() -> Result<u32, String> {
    loop {
        let mut buf = [0u8; 4];
        fill_random(&mut buf)?;
        let session = u32::from_be_bytes(buf);
        if session != 0 {
            return Ok(session);
        }
    }
}

fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    let mut file = File::open("/dev/urandom").map_err(|err| format!("nodeid: urandom: {err}"))?;
    file.read_exact(buf)
        .map_err(|err| format!("nodeid: urandom read: {err}"))
}

fn write_atomic(path: &Path, id: &[u8; 16]) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| "nodeid: path has no parent".to_string())?;
    let tmp: PathBuf = dir.join(format!(".node.id.{}", std::process::id()));
    {
        let mut file = File::create(&tmp).map_err(|err| format!("nodeid: temp: {err}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
                .map_err(|err| format!("nodeid: chmod: {err}"))?;
        }
        file.write_all(id)
            .map_err(|err| format!("nodeid: write: {err}"))?;
        file.sync_all()
            .map_err(|err| format!("nodeid: sync: {err}"))?;
    }
    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        format!("nodeid: rename: {err}")
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("nodeid: chmod: {err}"))?;
    }
    Ok(())
}
