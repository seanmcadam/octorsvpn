// SPDX-License-Identifier: GPL-2.0-only

//! Unprivileged TUN stand-in from spec §14.
//!
//! Inject reads a JSON-lines script. Accepted frames are delivered as
//! device reads. Invalid frames are counted, logged (`OVPN-W9004`), and
//! dropped. Capture records every site write.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use octorsvpn_config::{EndpointKind, FauxDevice, FauxKind, FauxMatch};
use octorsvpn_core::Clock;
use octorsvpn_log::{Fields, Level, Logger};
use octorsvpn_metrics::{Counter, Labels, Registry};
use serde_json::Value;

use crate::metrics::EndpointMetrics;
use crate::packet::{Family, classify};
use crate::{Endpoint, EndpointError};

/// Catalog code for a dropped invalid fauxtun frame.
pub const CODE_INVALID: &str = "OVPN-W9004";

const NAME_INJECTED: &str = "fauxtun_injected_total";
const NAME_CAPTURED: &str = "fauxtun_captured_total";
const NAME_MISMATCH: &str = "fauxtun_mismatch_total";
const NAME_INVALID: &str = "fauxtun_invalid_total";

/// One inject or capture line: offset and lowercase hex.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapturedFrame {
    /// Inject offset on loopback replay, or microseconds since device start.
    pub t_us: u64,
    /// Lowercase hex of the frame bytes, no `0x` prefix.
    pub hex: String,
}

/// Why an injected fauxtun frame was dropped. Label of `fauxtun_invalid_total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum InvalidReason {
    Empty,
    Short,
    Header,
    Length,
    Ipv4Checksum,
    Version,
    MtuFloor,
    Oversize,
}

impl InvalidReason {
    /// Metric label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Short => "short",
            Self::Header => "header",
            Self::Length => "length",
            Self::Ipv4Checksum => "ipv4_checksum",
            Self::Version => "version",
            Self::MtuFloor => "mtu_floor",
            Self::Oversize => "oversize",
        }
    }

    /// Every reason registered at open so a snapshot lists them.
    pub const ALL: [InvalidReason; 8] = [
        Self::Empty,
        Self::Short,
        Self::Header,
        Self::Length,
        Self::Ipv4Checksum,
        Self::Version,
        Self::MtuFloor,
        Self::Oversize,
    ];
}

struct PendingInject {
    t_us: u64,
    frame: Vec<u8>,
}

/// fauxtun device selected by config `device.type: fauxtun`.
pub struct FauxTun {
    name: String,
    mtu: u16,
    clock: Arc<dyn Clock>,
    metrics: EndpointMetrics,
    inject: Vec<PendingInject>,
    next: usize,
    started_us: u64,
    capture_path: PathBuf,
    expect_path: Option<PathBuf>,
    match_mode: FauxMatch,
    cap_file: Option<File>,
    captured: Vec<CapturedFrame>,
    replay_tu: VecDeque<u64>,
    injected: Counter,
    captured_n: Counter,
    mismatch: Counter,
    invalid: BTreeMap<InvalidReason, Counter>,
    logger: Option<Logger>,
    finished: bool,
}

impl FauxTun {
    /// Open a fauxtun from a resolved faux device object.
    pub fn open(
        name: impl Into<String>,
        device: &FauxDevice,
        clock: Arc<dyn Clock>,
        registry: &Registry,
    ) -> Result<Self, String> {
        if device.kind != FauxKind::Tun {
            return Err("fauxtun requires device type fauxtun".to_string());
        }
        let mtu = u16::try_from(device.mtu).map_err(|_| {
            format!(
                "fauxtun mtu {} does not fit the endpoint MTU width",
                device.mtu
            )
        })?;
        if mtu < 576 {
            return Err(format!("fauxtun mtu {mtu} is below the 576 floor"));
        }
        let name = name.into();
        let inject = read_script(Path::new(&device.inject))?;
        let mut pending = Vec::with_capacity(inject.len());
        for row in inject {
            let frame = decode_hex(&row.hex)?;
            pending.push(PendingInject {
                t_us: row.t_us,
                frame,
            });
        }
        let metrics = EndpointMetrics::register(registry, clock.as_ref(), &name, mtu)?;
        let injected = registry.counter(NAME_INJECTED, Labels::new())?;
        let captured_n = registry.counter(NAME_CAPTURED, Labels::new())?;
        let mismatch = registry.counter(NAME_MISMATCH, Labels::new())?;
        let mut invalid = BTreeMap::new();
        for reason in InvalidReason::ALL {
            invalid.insert(
                reason,
                registry.counter(NAME_INVALID, reason_label(reason))?,
            );
        }
        if let Some(parent) = Path::new(&device.capture).parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| format!("fauxtun capture dir {}: {err}", parent.display()))?;
        }
        let cap_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&device.capture)
            .map_err(|err| format!("fauxtun capture {}: {err}", device.capture))?;
        let started_us = clock.now_us();
        Ok(Self {
            name,
            mtu,
            clock,
            metrics,
            inject: pending,
            next: 0,
            started_us,
            capture_path: PathBuf::from(&device.capture),
            expect_path: device.expect.as_ref().map(PathBuf::from),
            match_mode: device.match_mode,
            cap_file: Some(cap_file),
            captured: Vec::new(),
            replay_tu: VecDeque::new(),
            injected,
            captured_n,
            mismatch,
            invalid,
            logger: None,
            finished: false,
        })
    }

    /// True when every inject line has been read or dropped.
    pub fn inject_done(&self) -> bool {
        self.next >= self.inject.len()
    }

    /// Frames written so far.
    pub fn captured(&self) -> &[CapturedFrame] {
        &self.captured
    }

    /// Capture file path.
    pub fn capture_path(&self) -> &Path {
        &self.capture_path
    }

    /// Compare the in-memory capture with the optional expect file.
    pub fn check_expect(&mut self) -> Result<(), String> {
        let Some(path) = self.expect_path.as_ref() else {
            return Ok(());
        };
        let want = read_expect(path)?;
        if let Err(err) = match_capture(&self.captured, &want, self.match_mode) {
            self.mismatch.inc();
            return Err(err);
        }
        Ok(())
    }

    fn note_invalid(&mut self, reason: InvalidReason) {
        self.metrics.discards.inc();
        if let Some(counter) = self.invalid.get(&reason) {
            counter.inc();
        }
        if let Some(logger) = &self.logger {
            let _ = logger.emit_catalog(
                Level::Warning,
                CODE_INVALID,
                Fields::new()
                    .endpoint(self.name.clone())
                    .reason(reason.as_str()),
            );
        }
    }

    fn capture_t_us(&mut self) -> u64 {
        if let Some(t_us) = self.replay_tu.pop_front() {
            return t_us;
        }
        self.clock.now_us().saturating_sub(self.started_us)
    }

    fn write_capture_line(&mut self, rec: &CapturedFrame) -> Result<(), EndpointError> {
        let line = format!("{{\"t_us\":{},\"hex\":\"{}\"}}\n", rec.t_us, rec.hex);
        if let Some(file) = self.cap_file.as_mut() {
            file.write_all(line.as_bytes())
                .map_err(|_| EndpointError::Capture)?;
            file.flush().map_err(|_| EndpointError::Capture)?;
        }
        Ok(())
    }
}

impl Endpoint for FauxTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> EndpointKind {
        EndpointKind::Tun
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn set_mtu(&mut self, mtu: u16) -> Result<(), EndpointError> {
        if mtu < 576 {
            return Err(EndpointError::MtuTooSmall { mtu });
        }
        self.mtu = mtu;
        self.metrics.mtu.set(f64::from(mtu));
        Ok(())
    }

    fn read_packet(&mut self) -> Option<Vec<u8>> {
        if self.finished {
            return None;
        }
        loop {
            let item = self.inject.get(self.next)?;
            let due = self.started_us.saturating_add(item.t_us);
            if self.clock.now_us() < due {
                return None;
            }
            let t_us = item.t_us;
            let frame = item.frame.clone();
            self.next += 1;
            if let Some(reason) = validate_fauxtun(&frame, self.mtu) {
                self.note_invalid(reason);
                continue;
            }
            self.replay_tu.push_back(t_us);
            self.injected.inc();
            if let Some(family) = classify(&frame) {
                let _ = self
                    .metrics
                    .read
                    .observe(self.clock.as_ref(), family, frame.len());
            }
            return Some(frame);
        }
    }

    fn write_packet(&mut self, packet: &[u8]) -> Result<(), EndpointError> {
        if self.finished {
            return Err(EndpointError::Capture);
        }
        if packet.is_empty() {
            self.metrics.discards.inc();
            return Err(EndpointError::Capture);
        }
        let rec = CapturedFrame {
            t_us: self.capture_t_us(),
            hex: encode_hex(packet),
        };
        self.write_capture_line(&rec)?;
        self.captured.push(rec);
        self.captured_n.inc();
        let family = classify(packet).unwrap_or(Family::Ipv4);
        let _ = self
            .metrics
            .written
            .observe(self.clock.as_ref(), family, packet.len());
        Ok(())
    }

    fn attach_logger(&mut self, logger: Logger) {
        self.logger = Some(logger);
    }

    fn finish(&mut self) -> Result<(), String> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        if let Some(mut file) = self.cap_file.take() {
            file.flush()
                .map_err(|err| format!("fauxtun capture flush: {err}"))?;
        }
        self.check_expect()
    }
}

fn reason_label(reason: InvalidReason) -> Labels {
    let mut labels = Labels::new();
    labels.insert("reason".to_string(), reason.as_str().to_string());
    labels
}

/// Read a faux JSON-lines inject script. Empty lines are skipped.
/// A decreasing `t_us` is `OVPN-E2013`.
pub fn read_script(path: &Path) -> Result<Vec<CapturedFrame>, String> {
    read_script_with_order(path, true)
}

fn read_expect(path: &Path) -> Result<Vec<CapturedFrame>, String> {
    read_script_with_order(path, false)
}

fn read_script_with_order(path: &Path, check_order: bool) -> Result<Vec<CapturedFrame>, String> {
    let text = fs::read_to_string(path)
        .map_err(|err| format!("read faux script {}: {err}", path.display()))?;
    let mut rows = Vec::new();
    let mut last = None;
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|err| format!("faux script {} line {}: {err}", path.display(), index + 1))?;
        let Some(t_us) = value.get("t_us").and_then(Value::as_u64) else {
            return Err(format!(
                "faux script {} line {}: t_us MUST be a non-negative integer",
                path.display(),
                index + 1
            ));
        };
        let Some(hex) = value.get("hex").and_then(Value::as_str) else {
            return Err(format!(
                "faux script {} line {}: hex is required",
                path.display(),
                index + 1
            ));
        };
        if !is_lower_hex(hex) {
            return Err(format!(
                "faux script {} line {}: hex must be lowercase hexadecimal",
                path.display(),
                index + 1
            ));
        }
        if check_order && last.is_some_and(|prev| t_us < prev) {
            return Err(format!(
                "faux script {} line {}: t_us decreases (OVPN-E2013)",
                path.display(),
                index + 1
            ));
        }
        last = Some(t_us);
        rows.push(CapturedFrame {
            t_us,
            hex: hex.to_string(),
        });
    }
    Ok(rows)
}

/// Validate one injected fauxtun frame. `None` means the frame is accepted.
pub fn validate_fauxtun(frame: &[u8], mtu: u16) -> Option<InvalidReason> {
    if frame.is_empty() {
        return Some(InvalidReason::Empty);
    }
    match frame[0] >> 4 {
        4 => {
            if frame.len() < 20 {
                return Some(InvalidReason::Short);
            }
            let ihl = usize::from(frame[0] & 0x0f) * 4;
            if ihl < 20 || frame.len() < ihl {
                return Some(InvalidReason::Header);
            }
            let total = u16::from_be_bytes([frame[2], frame[3]]) as usize;
            if total != frame.len() {
                return Some(InvalidReason::Length);
            }
            if ipv4_checksum(&frame[..ihl]) != 0 {
                return Some(InvalidReason::Ipv4Checksum);
            }
            if mtu < 576 {
                return Some(InvalidReason::MtuFloor);
            }
            if frame.len() > usize::from(mtu) {
                return Some(InvalidReason::Oversize);
            }
            None
        }
        6 => {
            if frame.len() < 40 {
                return Some(InvalidReason::Short);
            }
            let payload = u16::from_be_bytes([frame[4], frame[5]]) as usize;
            if payload + 40 != frame.len() {
                return Some(InvalidReason::Length);
            }
            if mtu < 1280 {
                return Some(InvalidReason::MtuFloor);
            }
            if frame.len() > usize::from(mtu) {
                return Some(InvalidReason::Oversize);
            }
            None
        }
        _ => Some(InvalidReason::Version),
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = header.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(last) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// `ordered` compares `t_us` and `hex`. `set` compares the hex multiset.
pub fn match_capture(
    got: &[CapturedFrame],
    want: &[CapturedFrame],
    mode: FauxMatch,
) -> Result<(), String> {
    match mode {
        FauxMatch::Ordered => {
            if got.len() != want.len() {
                return Err(format!(
                    "fauxtun capture count {} != expected {}",
                    got.len(),
                    want.len()
                ));
            }
            for (index, (got, want)) in got.iter().zip(want.iter()).enumerate() {
                if got.hex != want.hex || got.t_us != want.t_us {
                    return Err(format!(
                        "fauxtun frame {index} expected {} got {}",
                        want.hex, got.hex
                    ));
                }
            }
            Ok(())
        }
        FauxMatch::Set => {
            let mut got_hex: BTreeMap<&str, usize> = BTreeMap::new();
            let mut want_hex: BTreeMap<&str, usize> = BTreeMap::new();
            for rec in got {
                *got_hex.entry(rec.hex.as_str()).or_insert(0) += 1;
            }
            for rec in want {
                *want_hex.entry(rec.hex.as_str()).or_insert(0) += 1;
            }
            if got_hex != want_hex {
                return Err("fauxtun capture set mismatch".to_string());
            }
            Ok(())
        }
    }
}

/// Lowercase hex of `bytes`, no `0x` prefix.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decode lowercase hex with no `0x` prefix.
pub fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    if !is_lower_hex(hex) {
        return Err("hex must be lowercase hexadecimal".to_string());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.chunks_exact(2) {
        out.push((from_hex(pair[0])? << 4) | from_hex(pair[1])?);
    }
    Ok(out)
}

fn is_lower_hex(hex: &str) -> bool {
    hex.len().is_multiple_of(2)
        && hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn from_hex(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err("hex must be lowercase hexadecimal".to_string()),
    }
}
