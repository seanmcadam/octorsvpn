// SPDX-License-Identifier: GPL-2.0-only

//! Text, JSON, and journal encodings of a log record.

use std::io::{self, IsTerminal, Write};

use crate::level::Level;
use crate::record::Record;

/// Output format from `log.format`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Auto,
    Text,
    Json,
    Journal,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Text => "text",
            Self::Json => "json",
            Self::Journal => "journal",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "auto" => Ok(Self::Auto),
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "journal" => Ok(Self::Journal),
            other => Err(format!("unknown log format {other:?}")),
        }
    }

    /// Resolve `auto` using whether `stderr` is a terminal.
    pub fn resolve(self) -> Self {
        self.resolve_for(io::stderr().is_terminal())
    }

    /// Resolve `auto` from an injected terminal flag.
    pub fn resolve_for(self, is_terminal: bool) -> Self {
        match self {
            Self::Auto => {
                if is_terminal {
                    Self::Text
                } else {
                    Self::Json
                }
            }
            other => other,
        }
    }
}

/// Write one record to `out` in `format`. JSON is one compact object per line.
pub fn write_record(out: &mut impl Write, format: Format, record: &Record) -> Result<(), String> {
    match format.resolve() {
        Format::Text | Format::Auto => write_text(out, record, false),
        Format::Json => write_json(out, record),
        Format::Journal => write_text(out, record, true),
    }
}

fn write_json(out: &mut impl Write, record: &Record) -> Result<(), String> {
    let line = serde_json::to_string(record).map_err(|err| format!("encode log record: {err}"))?;
    writeln!(out, "{line}").map_err(|err| format!("write log record: {err}"))
}

fn write_text(out: &mut impl Write, record: &Record, journal: bool) -> Result<(), String> {
    let mut line = String::new();
    if journal {
        let level: Level = record.level.parse()?;
        line.push('<');
        line.push_str(&level.syslog_priority().to_string());
        line.push('>');
    }
    line.push_str(&record.level);
    line.push(' ');
    line.push_str(&record.code);
    line.push(' ');
    line.push_str(&record.msg);
    push_kv(&mut line, "subsystem", &record.subsystem);
    if let Some(reason) = &record.reason {
        push_kv(&mut line, "reason", reason);
    }
    push_kv(&mut line, "version", &record.version);
    push_kv(&mut line, "file", &record.file);
    push_kv(&mut line, "line", &record.line.to_string());
    push_kv(&mut line, "function", &record.function);
    if let Some(site) = &record.site {
        push_kv(&mut line, "site", site);
    }
    if let Some(path) = &record.path {
        push_kv(&mut line, "path", path);
    }
    if let Some(peer) = &record.peer {
        push_kv(&mut line, "peer", peer);
    }
    if let Some(endpoint) = &record.endpoint {
        push_kv(&mut line, "endpoint", endpoint);
    }
    if let Some(family) = &record.family {
        push_kv(&mut line, "family", family);
    }
    for (key, value) in &record.context {
        push_kv(&mut line, key, value);
    }
    writeln!(out, "{line}").map_err(|err| format!("write log record: {err}"))?;
    if let Some(stack) = &record.stack {
        write!(out, "{stack}").map_err(|err| format!("write log stack: {err}"))?;
        if !stack.ends_with('\n') {
            writeln!(out).map_err(|err| format!("write log stack: {err}"))?;
        }
    }
    Ok(())
}

fn push_kv(line: &mut String, key: &str, value: &str) {
    line.push(' ');
    line.push_str(key);
    line.push('=');
    if value.contains(' ') {
        line.push('"');
        line.push_str(value);
        line.push('"');
    } else {
        line.push_str(value);
    }
}
