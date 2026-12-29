// SPDX-License-Identifier: GPL-2.0-only

//! Process logger: levels, required fields, ring, and `log_messages_total`.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::panic::Location;
use std::sync::{Arc, Mutex};

use octorsvpn_metrics::{Labels, Registry};

use crate::catalog::Catalog;
use crate::format::{Format, write_record};
use crate::level::Level;
use crate::record::{Fields, Record};

const NAME_LOG_MESSAGES: &str = "log_messages_total";

/// Default `log.ring_size` from `docs/CONFIG.md`.
pub const DEFAULT_RING_SIZE: usize = 10_000;

/// One emit, including source location.
pub struct EmitRequest<'a> {
    pub level: Level,
    pub subsystem: &'a str,
    pub code: &'a str,
    pub msg: &'a str,
    pub fields: Fields,
    pub location: &'a Location<'a>,
    pub function: &'a str,
}

/// Shared logger. Cheap to clone.
#[derive(Clone)]
pub struct Logger {
    inner: Arc<Inner>,
}

struct Inner {
    catalog: Catalog,
    version: String,
    state: Mutex<State>,
    metrics: Option<RegistryHandle>,
}

struct RegistryHandle {
    registry: Arc<Registry>,
}

struct State {
    level: Level,
    subsystems: BTreeMap<String, Level>,
    format: Format,
    ring: VecDeque<Record>,
    ring_size: usize,
    sink: Sink,
}

enum Sink {
    Stderr,
    Buffer(Arc<Mutex<Vec<u8>>>),
}

/// Builder for [`Logger`].
pub struct LoggerBuilder {
    catalog: Catalog,
    version: String,
    level: Level,
    subsystems: BTreeMap<String, Level>,
    format: Format,
    ring_size: usize,
    metrics: Option<Arc<Registry>>,
    sink: Sink,
}

impl LoggerBuilder {
    pub fn new(catalog: Catalog, version: impl Into<String>) -> Self {
        Self {
            catalog,
            version: version.into(),
            level: Level::DEFAULT,
            subsystems: BTreeMap::new(),
            format: Format::Auto,
            ring_size: DEFAULT_RING_SIZE,
            metrics: None,
            sink: Sink::Stderr,
        }
    }

    pub fn level(mut self, level: Level) -> Self {
        self.level = level;
        self
    }

    pub fn subsystem_level(mut self, subsystem: impl Into<String>, level: Level) -> Self {
        self.subsystems.insert(subsystem.into(), level);
        self
    }

    pub fn format(mut self, format: Format) -> Self {
        self.format = format;
        self
    }

    pub fn ring_size(mut self, ring_size: usize) -> Self {
        self.ring_size = ring_size.max(1);
        self
    }

    pub fn metrics(mut self, registry: Arc<Registry>) -> Self {
        self.metrics = Some(registry);
        self
    }

    /// Capture output in memory. Tests use this instead of stderr.
    pub fn buffer_sink(mut self) -> Self {
        self.sink = Sink::Buffer(Arc::new(Mutex::new(Vec::new())));
        self
    }

    pub fn build(self) -> Result<Logger, String> {
        if self.version.is_empty() {
            return Err("log: version is empty".to_string());
        }
        if let Some(registry) = &self.metrics
            && registry.catalog().get(NAME_LOG_MESSAGES).is_none()
        {
            return Err(format!("metrics catalog is missing {NAME_LOG_MESSAGES}"));
        }
        Ok(Logger {
            inner: Arc::new(Inner {
                catalog: self.catalog,
                version: self.version,
                metrics: self.metrics.map(|registry| RegistryHandle { registry }),
                state: Mutex::new(State {
                    level: self.level,
                    subsystems: self.subsystems,
                    format: self.format,
                    ring: VecDeque::new(),
                    ring_size: self.ring_size,
                    sink: self.sink,
                }),
            }),
        })
    }
}

impl Logger {
    pub fn catalog(&self) -> &Catalog {
        &self.inner.catalog
    }

    pub fn version(&self) -> &str {
        &self.inner.version
    }

    /// Apply a hangup-style level change. `docs/LOGGING.md`: a hangup MUST
    /// apply level changes.
    pub fn set_level(&self, level: Level) {
        self.inner.state.lock().expect("log state lock").level = level;
    }

    pub fn set_subsystem_level(&self, subsystem: impl Into<String>, level: Level) {
        self.inner
            .state
            .lock()
            .expect("log state lock")
            .subsystems
            .insert(subsystem.into(), level);
    }

    pub fn set_format(&self, format: Format) {
        self.inner.state.lock().expect("log state lock").format = format;
    }

    /// Replace per-subsystem overrides. Used when SIGHUP reloads config.
    pub fn replace_subsystems(&self, subsystems: BTreeMap<String, Level>) {
        self.inner.state.lock().expect("log state lock").subsystems = subsystems;
    }

    /// Apply `log.ring_size` on hangup. Drops the oldest records when the
    /// new size is smaller than the current ring.
    pub fn set_ring_size(&self, ring_size: usize) {
        let mut state = self.inner.state.lock().expect("log state lock");
        state.ring_size = ring_size.max(1);
        while state.ring.len() > state.ring_size {
            state.ring.pop_front();
        }
    }

    /// Recent records, oldest first.
    pub fn ring(&self) -> Vec<Record> {
        self.inner
            .state
            .lock()
            .expect("log state lock")
            .ring
            .iter()
            .cloned()
            .collect()
    }

    /// Bytes written to a buffer sink. Empty when the sink is stderr.
    pub fn captured(&self) -> Vec<u8> {
        let state = self.inner.state.lock().expect("log state lock");
        match &state.sink {
            Sink::Buffer(buf) => buf.lock().expect("log buffer lock").clone(),
            Sink::Stderr => Vec::new(),
        }
    }

    /// Emit `code` at `level` for `subsystem`. Unknown codes are rejected.
    #[track_caller]
    pub fn emit(
        &self,
        level: Level,
        subsystem: &str,
        code: &str,
        msg: &str,
        fields: Fields,
    ) -> Result<(), String> {
        self.emit_at(EmitRequest {
            level,
            subsystem,
            code,
            msg,
            fields,
            location: Location::caller(),
            function: module_path!(),
        })
    }

    /// Emit using the catalog template as `msg`.
    #[track_caller]
    pub fn emit_catalog(&self, level: Level, code: &str, fields: Fields) -> Result<(), String> {
        let def = self
            .inner
            .catalog
            .get(code)
            .ok_or_else(|| format!("log: {code} is not in registry/messages.json"))?;
        let subsystem = def.subsystem.clone();
        let message = def.message.clone();
        self.emit_at(EmitRequest {
            level,
            subsystem: &subsystem,
            code,
            msg: &message,
            fields,
            location: Location::caller(),
            function: module_path!(),
        })
    }

    /// Emit with an explicit function name. Macros pass `module_path!()`.
    pub fn emit_from(&self, request: EmitRequest<'_>) -> Result<(), String> {
        self.emit_at(request)
    }

    fn emit_at(&self, request: EmitRequest<'_>) -> Result<(), String> {
        let EmitRequest {
            level,
            subsystem,
            code,
            msg,
            fields,
            location,
            function,
        } = request;
        let def = self
            .inner
            .catalog
            .get(code)
            .ok_or_else(|| format!("log: {code} is not in registry/messages.json"))?;
        if def.subsystem != subsystem {
            return Err(format!(
                "log: {code} belongs to subsystem {}, not {subsystem}",
                def.subsystem
            ));
        }

        let mut state = self.inner.state.lock().expect("log state lock");
        let configured = state
            .subsystems
            .get(subsystem)
            .copied()
            .unwrap_or(state.level);
        if !level.enabled_by(configured) {
            return Ok(());
        }

        let stack = if level.requires_stack() {
            Some(std::backtrace::Backtrace::force_capture().to_string())
        } else {
            None
        };

        let record = Record {
            level: level.as_str().to_string(),
            code: code.to_string(),
            msg: msg.to_string(),
            subsystem: subsystem.to_string(),
            reason: fields.reason,
            version: self.inner.version.clone(),
            file: location.file().to_string(),
            line: location.line(),
            function: function.to_string(),
            site: fields.site,
            path: fields.path,
            peer: fields.peer,
            endpoint: fields.endpoint,
            family: fields.family.map(|family| family.as_str().to_string()),
            stack,
            context: fields.extra,
        };

        match &state.sink {
            Sink::Stderr => {
                let mut err = io::stderr();
                write_record(&mut err, state.format, &record)?;
            }
            Sink::Buffer(buf) => {
                let mut guard = buf.lock().expect("log buffer lock");
                write_record(&mut *guard, state.format, &record)?;
            }
        }

        if state.ring.len() == state.ring_size {
            state.ring.pop_front();
        }
        state.ring.push_back(record);
        drop(state);

        if let Some(metrics) = &self.inner.metrics {
            let mut labels = Labels::new();
            labels.insert("level".to_string(), level.as_str().to_string());
            labels.insert("code".to_string(), code.to_string());
            metrics.registry.counter(NAME_LOG_MESSAGES, labels)?.inc();
        }
        Ok(())
    }
}

/// Recover a panic at a task boundary, log it at CRIT, and return the payload.
///
/// `docs/LOGGING.md`: panics MUST be recovered at worker boundaries, logged
/// at CRIT with the stack. Catalog code `OVPN-E1003` has severity `crit`.
#[track_caller]
pub fn recover_panic<T>(
    logger: &Logger,
    subsystem: &str,
    result: std::thread::Result<T>,
) -> Result<T, String> {
    match result {
        Ok(value) => Ok(value),
        Err(payload) => {
            let reason = panic_reason(payload);
            let def = logger
                .catalog()
                .get("OVPN-E1003")
                .ok_or_else(|| "log: OVPN-E1003 is not in registry/messages.json".to_string())?;
            logger.emit_from(EmitRequest {
                level: def.severity.syslog_level(),
                subsystem: &def.subsystem,
                code: "OVPN-E1003",
                msg: &def.message,
                fields: Fields::new()
                    .reason(reason.clone())
                    .extra("operation", subsystem),
                location: Location::caller(),
                function: "octorsvpn_log::recover_panic",
            })?;
            Err(reason)
        }
    }
}

fn panic_reason(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        (*msg).to_string()
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        msg.clone()
    } else {
        "panic payload is not a string".to_string()
    }
}

/// Run `f`, recovering a panic at this task boundary.
pub fn catch_task<T>(logger: &Logger, subsystem: &str, f: impl FnOnce() -> T) -> Result<T, String> {
    recover_panic(
        logger,
        subsystem,
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)),
    )
}
