// SPDX-License-Identifier: GPL-2.0-only

//! Load the pinned protocol message catalog.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use serde::Deserialize;

use crate::level::Level;
use crate::pin::{PROTOCOL_PIN_TAG, check_protocol_pin, protocol_root, workspace_root};

/// Catalog severity: error, warning, notice, or crit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogSeverity {
    Error,
    Warning,
    Notice,
    Crit,
}

impl CatalogSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Notice => "notice",
            Self::Crit => "crit",
        }
    }

    /// Syslog level `docs/LOGGING.md` maps this catalog severity to.
    pub fn syslog_level(self) -> Level {
        match self {
            Self::Error => Level::Err,
            Self::Warning => Level::Warning,
            Self::Notice => Level::Notice,
            Self::Crit => Level::Crit,
        }
    }

    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "error" => Ok(Self::Error),
            "warning" => Ok(Self::Warning),
            "notice" => Ok(Self::Notice),
            "crit" => Ok(Self::Crit),
            other => Err(format!("unknown catalog severity {other:?}")),
        }
    }
}

/// One catalog entry from `registry/messages.json`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MessageDef {
    pub code: String,
    pub name: String,
    pub severity: CatalogSeverity,
    pub subsystem: String,
    pub message: String,
    pub context: Vec<String>,
    pub introduced_in: String,
    pub deprecated_in: String,
    pub description: String,
}

/// Append-only catalog loaded from the pin.
#[derive(Clone, Debug)]
pub struct Catalog {
    entries: BTreeMap<String, MessageDef>,
}

#[derive(Debug, Deserialize)]
struct CatalogFile {
    protocol: String,
    append_only: bool,
    error_codes_mapping: ErrorCodesMapping,
    entries: Vec<CatalogEntry>,
}

#[derive(Debug, Deserialize)]
struct ErrorCodesMapping {
    codes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CatalogEntry {
    code: String,
    name: String,
    severity: String,
    subsystem: String,
    message: String,
    context: Vec<String>,
    introduced_in: String,
    deprecated_in: String,
    description: String,
}

#[derive(Debug, Deserialize)]
struct ErrorCodesFile {
    protocol: String,
    entries: Vec<ErrorCodeEntry>,
}

#[derive(Debug, Deserialize)]
struct ErrorCodeEntry {
    code: String,
    name: String,
    #[serde(default)]
    introduced_in: Option<String>,
    #[serde(default)]
    deprecated_in: Option<String>,
}

impl Catalog {
    /// Load `registry/messages.json` from the pinned submodule.
    pub fn load_pinned() -> Result<Self, String> {
        check_protocol_pin()?;
        let catalog = Self::load_from(&protocol_root().join("registry/messages.json"))?;
        catalog.check_error_codes_mapping(&protocol_root().join("registry/error-codes.json"))?;
        Ok(catalog)
    }

    /// Load a catalog file from `path`.
    pub fn load_from(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path)
            .map_err(|err| format!("read message catalog {}: {err}", path.display()))?;
        let file: CatalogFile = serde_json::from_str(&text)
            .map_err(|err| format!("parse message catalog {}: {err}", path.display()))?;
        if file.protocol != PROTOCOL_PIN_TAG {
            return Err(format!(
                "message catalog protocol is {}, pin is {}",
                file.protocol, PROTOCOL_PIN_TAG
            ));
        }
        if !file.append_only {
            return Err("message catalog is not marked append_only".to_string());
        }

        let mut entries = BTreeMap::new();
        let mut names = BTreeSet::new();
        for entry in file.entries {
            validate_code(&entry.code)?;
            if entry.name.is_empty() {
                return Err(format!("catalog code {} has an empty name", entry.code));
            }
            if !names.insert(entry.name.clone()) {
                return Err(format!("duplicate catalog name {}", entry.name));
            }
            validate_registry_labels(&entry.code, &entry.introduced_in, &entry.deprecated_in)?;
            let def = MessageDef {
                code: entry.code.clone(),
                name: entry.name,
                severity: CatalogSeverity::parse(&entry.severity)?,
                subsystem: entry.subsystem,
                message: entry.message,
                context: entry.context,
                introduced_in: entry.introduced_in,
                deprecated_in: entry.deprecated_in,
                description: entry.description,
            };
            if entries.insert(entry.code.clone(), def).is_some() {
                return Err(format!("duplicate catalog code {}", entry.code));
            }
        }
        if entries.is_empty() {
            return Err("message catalog is empty".to_string());
        }

        let catalog = Self { entries };
        for code in file.error_codes_mapping.codes {
            if catalog.get(&code).is_none() {
                return Err(format!(
                    "error_codes_mapping lists {code}, which is missing from messages.json"
                ));
            }
        }
        catalog.check_catalog_number_uniqueness()?;
        Ok(catalog)
    }

    /// Codes introduced after `v1.0.0-draft.7` MUST use a four-digit number
    /// unused by any other catalog code. Collisions published through
    /// draft.7 stay, because a code is never renumbered.
    fn check_catalog_number_uniqueness(&self) -> Result<(), String> {
        let mut owners: BTreeMap<&str, Vec<&MessageDef>> = BTreeMap::new();
        for def in self.entries.values() {
            owners.entry(&def.code[6..]).or_default().push(def);
        }
        for (number, codes) in owners {
            if codes.len() < 2 {
                continue;
            }
            for def in &codes {
                let newer =
                    octorsvpn_wire::semver::compare_labels(&def.introduced_in, "v1.0.0-draft.7")?
                        == std::cmp::Ordering::Greater;
                if newer {
                    let names = codes
                        .iter()
                        .map(|entry| entry.code.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    return Err(format!(
                        "catalog number {number} is reused by {names}; codes introduced after v1.0.0-draft.7 must use a unique four-digit number"
                    ));
                }
            }
        }
        Ok(())
    }

    fn check_error_codes_mapping(&self, path: &Path) -> Result<(), String> {
        let text = fs::read_to_string(path)
            .map_err(|err| format!("read error-codes catalog {}: {err}", path.display()))?;
        let file: ErrorCodesFile = serde_json::from_str(&text)
            .map_err(|err| format!("parse error-codes catalog {}: {err}", path.display()))?;
        if file.protocol != PROTOCOL_PIN_TAG {
            return Err(format!(
                "error-codes catalog protocol is {}, pin is {}",
                file.protocol, PROTOCOL_PIN_TAG
            ));
        }
        let mut wire_numbers = BTreeMap::new();
        for entry in &file.entries {
            validate_code(&entry.code)?;
            if let Some(previous) =
                wire_numbers.insert(entry.code[6..].to_string(), entry.code.clone())
            {
                return Err(format!(
                    "wire catalog number {} is used by both {previous} and {}",
                    &entry.code[6..],
                    entry.code
                ));
            }
        }
        for entry in file.entries {
            if let Some(introduced_in) = entry.introduced_in.as_deref() {
                let deprecated_in = entry.deprecated_in.as_deref().unwrap_or("");
                validate_registry_labels(&entry.code, introduced_in, deprecated_in)?;
            }
            let got = self.get(&entry.code).ok_or_else(|| {
                format!(
                    "wire code {} is in error-codes.json but missing from messages.json",
                    entry.code
                )
            })?;
            if got.name != entry.name {
                return Err(format!(
                    "wire code {} name is {:?}, messages.json has {:?}",
                    entry.code, entry.name, got.name
                ));
            }
        }
        Ok(())
    }

    pub fn get(&self, code: &str) -> Option<&MessageDef> {
        self.entries.get(code)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn codes(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    pub fn entries(&self) -> impl Iterator<Item = &MessageDef> {
        self.entries.values()
    }
}

/// Compare this catalog with `previous`. Codes are append-only: a previous
/// code MUST keep the same name and message template. Severity follows the
/// pinned protocol catalog; a re-pin MAY correct a severity the protocol
/// itself changed.
pub fn check_append_only(previous: &Catalog, current: &Catalog) -> Result<(), String> {
    for old in previous.entries() {
        let now = current.get(&old.code).ok_or_else(|| {
            format!(
                "catalog code {} was removed; codes are append-only",
                old.code
            )
        })?;
        if now.name != old.name {
            return Err(format!(
                "catalog code {} changed name from {:?} to {:?}",
                old.code, old.name, now.name
            ));
        }
        if now.message != old.message {
            return Err(format!(
                "catalog code {} changed message from {:?} to {:?}",
                old.code, old.message, now.message
            ));
        }
    }
    Ok(())
}

/// Previous software tag, if one exists. Used by the immutability test.
pub fn previous_software_tag() -> Result<Option<String>, String> {
    let root = workspace_root();
    let output = Command::new("git")
        .args(["tag", "--list", "v*", "--sort=v:refname"])
        .current_dir(&root)
        .output()
        .map_err(|err| format!("git tag: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git tag failed: {}", stderr.trim()));
    }
    let tags: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    Ok(tags.into_iter().next_back())
}

/// Load the message catalog as it existed at `tag`, if that tag shipped one.
///
/// M0 did not load `messages.json`. A tag that predates this crate has no
/// catalog snapshot in the software tree; the protocol pin at that tag is
/// the comparison source when the submodule gitlink is present.
pub fn catalog_at_software_tag(tag: &str) -> Result<Option<Catalog>, String> {
    let root = workspace_root();
    let spec = format!("{tag}:third_party/octovpn-protocol");
    let output = Command::new("git")
        .args(["rev-parse", &spec])
        .current_dir(&root)
        .output()
        .map_err(|err| format!("git rev-parse {spec}: {err}"))?;
    if !output.status.success() {
        return Ok(None);
    }
    let commit = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let proto = protocol_root();
    let show = Command::new("git")
        .args(["show", &format!("{commit}:registry/messages.json")])
        .current_dir(&proto)
        .output()
        .map_err(|err| format!("git show {commit}:registry/messages.json: {err}"))?;
    if !show.status.success() {
        return Ok(None);
    }
    let text = String::from_utf8(show.stdout)
        .map_err(|err| format!("messages.json at {tag} is not UTF-8: {err}"))?;
    // Historical catalogs may carry an older protocol field. Parse entries
    // without requiring the current pin tag.
    parse_catalog_bytes_lenient(&text).map(Some)
}

fn parse_catalog_bytes_lenient(text: &str) -> Result<Catalog, String> {
    #[derive(Deserialize)]
    struct File {
        entries: Vec<CatalogEntry>,
    }
    let file: File = serde_json::from_str(text)
        .map_err(|err| format!("parse historical message catalog: {err}"))?;
    let mut entries = BTreeMap::new();
    for entry in file.entries {
        validate_code(&entry.code)?;
        let def = MessageDef {
            code: entry.code.clone(),
            name: entry.name,
            severity: CatalogSeverity::parse(&entry.severity)?,
            subsystem: entry.subsystem,
            message: entry.message,
            context: entry.context,
            introduced_in: entry.introduced_in,
            deprecated_in: entry.deprecated_in,
            description: entry.description,
        };
        entries.insert(entry.code, def);
    }
    Ok(Catalog { entries })
}

fn validate_registry_labels(
    code: &str,
    introduced_in: &str,
    deprecated_in: &str,
) -> Result<(), String> {
    let tags = octorsvpn_wire::protocol_tags(&protocol_root())?;
    // A shallow checkout has the pinned commit and no tags. Label
    // membership is checked when tags are present.
    let known = if tags.is_empty() { None } else { Some(&tags) };
    octorsvpn_wire::check_release_label(
        &format!("{code} introduced_in"),
        introduced_in,
        Some(PROTOCOL_PIN_TAG),
        known,
    )?;
    if !deprecated_in.is_empty() {
        octorsvpn_wire::check_release_label(
            &format!("{code} deprecated_in"),
            deprecated_in,
            Some(PROTOCOL_PIN_TAG),
            known,
        )?;
    }
    Ok(())
}

fn validate_code(code: &str) -> Result<(), String> {
    let bytes = code.as_bytes();
    if bytes.len() != 10
        || &bytes[..5] != b"OVPN-"
        || !matches!(bytes[5], b'E' | b'W' | b'N')
        || !bytes[6..].iter().all(u8::is_ascii_digit)
    {
        return Err(format!(
            "catalog code {code:?} is not OVPN-[EWN] plus four digits"
        ));
    }
    Ok(())
}
