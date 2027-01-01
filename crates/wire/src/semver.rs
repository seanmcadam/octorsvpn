// SPDX-License-Identifier: GPL-2.0-only

//! SemVer 2.0.0 parse and precedence for protocol vector labels.
//!
//! A leading `v` is ignored. Bare pre-releases such as `v1.0.0-draft`
//! (no numeric identifier) are rejected even though they parse as SemVer.

use std::cmp::Ordering;
use std::collections::BTreeSet;

/// Parsed SemVer 2.0.0 value. Build metadata is stored and ignored by precedence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Vec<Ident>,
}

/// One pre-release identifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Ident {
    Numeric(u64),
    Text(String),
}

/// Parse a protocol release or vector label.
pub fn parse(input: &str) -> Result<Version, String> {
    let raw = input.strip_prefix('v').unwrap_or(input);
    if raw.is_empty() {
        return Err(format!("{input:?} is not valid SemVer"));
    }

    let (without_build, _build) = match raw.split_once('+') {
        Some((core, build)) => {
            if build.is_empty() || !build.split('.').all(is_build_ident) {
                return Err(format!("{input:?} is not valid SemVer"));
            }
            (core, Some(build))
        }
        None => (raw, None),
    };

    let (core, pre) = match without_build.split_once('-') {
        Some((core, pre)) => {
            if pre.is_empty() {
                return Err(format!("{input:?} is not valid SemVer"));
            }
            (core, Some(pre))
        }
        None => (without_build, None),
    };

    let mut parts = core.split('.');
    let major = parse_numeric(parts.next(), input)?;
    let minor = parse_numeric(parts.next(), input)?;
    let patch = parse_numeric(parts.next(), input)?;
    if parts.next().is_some() {
        return Err(format!("{input:?} is not valid SemVer"));
    }

    let pre = match pre {
        Some(pre) => pre
            .split('.')
            .map(|ident| parse_pre_ident(ident, input))
            .collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };

    Ok(Version {
        major,
        minor,
        patch,
        pre,
    })
}

/// True when the pre-release has identifiers and none of them is numeric.
pub fn has_bare_prerelease(version: &Version) -> bool {
    !version.pre.is_empty()
        && !version
            .pre
            .iter()
            .any(|ident| matches!(ident, Ident::Numeric(_)))
}

/// SemVer 2.0.0 precedence. Build metadata does not participate.
pub fn precedence(left: &Version, right: &Version) -> Ordering {
    left.major
        .cmp(&right.major)
        .then(left.minor.cmp(&right.minor))
        .then(left.patch.cmp(&right.patch))
        .then_with(|| match (left.pre.is_empty(), right.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            (false, false) => compare_pre(&left.pre, &right.pre),
        })
}

/// Compare two label strings by SemVer precedence, ignoring a leading `v`.
pub fn compare_labels(left: &str, right: &str) -> Result<Ordering, String> {
    Ok(precedence(&parse(left)?, &parse(right)?))
}

/// Check a protocol release label against `docs/VERSIONING.md`.
///
/// A label MUST be valid SemVer, MUST NOT be a bare pre-release such as
/// `v1.0.0-draft`, and when `manifest_protocol` is set MUST NOT be greater
/// than that value. When `tags` is also set, the label MUST be an existing
/// tag or the manifest `protocol`.
pub fn check_release_label(
    context: &str,
    label: &str,
    manifest_protocol: Option<&str>,
    tags: Option<&BTreeSet<String>>,
) -> Result<(), String> {
    let parsed =
        parse(label).map_err(|_| format!("{context}: protocol {label:?} is not valid SemVer"))?;
    if has_bare_prerelease(&parsed) {
        return Err(format!(
            "{context}: protocol {label:?} uses a bare pre-release without a numeric part"
        ));
    }
    if let Some(manifest_protocol) = manifest_protocol
        && compare_labels(label, manifest_protocol)? == Ordering::Greater
    {
        return Err(format!(
            "{context}: protocol {label:?} is greater than manifest protocol {manifest_protocol:?}"
        ));
    }
    if let (Some(manifest_protocol), Some(tags)) = (manifest_protocol, tags)
        && label != manifest_protocol
        && !tags.contains(label)
    {
        return Err(format!(
            "{context}: protocol {label:?} is neither an existing tag nor the manifest protocol {manifest_protocol:?}"
        ));
    }
    Ok(())
}

/// Parse feature-bit `planned_for`: plain SemVer `vMAJOR.MINOR.PATCH` with
/// no pre-release. The value MAY exceed the manifest `protocol`.
pub fn parse_planned_for(planned_for: &str, introduced_in: &str) -> Result<Version, String> {
    let parsed = parse(planned_for)
        .map_err(|_| format!("planned_for {planned_for:?} is not valid SemVer"))?;
    if !parsed.pre.is_empty() {
        return Err(format!(
            "planned_for {planned_for:?} must be a plain SemVer release with no pre-release"
        ));
    }
    let introduced = parse(introduced_in)
        .map_err(|_| format!("introduced_in {introduced_in:?} is not valid SemVer"))?;
    if (parsed.major, parsed.minor, parsed.patch)
        < (introduced.major, introduced.minor, introduced.patch)
    {
        return Err(format!(
            "planned_for {planned_for:?} is less than the major.minor.patch of introduced_in {introduced_in:?}"
        ));
    }
    Ok(parsed)
}

fn compare_pre(left: &[Ident], right: &[Ident]) -> Ordering {
    for (a, b) in left.iter().zip(right.iter()) {
        let ord = match (a, b) {
            (Ident::Numeric(x), Ident::Numeric(y)) => x.cmp(y),
            (Ident::Numeric(_), Ident::Text(_)) => Ordering::Less,
            (Ident::Text(_), Ident::Numeric(_)) => Ordering::Greater,
            (Ident::Text(x), Ident::Text(y)) => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    left.len().cmp(&right.len())
}

fn parse_numeric(part: Option<&str>, input: &str) -> Result<u64, String> {
    let Some(part) = part else {
        return Err(format!("{input:?} is not valid SemVer"));
    };
    if part.is_empty()
        || (part.len() > 1 && part.starts_with('0'))
        || !part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("{input:?} is not valid SemVer"));
    }
    part.parse::<u64>()
        .map_err(|_| format!("{input:?} is not valid SemVer"))
}

fn parse_pre_ident(ident: &str, input: &str) -> Result<Ident, String> {
    if ident.is_empty() || !ident.bytes().all(is_ident_byte) {
        return Err(format!("{input:?} is not valid SemVer"));
    }
    if ident.bytes().all(|b| b.is_ascii_digit()) {
        if ident.len() > 1 && ident.starts_with('0') {
            return Err(format!("{input:?} is not valid SemVer"));
        }
        let value = ident
            .parse::<u64>()
            .map_err(|_| format!("{input:?} is not valid SemVer"))?;
        Ok(Ident::Numeric(value))
    } else {
        Ok(Ident::Text(ident.to_string()))
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn is_build_ident(ident: &str) -> bool {
    !ident.is_empty() && ident.bytes().all(is_ident_byte)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmp(left: &str, right: &str) -> Ordering {
        compare_labels(left, right).expect("labels parse")
    }

    #[test]
    fn protocol_label_order() {
        assert_eq!(cmp("v1.0.0-draft.1", "v1.0.0-draft.2"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.2", "v1.0.0-draft.3"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.3", "v1.0.0-draft.4"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.4", "v1.0.0-draft.5"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.5", "v1.0.0-draft.6"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.6", "v1.0.0-draft.7"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.7", "v1.0.0-draft.8"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.8", "v1.0.0-draft.9"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.9", "v1.0.0-draft.10"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.10", "v1.0.0-draft.11"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.11", "v1.0.0-draft.12"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.12", "v1.0.0-draft.13"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.13", "v1.0.0-draft.14"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.14", "v1.0.0-draft.15"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.15", "v1.0.0-draft.16"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.16", "v1.0.0-draft.17"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.17", "v1.0.0-draft.18"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.18", "v1.0.0-draft.19"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.19", "v1.0.0-draft.20"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.20", "v1.0.0-draft.21"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.21", "v1.0.0-draft.22"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.22", "v1.0.0-draft.23"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.23", "v1.0.0-draft.24"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.24", "v1.0.0-draft.25"), Ordering::Less);
        assert_eq!(cmp("v1.0.0-draft.25", "v1.0.0"), Ordering::Less);
        assert_eq!(cmp("v1.0.0", "v1.0.1"), Ordering::Less);
        assert_eq!(cmp("1.0.0-draft.6", "v1.0.0-draft.6"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.6", "v1.0.0-draft.6"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.7", "v1.0.0-draft.7"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.7", "v1.0.0-draft.7"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.8", "v1.0.0-draft.8"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.8", "v1.0.0-draft.8"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.9", "v1.0.0-draft.9"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.9", "v1.0.0-draft.9"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.10", "v1.0.0-draft.10"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.10", "v1.0.0-draft.10"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.11", "v1.0.0-draft.11"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.11", "v1.0.0-draft.11"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.12", "v1.0.0-draft.12"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.12", "v1.0.0-draft.12"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.13", "v1.0.0-draft.13"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.13", "v1.0.0-draft.13"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.14", "v1.0.0-draft.14"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.14", "v1.0.0-draft.14"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.15", "v1.0.0-draft.15"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.15", "v1.0.0-draft.15"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.16", "v1.0.0-draft.16"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.16", "v1.0.0-draft.16"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.17", "v1.0.0-draft.17"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.17", "v1.0.0-draft.17"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.18", "v1.0.0-draft.18"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.18", "v1.0.0-draft.18"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.19", "v1.0.0-draft.19"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.19", "v1.0.0-draft.19"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.20", "v1.0.0-draft.20"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.20", "v1.0.0-draft.20"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.21", "v1.0.0-draft.21"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.21", "v1.0.0-draft.21"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.22", "v1.0.0-draft.22"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.22", "v1.0.0-draft.22"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.23", "v1.0.0-draft.23"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.23", "v1.0.0-draft.23"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.24", "v1.0.0-draft.24"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.24", "v1.0.0-draft.24"), Ordering::Equal);
        assert_eq!(cmp("1.0.0-draft.25", "v1.0.0-draft.25"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.25", "v1.0.0-draft.25"), Ordering::Equal);
    }

    #[test]
    fn leading_v_is_ignored() {
        assert_eq!(
            parse("v1.0.0-draft.25").unwrap(),
            parse("1.0.0-draft.25").unwrap()
        );
    }

    #[test]
    fn bare_prerelease_is_detected() {
        let parsed = parse("v1.0.0-draft").expect("bare draft is valid SemVer");
        assert!(has_bare_prerelease(&parsed));
        let numbered = parse("v1.0.0-draft.1").unwrap();
        assert!(!has_bare_prerelease(&numbered));
    }

    #[test]
    fn rejects_invalid_semver() {
        assert!(parse("1.0").is_err());
        assert!(parse("v1.0.0-").is_err());
        assert!(parse("01.0.0").is_err());
        assert!(parse("v1.0.0-draft.01").is_err());
        assert!(parse("not-a-version").is_err());
    }

    #[test]
    fn release_label_rejects_bare_prerelease() {
        let err = check_release_label("entry", "v1.0.0-draft", Some("v1.0.0-draft.25"), None)
            .unwrap_err();
        assert!(err.contains("bare pre-release"), "{err}");
        check_release_label("entry", "v1.0.0-draft.1", Some("v1.0.0-draft.25"), None).unwrap();
    }

    #[test]
    fn planned_for_is_plain_semver_and_may_exceed_the_manifest() {
        parse_planned_for("v1.1.0", "v1.0.0-draft.1").unwrap();
        parse_planned_for("v1.0.0", "v1.0.0-draft.1").unwrap();
        let pre = parse_planned_for("v1.1.0-draft.1", "v1.0.0-draft.1").unwrap_err();
        assert!(pre.contains("no pre-release"), "{pre}");
        let bare = parse_planned_for("v1.1.0-draft", "v1.0.0-draft.1").unwrap_err();
        assert!(bare.contains("no pre-release"), "{bare}");
        let older = parse_planned_for("v0.9.0", "v1.0.0-draft.1").unwrap_err();
        assert!(older.contains("less than"), "{older}");
    }
}
