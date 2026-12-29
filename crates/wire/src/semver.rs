// SPDX-License-Identifier: GPL-2.0-only

//! SemVer 2.0.0 parse and precedence for protocol vector labels.
//!
//! A leading `v` is ignored. Bare pre-releases such as `v1.0.0-draft`
//! (no numeric identifier) are rejected even though they parse as SemVer.

use std::cmp::Ordering;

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
        assert_eq!(cmp("v1.0.0-draft.2", "v1.0.0"), Ordering::Less);
        assert_eq!(cmp("v1.0.0", "v1.0.1"), Ordering::Less);
        assert_eq!(cmp("1.0.0-draft.2", "v1.0.0-draft.2"), Ordering::Equal);
        assert_eq!(cmp("v1.0.0-draft.2", "v1.0.0-draft.2"), Ordering::Equal);
    }

    #[test]
    fn leading_v_is_ignored() {
        assert_eq!(
            parse("v1.0.0-draft.2").unwrap(),
            parse("1.0.0-draft.2").unwrap()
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
}
