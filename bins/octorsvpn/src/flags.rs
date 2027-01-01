// SPDX-License-Identifier: GPL-2.0-only

//! GNU long options and the draft.22 single-dash aliases.

/// Default daemon config path when `--config` is omitted.
pub const DEFAULT_CONFIG: &str = "/etc/octorsvpn/config.json";

/// Rewrite `-config` aliases to `--config` and collect deprecation warnings.
///
/// `-h` stays a help alias. `-V` stays the existing version alias.
pub fn normalize(args: impl IntoIterator<Item = String>) -> (Vec<String>, Vec<String>) {
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    for arg in args {
        if let Some(rewritten) = alias(&arg) {
            warnings.push(format!(
                "deprecated single-dash flag {arg}; use --{}",
                rewritten
                    .trim_start_matches('-')
                    .split('=')
                    .next()
                    .unwrap_or("")
            ));
            out.push(rewritten);
        } else {
            out.push(arg);
        }
    }
    (out, warnings)
}

fn alias(arg: &str) -> Option<String> {
    let rest = arg.strip_prefix('-')?;
    if rest.starts_with('-') || rest.is_empty() || rest == "h" || rest == "V" {
        return None;
    }
    let name = rest.split('=').next().unwrap_or(rest);
    if name.len() < 2
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    {
        return None;
    }
    Some(format!("-{arg}"))
}

/// Read `--name value` or `--name=value` at `index`.
pub fn flag_value(
    tokens: &[String],
    index: usize,
    name: &str,
) -> Result<Option<(String, usize)>, String> {
    let token = &tokens[index];
    let flag = format!("--{name}");
    if token == &flag {
        let value = tokens
            .get(index + 1)
            .ok_or_else(|| format!("{flag} requires a value"))?;
        if value.starts_with('-') {
            return Err(format!("{flag} requires a value"));
        }
        return Ok(Some((value.clone(), index + 2)));
    }
    let prefix = format!("{flag}=");
    if let Some(value) = token.strip_prefix(&prefix) {
        if value.is_empty() {
            return Err(format!("{flag} requires a value"));
        }
        return Ok(Some((value.to_string(), index + 1)));
    }
    Ok(None)
}

/// True when `token` is `--name` or `--name=true` / `--name=false`.
pub fn flag_bool(token: &str, name: &str) -> Result<Option<bool>, String> {
    let flag = format!("--{name}");
    if token == flag {
        return Ok(Some(true));
    }
    let prefix = format!("{flag}=");
    if let Some(value) = token.strip_prefix(&prefix) {
        return match value {
            "true" => Ok(Some(true)),
            "false" => Ok(Some(false)),
            _ => Err(format!("{flag} requires true or false")),
        };
    }
    Ok(None)
}

/// Print alias warnings to stderr.
pub fn warn(warnings: &[String]) {
    for warning in warnings {
        eprintln!("{warning}");
    }
}
