// SPDX-License-Identifier: GPL-2.0-only

//! Self-signed API certificate generation for `octorsvpncfg cert`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};

use crate::error::ConfigError;

/// Write a self-signed certificate and key. The key is mode `0600`.
///
/// Existing files are left untouched. `hosts` become DNS or IP SANs.
pub fn generate_self_signed(
    cert_path: &Path,
    key_path: &Path,
    hosts: &[String],
) -> Result<(), ConfigError> {
    if cert_path.exists() {
        return Err(ConfigError::invalid(format!(
            "certificate already exists at {}",
            cert_path.display()
        ))
        .key("cert_file"));
    }
    if key_path.exists() {
        return Err(ConfigError::invalid(format!(
            "private key already exists at {}",
            key_path.display()
        ))
        .key("key_file"));
    }

    let names = if hosts.is_empty() {
        vec!["localhost".to_string()]
    } else {
        hosts.to_vec()
    };

    let mut params = CertificateParams::new(dns_names(&names)).map_err(|err| {
        ConfigError::invalid(format!("certificate parameters: {err}")).key("cert")
    })?;
    for host in &names {
        if let Ok(ip) = host.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        }
    }
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "octorsvpn");
    params.distinguished_name = dn;

    let key = KeyPair::generate()
        .map_err(|err| ConfigError::invalid(format!("generate key: {err}")).key("key_file"))?;
    let cert = params
        .self_signed(&key)
        .map_err(|err| ConfigError::invalid(format!("self-sign certificate: {err}")).key("cert"))?;

    if let Some(parent) = cert_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            ConfigError::invalid(format!("create {}: {err}", parent.display())).key("cert_file")
        })?;
    }
    if let Some(parent) = key_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            ConfigError::invalid(format!("create {}: {err}", parent.display())).key("key_file")
        })?;
    }

    fs::write(cert_path, cert.pem()).map_err(|err| {
        ConfigError::invalid(format!("write {}: {err}", cert_path.display())).key("cert_file")
    })?;
    write_key(key_path, key.serialize_pem().as_bytes())?;
    Ok(())
}

fn dns_names(hosts: &[String]) -> Vec<String> {
    hosts
        .iter()
        .filter(|host| host.parse::<IpAddr>().is_err())
        .cloned()
        .collect()
}

fn write_key(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|err| {
        ConfigError::invalid(format!("write {}: {err}", path.display())).key("key_file")
    })?;
    file.write_all(bytes).map_err(|err| {
        ConfigError::invalid(format!("write {}: {err}", path.display())).key("key_file")
    })?;
    Ok(())
}
