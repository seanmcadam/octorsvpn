// SPDX-License-Identifier: GPL-2.0-only

//! Wait until local IPv6 addresses leave duplicate-address detection.
//!
//! A freshly configured address stays tentative until DAD finishes. Bind
//! then fails with `EADDRNOTAVAIL`, and a UDP socket connected while the
//! source address is tentative does not recover after DAD completes.

use std::fs;
use std::io;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

/// `IFA_F_TENTATIVE` in `/proc/net/if_inet6`.
const IFA_F_TENTATIVE: u8 = 0x40;

/// How long to wait for tentative addresses to become usable.
const DAD_WAIT: Duration = Duration::from_secs(5);

const IF_INET6: &str = "/proc/net/if_inet6";

/// Wait until no local IPv6 address is still tentative.
pub fn wait_ipv6_dad() -> io::Result<()> {
    wait_ipv6_dad_until(Path::new(IF_INET6), DAD_WAIT)
}

/// Same wait against an `if_inet6` file. Tests pass a fixture path.
pub fn wait_ipv6_dad_until(path: &Path, timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if !ipv6_tentative(path) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "IPv6 address still tentative after duplicate address detection",
            ));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// True when `path` lists at least one tentative IPv6 address.
///
/// A missing file means there is nothing to wait for.
pub fn ipv6_tentative(path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    ipv6_tentative_text(&text)
}

/// True when `if_inet6` text lists a tentative address.
pub fn ipv6_tentative_text(text: &str) -> bool {
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(_addr) = fields.next() else {
            continue;
        };
        let Some(_ifindex) = fields.next() else {
            continue;
        };
        let Some(_prefix) = fields.next() else {
            continue;
        };
        let Some(_scope) = fields.next() else {
            continue;
        };
        let Some(flags) = fields.next() else {
            continue;
        };
        let Ok(flags) = u8::from_str_radix(flags, 16) else {
            continue;
        };
        if flags & IFA_F_TENTATIVE != 0 {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn tentative_flag_is_detected_and_ready_flag_is_not() {
        let tentative = "20010db8000000000000000000000002 5e 40 00 40 veth-b\n";
        let ready = "20010db8000000000000000000000002 5e 40 00 80 veth-b\n";
        assert!(ipv6_tentative_text(tentative));
        assert!(!ipv6_tentative_text(ready));
        assert!(!ipv6_tentative_text("short\n"));
        assert!(!ipv6_tentative(Path::new("/no/such/if_inet6")));
    }

    #[test]
    fn wait_returns_once_the_fixture_leaves_tentative() {
        let dir = std::env::temp_dir().join(format!("octorsvpn-dad-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("dad dir");
        let path = dir.join("if_inet6");
        fs::write(
            &path,
            "20010db8000000000000000000000002 5e 40 00 40 veth-b\n",
        )
        .expect("write");
        let watched = path.clone();
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(80));
            let mut file = fs::File::create(&watched).expect("rewrite");
            writeln!(file, "20010db8000000000000000000000002 5e 40 00 80 veth-b").expect("ready");
        });
        wait_ipv6_dad_until(&path, Duration::from_secs(2)).expect("dad");
        writer.join().expect("writer");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wait_times_out_while_the_address_stays_tentative() {
        let dir =
            std::env::temp_dir().join(format!("octorsvpn-dad-timeout-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("dad dir");
        let path = dir.join("if_inet6");
        fs::write(
            &path,
            "20010db8000000000000000000000002 5e 40 00 40 veth-b\n",
        )
        .expect("write");
        let err = wait_ipv6_dad_until(&path, Duration::from_millis(80)).expect_err("timeout");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let _ = fs::remove_dir_all(&dir);
    }
}
