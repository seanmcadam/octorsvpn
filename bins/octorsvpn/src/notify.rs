// SPDX-License-Identifier: GPL-2.0-only

//! systemd sd_notify over `NOTIFY_SOCKET`.
//!
//! A missing socket is a no-op. Abstract sockets start with `@`. No unsafe.

use std::os::unix::net::UnixDatagram;

/// Send `state` to `NOTIFY_SOCKET` when that variable is set.
pub fn notify(state: &str) -> Result<(), String> {
    let Ok(addr) = std::env::var("NOTIFY_SOCKET") else {
        return Ok(());
    };
    if addr.is_empty() {
        return Ok(());
    }
    send_to(&addr, state)
}

/// Send one datagram to a filesystem or abstract (`@name`) unix socket.
pub fn send_to(addr: &str, state: &str) -> Result<(), String> {
    let socket = UnixDatagram::unbound().map_err(|err| format!("notify: socket: {err}"))?;
    if let Some(name) = addr.strip_prefix('@') {
        send_abstract(&socket, name, state)
    } else {
        socket
            .send_to(state.as_bytes(), addr)
            .map_err(|err| format!("notify: send {addr}: {err}"))?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn send_abstract(socket: &UnixDatagram, name: &str, state: &str) -> Result<(), String> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr;
    let dest = SocketAddr::from_abstract_name(name.as_bytes())
        .map_err(|err| format!("notify: abstract {name}: {err}"))?;
    socket
        .send_to_addr(state.as_bytes(), &dest)
        .map_err(|err| format!("notify: send abstract: {err}"))?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn send_abstract(_socket: &UnixDatagram, name: &str, _state: &str) -> Result<(), String> {
    Err(format!("notify: abstract sockets need Linux ({name})"))
}
