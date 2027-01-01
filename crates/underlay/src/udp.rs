// SPDX-License-Identifier: GPL-2.0-only

//! One UDP socket. Each send or receive is one datagram, which is one frame.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::Mutex;
use std::time::Duration;

use crate::error::UnderlayError;
use crate::family::{Family, max_udp_payload};
use crate::linux::{
    bind_udp, client_bind_addr, dont_fragment, dont_fragment_do, link_mtu, set_buffer_bytes,
};

/// Path role from `docs/CONFIG.md`. Server binds `listen`. Client dials `remote`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathRole {
    Server,
    Client,
}

impl PathRole {
    /// Config spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Client => "client",
        }
    }
}

/// One connected or accepting UDP socket.
pub struct UdpUnderlay {
    socket: UdpSocket,
    role: PathRole,
    family: Family,
    link_mtu: u32,
    max_payload: usize,
    peer: Mutex<Option<SocketAddr>>,
}

impl UdpUnderlay {
    /// Bind `listen` and accept datagrams from the first peer only.
    pub fn listen(listen: SocketAddr) -> Result<Self, UnderlayError> {
        let family = Family::of(listen);
        let socket = bind_udp(listen, family)?;
        Self::from_socket(socket, PathRole::Server, family, None)
    }

    /// Dial `remote` and talk only to that peer.
    pub fn dial(remote: SocketAddr) -> Result<Self, UnderlayError> {
        let family = Family::of(remote);
        let socket = bind_udp(client_bind_addr(family), family)?;
        socket.connect(remote)?;
        Self::from_socket(socket, PathRole::Client, family, Some(remote))
    }

    /// Open from config role. Server requires `listen` and no `remote`.
    /// Client requires `remote` and no `listen`.
    pub fn open(
        role: PathRole,
        listen: Option<SocketAddr>,
        remote: Option<SocketAddr>,
    ) -> Result<Self, UnderlayError> {
        match role {
            PathRole::Server => {
                if remote.is_some() {
                    return Err(UnderlayError::Role("server path must not set remote"));
                }
                let listen = listen.ok_or(UnderlayError::Role("server path requires listen"))?;
                Self::listen(listen)
            }
            PathRole::Client => {
                if listen.is_some() {
                    return Err(UnderlayError::Role("client path must not set listen"));
                }
                let remote = remote.ok_or(UnderlayError::Role("client path requires remote"))?;
                Self::dial(remote)
            }
        }
    }

    fn from_socket(
        socket: UdpSocket,
        role: PathRole,
        family: Family,
        peer: Option<SocketAddr>,
    ) -> Result<Self, UnderlayError> {
        let local = socket.local_addr()?;
        let link_mtu = link_mtu(socket.as_raw_fd(), local)?;
        let max_payload = max_udp_payload(link_mtu, family);
        Ok(Self {
            socket,
            role,
            family,
            link_mtu,
            max_payload,
            peer: Mutex::new(peer),
        })
    }

    /// Address family of this socket.
    pub fn family(&self) -> Family {
        self.family
    }

    /// Path role.
    pub fn role(&self) -> PathRole {
        self.role
    }

    /// MTU of the local interface that holds the bound address.
    pub fn link_mtu(&self) -> u32 {
        self.link_mtu
    }

    /// Re-read the local interface MTU. Returns the new value when it changed.
    pub fn refresh_link_mtu(&mut self) -> Result<Option<u32>, UnderlayError> {
        let local = self.local_addr()?;
        let next = link_mtu(self.socket.as_raw_fd(), local)?;
        Ok(self.apply_link_mtu(next))
    }

    /// Record a new link MTU and the matching UDP payload cap.
    pub fn apply_link_mtu(&mut self, next: u32) -> Option<u32> {
        if next == self.link_mtu {
            return None;
        }
        self.link_mtu = next;
        self.max_payload = max_udp_payload(next, self.family);
        Some(next)
    }

    /// Largest UDP payload this socket will send.
    pub fn max_payload(&self) -> usize {
        self.max_payload
    }

    /// Don't Fragment socket value. Tests compare it with the `*_PMTUDISC_DO`
    /// constant for this family.
    pub fn dont_fragment(&self) -> Result<i32, UnderlayError> {
        Ok(dont_fragment(self.socket.as_raw_fd(), self.family)?)
    }

    /// True when DF is set to the `DO` value for this family.
    pub fn dont_fragment_is_do(&self) -> Result<bool, UnderlayError> {
        Ok(self.dont_fragment()? == dont_fragment_do(self.family))
    }

    /// Bound local address.
    pub fn local_addr(&self) -> Result<SocketAddr, UnderlayError> {
        Ok(self.socket.local_addr()?)
    }

    /// Dialed or accepted peer, or `None` before a server accepts.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        *self.peer.lock().expect("underlay peer lock")
    }

    /// Bound receive timeout. Tests use this instead of sleeping.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<(), UnderlayError> {
        self.socket.set_read_timeout(timeout)?;
        Ok(())
    }

    /// Non-blocking receive for the daemon poll loop.
    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), UnderlayError> {
        self.socket.set_nonblocking(nonblocking)?;
        Ok(())
    }

    /// Raise socket buffers so a 2000 pps loopback burst is not dropped.
    pub fn set_buffer_bytes(&self, bytes: usize) -> Result<(), UnderlayError> {
        set_buffer_bytes(self.socket.as_raw_fd(), bytes)?;
        Ok(())
    }

    /// Receive one datagram, or `None` when a non-blocking socket has none.
    pub fn try_recv(&self) -> Result<Option<Vec<u8>>, UnderlayError> {
        match self.recv() {
            Ok(datagram) => Ok(Some(datagram)),
            Err(UnderlayError::Io(err))
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    /// Send one datagram. Oversize payloads fail locally with [`UnderlayError::TooBig`].
    pub fn send(&self, datagram: &[u8]) -> Result<(), UnderlayError> {
        if datagram.len() > self.max_payload {
            return Err(UnderlayError::TooBig {
                len: datagram.len(),
                max: self.max_payload,
            });
        }
        let sent = match self.role {
            PathRole::Client => self.socket.send(datagram),
            PathRole::Server => {
                let peer = self.peer_addr().ok_or(UnderlayError::NoPeer)?;
                self.socket.send_to(datagram, peer)
            }
        };
        match sent {
            Ok(n) if n == datagram.len() => Ok(()),
            Ok(_) => Err(UnderlayError::Io(io::Error::other(
                "UDP send wrote a short datagram",
            ))),
            Err(err) if err.raw_os_error() == Some(libc::EMSGSIZE) => Err(UnderlayError::TooBig {
                len: datagram.len(),
                max: self.max_payload,
            }),
            Err(err) => Err(err.into()),
        }
    }

    /// Receive one datagram. A server accepts the first peer and then drops
    /// datagrams from any other address.
    pub fn recv(&self) -> Result<Vec<u8>, UnderlayError> {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, addr) = self.socket.recv_from(&mut buf)?;
            if self.role == PathRole::Server && !self.accept_or_match(addr) {
                continue;
            }
            buf.truncate(n);
            return Ok(buf);
        }
    }

    fn accept_or_match(&self, addr: SocketAddr) -> bool {
        let mut peer = self.peer.lock().expect("underlay peer lock");
        match *peer {
            None => {
                *peer = Some(addr);
                true
            }
            Some(accepted) => accepted == addr,
        }
    }
}
