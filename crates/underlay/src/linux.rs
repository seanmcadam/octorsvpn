// SPDX-License-Identifier: GPL-2.0-only

//! Linux socket options and link MTU. Unsafe blocks name their invariants.

use std::ffi::CStr;
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{FromRawFd, RawFd};
use std::ptr;

use crate::family::Family;

/// `IP_PMTUDISC_DO`: set DF and use path MTU discovery.
const IP_PMTUDISC_DO: libc::c_int = 2;
/// `IPV6_PMTUDISC_DO`: IPv6 counterpart of [`IP_PMTUDISC_DO`].
const IPV6_PMTUDISC_DO: libc::c_int = 2;

/// Set Don't Fragment on `fd` for `family`.
pub fn set_dont_fragment(fd: RawFd, family: Family) -> io::Result<()> {
    match family {
        Family::Ipv4 => setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, IP_PMTUDISC_DO),
        Family::Ipv6 => setsockopt_int(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            IPV6_PMTUDISC_DO,
        ),
    }
}

/// Read the Don't Fragment socket value.
pub fn dont_fragment(fd: RawFd, family: Family) -> io::Result<libc::c_int> {
    match family {
        Family::Ipv4 => getsockopt_int(fd, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER),
        Family::Ipv6 => getsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
    }
}

/// Restrict an IPv6 socket to IPv6 so dual-stack tests stay in one family.
pub fn set_v6only(fd: RawFd) -> io::Result<()> {
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)
}

/// Expected Don't Fragment value for `family`.
pub fn dont_fragment_do(family: Family) -> libc::c_int {
    match family {
        Family::Ipv4 => IP_PMTUDISC_DO,
        Family::Ipv6 => IPV6_PMTUDISC_DO,
    }
}

/// MTU of the interface that holds `local`. Loopback falls back to `lo`.
pub fn link_mtu(fd: RawFd, local: SocketAddr) -> io::Result<u32> {
    if let Some(name) = iface_name_for(local.ip()) {
        return iface_mtu(fd, &name);
    }
    if local.ip().is_loopback() {
        return iface_mtu(fd, "lo");
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no interface for {}", local.ip()),
    ))
}

fn setsockopt_int(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: `fd` is a live socket owned by the caller. `value` is a live
    // `c_int` whose size matches the integer socket options used here
    // (`IP_MTU_DISCOVER`, `IPV6_MTU_DISCOVER`, `IPV6_V6ONLY`). The kernel
    // reads `size_of::<c_int>()` bytes and does not retain the pointer.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            ptr::from_ref(&value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn getsockopt_int(fd: RawFd, level: libc::c_int, name: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is a live socket owned by the caller. `value` and `len`
    // are live and aligned. The kernel writes at most `len` bytes into
    // `value` and updates `len`. It does not retain either pointer.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            ptr::from_mut(&mut value).cast(),
            ptr::from_mut(&mut len),
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(value)
    }
}

fn iface_mtu(fd: RawFd, name: &str) -> io::Result<u32> {
    let mut req = libc::ifreq {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_ifru: libc::__c_anonymous_ifr_ifru { ifru_mtu: 0 },
    };
    copy_ifname(&mut req.ifr_name, name)?;
    // SAFETY: `fd` is a live socket. `req` is a live, aligned `ifreq` whose
    // `ifr_name` is a NUL-terminated interface name of at most `IFNAMSIZ`
    // bytes. `SIOCGIFMTU` writes `ifru_mtu` and does not retain the pointer.
    let rc = unsafe { libc::ioctl(fd, libc::SIOCGIFMTU, ptr::from_mut(&mut req)) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `SIOCGIFMTU` succeeded, so the kernel wrote `ifru_mtu`.
    let mtu = unsafe { req.ifr_ifru.ifru_mtu };
    u32::try_from(mtu).map_err(|_| io::Error::other(format!("interface MTU {mtu} is out of range")))
}

fn copy_ifname(dst: &mut [libc::c_char; libc::IFNAMSIZ], name: &str) -> io::Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name is empty or too long",
        ));
    }
    for (slot, byte) in dst.iter_mut().zip(bytes.iter().copied()) {
        *slot = byte as libc::c_char;
    }
    Ok(())
}

fn iface_name_for(ip: IpAddr) -> Option<String> {
    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: `head` is a live out-pointer. On success the kernel fills a
    // linked list that stays valid until `freeifaddrs`. On failure the list
    // is unused.
    let rc = unsafe { libc::getifaddrs(ptr::from_mut(&mut head)) };
    if rc != 0 || head.is_null() {
        return None;
    }
    let found = walk_ifaddrs(head, ip);
    // SAFETY: `head` came from a successful `getifaddrs` and has not been
    // freed. No pointer into the list is used after this call.
    unsafe { libc::freeifaddrs(head) };
    found
}

fn walk_ifaddrs(mut cursor: *mut libc::ifaddrs, want: IpAddr) -> Option<String> {
    while !cursor.is_null() {
        // SAFETY: `cursor` is a node in the `getifaddrs` list, which stays
        // allocated until `freeifaddrs`. The node and its `ifa_addr` are
        // only read.
        let node = unsafe { &*cursor };
        if !node.ifa_addr.is_null()
            && addr_matches(node.ifa_addr, want)
            && let Some(name) = iface_name(node.ifa_name)
        {
            return Some(name);
        }
        cursor = node.ifa_next;
    }
    None
}

fn iface_name(ptr: *const libc::c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ifa_name` from `getifaddrs` is a NUL-terminated C string that
    // lives as long as the list.
    let name = unsafe { CStr::from_ptr(ptr) };
    name.to_str().ok().map(ToOwned::to_owned)
}

fn addr_matches(addr: *const libc::sockaddr, want: IpAddr) -> bool {
    // SAFETY: `addr` is a non-null `ifa_addr` from `getifaddrs`. Reading
    // `sa_family` is defined for every sockaddr the kernel returns.
    let family = unsafe { (*addr).sa_family } as libc::c_int;
    match want {
        IpAddr::V4(want) if family == libc::AF_INET => {
            // SAFETY: `sa_family` is `AF_INET`, so `addr` points at a
            // `sockaddr_in` that lives with the `getifaddrs` list.
            let sin = unsafe { &*addr.cast::<libc::sockaddr_in>() };
            Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)) == want
        }
        IpAddr::V6(want) if family == libc::AF_INET6 => {
            // SAFETY: `sa_family` is `AF_INET6`, so `addr` points at a
            // `sockaddr_in6` that lives with the `getifaddrs` list.
            let sin6 = unsafe { &*addr.cast::<libc::sockaddr_in6>() };
            Ipv6Addr::from(sin6.sin6_addr.s6_addr) == want
        }
        _ => false,
    }
}

/// Bind `family` to `addr`. IPv6 sets `IPV6_V6ONLY` before bind: this kernel
/// rejects that option with `EINVAL` after the socket is bound.
pub fn bind_udp(addr: SocketAddr, family: Family) -> io::Result<std::net::UdpSocket> {
    if family == Family::Ipv6 {
        crate::dad::wait_ipv6_dad()?;
    }
    let fd = socket_dgram(family)?;
    let bound = (|| {
        if family == Family::Ipv6 {
            set_v6only(fd)?;
        }
        bind_addr(fd, addr)?;
        set_dont_fragment(fd, family)?;
        Ok(())
    })();
    if let Err(err) = bound {
        close_fd(fd);
        return Err(err);
    }
    // SAFETY: `fd` is a live UDP socket created above, bound, and not owned
    // by any other `UdpSocket`. On success this function transfers ownership
    // to the returned socket, which closes `fd` on drop.
    Ok(unsafe { std::net::UdpSocket::from_raw_fd(fd) })
}

fn socket_dgram(family: Family) -> io::Result<RawFd> {
    let domain = match family {
        Family::Ipv4 => libc::AF_INET,
        Family::Ipv6 => libc::AF_INET6,
    };
    // SAFETY: `socket` takes integer domain/type/protocol and returns a new
    // fd or -1. No pointers are passed.
    let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

fn bind_addr(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
    match addr {
        SocketAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `fd` is a live IPv4 UDP socket. `sa` is a live, aligned
            // `sockaddr_in` whose length matches `sockaddr_in`. The kernel
            // reads those bytes and does not retain the pointer.
            let rc = unsafe {
                libc::bind(
                    fd,
                    ptr::from_ref(&sa).cast(),
                    size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
        SocketAddr::V6(v6) => {
            let sa = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: `fd` is a live IPv6 UDP socket. `sa` is a live, aligned
            // `sockaddr_in6` whose length matches `sockaddr_in6`. The kernel
            // reads those bytes and does not retain the pointer.
            let rc = unsafe {
                libc::bind(
                    fd,
                    ptr::from_ref(&sa).cast(),
                    size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }
}

fn close_fd(fd: RawFd) {
    // SAFETY: `fd` was returned by `socket` in this module and is not owned
    // by a `UdpSocket` yet. Close is idempotent with respect to this error
    // path because the fd is not used afterwards.
    unsafe {
        libc::close(fd);
    }
}

/// Raise `SO_RCVBUF` and `SO_SNDBUF` on `fd`.
pub fn set_buffer_bytes(fd: RawFd, bytes: usize) -> io::Result<()> {
    let value = libc::c_int::try_from(bytes).unwrap_or(libc::c_int::MAX);
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, value)?;
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, value)?;
    Ok(())
}

/// Unspecified bind address for a client of `family`.
pub fn client_bind_addr(family: Family) -> SocketAddr {
    match family {
        Family::Ipv4 => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        Family::Ipv6 => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    }
}
