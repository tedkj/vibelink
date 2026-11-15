//! The gateway: ARP for its MAC (`SendARP`, Windows' own neighbour resolution, no admin rights,
//! no raw socket), then echoes through Windows' ICMP API (`IcmpSendEcho2`, `Icmp6SendEcho2` with
//! the link's scope id for an fe80:: router), timed around the call with the performance
//! counter (the API's own round trip is whole milliseconds). Copied from VibeScan's and
//! VibeTrace's audited code.

use crate::frame::Mac;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

/// What one ARP request found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arp {
    Answered(Mac),
    /// Nobody has the address (on a segment: it is not there, or it is on another VLAN).
    Silent,
}

/// The call's result: NO_ERROR with six bytes is an answer; ERROR_BAD_NET_NAME (67, the
/// timeout) and ERROR_GEN_FAILURE (31) are silence; ERROR_NOT_FOUND (1168) is not silence: it
/// comes back at once when `src` is not this PC's any more (the network changed).
pub fn arp_outcome(code: u32, buf: &[u8], len: u32) -> Result<Arp, String> {
    match code {
        0 if len == 6 => {
            let mut m = [0u8; 6];
            m.copy_from_slice(&buf[..6]);
            if m == [0; 6] { Ok(Arp::Silent) } else { Ok(Arp::Answered(m)) }
        }
        0 => Ok(Arp::Silent),
        67 | 31 => Ok(Arp::Silent),
        1168 => Err("this PC does not have the address it asked from any more (the network changed)".into()),
        87 => Err("ARP was refused for that address (invalid parameter)".into()),
        50 => Err("this adapter does not do ARP".into()),
        e => Err(format!("ARP failed (error {e})")),
    }
}

/// One echo: the round trip in microseconds, or why there was none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Echo {
    Reply(u32),
    Lost,
    /// Nothing went out or the answer was not the host's (status code).
    Failed(u32),
}

/// An echo from the address asked (a router's "unreachable" for it is not the host answering).
pub fn echoed(replies: u32, status: u32, from: IpAddr, asked: IpAddr) -> bool {
    replies > 0 && status == 0 && from == asked
}

#[cfg(windows)]
mod sys {
    use super::*;
    use windows_sys::Win32::Foundation::{GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN6};

    /// Ask the segment who has `ip`, from this computer's address `src` on it.
    pub fn arp(ip: Ipv4Addr, src: Ipv4Addr) -> Result<Arp, String> {
        let mut mac = [0u64; 1];
        let mut len: u32 = 6;
        // SAFETY: an 8-byte buffer and its length; the call writes at most `len` bytes.
        let r = unsafe { SendARP(u32::from_ne_bytes(ip.octets()), u32::from_ne_bytes(src.octets()), mac.as_mut_ptr().cast(), &mut len) };
        arp_outcome(r, &mac[0].to_ne_bytes(), len)
    }

    /// One echo request to `ip` (an IPv6 link-local one on interface `scope`), `timeout_ms`.
    pub fn ping(ip: IpAddr, scope: u32, timeout_ms: u32) -> Echo {
        // SAFETY: no arguments; INVALID_HANDLE_VALUE on failure.
        let h = unsafe { if ip.is_ipv6() { Icmp6CreateFile() } else { IcmpCreateFile() } };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return Echo::Failed(unsafe { GetLastError() });
        }
        let payload: Vec<u8> = (0..32u8).map(|i| b'a' + i % 23).collect();
        let size = size_of::<ICMPV6_ECHO_REPLY_LH>().max(size_of::<ICMP_ECHO_REPLY>()) + payload.len() + 8 + 128;
        let mut reply = vec![0u64; size.div_ceil(8)];
        let bytes = (reply.len() * 8) as u32;
        let buf = reply.as_mut_ptr().cast::<core::ffi::c_void>();
        let opt = IP_OPTION_INFORMATION { Ttl: 64, ..Default::default() };
        let t0 = Instant::now();
        // Each send's last-error is read on the very next line, before anything else runs (FA4).
        // The synchronous form hands the reply back already parsed, so nothing parses it again:
        // `Icmp6ParseReplies` is for the event/APC form only (FA3).
        let (n, err, from, status) = match ip {
            IpAddr::V4(d) => {
                // SAFETY: a synchronous call writing at most `bytes` into `buf`.
                let n = unsafe { IcmpSendEcho2(h, std::ptr::null_mut(), None, std::ptr::null(), u32::from_ne_bytes(d.octets()), payload.as_ptr().cast(), payload.len() as u16, &opt, buf, bytes, timeout_ms) };
                let err = unsafe { GetLastError() };
                // SAFETY: zeroed, aligned, at least one reply long.
                let r = unsafe { &*(buf as *const ICMP_ECHO_REPLY) };
                (n, err, IpAddr::V4(Ipv4Addr::from(r.Address.to_ne_bytes())), r.Status)
            }
            IpAddr::V6(d) => {
                let mut src: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
                src.sin6_family = AF_INET6;
                let mut dst: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
                dst.sin6_family = AF_INET6;
                dst.sin6_addr.u.Byte = d.octets();
                dst.Anonymous.sin6_scope_id = scope;
                // SAFETY: as above; the system picks the source.
                let n = unsafe { Icmp6SendEcho2(h, std::ptr::null_mut(), None, std::ptr::null(), &src, &dst, payload.as_ptr().cast(), payload.len() as u16, &opt, buf, bytes, timeout_ms) };
                let err = unsafe { GetLastError() };
                // SAFETY: zeroed, aligned, at least one reply long.
                let r = unsafe { &*(buf as *const ICMPV6_ECHO_REPLY_LH) };
                let words = r.Address.sin6_addr.map(u16::from_be);
                (n, err, IpAddr::V6(Ipv6Addr::from(words)), r.Status)
            }
        };
        let rtt = t0.elapsed().as_micros().min(u32::MAX as u128) as u32;
        // SAFETY: opened above, closed once.
        unsafe { IcmpCloseHandle(h) };
        if echoed(n, status, from, ip) {
            return Echo::Reply(rtt);
        }
        if n == 0 && (err == IP_REQ_TIMED_OUT || err == 0) || status == IP_REQ_TIMED_OUT {
            return Echo::Lost;
        }
        // A router's "unreachable" or a local failure: not lost in transit, not an echo.
        Echo::Failed(if n > 0 { status } else { err })
    }
}

#[cfg(windows)]
pub use sys::{arp, ping};
