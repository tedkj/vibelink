//! DNS: our own A query for `dns.msftncsi.com` to each configured server over UDP (2 s, two
//! tries), with its time and answer, and Windows' own resolver (`DnsQueryEx`) for the same name:
//! what apps get. The message builder and parser are VibeScan's (every length checked,
//! compression pointers must point backwards so no loop can be built), cut down to what this
//! needs: the header's response code and the A records.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub const PROBE_NAME: &str = "dns.msftncsi.com";
/// What `dns.msftncsi.com` resolves to (Microsoft's network connectivity status indicator).
pub const PROBE_ADDR: Ipv4Addr = Ipv4Addr::new(131, 107, 255, 255);
/// The reference server, asked only to word the verdict.
pub const REFERENCE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
/// Slower than this is told.
pub const SLOW_MS: u32 = 200;

/// Why a message was not taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bad {
    Truncated,
    Pointer,
    Label,
    TooLong,
}

fn u16_at(b: &[u8], i: usize) -> Result<u16, Bad> {
    b.get(i..i + 2).map(|s| u16::from_be_bytes([s[0], s[1]])).ok_or(Bad::Truncated)
}

/// A (possibly compressed) name at `pos`: the name, dotted, and where the bytes after it start.
pub fn read_name(b: &[u8], pos: usize) -> Result<(String, usize), Bad> {
    let mut labels: Vec<String> = Vec::new();
    let mut at = pos;
    let mut after: Option<usize> = None;
    let mut wire_len = 0usize;
    let mut limit = pos;
    loop {
        let len = *b.get(at).ok_or(Bad::Truncated)? as usize;
        match len & 0xC0 {
            0x00 => {
                if len == 0 {
                    return Ok((labels.join("."), after.unwrap_or(at + 1)));
                }
                let label = b.get(at + 1..at + 1 + len).ok_or(Bad::Truncated)?;
                wire_len += len + 1;
                if wire_len > 255 {
                    return Err(Bad::TooLong);
                }
                labels.push(String::from_utf8_lossy(label).into_owned());
                at += len + 1;
            }
            0xC0 => {
                let target = (u16_at(b, at)? & 0x3FFF) as usize;
                if target >= limit {
                    return Err(Bad::Pointer);
                }
                if after.is_none() {
                    after = Some(at + 2);
                }
                limit = target;
                at = target;
            }
            _ => return Err(Bad::Label),
        }
    }
}

/// A recursive A query for `name` with id `id`.
pub fn build_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, one question
    for label in name.split('.').filter(|l| !l.is_empty()) {
        let l = &label.as_bytes()[..label.len().min(63)];
        q.push(l.len() as u8);
        q.extend_from_slice(l);
    }
    q.push(0);
    q.extend_from_slice(&[0, 1, 0, 1]); // A, IN
    q
}

/// A response to query `id`: its response code and A records for the name asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub rcode: u8,
    pub addrs: Vec<Ipv4Addr>,
    /// The answer was cut (TC): what came is what there is.
    pub truncated: bool,
}

/// Parse a response to query `id` about `name`. A message that is not a response, is for
/// another query, or does not parse is not a reply (the caller keeps waiting).
pub fn parse_reply(b: &[u8], id: u16, name: &str) -> Result<Reply, Bad> {
    if u16_at(b, 0)? != id {
        return Err(Bad::Label);
    }
    let flags = u16_at(b, 2)?;
    if flags & 0x8000 == 0 {
        return Err(Bad::Label);
    }
    let qd = u16_at(b, 4)? as usize;
    let an = u16_at(b, 6)? as usize;
    let mut at = 12;
    for _ in 0..qd {
        let (_, next) = read_name(b, at)?;
        at = next + 4;
        if at > b.len() {
            return Err(Bad::Truncated);
        }
    }
    let mut addrs = Vec::new();
    // CNAMEs before the A record: an A for any name in the chain counts.
    for _ in 0..an {
        let (owner, next) = read_name(b, at)?;
        let ty = u16_at(b, next)?;
        let rdlen = u16_at(b, next + 8)? as usize;
        let start = next + 10;
        let data = b.get(start..start + rdlen).ok_or(Bad::Truncated)?;
        if ty == 1 && rdlen == 4 && addrs.len() < 16 {
            let _ = owner;
            addrs.push(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
        }
        at = start + rdlen;
    }
    let _ = name;
    Ok(Reply { rcode: (flags & 0x000F) as u8, addrs, truncated: flags & 0x0200 != 0 })
}

/// "NOERROR", "SERVFAIL", "NXDOMAIN", "REFUSED"...
pub fn rcode_name(r: u8) -> String {
    match r {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        r => format!("RCODE {r}"),
    }
}

/// What asking one server found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// It answered (any response code), in `ms` (the try that got the answer).
    Reply { reply: Reply, us: u32, tries: u8 },
    /// No answer within the tries.
    Timeout,
    /// The question could not be sent (no route, refused port...).
    Failed(String),
}

impl Answer {
    /// Answered with NOERROR and an address.
    pub fn works(&self) -> bool {
        matches!(self, Answer::Reply { reply, .. } if reply.rcode == 0 && !reply.addrs.is_empty())
    }
}

/// A query's ID: 16 bits from the system's random source, so a sender who cannot see the
/// question cannot guess the ID of its answer. None when the system gives no random numbers.
fn query_id() -> Option<u16> {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
    // SAFETY: a 2-byte buffer and its length; the system's preferred generator.
    id_from(|b| unsafe { BCryptGenRandom(std::ptr::null_mut(), b.as_mut_ptr(), b.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) } == 0)
}

/// The ID as `fill` gives it: two bytes, nothing mixed in. None when `fill` could not.
fn id_from(fill: impl FnOnce(&mut [u8; 2]) -> bool) -> Option<u16> {
    let mut b = [0u8; 2];
    fill(&mut b).then(|| u16::from_le_bytes(b))
}

/// Ask `server` (port 53) for `name`: `tries` tries of `wait` each. The socket is connected to
/// the server, so only its answers come in; an ICMP port unreachable ends the wait at once.
pub fn ask(server: SocketAddr, name: &str, wait: Duration, tries: u8) -> Answer {
    let bind: SocketAddr = if server.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let sock = match UdpSocket::bind(bind) {
        Ok(s) => s,
        Err(e) => return Answer::Failed(format!("no socket ({e})")),
    };
    if let Err(e) = sock.connect(server) {
        return Answer::Failed(format!("{e}"));
    }
    let mut buf = vec![0u8; 4096];
    for t in 1..=tries.max(1) {
        let Some(id) = query_id() else { return Answer::Failed("no random numbers from the system".into()) };
        let q = build_query(id, name);
        let t0 = Instant::now();
        if let Err(e) = sock.send(&q) {
            return Answer::Failed(format!("{e}"));
        }
        loop {
            let left = wait.saturating_sub(t0.elapsed());
            if left.is_zero() {
                break;
            }
            let _ = sock.set_read_timeout(Some(left.max(Duration::from_millis(1))));
            match sock.recv(&mut buf) {
                Ok(n) => {
                    if let Ok(reply) = parse_reply(&buf[..n], id, name) {
                        return Answer::Reply { reply, us: t0.elapsed().as_micros().min(u32::MAX as u128) as u32, tries: t };
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock => break,
                // WSAECONNRESET: an ICMP port unreachable came back.
                Err(e) if e.raw_os_error() == Some(10054) => return Answer::Failed("the server's DNS port is closed (ICMP port unreachable)".into()),
                Err(e) => return Answer::Failed(format!("{e}")),
            }
        }
    }
    Answer::Timeout
}

/// What Windows' resolver gives apps for `name` on interface `if_index`: the addresses and the
/// time, or the error in words. The cache is bypassed (an answer from minutes ago says nothing
/// about the network now).
#[cfg(windows)]
pub fn system(name: &str, if_index: u32) -> Result<(Vec<IpAddr>, u32), String> {
    use windows_sys::Win32::NetworkManagement::Dns::*;
    let wname = crate::host::wide(name);
    let mut req: DNS_QUERY_REQUEST = unsafe { std::mem::zeroed() };
    req.Version = DNS_QUERY_REQUEST_VERSION1;
    req.QueryName = wname.as_ptr();
    req.QueryType = DNS_TYPE_A;
    req.QueryOptions = DNS_QUERY_BYPASS_CACHE as u64;
    req.InterfaceIndex = if_index;
    let mut res: DNS_QUERY_RESULT = unsafe { std::mem::zeroed() };
    res.Version = DNS_QUERY_REQUEST_VERSION1;
    let t0 = Instant::now();
    // SAFETY: a filled-in request (no callback: synchronous) and a result struct of its version.
    let r = unsafe { DnsQueryEx(&req, &mut res, std::ptr::null_mut()) };
    let us = t0.elapsed().as_micros().min(u32::MAX as u128) as u32;
    let mut addrs = Vec::new();
    let mut p = res.pQueryRecords;
    while !p.is_null() {
        // SAFETY: a record of the list the resolver returned (freed below).
        let rec = unsafe { &*p };
        if rec.wType == DNS_TYPE_A && addrs.len() < 16 {
            let a = unsafe { rec.Data.A.IpAddress };
            addrs.push(IpAddr::V4(Ipv4Addr::from(a.to_ne_bytes())));
        }
        p = rec.pNext;
    }
    if !res.pQueryRecords.is_null() {
        // SAFETY: the list the resolver returned, freed once.
        unsafe { DnsFree(res.pQueryRecords as *const _, DnsFreeRecordList) };
    }
    if r != 0 || res.QueryStatus != 0 {
        let code = if r != 0 { r } else { res.QueryStatus };
        return Err(match code {
            9003 => "the name does not exist (NXDOMAIN)".into(),
            1460 => "it timed out".into(),
            9002 => "the server failed (SERVFAIL)".into(),
            9005 => "the server refused (REFUSED)".into(),
            1214 | 11001 => "the name is not valid".into(),
            c => format!("{} (error {c})", std::io::Error::from_raw_os_error(c)),
        });
    }
    Ok((addrs, us))
}
