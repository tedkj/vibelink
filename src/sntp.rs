//! The clock: one SNTP client query (RFC 5905 mode 3, UDP 123) to the server Windows Time uses
//! (`HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Parameters`, `NtpServer`'s first entry with
//! its `,0x9` flags stripped, when `Type` is NTP), else time.windows.com, saying why. Offset and
//! round-trip delay by the RFC's on-wire formulas; stratum, leap indicator, and a
//! kiss-o'-death (stratum 0) told as such.

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Seconds from 1900 (NTP's era 0) to 1970.
const NTP_UNIX: u64 = 2_208_988_800;
pub const FALLBACK: &str = "time.windows.com";

/// Where the time is asked, and why there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub server: String,
    /// "Windows Time's NTP server", "domain-joined: Windows syncs from a domain controller"...
    pub why: String,
}

/// The source from W32Time's `Type` and `NtpServer` values.
pub fn source(ty: Option<&str>, ntp_server: Option<&str>) -> Source {
    let first = ntp_server
        .and_then(|s| s.split_whitespace().next())
        .map(|s| s.split(',').next().unwrap_or("").trim().to_string())
        .filter(|s| !s.is_empty() && s.len() <= 253 && s.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c)));
    match (ty.map(|t| t.trim().to_ascii_uppercase()).as_deref(), first) {
        (Some("NTP"), Some(s)) => Source { server: s, why: "Windows Time's NTP server".into() },
        (Some("NT5DS"), _) => Source { server: FALLBACK.into(), why: "domain-joined: Windows syncs from a domain controller; checked against time.windows.com".into() },
        (Some("ALLSYNC"), Some(s)) => Source { server: s, why: "Windows Time's NTP server (it also syncs from the domain)".into() },
        (Some("NOSYNC"), _) => Source { server: FALLBACK.into(), why: "Windows Time does not sync this PC; checked against time.windows.com".into() },
        _ => Source { server: FALLBACK.into(), why: "Windows Time has no NTP server set; checked against time.windows.com".into() },
    }
}

/// A 64-bit NTP timestamp from Unix nanoseconds.
pub fn to_ntp(unix_ns: i128) -> u64 {
    let secs = unix_ns.div_euclid(1_000_000_000);
    let ns = unix_ns.rem_euclid(1_000_000_000) as u64;
    let s = (secs + NTP_UNIX as i128) as u64 & 0xFFFF_FFFF;
    (s << 32) | ((ns << 32) / 1_000_000_000)
}

/// Unix nanoseconds from an NTP timestamp, taken in the era nearest `near_ns` (so the 2036
/// rollover reads right).
pub fn from_ntp(t: u64, near_ns: i128) -> i128 {
    let secs = (t >> 32) as i128;
    let frac = (t & 0xFFFF_FFFF) as i128;
    let ns = secs * 1_000_000_000 + ((frac * 1_000_000_000) >> 32) - NTP_UNIX as i128 * 1_000_000_000;
    let era = 1i128 << 32;
    let era_ns = era * 1_000_000_000;
    // The candidate in each era closest to `near_ns`.
    let k = (near_ns - ns + era_ns / 2).div_euclid(era_ns);
    ns + k * era_ns
}

/// A client request whose transmit timestamp is `t1` (the server echoes it as origin).
pub fn request(t1: u64) -> [u8; 48] {
    let mut p = [0u8; 48];
    p[0] = 0b00_100_011; // LI 0, version 4, mode 3 (client)
    p[40..48].copy_from_slice(&t1.to_be_bytes());
    p
}

/// What the server said.
#[derive(Clone, Debug, PartialEq)]
pub enum Reply {
    Time {
        /// Server minus this clock, seconds.
        offset: f64,
        /// Round trip minus the server's own time, seconds.
        delay: f64,
        stratum: u8,
        leap: u8,
        /// The server's reference: a 4-letter code at stratum 1, an address above.
        refid: String,
    },
    /// Stratum 0: a kiss-o'-death, with its code ("RATE", "DENY", "RSTR").
    Kiss(String),
}

/// Why a packet was not taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bad {
    Short,
    NotServer,
    /// The origin timestamp is not ours: not an answer to our request (or spoofed).
    Origin,
    Zero,
}

/// Parse a server reply to the request sent at `t1` (as NTP), received at `t4_ns` (Unix ns).
pub fn parse(p: &[u8], t1: u64, t1_ns: i128, t4_ns: i128) -> Result<Reply, Bad> {
    if p.len() < 48 {
        return Err(Bad::Short);
    }
    let leap = p[0] >> 6;
    let mode = p[0] & 0x07;
    if mode != 4 && mode != 5 {
        return Err(Bad::NotServer);
    }
    let ts = |i: usize| u64::from_be_bytes(p[i..i + 8].try_into().unwrap());
    if ts(24) != t1 {
        return Err(Bad::Origin);
    }
    let stratum = p[1];
    let refid = &p[12..16];
    if stratum == 0 {
        let code: String = refid.iter().filter(|c| c.is_ascii_alphanumeric()).map(|&c| c as char).collect();
        return Ok(Reply::Kiss(if code.is_empty() { "no code".into() } else { code }));
    }
    let (t2, t3) = (ts(32), ts(40));
    if t2 == 0 || t3 == 0 {
        return Err(Bad::Zero);
    }
    let t2 = from_ntp(t2, t1_ns);
    let t3 = from_ntp(t3, t1_ns);
    let offset = ((t2 - t1_ns) + (t3 - t4_ns)) as f64 / 2.0 / 1e9;
    let delay = ((t4_ns - t1_ns) - (t3 - t2)) as f64 / 1e9;
    let refid = if stratum == 1 {
        refid.iter().filter(|c| c.is_ascii_alphanumeric()).map(|&c| c as char).collect()
    } else {
        format!("{}.{}.{}.{}", refid[0], refid[1], refid[2], refid[3])
    };
    Ok(Reply::Time { offset, delay: delay.max(0.0), stratum, leap, refid })
}

/// "RATE": slow down; "DENY"/"RSTR": refused.
pub fn kiss_words(code: &str) -> String {
    match code {
        "RATE" => "it asks this PC to query less often (RATE)".into(),
        "DENY" | "RSTR" => format!("it refuses to serve this PC ({code})"),
        "INIT" | "STEP" => format!("it is not synchronized yet ({code})"),
        c => format!("code {c}"),
    }
}

/// "0.012 s", "3.4 s", "7 min 12 s", "2 h 5 min".
pub fn offset_text(secs: f64) -> String {
    let a = secs.abs();
    if a < 60.0 {
        if a < 10.0 { format!("{a:.3} s") } else { format!("{a:.1} s") }
    } else if a < 3600.0 {
        format!("{} min {} s", (a / 60.0) as u64, (a % 60.0) as u64)
    } else if a < 86_400.0 * 2.0 {
        format!("{} h {} min", (a / 3600.0) as u64, ((a % 3600.0) / 60.0) as u64)
    } else {
        format!("{} days", (a / 86_400.0) as u64)
    }
}

/// Ask `server` (a name, resolved here) once or twice (`wait` each): the reply or why not.
pub fn ask(server: &str, wait: Duration) -> Result<Reply, String> {
    let addrs: Vec<SocketAddr> = (server, 123).to_socket_addrs().map_err(|e| format!("{server} did not resolve ({e})"))?.collect();
    let Some(addr) = addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()).copied() else {
        return Err(format!("{server} has no address"));
    };
    ask_addr(addr, server, wait)
}

/// Ask one address; `name` words the errors.
pub fn ask_addr(addr: SocketAddr, name: &str, wait: Duration) -> Result<Reply, String> {
    let bind: SocketAddr = if addr.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let sock = UdpSocket::bind(bind).map_err(|e| format!("no socket ({e})"))?;
    sock.connect(addr).map_err(|e| format!("{e}"))?;
    let mut buf = [0u8; 512];
    let now = || SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as i128);
    for _ in 0..2 {
        let t1_ns = now();
        // A few low bits of the fraction varied make the origin harder to guess (RFC 5905 9.1).
        let t1 = to_ntp(t1_ns) ^ (std::process::id() as u64 & 0x3FF);
        sock.send(&request(t1)).map_err(|e| format!("{e}"))?;
        let start = std::time::Instant::now();
        loop {
            let left = wait.saturating_sub(start.elapsed());
            if left.is_zero() {
                break;
            }
            let _ = sock.set_read_timeout(Some(left.max(Duration::from_millis(1))));
            match sock.recv(&mut buf) {
                Ok(n) => {
                    if let Ok(r) = parse(&buf[..n], t1, t1_ns, now()) {
                        return Ok(r);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.raw_os_error() == Some(10054) => return Err(format!("{name} refused NTP (ICMP port unreachable)")),
                Err(e) => return Err(format!("{e}")),
            }
        }
    }
    Err(format!("no answer from {name} on UDP 123 (blocked by a firewall?)"))
}

/// W32Time's `Type` and `NtpServer` (REG_SZ), unreadable means None.
#[cfg(windows)]
pub fn w32time() -> (Option<String>, Option<String>) {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    let key = crate::host::wide("SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters");
    let get = |name: &str| -> Option<String> {
        let v = crate::host::wide(name);
        let mut buf = vec![0u16; 1024];
        let mut size = (buf.len() * 2) as u32;
        // SAFETY: a buffer and its size in bytes; the value is NUL-terminated by the call.
        let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), v.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) };
        if r != 0 {
            return None;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..len]))
    };
    (get("Type"), get("NtpServer"))
}
