//! The internet: Windows' own connectivity test, by hand. HTTP/1.1 GET
//! `http://www.msftconnecttest.com/connecttest.txt` (and the ipv6. host when this adapter has a
//! global IPv6 address) over a plain `TcpStream`: 5 s in all, 64 KiB at most, no redirect
//! followed. 200 with exactly `Microsoft Connect Test` is the internet; a 3xx, or a 200 with
//! another body, is a captive portal (its redirect host shown, "Open portal" for http(s) only).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

pub const HOST4: &str = "www.msftconnecttest.com";
pub const HOST6: &str = "ipv6.msftconnecttest.com";
pub const PATH: &str = "/connecttest.txt";
pub const EXPECTED: &str = "Microsoft Connect Test";
/// Where Windows sends the user to sign in when there is no redirect to follow.
pub const PORTAL_FALLBACK: &str = "http://www.msftconnecttest.com/redirect";
const CAP: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Online { ms: u32 },
    /// A captive portal: the status, and where it sends the user (an http(s) URL we checked).
    Portal { status: u16, url: Option<String> },
    /// An HTTP answer that is neither (a 4xx/5xx from a proxy, say).
    Unexpected { status: u16 },
    /// No HTTP answer: why.
    Failed(String),
}

/// A response as far as the check needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

/// The request, as Windows' NCSI sends it (plus who we are).
pub fn request(host: &str) -> String {
    format!("GET {PATH} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: VibeLink/{}\r\nAccept: */*\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n", crate::VERSION)
}

/// Parse what came back (at most 64 KiB, possibly cut there): status line, headers, body
/// (Content-Length or chunked or until close).
pub fn parse(raw: &[u8]) -> Result<Response, String> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("the answer has no end of headers")?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| "the headers are not text".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let ver = parts.next().unwrap_or("");
    if !ver.starts_with("HTTP/1.") {
        return Err("the answer is not HTTP/1.x".into());
    }
    let status: u16 = parts.next().and_then(|s| s.parse().ok()).filter(|s| (100..600).contains(s)).ok_or("no status code")?;
    let mut location = None;
    let mut length: Option<usize> = None;
    let mut chunked = false;
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("location") {
            location = Some(v.to_string());
        } else if k.eq_ignore_ascii_case("content-length") {
            length = v.parse().ok();
        } else if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
            chunked = true;
        }
    }
    let rest = &raw[end + 4..];
    let body = if chunked {
        dechunk(rest)
    } else if let Some(n) = length {
        rest[..n.min(rest.len())].to_vec()
    } else {
        rest.to_vec()
    };
    Ok(Response { status, location, body })
}

/// A chunked body, as far as it goes.
fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(nl) = b.windows(2).position(|w| w == b"\r\n") {
        let size_text = std::str::from_utf8(&b[..nl]).unwrap_or("").split(';').next().unwrap_or("").trim();
        let Ok(n) = usize::from_str_radix(size_text, 16) else { break };
        b = &b[nl + 2..];
        // Checked: the peer's size has up to 16 hex digits (IN-VibeLink-1).
        if n == 0 || out.len().checked_add(n).is_none_or(|t| t > CAP) {
            break;
        }
        let take = n.min(b.len());
        out.extend_from_slice(&b[..take]);
        if take < n {
            break;
        }
        b = b.get(n + 2..).unwrap_or(&[]);
    }
    out
}

/// A portal URL as it may be opened: http or https, an absolute URL built only of the
/// characters a URL may hold, at most 2 KiB. A relative Location is made absolute on `host`.
pub fn safe_url(location: &str, host: &str) -> Option<String> {
    let l = location.trim();
    let abs = if l.starts_with('/') && !l.starts_with("//") { format!("http://{host}{l}") } else { l.to_string() };
    let lower = abs.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) || abs.len() > 2048 {
        return None;
    }
    if !abs.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '"' | '<' | '>' | '\\' | '^' | '`' | '{' | '|' | '}')) {
        return None;
    }
    let after = &abs[abs.find("://")? + 3..];
    let host_part = after.split(['/', '?', '#']).next().unwrap_or("");
    if host_part.is_empty() || host_part.contains('@') {
        return None; // no user info: "http://good@evil" reads as good
    }
    Some(abs)
}

/// The host of a URL `safe_url` let through, for the row ("portal.example.com").
pub fn url_host(url: &str) -> String {
    let after = url.find("://").map_or(url, |i| &url[i + 3..]);
    let host = after.split(['/', '?', '#']).next().unwrap_or("");
    crate::text::clean_max(host, 80)
}

/// What a response means.
pub fn classify(r: &Response, host: &str, ms: u32) -> Outcome {
    match r.status {
        200 if r.body == EXPECTED.as_bytes() => Outcome::Online { ms },
        200 => Outcome::Portal { status: 200, url: None },
        300..=399 => Outcome::Portal { status: r.status, url: r.location.as_deref().and_then(|l| safe_url(l, host)) },
        // Some portals answer 511 Network Authentication Required (RFC 6585).
        511 => Outcome::Portal { status: 511, url: None },
        s => Outcome::Unexpected { status: s },
    }
}

/// The check against `host` over IPv4 or IPv6 (`v6`), 5 s in all.
pub fn check(host: &str, v6: bool) -> Outcome {
    let budget = Duration::from_secs(5);
    let t0 = Instant::now();
    let addrs: Vec<SocketAddr> = match (host, 80).to_socket_addrs() {
        Ok(a) => a.filter(|a| a.is_ipv6() == v6).collect(),
        Err(e) => return Outcome::Failed(format!("{host} did not resolve ({e})")),
    };
    let Some(addr) = addrs.first().copied() else {
        return Outcome::Failed(format!("{host} has no {} address", if v6 { "IPv6" } else { "IPv4" }));
    };
    check_addr(addr, host, budget.saturating_sub(t0.elapsed()), t0)
}

/// The exchange with one address.
pub fn check_addr(addr: SocketAddr, host: &str, budget: Duration, t0: Instant) -> Outcome {
    let mut s = match TcpStream::connect_timeout(&addr, budget.max(Duration::from_millis(1))) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return Outcome::Failed(format!("{host} ({}) did not answer within 5 s", addr.ip())),
        Err(e) => return Outcome::Failed(format!("no connection to {host} ({}): {e}", addr.ip())),
    };
    let deadline = t0 + Duration::from_secs(5);
    let left = |d: Instant| d.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
    let _ = s.set_write_timeout(Some(left(deadline)));
    if let Err(e) = s.write_all(request(host).as_bytes()) {
        return Outcome::Failed(format!("the request did not go out: {e}"));
    }
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if Instant::now() >= deadline {
            break;
        }
        let _ = s.set_read_timeout(Some(left(deadline)));
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() >= CAP {
                    raw.truncate(CAP);
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut || e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) if raw.is_empty() => return Outcome::Failed(format!("the connection broke: {e}")),
            Err(_) => break,
        }
    }
    let ms = t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
    if raw.is_empty() {
        return Outcome::Failed(format!("{host} accepted the connection but sent nothing within 5 s"));
    }
    match parse(&raw) {
        Ok(r) => classify(&r, host, ms),
        Err(e) => Outcome::Failed(format!("{host} answered something that is not HTTP ({e})")),
    }
}
