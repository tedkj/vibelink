//! CDP (Cisco Discovery Protocol, versions 1 and 2): a 4-byte header (version, TTL, checksum),
//! then TLVs with a 16-bit type and a 16-bit length that counts the 4-byte header. Decoded:
//! device ID, addresses, port ID, capabilities, software version (first line), platform, VTP
//! domain, native VLAN, duplex, the voice (appliance) VLAN, power and power available, MTU,
//! system name and management addresses.
//!
//! The checksum is the IP one over the whole PDU; Cisco computes it differently for an odd
//! length (see `checksum`): both forms are accepted, a frame matching neither is shown and
//! marked. Hostile until parsed: every length
//! checked, strings cleaned.

use crate::text::{clean_bytes, first_line, hex};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const MAX_TEXT: usize = 255;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Cdp {
    pub version: u8,
    /// Seconds.
    pub ttl: u8,
    /// The checksum matched (either form).
    pub checksum_ok: bool,
    pub device_id: Option<String>,
    pub port_id: Option<String>,
    pub platform: Option<String>,
    /// The software version's first line.
    pub software: Option<String>,
    pub caps: Option<u32>,
    pub addresses: Vec<IpAddr>,
    pub mgmt_addresses: Vec<IpAddr>,
    pub native_vlan: Option<u16>,
    pub vtp_domain: Option<String>,
    /// Some(true) full duplex.
    pub duplex: Option<bool>,
    /// The appliance (voice) VLAN the switch offers phones.
    pub voice_vlan: Option<u16>,
    /// Power the port draws or negotiated, in mW (TLV 0x0010).
    pub power_mw: Option<u16>,
    /// Power the switch can give this port, in mW (TLV 0x001A).
    pub power_available_mw: Option<u32>,
    pub mtu: Option<u32>,
    pub sys_name: Option<String>,
    pub location: Option<String>,
    pub unknown: Vec<String>,
    pub problems: Vec<String>,
}

const CAPS: [&str; 11] = ["router", "transparent bridge", "source-route bridge", "switch", "host", "IGMP", "repeater", "phone", "remotely managed", "CVTA", "MAC relay"];

/// "router, switch, IGMP".
pub fn caps_text(bits: u32) -> String {
    let v: Vec<&str> = (0..CAPS.len()).filter(|i| bits & (1 << i) != 0).map(|i| CAPS[i]).collect();
    if v.is_empty() { "none".into() } else { v.join(", ") }
}

/// The checksum of `b` (its checksum field zeroed by the caller): the ones' complement of the
/// ones' complement sum of 16-bit words. `cisco`: an odd last byte is added the way Cisco's
/// code adds it (the low half of the last word, sign-extended, with the off-by-one its signed
/// arithmetic makes, as lldpd and Wireshark document it); else the RFC 1071 way (the high half).
fn checksum(b: &[u8], cisco: bool) -> u16 {
    let mut s: u32 = 0;
    let (words, rest) = b.as_chunks::<2>();
    for w in words {
        s += u16::from_be_bytes(*w) as u32;
    }
    if let [v] = rest {
        let v = *v as u32;
        s += match (cisco, v & 0x80 != 0) {
            (true, true) => 0xFF00 + v - 1,
            (true, false) => v,
            (false, _) => v << 8,
        };
    }
    s = (s >> 16) + (s & 0xFFFF);
    s += s >> 16;
    !(s as u16)
}

/// The PDU's checksum field matches its bytes (either form).
pub fn checksum_ok(pdu: &[u8]) -> bool {
    if pdu.len() < 4 {
        return false;
    }
    let want = u16::from_be_bytes([pdu[2], pdu[3]]);
    let mut b = pdu.to_vec();
    b[2] = 0;
    b[3] = 0;
    checksum(&b, true) == want || checksum(&b, false) == want
}

/// The checksum to put into a PDU whose checksum field is zero (tests build frames with it).
pub fn checksum_for(pdu: &[u8]) -> u16 {
    checksum(pdu, true)
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    b.get(i..i + 2).map(|s| u16::from_be_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    b.get(i..i + 4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// The address list of TLV 0x0002 and 0x0016: a count, then (protocol type, protocol length,
/// protocol, address length, address) for each. IPv4 (NLPID 0xCC) and IPv6 (802.2 SNAP with
/// EtherType 0x86DD) are kept; others are skipped.
fn addresses(v: &[u8], out: &mut Vec<IpAddr>, problems: &mut Vec<String>, what: &str) {
    let Some(n) = u32_at(v, 0) else {
        problems.push(format!("The {what} TLV is too short for its count"));
        return;
    };
    let mut at = 4;
    for _ in 0..n.min(64) {
        let (Some(&_pt), Some(&pl)) = (v.get(at), v.get(at + 1)) else {
            problems.push(format!("The {what} TLV says {n} addresses but ends early"));
            return;
        };
        let pl = pl as usize;
        let Some(proto) = v.get(at + 2..at + 2 + pl) else {
            problems.push(format!("An address in the {what} TLV runs past it"));
            return;
        };
        let Some(al) = u16_at(v, at + 2 + pl) else {
            problems.push(format!("An address in the {what} TLV runs past it"));
            return;
        };
        let start = at + 4 + pl;
        let Some(a) = v.get(start..start + al as usize) else {
            problems.push(format!("An address in the {what} TLV runs past it"));
            return;
        };
        let ip = match (proto, a.len()) {
            ([0xCC], 4) => Some(IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3]))),
            ([0xAA, 0xAA, 0x03, 0, 0, 0, 0x86, 0xDD], 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(a);
                Some(IpAddr::V6(Ipv6Addr::from(o)))
            }
            _ => None,
        };
        if let Some(ip) = ip
            && out.len() < 16
            && !out.contains(&ip)
        {
            out.push(ip);
        }
        at = start + al as usize;
    }
}

/// Parse one CDP PDU (the bytes after the SNAP header).
pub fn parse(pdu: &[u8]) -> Cdp {
    let mut c = Cdp::default();
    if pdu.len() < 4 {
        c.problems.push(format!("The PDU is {} bytes, shorter than its header", pdu.len()));
        return c;
    }
    c.version = pdu[0];
    c.ttl = pdu[1];
    c.checksum_ok = checksum_ok(pdu);
    if !c.checksum_ok {
        c.problems.push("The checksum does not match: the frame may be damaged".into());
    }
    if !matches!(c.version, 1 | 2) {
        c.problems.push(format!("CDP version {} (1 or 2 expected)", c.version));
    }
    let mut at = 4;
    while at < pdu.len() {
        let (Some(ty), Some(len)) = (u16_at(pdu, at), u16_at(pdu, at + 2)) else {
            c.problems.push(format!("{} stray bytes after the last TLV", pdu.len() - at));
            break;
        };
        let len = len as usize;
        if len < 4 {
            c.problems.push(format!("TLV 0x{ty:04X} at byte {at} has a length of {len} (4 at least): the rest of the PDU is not trusted"));
            break;
        }
        let Some(v) = pdu.get(at + 4..at + len) else {
            c.problems.push(format!("TLV 0x{ty:04X} at byte {at} says {len} bytes but only {} are left: the rest of the PDU is not trusted", pdu.len() - at));
            break;
        };
        at += len;
        let short = |c: &mut Cdp, what: &str| c.problems.push(format!("The {what} TLV has {} bytes, which is not its size", v.len()));
        match ty {
            0x0001 => c.device_id = Some(clean_bytes(v, MAX_TEXT)),
            0x0002 => addresses(v, &mut c.addresses, &mut c.problems, "addresses"),
            0x0003 => c.port_id = Some(clean_bytes(v, MAX_TEXT)),
            0x0004 => match u32_at(v, 0) {
                Some(b) if v.len() == 4 => c.caps = Some(b),
                _ => short(&mut c, "capabilities"),
            },
            0x0005 => c.software = Some(first_line(v, MAX_TEXT)),
            0x0006 => c.platform = Some(clean_bytes(v, MAX_TEXT)),
            0x0009 => c.vtp_domain = Some(clean_bytes(v, 32)),
            0x000A => match u16_at(v, 0) {
                Some(n) if v.len() == 2 => c.native_vlan = Some(n),
                _ => short(&mut c, "native VLAN"),
            },
            0x000B => match v {
                [d] => c.duplex = Some(*d != 0),
                _ => short(&mut c, "duplex"),
            },
            // Appliance VLAN reply: an appliance ID byte, then the VLAN.
            0x000E => match u16_at(v, 1) {
                Some(n) if v.len() >= 3 => c.voice_vlan = Some(n),
                _ => short(&mut c, "voice VLAN"),
            },
            0x0010 => match u16_at(v, 0) {
                Some(n) if v.len() == 2 => c.power_mw = Some(n),
                _ => short(&mut c, "power"),
            },
            0x0011 => match u32_at(v, 0) {
                Some(n) if v.len() == 4 => c.mtu = Some(n),
                _ => short(&mut c, "MTU"),
            },
            0x0014 => c.sys_name = Some(clean_bytes(v, MAX_TEXT)),
            0x0016 => addresses(v, &mut c.mgmt_addresses, &mut c.problems, "management addresses"),
            0x0017 => c.location = Some(clean_bytes(v.get(1..).unwrap_or(&[]), MAX_TEXT)),
            // Power available: request ID, management ID, then the power available (mW).
            0x001A => match u32_at(v, 4) {
                Some(n) if v.len() >= 8 => c.power_available_mw = Some(n),
                _ => short(&mut c, "power available"),
            },
            // Known and of no use here: IP prefixes, protocol hello, VoIP VLAN query, trust
            // bitmap, untrusted port CoS, system OID, spare pair PoE, power requested.
            0x0007 | 0x0008 | 0x000F | 0x0012 | 0x0013 | 0x0015 | 0x0019 | 0x001C => {}
            _ => {
                if c.unknown.len() < 16 {
                    c.unknown.push(format!("TLV 0x{ty:04X}, {} bytes: {}", v.len(), hex(v, 8)));
                }
            }
        }
    }
    if c.device_id.is_none() {
        c.problems.push("No device ID".into());
    }
    c
}
