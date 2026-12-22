//! LLDP (IEEE 802.1AB-2016): what the switch port says about itself. The PDU is a run of TLVs
//! (7-bit type, 9-bit length) that must start with Chassis ID, Port ID and TTL and ends with an
//! End TLV. Decoded: every basic TLV (all chassis and port ID subtypes, capabilities,
//! management addresses), the IEEE 802.1 (00-80-C2) PVID, VLAN names and link aggregation, the
//! IEEE 802.3 (00-12-0F) MAC/PHY, Power via MDI (with the 802.3at extension), link aggregation
//! and maximum frame size, and LLDP-MED (00-12-BB) capabilities, network policies, extended
//! power and inventory.
//!
//! Frames come from the wire, through the elevated helper: hostile until parsed. Every length
//! is checked against its TLV and the TLV against the PDU; a damaged TLV is reported as a
//! problem, never trusted, and parsing stops at the first one that runs past the PDU. Strings
//! are cleaned (`text::clean`).

use crate::frame::Mac;
use crate::text::{clean_bytes, hex, mac_text, text_or_hex};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The longest string kept from a TLV (a system description may be 255 bytes; that stays).
const MAX_TEXT: usize = 255;

/// A chassis or port identifier with its subtype.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Id {
    pub subtype: u8,
    /// As shown: a MAC as "00:1B:21:3A:4F:5C", an address as text, a name cleaned, bytes in hex.
    pub text: String,
    pub mac: Option<Mac>,
}

impl Id {
    /// "MAC address", "interface name"... as 802.1AB names the subtypes.
    pub fn chassis_kind(&self) -> &'static str {
        match self.subtype {
            1 => "chassis component",
            2 => "interface alias",
            3 => "port component",
            4 => "MAC address",
            5 => "network address",
            6 => "interface name",
            7 => "locally assigned",
            _ => "reserved subtype",
        }
    }

    pub fn port_kind(&self) -> &'static str {
        match self.subtype {
            1 => "interface alias",
            2 => "port component",
            3 => "MAC address",
            4 => "network address",
            5 => "interface name",
            6 => "agent circuit ID",
            7 => "locally assigned",
            _ => "reserved subtype",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MgmtAddr {
    /// The address as text: IPv4, IPv6, a MAC, or hex for another family.
    pub addr: String,
    pub ip: Option<IpAddr>,
    /// "ifIndex 12", "system port 3", "" when unknown.
    pub interface: String,
}

/// IEEE 802.3 MAC/PHY configuration/status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacPhy {
    pub autoneg_supported: bool,
    pub autoneg_enabled: bool,
    /// The PMD auto-negotiation advertised capability bits (RFC 4836 order, MSB first).
    pub advertised: u16,
    /// The operational MAU type (IANA-MAU-MIB dot3MauType).
    pub mau: u16,
}

/// IEEE 802.3 Power via MDI, with the 802.3at fields when they are there.
#[derive(Clone, Debug, PartialEq)]
pub struct Power {
    /// The sender is a PSE (a switch giving power), else a PD.
    pub pse: bool,
    pub supported: bool,
    pub enabled: bool,
    pub pairs_controllable: bool,
    /// 1 signal pairs, 2 spare pairs.
    pub pair: u8,
    /// The class field as sent: 1..5 for class 0..4.
    pub class: u8,
    pub at: Option<PowerAt>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PowerAt {
    /// Type 1 (802.3af) or 2 (802.3at).
    pub type_: u8,
    pub source: String,
    pub priority: &'static str,
    /// In watts.
    pub requested_w: f32,
    pub allocated_w: f32,
}

/// An LLDP-MED network policy (voice VLAN and its kin).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub app: u8,
    /// The policy is not known (U): the endpoint should not use it.
    pub unknown: bool,
    pub tagged: bool,
    pub vlan: u16,
    pub priority: u8,
    pub dscp: u8,
}

impl Policy {
    pub fn app_name(&self) -> &'static str {
        match self.app {
            1 => "voice",
            2 => "voice signaling",
            3 => "guest voice",
            4 => "guest voice signaling",
            5 => "softphone voice",
            6 => "video conferencing",
            7 => "streaming video",
            8 => "video signaling",
            _ => "reserved application",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MedPower {
    pub pse: bool,
    pub source: &'static str,
    pub priority: &'static str,
    pub watts: f32,
}

/// Everything one LLDP PDU said.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Lldp {
    pub chassis: Option<Id>,
    pub port: Option<Id>,
    /// Seconds; 0 is a shutdown PDU (the port is turning LLDP off).
    pub ttl: Option<u16>,
    pub port_desc: Option<String>,
    pub sys_name: Option<String>,
    pub sys_desc: Option<String>,
    /// (system, enabled) capability bits.
    pub caps: Option<(u16, u16)>,
    pub mgmt: Vec<MgmtAddr>,
    pub pvid: Option<u16>,
    pub vlan_names: Vec<(u16, String)>,
    pub ppvids: Vec<u16>,
    /// Link aggregation: (capable, enabled, aggregated port id).
    pub aggregation: Option<(bool, bool, u32)>,
    pub mac_phy: Option<MacPhy>,
    pub power: Option<Power>,
    pub max_frame: Option<u16>,
    /// LLDP-MED: (capabilities, device type).
    pub med_caps: Option<(u16, u8)>,
    pub policies: Vec<Policy>,
    pub med_power: Option<MedPower>,
    /// LLDP-MED inventory: (what, value): "hardware revision", "software revision"...
    pub inventory: Vec<(&'static str, String)>,
    /// A location was sent (LLDP-MED location identification): its format.
    pub location: Option<String>,
    /// TLVs this decoder does not know, as words ("TLV 127 OUI 00-01-42 subtype 1, 3 bytes").
    pub unknown: Vec<String>,
    /// What was wrong with the PDU, in words; empty when it was by the book.
    pub problems: Vec<String>,
}

const CAPS: [&str; 11] = ["other", "repeater", "bridge", "WLAN access point", "router", "telephone", "DOCSIS cable device", "station", "C-VLAN component", "S-VLAN component", "two-port MAC relay"];

/// "bridge, router" for a capability bit set.
pub fn caps_text(bits: u16) -> String {
    let v: Vec<&str> = (0..CAPS.len()).filter(|i| bits & (1 << i) != 0).map(|i| CAPS[i]).collect();
    if v.is_empty() { "none".into() } else { v.join(", ") }
}

/// RFC 4836 / IANA-MAU-MIB operational MAU types, the ones in use on copper and fibre.
pub fn mau_name(t: u16) -> Option<&'static str> {
    Some(match t {
        5 => "10BASE-T",
        10 => "10BASE-T half duplex",
        11 => "10BASE-T full duplex",
        14 => "100BASE-T4",
        15 => "100BASE-TX half duplex",
        16 => "100BASE-TX full duplex",
        17 => "100BASE-FX half duplex",
        18 => "100BASE-FX full duplex",
        19 => "100BASE-T2 half duplex",
        20 => "100BASE-T2 full duplex",
        21 => "1000BASE-X half duplex",
        22 => "1000BASE-X full duplex",
        23 => "1000BASE-LX half duplex",
        24 => "1000BASE-LX full duplex",
        25 => "1000BASE-SX half duplex",
        26 => "1000BASE-SX full duplex",
        27 => "1000BASE-CX half duplex",
        28 => "1000BASE-CX full duplex",
        29 => "1000BASE-T half duplex",
        30 => "1000BASE-T full duplex",
        31 => "10GBASE-X",
        32 => "10GBASE-LX4",
        33 => "10GBASE-R",
        34 => "10GBASE-ER",
        35 => "10GBASE-LR",
        36 => "10GBASE-SR",
        37 => "10GBASE-W",
        38 => "10GBASE-EW",
        39 => "10GBASE-LW",
        40 => "10GBASE-SW",
        41 => "10GBASE-CX4",
        44 => "100BASE-BX10-D",
        45 => "100BASE-BX10-U",
        46 => "100BASE-LX10",
        47 => "1000BASE-BX10-D",
        48 => "1000BASE-BX10-U",
        49 => "1000BASE-LX10",
        54 => "10GBASE-T",
        55 => "10GBASE-LRM",
        56 => "1000BASE-KX",
        57 => "10GBASE-KX4",
        58 => "10GBASE-KR",
        _ => return None,
    })
}

/// What an operational MAU type says about speed (Mbps) and duplex (Some(true) full).
pub fn mau_speed_duplex(t: u16) -> (Option<u64>, Option<bool>) {
    let Some(n) = mau_name(t) else { return (None, None) };
    let speed = if n.starts_with("10GBASE") {
        Some(10_000)
    } else if n.starts_with("1000BASE") {
        Some(1000)
    } else if n.starts_with("100BASE") {
        Some(100)
    } else if n.starts_with("10BASE") {
        Some(10)
    } else {
        None
    };
    let duplex = if n.ends_with("half duplex") {
        Some(false)
    } else if n.ends_with("full duplex") || speed.is_some_and(|s| s >= 1000) {
        Some(true)
    } else {
        None
    };
    (speed, duplex)
}

const ADVERTISED: [(u16, &str); 16] = [
    (0x8000, "other"),
    (0x4000, "10BASE-T"),
    (0x2000, "10BASE-T FD"),
    (0x1000, "100BASE-T4"),
    (0x0800, "100BASE-TX"),
    (0x0400, "100BASE-TX FD"),
    (0x0200, "100BASE-T2"),
    (0x0100, "100BASE-T2 FD"),
    (0x0080, "pause"),
    (0x0040, "asymmetric pause"),
    (0x0020, "symmetric pause"),
    (0x0010, "asym and sym pause"),
    (0x0008, "1000BASE-X"),
    (0x0004, "1000BASE-X FD"),
    (0x0002, "1000BASE-T"),
    (0x0001, "1000BASE-T FD"),
];

/// "10BASE-T, 100BASE-TX FD, 1000BASE-T FD".
pub fn advertised_text(bits: u16) -> String {
    let v: Vec<&str> = ADVERTISED.iter().filter(|(b, _)| bits & b != 0).map(|(_, n)| *n).collect();
    if v.is_empty() { "none".into() } else { v.join(", ") }
}

/// An address in IANA address-family form (1 IPv4, 2 IPv6, 6 802 MAC).
fn family_addr(family: u8, a: &[u8]) -> (String, Option<IpAddr>, Option<Mac>) {
    match (family, a.len()) {
        (1, 4) => {
            let ip = Ipv4Addr::new(a[0], a[1], a[2], a[3]);
            (ip.to_string(), Some(IpAddr::V4(ip)), None)
        }
        (2, 16) => {
            let mut o = [0u8; 16];
            o.copy_from_slice(a);
            let ip = Ipv6Addr::from(o);
            (ip.to_string(), Some(IpAddr::V6(ip)), None)
        }
        (6, 6) => {
            let mut m = [0u8; 6];
            m.copy_from_slice(a);
            (mac_text(&m), None, Some(m))
        }
        _ => (format!("family {family}: {}", hex(a, 32)), None, None),
    }
}

/// A chassis or port ID: its subtype byte then the value.
fn read_id(v: &[u8], chassis: bool, problems: &mut Vec<String>) -> Option<Id> {
    let what = if chassis { "chassis ID" } else { "port ID" };
    let (&subtype, val) = v.split_first()?;
    if val.is_empty() || val.len() > 255 {
        problems.push(format!("The {what} has a length of {} (1 to 255 allowed)", val.len()));
        if val.is_empty() {
            return None;
        }
    }
    let mac_subtype = if chassis { 4 } else { 3 };
    let addr_subtype = if chassis { 5 } else { 4 };
    if subtype == mac_subtype && val.len() == 6 {
        let mut m = [0u8; 6];
        m.copy_from_slice(val);
        return Some(Id { subtype, text: mac_text(&m), mac: Some(m) });
    }
    if subtype == addr_subtype && !val.is_empty() {
        let (text, _, mac) = family_addr(val[0], &val[1..]);
        return Some(Id { subtype, text, mac });
    }
    // Names, aliases and locally assigned IDs are text on almost every switch; some send bytes.
    Some(Id { subtype, text: text_or_hex(val, MAX_TEXT), mac: None })
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    b.get(i..i + 2).map(|s| u16::from_be_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    b.get(i..i + 4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn priority_name(p: u8) -> &'static str {
    match p {
        1 => "critical",
        2 => "high",
        3 => "low",
        _ => "unknown",
    }
}

/// Parse one LLDP PDU (the bytes after the EtherType).
pub fn parse(pdu: &[u8]) -> Lldp {
    let mut l = Lldp::default();
    let mut at = 0usize;
    let mut index = 0usize;
    let mut ended = false;
    let mut seen: Vec<u8> = Vec::new();
    while at < pdu.len() {
        let Some(h) = u16_at(pdu, at) else {
            l.problems.push(format!("One stray byte after the last TLV (at byte {at})"));
            break;
        };
        let ty = (h >> 9) as u8;
        let len = (h & 0x01FF) as usize;
        let Some(v) = pdu.get(at + 2..at + 2 + len) else {
            l.problems.push(format!("TLV {ty} at byte {at} says {len} bytes but only {} are left: the rest of the PDU is not trusted", pdu.len().saturating_sub(at + 2)));
            break;
        };
        at += 2 + len;
        // The first three must be chassis, port and TTL, in that order.
        if index < 3 && ty != index as u8 + 1 {
            l.problems.push(format!("TLV {} must come {}, found TLV {ty}", index + 1, ["first", "second", "third"][index]));
        }
        index += 1;
        if matches!(ty, 1..=3) && seen.contains(&ty) {
            l.problems.push(format!("TLV {ty} came twice; the first one counts"));
            continue;
        }
        if (1..=8).contains(&ty) && ty != 8 {
            seen.push(ty);
        }
        match ty {
            0 => {
                if len != 0 {
                    l.problems.push(format!("The End TLV has a length of {len}"));
                }
                ended = true;
                break;
            }
            1 => l.chassis = read_id(v, true, &mut l.problems),
            2 => l.port = read_id(v, false, &mut l.problems),
            3 => match v {
                [a, b] => l.ttl = Some(u16::from_be_bytes([*a, *b])),
                _ => l.problems.push(format!("The TTL TLV has {len} bytes (2 expected)")),
            },
            4 => l.port_desc = Some(clean_bytes(v, MAX_TEXT)),
            5 => l.sys_name = Some(clean_bytes(v, MAX_TEXT)),
            6 => l.sys_desc = Some(clean_bytes(v, MAX_TEXT)),
            7 => match (u16_at(v, 0), u16_at(v, 2)) {
                (Some(s), Some(e)) if len == 4 => l.caps = Some((s, e)),
                _ => l.problems.push(format!("The capabilities TLV has {len} bytes (4 expected)")),
            },
            8 => mgmt(v, &mut l),
            127 => org(v, &mut l),
            _ => {
                if l.unknown.len() < 16 {
                    l.unknown.push(format!("TLV {ty}, {len} bytes"));
                }
            }
        }
    }
    if !ended {
        l.problems.push("No End TLV: the PDU may be cut short".into());
    }
    for (ty, what) in [(1, "chassis ID"), (2, "port ID"), (3, "TTL")] {
        if !seen.contains(&ty) {
            l.problems.push(format!("No {what} (it is mandatory)"));
        }
    }
    l
}

fn mgmt(v: &[u8], l: &mut Lldp) {
    let bad = |l: &mut Lldp| l.problems.push(format!("A management address TLV is malformed ({} bytes)", v.len()));
    let Some(&slen) = v.first() else { return bad(l) };
    let slen = slen as usize;
    if !(2..=32).contains(&slen) {
        return bad(l);
    }
    let Some(addr) = v.get(1..1 + slen) else { return bad(l) };
    let (text, ip, _) = family_addr(addr[0], &addr[1..]);
    let rest = &v[1 + slen..];
    let (Some(&numbering), Some(num)) = (rest.first(), u32_at(rest, 1)) else { return bad(l) };
    let Some(&oid_len) = rest.get(5) else { return bad(l) };
    if rest.len() != 6 + oid_len as usize {
        return bad(l);
    }
    let interface = match numbering {
        2 => format!("ifIndex {num}"),
        3 => format!("system port {num}"),
        _ if num != 0 => format!("interface {num}"),
        _ => String::new(),
    };
    if l.mgmt.len() < 8 {
        l.mgmt.push(MgmtAddr { addr: text, ip, interface });
    }
}

fn org(v: &[u8], l: &mut Lldp) {
    if v.len() < 4 {
        l.problems.push(format!("An organizationally specific TLV of {} bytes (at least 4 needed)", v.len()));
        return;
    }
    let oui = [v[0], v[1], v[2]];
    let sub = v[3];
    let d = &v[4..];
    let wrong = |l: &mut Lldp, what: &str| l.problems.push(format!("The {what} TLV has {} bytes of data, which is not its size", d.len()));
    match (oui, sub) {
        ([0x00, 0x80, 0xC2], 1) => match u16_at(d, 0) {
            Some(p) if d.len() == 2 => l.pvid = Some(p),
            _ => wrong(l, "port VLAN ID"),
        },
        ([0x00, 0x80, 0xC2], 2) => match u16_at(d, 1) {
            Some(p) if d.len() == 3 => {
                if l.ppvids.len() < 32 {
                    l.ppvids.push(p);
                }
            }
            _ => wrong(l, "port and protocol VLAN ID"),
        },
        ([0x00, 0x80, 0xC2], 3) => {
            // VID, name length, name (at most 32).
            match (u16_at(d, 0), d.get(2)) {
                (Some(vid), Some(&n)) if (n as usize) <= 32 && d.len() == 3 + n as usize => {
                    if l.vlan_names.len() < 64 {
                        l.vlan_names.push((vid & 0x0FFF, clean_bytes(&d[3..], 32)));
                    }
                }
                _ => wrong(l, "VLAN name"),
            }
        }
        ([0x00, 0x80, 0xC2], 7) | ([0x00, 0x12, 0x0F], 3) => match (d.first(), u32_at(d, 1)) {
            (Some(&s), Some(id)) if d.len() == 5 => l.aggregation = Some((s & 1 != 0, s & 2 != 0, id)),
            _ => wrong(l, "link aggregation"),
        },
        ([0x00, 0x12, 0x0F], 1) => match (d.first(), u16_at(d, 1), u16_at(d, 3)) {
            (Some(&a), Some(adv), Some(mau)) if d.len() == 5 => {
                l.mac_phy = Some(MacPhy { autoneg_supported: a & 1 != 0, autoneg_enabled: a & 2 != 0, advertised: adv, mau });
            }
            _ => wrong(l, "MAC/PHY configuration"),
        },
        ([0x00, 0x12, 0x0F], 2) => power(d, l),
        ([0x00, 0x12, 0x0F], 4) => match u16_at(d, 0) {
            Some(m) if d.len() == 2 => l.max_frame = Some(m),
            _ => wrong(l, "maximum frame size"),
        },
        ([0x00, 0x12, 0xBB], 1) => match (u16_at(d, 0), d.get(2)) {
            (Some(c), Some(&t)) if d.len() == 3 => l.med_caps = Some((c, t)),
            _ => wrong(l, "LLDP-MED capabilities"),
        },
        ([0x00, 0x12, 0xBB], 2) => {
            if d.len() != 4 {
                return wrong(l, "LLDP-MED network policy");
            }
            let x = u32::from_be_bytes([0, d[1], d[2], d[3]]);
            if l.policies.len() < 16 {
                l.policies.push(Policy {
                    app: d[0],
                    unknown: x & (1 << 23) != 0,
                    tagged: x & (1 << 22) != 0,
                    vlan: ((x >> 9) & 0x0FFF) as u16,
                    priority: ((x >> 6) & 0x07) as u8,
                    dscp: (x & 0x3F) as u8,
                });
            }
        }
        ([0x00, 0x12, 0xBB], 3) => {
            l.location = Some(match d.first() {
                Some(1) => "coordinates".into(),
                Some(2) => "civic address".into(),
                Some(3) => "emergency number".into(),
                _ => "unknown format".into(),
            })
        }
        ([0x00, 0x12, 0xBB], 4) => match (d.first(), u16_at(d, 1)) {
            (Some(&b), Some(w)) if d.len() == 3 => {
                let pse = (b >> 6) & 0x03 == 0;
                let src = (b >> 4) & 0x03;
                let source = match (pse, src) {
                    (_, 0) => "unknown",
                    (true, 1) => "primary power source",
                    (true, 2) => "backup power source",
                    (false, 1) => "PSE",
                    (false, 2) => "local",
                    (false, 3) => "PSE and local",
                    _ => "reserved",
                };
                l.med_power = Some(MedPower { pse, source, priority: priority_name(b & 0x0F), watts: w as f32 / 10.0 });
            }
            _ => wrong(l, "LLDP-MED extended power"),
        },
        ([0x00, 0x12, 0xBB], 5..=11) => {
            let what = ["hardware revision", "firmware revision", "software revision", "serial number", "manufacturer", "model", "asset ID"][(sub - 5) as usize];
            if l.inventory.len() < 8 {
                l.inventory.push((what, clean_bytes(d, 32)));
            }
        }
        _ => {
            if l.unknown.len() < 16 {
                l.unknown.push(format!("TLV 127 OUI {:02X}-{:02X}-{:02X} subtype {sub}, {} bytes", oui[0], oui[1], oui[2], d.len()));
            }
        }
    }
}

fn power(d: &[u8], l: &mut Lldp) {
    if d.len() < 3 {
        l.problems.push(format!("The power via MDI TLV has {} bytes of data (3 or more expected)", d.len()));
        return;
    }
    let b = d[0];
    let mut p = Power {
        pse: b & 0x01 != 0,
        supported: b & 0x02 != 0,
        enabled: b & 0x04 != 0,
        pairs_controllable: b & 0x08 != 0,
        pair: d[1],
        class: d[2],
        at: None,
    };
    // 802.3at adds type/source/priority and requested/allocated power (12 bytes in all);
    // 802.3bt goes on past that (its extra fields are left undecoded).
    if d.len() >= 8 {
        let t = d[3];
        let type_ = if t & 0x80 != 0 { 1 } else { 2 };
        let pd = t & 0x40 != 0;
        let src = (t >> 4) & 0x03;
        let source = match (pd, src) {
            (_, 0) => "unknown",
            (false, 1) => "primary",
            (false, 2) => "backup",
            (true, 1) => "PSE",
            (true, 2) => "local",
            (true, 3) => "PSE and local",
            _ => "reserved",
        };
        let req = u16::from_be_bytes([d[4], d[5]]);
        let alloc = u16::from_be_bytes([d[6], d[7]]);
        p.at = Some(PowerAt { type_, source: source.into(), priority: priority_name(match t & 0x03 { 0 => 0, 1 => 1, 2 => 2, _ => 3 }), requested_w: req as f32 / 10.0, allocated_w: alloc as f32 / 10.0 });
        if d.len() != 8 && d.len() < 25 {
            l.problems.push(format!("The power via MDI TLV has {} bytes of data (3, 8 or 802.3bt's longer form)", d.len()));
        }
    } else if d.len() != 3 {
        l.problems.push(format!("The power via MDI TLV has {} bytes of data (3 or 8 expected)", d.len()));
    }
    l.power = Some(p);
}

impl Power {
    /// "class 4", from the field's 1..5.
    pub fn class_text(&self) -> String {
        match self.class {
            1..=5 => format!("class {}", self.class - 1),
            c => format!("class field {c}"),
        }
    }
}

impl Lldp {
    /// The voice VLAN from the LLDP-MED network policies, if one is set and known (0: untagged or
    /// priority-tagged, no VLAN of its own).
    pub fn voice_vlan(&self) -> Option<&Policy> {
        self.policies.iter().find(|p| p.app == 1 && !p.unknown && p.vlan != 0)
    }

    /// The port VLAN ID, when the switch knows it (0 says it does not, or has no such VLANs).
    pub fn port_vlan(&self) -> Option<u16> {
        self.pvid.filter(|v| *v != 0)
    }

    /// A shutdown PDU: TTL 0.
    pub fn shutdown(&self) -> bool {
        self.ttl == Some(0)
    }
}
