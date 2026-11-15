//! Ethernet frames as Pktmon hands them (destination, source, then a type or a length; an
//! 802.1Q or 802.1ad tag may sit in between): which ones are LLDP (EtherType 0x88CC, sent to one
//! of LLDP's group addresses) and which are CDP (802.3 length, LLC/SNAP with Cisco's OUI 00-00-0C
//! and PID 0x2000, sent to Cisco's multicast). Other SNAP PIDs
//! to Cisco's multicast (VTP, DTP, UDLD, PVST+) are not CDP and are ignored. Every length is
//! checked; nothing here panics on any input.

/// A 48-bit hardware address.
pub type Mac = [u8; 6];

/// LLDP's nearest-bridge, nearest-non-TPMR and nearest-customer-bridge group addresses.
pub const LLDP_DESTS: [Mac; 3] = [[0x01, 0x80, 0xC2, 0, 0, 0x0E], [0x01, 0x80, 0xC2, 0, 0, 0x03], [0x01, 0x80, 0xC2, 0, 0, 0x00]];
/// Cisco's multicast for CDP, VTP, DTP and UDLD.
pub const CISCO_MULTICAST: Mac = [0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC];
pub const ETHERTYPE_LLDP: u16 = 0x88CC;

/// What a frame is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind<'a> {
    Lldp { src: Mac, vlan: Option<u16>, pdu: &'a [u8] },
    Cdp { src: Mac, vlan: Option<u16>, pdu: &'a [u8] },
    /// Cisco SNAP to the CDP multicast that is not CDP (VTP 0x2003, DTP 0x2004, UDLD 0x0111...).
    OtherCisco(u16),
    Other,
}

/// Why a frame was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// Shorter than its headers, or an 802.3 length past the frame's end.
    Truncated,
}

fn mac_at(b: &[u8], i: usize) -> Mac {
    let mut m = [0u8; 6];
    m.copy_from_slice(&b[i..i + 6]);
    m
}

/// Which group address a frame is sent to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    /// One of LLDP's three. Bridges never pass these on, so only the device at the other end of
    /// the cable (or one sharing a hub with this PC) can reach this NIC with them.
    Lldp,
    /// Cisco's multicast. Switches that don't speak CDP flood it, so anyone in the VLAN can.
    Cisco,
}

/// The frame's destination as a group address Listen takes, read from its first 6 bytes only.
/// None for anything else: LLDP sent to this PC's own address or to broadcast is not LLDP from
/// the switch, it is a host pretending (SNB1).
pub fn group_of(f: &[u8]) -> Option<Group> {
    let d = f.get(..6)?;
    if LLDP_DESTS.iter().any(|m| m == d) {
        Some(Group::Lldp)
    } else if d == CISCO_MULTICAST {
        Some(Group::Cisco)
    } else {
        None
    }
}

/// Sort one frame.
pub fn classify(f: &[u8]) -> Result<Kind<'_>, Bad> {
    if f.len() < 14 {
        return Err(Bad::Truncated);
    }
    let dst = mac_at(f, 0);
    let src = mac_at(f, 6);
    let mut at = 12;
    let mut vlan = None;
    let mut ty = u16::from_be_bytes([f[at], f[at + 1]]);
    // At most two tags (802.1ad outer, 802.1Q inner): the inner one is the VLAN.
    for _ in 0..2 {
        if ty != 0x8100 && ty != 0x88A8 && ty != 0x9100 {
            break;
        }
        let tci = f.get(at + 2..at + 4).ok_or(Bad::Truncated)?;
        vlan = Some(u16::from_be_bytes([tci[0], tci[1]]) & 0x0FFF);
        at += 4;
        let t = f.get(at..at + 2).ok_or(Bad::Truncated)?;
        ty = u16::from_be_bytes([t[0], t[1]]);
    }
    at += 2;
    if ty == ETHERTYPE_LLDP {
        // LLDP only to its own group addresses (SNB1).
        if group_of(f) != Some(Group::Lldp) {
            return Ok(Kind::Other);
        }
        return Ok(Kind::Lldp { src, vlan, pdu: &f[at..] });
    }
    if ty > 1500 {
        return Ok(Kind::Other);
    }
    // 802.3 length: the LLC payload is `ty` bytes; what follows is padding.
    let payload = f.get(at..at + ty as usize).ok_or(Bad::Truncated)?;
    if payload.len() < 8 || payload[0..3] != [0xAA, 0xAA, 0x03] {
        return Ok(Kind::Other);
    }
    if payload[3..6] != [0x00, 0x00, 0x0C] {
        return Ok(Kind::Other);
    }
    let pid = u16::from_be_bytes([payload[6], payload[7]]);
    if pid != 0x2000 {
        return Ok(Kind::OtherCisco(pid));
    }
    if dst != CISCO_MULTICAST {
        return Ok(Kind::Other);
    }
    Ok(Kind::Cdp { src, vlan, pdu: &payload[8..] })
}

/// Hex text (whitespace allowed) to bytes: the test fixtures' format. None for odd or non-hex.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    let h: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !h.len().is_multiple_of(2) {
        return None;
    }
    h.chunks(2)
        .map(|p| {
            let d = |c: u8| (c as char).to_digit(16).map(|v| v as u8);
            Some(d(p[0])? << 4 | d(p[1])?)
        })
        .collect()
}

/// A fixture file: one frame per line in hex, `#` lines are comments.
pub fn fixture_frames(text: &str) -> Vec<Vec<u8>> {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).filter_map(from_hex).collect()
}
