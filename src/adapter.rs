//! The adapters and their link: which ones to offer (physical Ethernet and Wi-Fi always, even
//! disconnected; other adapters while they are up with an address), which one carries the
//! default route, and what the link is (`GetIfEntry2`: media state, speeds; the NDIS OIDs for
//! duplex and the card's top speed, which `MIB_IF_ROW2` does not have).
//!
//! The reads are read-only and need no admin rights. The NDIS query opens `\\.\{AdapterGUID}`
//! with no access rights at all and asks `IOCTL_NDIS_QUERY_GLOBAL_STATS`; a driver that refuses
//! leaves duplex and top speed "unknown", never a guess.

use crate::frame::Mac;
use crate::text::clean;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Medium {
    Ethernet,
    WiFi,
    Other,
}

/// One adapter the picker offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adapter {
    pub index: u32,
    /// "{00000000-5E00-4053-A001-000000000005}": what the prefs remember and NDIS is opened by.
    pub guid: String,
    /// "Ethernet", "Wi-Fi" (the name Windows shows).
    pub name: String,
    /// "Intel(R) Ethernet Connection (17) I219-LM".
    pub desc: String,
    pub medium: Medium,
    pub mac: Option<Mac>,
    /// A physical card (not a VPN, a virtual switch or a tunnel).
    pub hardware: bool,
    pub up: bool,
    /// Receive speed as Windows reports it now (bits per second), for the picker's line.
    pub speed: Option<u64>,
}

impl Adapter {
    /// The picker's line: "Ethernet · Intel I219-LM · 1 Gbps", "Wi-Fi · Intel Wi-Fi 6E AX210 ·
    /// not connected".
    pub fn label(&self) -> String {
        let mut s = format!("{} · {}", clean(&self.name), short_desc(&self.desc));
        match (self.up, self.speed) {
            (true, Some(b)) if b > 0 => s.push_str(&format!(" · {}", speed_text(b))),
            (true, _) => {}
            (false, _) => s.push_str(" · not connected"),
        }
        s
    }
}

/// A driver description without the marks and filler, for the picker: "Intel(R) Ethernet
/// Connection (17) I219-LM" -> "Intel I219-LM", "Marvell AQtion 10Gbit Network Adapter" ->
/// "Marvell AQtion 10Gbit", "Intel(R) Wi-Fi 6E AX211 160MHz" -> "Intel Wi-Fi 6E AX211 160MHz".
pub fn short_desc(d: &str) -> String {
    let mut t = d.to_string();
    for mark in ["(R)", "(r)", "(TM)", "(tm)", "\u{AE}", "\u{2122}"] {
        t = t.replace(mark, "");
    }
    for filler in ["Gigabit Network Connection", "Ethernet Connection", "Network Connection", "Network Adapter", "Ethernet Adapter", "Ethernet Controller"] {
        t = t.replace(filler, "");
    }
    // "(17)": a model number in brackets says nothing to a person.
    let words: Vec<&str> = t.split_whitespace().filter(|w| !(w.starts_with('(') && w.ends_with(')') && w[1..w.len() - 1].bytes().all(|b| b.is_ascii_digit()))).collect();
    let out = clean(&words.join(" "));
    if out.is_empty() { clean(d) } else { out }
}

/// 1_000_000_000 -> "1 Gbps", 2_500_000_000 -> "2.5 Gbps", 866_700_000 -> "866.7 Mbps".
pub fn speed_text(bps: u64) -> String {
    let (v, unit) = if bps >= 1_000_000_000 {
        (bps as f64 / 1e9, "Gbps")
    } else if bps >= 1_000_000 {
        (bps as f64 / 1e6, "Mbps")
    } else if bps >= 1_000 {
        (bps as f64 / 1e3, "kbps")
    } else {
        (bps as f64, "bps")
    };
    let t = format!("{v:.1}");
    let t = t.strip_suffix(".0").unwrap_or(&t);
    format!("{t} {unit}")
}

/// Which adapters to offer, in the picker's order: physical Ethernet, then Wi-Fi, then the
/// rest (up and addressed), each by interface index.
pub fn offerable(all: Vec<Adapter>) -> Vec<Adapter> {
    let mut v: Vec<Adapter> = all.into_iter().filter(|a| a.medium != Medium::Other || a.up).collect();
    let rank = |a: &Adapter| match (a.medium, a.hardware) {
        (Medium::Ethernet, true) => 0,
        (Medium::WiFi, _) => 1,
        (Medium::Ethernet, false) => 2,
        (Medium::Other, _) => 3,
    };
    v.sort_by_key(|a| (rank(a), a.index));
    v
}

/// The adapter to show first: the remembered one if it is still there, else the one carrying
/// the default route, else the first that is up, else the first.
pub fn default_adapter(adapters: &[Adapter], remembered: Option<&str>, best: Option<u32>) -> Option<usize> {
    remembered
        .and_then(|g| adapters.iter().position(|a| a.guid.eq_ignore_ascii_case(g)))
        .or_else(|| best.and_then(|b| adapters.iter().position(|a| a.index == b)))
        .or_else(|| adapters.iter().position(|a| a.up))
        .or(if adapters.is_empty() { None } else { Some(0) })
}

// ---------- the link ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Duplex {
    Full,
    Half,
    /// The driver answered but does not know.
    Unknown,
}

/// What the link read found. Every part that could not be read says why (unknown, never a guess).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkRead {
    /// Media connected (Some(true)), disconnected (Some(false)) or unknown.
    pub connected: Result<Option<bool>, String>,
    pub rx_bps: Option<u64>,
    pub tx_bps: Option<u64>,
    /// From `OID_GEN_LINK_STATE`.
    pub duplex: Result<Duplex, String>,
    /// From `OID_GEN_MAX_LINK_SPEED`: what the card can do.
    pub max_bps: Result<Option<u64>, String>,
    /// From `OID_GEN_LINK_STATE`'s auto-negotiation flags: speed and duplex negotiated (true)
    /// or forced (false); None when the driver does not say.
    pub autoneg: Option<bool>,
    pub mtu: Option<u32>,
}

/// `NDIS_LINK_STATE` as the driver wrote it: (connect state, duplex, tx, rx, autoneg flags).
/// Layout (40 bytes): NDIS_OBJECT_HEADER (4), MediaConnectState (4), MediaDuplexState (4), four
/// bytes of padding, XmitLinkSpeed (8), RcvLinkSpeed (8), PauseFunctions (4),
/// AutoNegotiationFlags (4). Measured on Ted's Marvell AQtion and Intel AX210 (2026-10-22).
pub fn parse_link_state(b: &[u8]) -> Option<(u32, u32, u64, u64, u32)> {
    if b.len() < 40 {
        return None;
    }
    let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let u64_at = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    Some((u32_at(4), u32_at(8), u64_at(16), u64_at(24), u32_at(36)))
}

/// `NDIS_LINK_SPEED`: (tx, rx).
pub fn parse_link_speed(b: &[u8]) -> Option<(u64, u64)> {
    if b.len() < 16 {
        return None;
    }
    Some((u64::from_le_bytes(b[0..8].try_into().unwrap()), u64::from_le_bytes(b[8..16].try_into().unwrap())))
}

/// NDIS reports an unknown speed as all ones.
pub fn known_speed(v: u64) -> Option<u64> {
    (v != u64::MAX && v != 0).then_some(v)
}

pub fn duplex_of(state: u32) -> Duplex {
    match state {
        1 => Duplex::Half,
        2 => Duplex::Full,
        _ => Duplex::Unknown,
    }
}

/// Whether the duplex was negotiated: NDIS_LINK_STATE_DUPLEX_AUTO_NEGOTIATED (4) set means
/// yes; other flags set without it (speeds negotiated, duplex not) means forced; no flags at all
/// says nothing (many drivers leave them empty).
pub fn autoneg_of(flags: u32) -> Option<bool> {
    if flags & 0xF == 0 { None } else { Some(flags & 0x4 != 0) }
}

// ---------- the system ----------

#[cfg(windows)]
mod sys {
    use super::*;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, MediaConnectStateConnected as CONNECTED, MediaConnectStateDisconnected as DISCONNECTED};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR_IN};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    use windows_sys::Win32::System::IO::DeviceIoControl;

    /// A NUL-terminated wide string from the system.
    pub(crate) unsafe fn wide_str(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        // SAFETY: the caller hands a NUL-terminated string.
        unsafe {
            let len = (0..).take_while(|&i| *p.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
        }
    }

    /// GetAdaptersAddresses into an aligned buffer, with retries while it grows.
    pub(crate) fn adapters_buffer(family: u32, flags: u32) -> Result<Vec<u64>, String> {
        let mut size: u32 = 32 * 1024;
        let mut tries = 0;
        loop {
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            // SAFETY: an 8-byte aligned buffer of `size` bytes; the API fills a list inside it.
            let r = unsafe { GetAdaptersAddresses(family, flags, std::ptr::null(), buf.as_mut_ptr().cast(), &mut size) };
            match r {
                0 => return Ok(buf),
                111 if tries < 4 => tries += 1, // ERROR_BUFFER_OVERFLOW: `size` now says how much
                232 => return Ok(Vec::new()),   // ERROR_NO_DATA: no adapters at all
                e => return Err(format!("Windows did not list the network adapters (error {e}).")),
            }
        }
    }

    pub(crate) fn if_row(index: u32) -> Result<MIB_IF_ROW2, String> {
        // SAFETY: a zeroed row with the index set, as GetIfEntry2 wants it.
        let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceIndex = index;
        let r = unsafe { GetIfEntry2(&mut row) };
        if r != 0 {
            return Err(match r {
                2 | 1168 => "the adapter is gone (removed or disabled)".to_string(),
                e => format!("GetIfEntry2 failed ({})", std::io::Error::from_raw_os_error(e as i32)),
            });
        }
        Ok(row)
    }

    pub fn adapters() -> Result<Vec<Adapter>, String> {
        let buf = adapters_buffer(AF_UNSPEC as u32, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER)?;
        let mut out = Vec::new();
        let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !p.is_null() && !buf.is_empty() {
            // SAFETY: a node of the list the API wrote into `buf`, which outlives this loop.
            let a = unsafe { &*p };
            p = a.Next;
            if a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            let index = unsafe { a.Anonymous1.Anonymous.IfIndex };
            let index = if index != 0 { index } else { a.Ipv6IfIndex };
            let row = if_row(index).ok();
            let hardware = row.as_ref().is_some_and(|r| r.InterfaceAndOperStatusFlags._bitfield & 1 != 0);
            // 14: NdisPhysicalMedium802_3, 9: NdisPhysicalMediumNative802_11, 0: unspecified.
            let phys = row.as_ref().map(|r| r.PhysicalMediumType).unwrap_or(0);
            let medium = match a.IfType {
                // Wi-Fi Direct's virtual adapters are 802.11 too, but not a card to look at.
                IF_TYPE_IEEE80211 if hardware => Medium::WiFi,
                IF_TYPE_ETHERNET_CSMACD if hardware && matches!(phys, 0 | 14) => Medium::Ethernet,
                IF_TYPE_ETHERNET_CSMACD if !hardware => Medium::Ethernet,
                _ => Medium::Other,
            };
            let up = a.OperStatus == IfOperStatusUp;
            // A virtual Ethernet (Hyper-V, VPN taps) is offered only while up, as the rest.
            let medium = if medium == Medium::Ethernet && !hardware && !up { Medium::Other } else { medium };
            let mac = (a.PhysicalAddressLength == 6).then(|| {
                let mut m = [0u8; 6];
                m.copy_from_slice(&a.PhysicalAddress[..6]);
                m
            });
            // The unique interface GUID is the adapter name ("{...}").
            let guid = clean(&unsafe { std::ffi::CStr::from_ptr(a.AdapterName as *const std::ffi::c_char) }.to_string_lossy()).to_ascii_uppercase();
            let has_addr = !a.FirstUnicastAddress.is_null();
            if medium == Medium::Other && !(up && has_addr) {
                continue;
            }
            out.push(Adapter {
                index,
                guid,
                name: clean(&unsafe { wide_str(a.FriendlyName) }),
                desc: clean(&unsafe { wide_str(a.Description) }),
                medium,
                mac,
                hardware,
                up,
                speed: (a.ReceiveLinkSpeed != u64::MAX && a.ReceiveLinkSpeed != 0).then_some(a.ReceiveLinkSpeed),
            });
        }
        Ok(out)
    }

    /// The interface of the default route (no packet is sent).
    pub fn best_interface() -> Option<u32> {
        let mut sa: SOCKADDR_IN = unsafe { std::mem::zeroed() };
        sa.sin_family = AF_INET;
        let mut idx = 0u32;
        // SAFETY: a sockaddr for 0.0.0.0 and an out parameter.
        let r = unsafe { GetBestInterfaceEx((&sa as *const SOCKADDR_IN).cast(), &mut idx) };
        if r == 0 {
            return Some(idx);
        }
        // SAFETY: as above, the older call with a public address.
        let r = unsafe { GetBestInterface(u32::from_ne_bytes([8, 8, 8, 8]), &mut idx) };
        (r == 0).then_some(idx)
    }

    /// An NDIS OID through `IOCTL_NDIS_QUERY_GLOBAL_STATS` on the adapter's device, opened with
    /// no access rights (as the docs allow for statistics queries).
    pub fn ndis_query(guid: &str, oid: u32, out: &mut [u8]) -> Result<usize, String> {
        const IOCTL_NDIS_QUERY_GLOBAL_STATS: u32 = 0x0017_0002;
        let path = crate::host::wide(&format!("\\\\.\\{guid}"));
        // SAFETY: a NUL-terminated path; no access asked, so no rights are needed.
        let h = unsafe { CreateFileW(path.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
        if h == INVALID_HANDLE_VALUE {
            return Err(format!("the driver's device did not open ({})", std::io::Error::last_os_error()));
        }
        let mut got = 0u32;
        // SAFETY: the OID as the 4-byte input, `out` as the output buffer of its length.
        let ok = unsafe {
            DeviceIoControl(h, IOCTL_NDIS_QUERY_GLOBAL_STATS, (&oid as *const u32).cast(), 4, out.as_mut_ptr().cast(), out.len() as u32, &mut got, std::ptr::null_mut())
        };
        let err = std::io::Error::last_os_error();
        // SAFETY: opened above, closed once.
        unsafe { CloseHandle(h) };
        if ok == 0 {
            return Err(format!("the driver refused the query ({err})"));
        }
        Ok(got as usize)
    }

    /// The VLAN ID set in the NIC's driver (its "VlanID" advanced property), found by the
    /// adapter's GUID among the network class's driver keys; None when unset, 0 or unreadable.
    pub fn nic_vlan(guid: &str) -> Option<u16> {
        use windows_sys::Win32::System::Registry::*;
        let class = crate::host::wide(r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}");
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: a read-only open of the class key; closed below.
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, class.as_ptr(), 0, KEY_READ, &mut key) } != 0 {
            return None;
        }
        let read = |sub: &[u16], name: &str| -> Option<String> {
            let v = crate::host::wide(name);
            let mut buf = vec![0u16; 256];
            let mut size = (buf.len() * 2) as u32;
            // SAFETY: a buffer and its size in bytes.
            let r = unsafe { RegGetValueW(key, sub.as_ptr(), v.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut size) };
            if r != 0 {
                return None;
            }
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(String::from_utf16_lossy(&buf[..len]))
        };
        let mut found = None;
        for i in 0..512u32 {
            let mut name = vec![0u16; 256];
            let mut len = name.len() as u32;
            // SAFETY: a buffer and its length in units.
            let r = unsafe { RegEnumKeyExW(key, i, name.as_mut_ptr(), &mut len, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
            if r != 0 {
                break;
            }
            let mut sub = name[..len as usize].to_vec();
            sub.push(0);
            if read(&sub, "NetCfgInstanceId").is_some_and(|g| g.eq_ignore_ascii_case(guid)) {
                found = read(&sub, "VlanID").and_then(|v| v.trim().parse::<u16>().ok()).filter(|v| (1..4095).contains(v));
                break;
            }
        }
        // SAFETY: opened above.
        unsafe { RegCloseKey(key) };
        found
    }

    pub fn link(a: &Adapter) -> LinkRead {
        const OID_GEN_LINK_STATE: u32 = 0x0001_0207;
        const OID_GEN_MAX_LINK_SPEED: u32 = 0x0001_0206;
        let row = if_row(a.index);
        let connected = row
            .as_ref()
            .map(|r| match r.MediaConnectState {
                CONNECTED => Some(true),
                DISCONNECTED => Some(false),
                _ => None,
            })
            .map_err(|e| e.clone());
        let (rx, tx, mtu) = match &row {
            Ok(r) => (known_speed(r.ReceiveLinkSpeed), known_speed(r.TransmitLinkSpeed), Some(r.Mtu)),
            Err(_) => (None, None, None),
        };
        let mut b = [0u8; 64];
        let (duplex, autoneg) = match ndis_query(&a.guid, OID_GEN_LINK_STATE, &mut b) {
            Ok(n) => match parse_link_state(&b[..n]) {
                Some((_, d, _, _, flags)) => (Ok(duplex_of(d)), autoneg_of(flags)),
                None => (Err(format!("the driver's link state was {n} bytes")), None),
            },
            Err(e) => (Err(e), None),
        };
        let mut s = [0u8; 32];
        let max = match ndis_query(&a.guid, OID_GEN_MAX_LINK_SPEED, &mut s) {
            Ok(n) => match parse_link_speed(&s[..n]) {
                Some((t, r)) => Ok(match (known_speed(t), known_speed(r)) {
                    (Some(t), Some(r)) => Some(t.max(r)),
                    (t, r) => t.or(r),
                }),
                None => Err(format!("the driver's top speed was {n} bytes")),
            },
            Err(e) => Err(e),
        };
        LinkRead { connected, rx_bps: rx, tx_bps: tx, duplex, max_bps: max, autoneg, mtu }
    }
}

#[cfg(windows)]
pub use sys::{adapters, best_interface, link, ndis_query, nic_vlan};
#[cfg(windows)]
pub(crate) use sys::{adapters_buffer, if_row, wide_str};
