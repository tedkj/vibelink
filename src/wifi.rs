//! The Wi-Fi layer: the connected network (SSID, BSSID, PHY, security, rates, signal), RSSI,
//! channel, and the band from the connected BSS's centre frequency (channel numbers 1-13 exist
//! in both 2.4 and 6 GHz). Through `wlanapi.dll`, loaded from System32 at run time: Windows
//! Server without the Wireless LAN Service has no such DLL, and the app must still start there.
//!
//! On Windows 11 24H2 and later these calls answer `ERROR_ACCESS_DENIED` until the user allows
//! location access for desktop apps: that is its own answer (`Wifi::Denied`), the other layers
//! carry on.

use crate::frame::Mac;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiInfo {
    pub ssid: String,
    pub bssid: Mac,
    /// DOT11_PHY_TYPE.
    pub phy: i32,
    /// DOT11_AUTH_ALGORITHM and DOT11_CIPHER_ALGORITHM.
    pub auth: i32,
    pub cipher: i32,
    pub rx_kbps: u32,
    pub tx_kbps: u32,
    /// 0..100.
    pub quality: u32,
    pub rssi: Option<i32>,
    pub channel: Option<u32>,
    /// The connected BSS's centre frequency, kHz.
    pub freq_khz: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wifi {
    Connected(WifiInfo),
    /// Not connected; the radio is on (Some(true)), off (Some(false)) or unknown.
    NotConnected { radio_on: Option<bool> },
    /// Location access for desktop apps is off (Windows 11 24H2 and later).
    Denied,
    /// The WLAN service is not running, or there is no wlanapi.dll.
    NoService(String),
    Failed(String),
}

/// "802.11ax (Wi-Fi 6)".
pub fn phy_text(p: i32) -> String {
    match p {
        1 => "802.11 FHSS".into(),
        2 => "802.11 DSSS".into(),
        4 => "802.11a".into(),
        5 => "802.11b".into(),
        6 => "802.11g".into(),
        7 => "802.11n (Wi-Fi 4)".into(),
        8 => "802.11ac (Wi-Fi 5)".into(),
        9 => "802.11ad".into(),
        10 => "802.11ax (Wi-Fi 6)".into(),
        11 => "802.11be (Wi-Fi 7)".into(),
        p => format!("PHY type {p}"),
    }
}

pub fn auth_text(a: i32) -> String {
    match a {
        1 => "open".into(),
        2 => "shared key (WEP)".into(),
        3 => "WPA-Enterprise".into(),
        4 => "WPA-Personal".into(),
        6 => "WPA2-Enterprise".into(),
        7 => "WPA2-Personal".into(),
        8 => "WPA3-Enterprise 192-bit".into(),
        9 => "WPA3-Personal (SAE)".into(),
        10 => "Enhanced Open (OWE)".into(),
        11 => "WPA3-Enterprise".into(),
        a => format!("auth algorithm {a}"),
    }
}

pub fn cipher_text(c: i32) -> String {
    match c {
        0 => "none".into(),
        1 => "WEP-40".into(),
        2 => "TKIP".into(),
        4 => "CCMP (AES)".into(),
        5 => "WEP-104".into(),
        8 => "GCMP".into(),
        9 => "GCMP-256".into(),
        10 => "CCMP-256".into(),
        0x101 => "WEP".into(),
        c => format!("cipher {c}"),
    }
}

/// The band of a centre frequency in kHz.
pub fn band(freq_khz: u32) -> Option<&'static str> {
    let mhz = freq_khz / 1000;
    match mhz {
        2400..=2500 => Some("2.4 GHz"),
        4900..=5900 => Some("5 GHz"),
        5925..=7125 => Some("6 GHz"),
        _ => None,
    }
}

/// The band from the channel alone, where only one band has that number: 2.4 GHz channels
/// 1-14 and 5 GHz 32-177 that are not also 6 GHz channels (those are 1, 5, 9, ... 233).
pub fn band_of_channel(ch: u32) -> Option<&'static str> {
    let six = ch % 4 == 1 && ch <= 233;
    match ch {
        1..=14 if !six => Some("2.4 GHz"),
        32..=177 if !six => Some("5 GHz"),
        _ => None,
    }
}

/// A weak signal is told (−70 dBm and below is where VoIP and video start to suffer).
pub fn weak_signal(rssi: i32) -> bool {
    rssi <= -70
}

#[cfg(windows)]
mod sys {
    use super::*;
    use crate::text::clean_bytes;
    use windows_sys::Win32::Foundation::{FreeLibrary, HANDLE};
    use windows_sys::Win32::NetworkManagement::WiFi::*;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
    use windows_sys::core::GUID;

    type Open = unsafe extern "system" fn(u32, *const core::ffi::c_void, *mut u32, *mut HANDLE) -> u32;
    type Close = unsafe extern "system" fn(HANDLE, *const core::ffi::c_void) -> u32;
    type Query = unsafe extern "system" fn(HANDLE, *const GUID, i32, *const core::ffi::c_void, *mut u32, *mut *mut core::ffi::c_void, *mut i32) -> u32;
    type BssList = unsafe extern "system" fn(HANDLE, *const GUID, *const DOT11_SSID, i32, i32, *const core::ffi::c_void, *mut *mut WLAN_BSS_LIST) -> u32;
    type Free = unsafe extern "system" fn(*const core::ffi::c_void);

    struct Api {
        lib: windows_sys::Win32::Foundation::HMODULE,
        open: Open,
        close: Close,
        query: Query,
        bss: BssList,
        free: Free,
    }

    impl Drop for Api {
        fn drop(&mut self) {
            // SAFETY: loaded in `load`, freed once, after every call through it returned.
            unsafe { FreeLibrary(self.lib) };
        }
    }

    fn load() -> Option<Api> {
        let name = crate::host::wide("wlanapi.dll");
        // SAFETY: a NUL-terminated name, searched in System32 only.
        let lib = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if lib.is_null() {
            return None;
        }
        // SAFETY: each name is NUL-terminated; each pointer is cast to the signature the
        // Windows SDK documents for that export.
        unsafe {
            let f = |n: &[u8]| GetProcAddress(lib, n.as_ptr());
            let (Some(o), Some(c), Some(q), Some(b), Some(fr)) = (f(b"WlanOpenHandle\0"), f(b"WlanCloseHandle\0"), f(b"WlanQueryInterface\0"), f(b"WlanGetNetworkBssList\0"), f(b"WlanFreeMemory\0")) else {
                FreeLibrary(lib);
                return None;
            };
            type Raw = unsafe extern "system" fn() -> isize;
            Some(Api {
                lib,
                open: std::mem::transmute::<Raw, Open>(o),
                close: std::mem::transmute::<Raw, Close>(c),
                query: std::mem::transmute::<Raw, Query>(q),
                bss: std::mem::transmute::<Raw, BssList>(b),
                free: std::mem::transmute::<Raw, Free>(fr),
            })
        }
    }

    fn parse_guid(s: &str) -> Option<GUID> {
        let h: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if h.len() != 32 {
            return None;
        }
        let n = |a: usize, b: usize| u128::from_str_radix(&h[a..b], 16).ok();
        let d4 = n(16, 32)?.to_be_bytes();
        Some(GUID { data1: n(0, 8)? as u32, data2: n(8, 12)? as u16, data3: n(12, 16)? as u16, data4: d4[8..16].try_into().ok()? })
    }

    pub fn read(guid: &str) -> Wifi {
        let Some(api) = load() else { return Wifi::NoService("Windows has no WLAN API here (wlanapi.dll is missing)".into()) };
        let Some(g) = parse_guid(guid) else { return Wifi::Failed(format!("not an adapter GUID: {guid}")) };
        let mut h: HANDLE = std::ptr::null_mut();
        let mut ver = 0u32;
        // SAFETY: out parameters; the handle is closed below.
        let r = unsafe { (api.open)(2, std::ptr::null(), &mut ver, &mut h) };
        if r != 0 {
            return match r {
                1062 => Wifi::NoService("the WLAN AutoConfig service is not running".into()),
                5 => Wifi::Denied,
                e => Wifi::Failed(format!("WlanOpenHandle failed ({})", std::io::Error::from_raw_os_error(e as i32))),
            };
        }
        let out = read_with(&api, h, &g);
        // SAFETY: opened above.
        unsafe { (api.close)(h, std::ptr::null()) };
        out
    }

    /// One WlanQueryInterface into a copy of its data (the API's memory freed at once).
    fn query(api: &Api, h: HANDLE, g: &GUID, op: i32) -> Result<Vec<u8>, u32> {
        let mut size = 0u32;
        let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut ty = 0i32;
        // SAFETY: out parameters; the data is the API's, copied and freed here.
        let r = unsafe { (api.query)(h, g, op, std::ptr::null(), &mut size, &mut data, &mut ty) };
        if r != 0 {
            return Err(r);
        }
        if data.is_null() {
            return Err(13);
        }
        let v = unsafe { std::slice::from_raw_parts(data as *const u8, size as usize) }.to_vec();
        unsafe { (api.free)(data) };
        Ok(v)
    }

    fn read_with(api: &Api, h: HANDLE, g: &GUID) -> Wifi {
        let conn = match query(api, h, g, wlan_intf_opcode_current_connection) {
            Ok(b) if b.len() >= size_of::<WLAN_CONNECTION_ATTRIBUTES>() => {
                // SAFETY: at least one struct's worth of bytes; read unaligned from the copy.
                unsafe { std::ptr::read_unaligned(b.as_ptr() as *const WLAN_CONNECTION_ATTRIBUTES) }
            }
            Ok(_) => return Wifi::Failed("the connection attributes were short".into()),
            Err(5) => return Wifi::Denied,
            // ERROR_INVALID_STATE: not connected.
            Err(5023) => return Wifi::NotConnected { radio_on: radio(api, h, g) },
            Err(e) => return Wifi::Failed(format!("WlanQueryInterface failed ({})", std::io::Error::from_raw_os_error(e as i32))),
        };
        // wlan_interface_state_connected = 1.
        if conn.isState != 1 {
            return Wifi::NotConnected { radio_on: radio(api, h, g) };
        }
        let a = conn.wlanAssociationAttributes;
        let ssid_len = (a.dot11Ssid.uSSIDLength as usize).min(32);
        let rssi = query(api, h, g, wlan_intf_opcode_rssi).ok().and_then(|b| b.get(..4).map(|x| i32::from_le_bytes(x.try_into().unwrap())));
        let channel = query(api, h, g, wlan_intf_opcode_channel_number).ok().and_then(|b| b.get(..4).map(|x| u32::from_le_bytes(x.try_into().unwrap())));
        let freq = bss_freq(api, h, g, &a.dot11Ssid, &a.dot11Bssid, conn.wlanSecurityAttributes.bSecurityEnabled != 0);
        Wifi::Connected(WifiInfo {
            ssid: clean_bytes(&a.dot11Ssid.ucSSID[..ssid_len], 64),
            bssid: a.dot11Bssid,
            phy: a.dot11PhyType,
            auth: conn.wlanSecurityAttributes.dot11AuthAlgorithm,
            cipher: conn.wlanSecurityAttributes.dot11CipherAlgorithm,
            rx_kbps: a.ulRxRate,
            tx_kbps: a.ulTxRate,
            quality: a.wlanSignalQuality.min(100),
            rssi,
            channel,
            freq_khz: freq,
        })
    }

    fn radio(api: &Api, h: HANDLE, g: &GUID) -> Option<bool> {
        let b = query(api, h, g, wlan_intf_opcode_radio_state).ok()?;
        let n = u32::from_le_bytes(b.get(..4)?.try_into().ok()?) as usize;
        // Each PHY: index, software state, hardware state (1 on, 2 off). Any PHY on is on.
        let mut any = None;
        for i in 0..n.min(64) {
            let at = 4 + i * 12;
            let sw = u32::from_le_bytes(b.get(at + 4..at + 8)?.try_into().ok()?);
            let hw = u32::from_le_bytes(b.get(at + 8..at + 12)?.try_into().ok()?);
            let on = sw == 1 && hw == 1;
            any = Some(any.unwrap_or(false) || on);
        }
        any
    }

    /// The connected BSS's centre frequency. `secure` must match the network's own security, or
    /// the list leaves it out (measured on Ted's AX210, 2026-10-22).
    fn bss_freq(api: &Api, h: HANDLE, g: &GUID, ssid: &DOT11_SSID, bssid: &[u8; 6], secure: bool) -> Option<u32> {
        let mut list: *mut WLAN_BSS_LIST = std::ptr::null_mut();
        // SAFETY: the SSID struct from the connection, infrastructure BSS type (1), an out list.
        let r = unsafe { (api.bss)(h, g, ssid, 1, secure as i32, std::ptr::null(), &mut list) };
        if r != 0 || list.is_null() {
            return None;
        }
        // SAFETY: the list is dwTotalSize bytes of the API's memory; only the entries that fit in
        // it are read, whatever dwNumberOfItems says (SNB8).
        let out = unsafe {
            let first = std::mem::offset_of!(WLAN_BSS_LIST, wlanBssEntries);
            let n = super::entries_that_fit((*list).dwTotalSize as usize, (*list).dwNumberOfItems as usize, first, std::mem::size_of::<WLAN_BSS_ENTRY>());
            let entries = std::slice::from_raw_parts((*list).wlanBssEntries.as_ptr(), n);
            entries.iter().find(|e| e.dot11Bssid == *bssid).map(|e| e.ulChCenterFrequency)
        };
        unsafe { (api.free)(list as *const _) };
        out
    }
}

#[cfg(windows)]
pub use sys::read;

/// How many `size`-byte entries starting at byte `first` fit in a `total`-byte list that says it
/// has `n` (at most 4096, as VibeWiFi's reader): the count is the OS's word, the size bounds it.
pub fn entries_that_fit(total: usize, n: usize, first: usize, size: usize) -> usize {
    if size == 0 {
        return 0;
    }
    n.min(4096).min(total.saturating_sub(first) / size)
}
