//! Packet Monitor's capture API (`PktMonApi.dll`, Windows 11 24H2 and Windows Server 2025),
//! hand-bound from the Microsoft Learn reference (there is no SDK header): loaded from System32
//! with `LoadLibraryExW` and bound by `GetProcAddress`. Used by the elevated helper only; the
//! unelevated app uses `available()` to say up front whether Listen can work at all.
//!
//! Layouts not in the docs (`PACKETMONITOR_MAX_NAME_LENGTH` = 64 WCHARs and the 128-WCHAR
//! description) are the ones PowerShell's pspkt module uses in production (field offsets 4,
//! 132, 388, 392, 396, 400, 408; size 424); `#[repr(C)]` gives the same padding as the C
//! compiler. Every struct the DLL hands back is read through bounds-checked offsets.

#![allow(non_snake_case, clippy::upper_case_acronyms)]

use std::ffi::c_void;

pub const NAME_LEN: usize = 64;
pub const API_VERSION_1_0: u32 = 0x0001_0000;
/// The size of one PACKETMONITOR_DATA_SOURCE_SPECIFICATION.
pub const SPEC_SIZE: usize = 424;

pub type Handle = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy)]
pub union IpAddress {
    pub ipv4: u32,
    pub ipv6: [u64; 2],
    pub bytes: [u8; 16],
}

/// PACKETMONITOR_PROTOCOL_CONSTRAINT.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Constraint {
    pub name: [u16; NAME_LEN],
    /// IsPresent bits: Mac1 0, Mac2 1, VlanId 2, EtherType 3, ...
    pub present: u32,
    pub mac1: [u8; 6],
    pub mac2: [u8; 6],
    pub vlan_id: u16,
    pub ether_type: u16,
    pub dscp: u16,
    pub transport: u8,
    pub ip1: IpAddress,
    pub ip2: IpAddress,
    pub prefix1: u8,
    pub prefix2: u8,
    pub port1: u16,
    pub port2: u16,
    pub tcp_flags: u8,
    pub encap_type: u32,
    pub vxlan_port: u16,
    pub packets: u64,
    pub bytes: u64,
}

pub const PRESENT_MAC2: u32 = 1 << 1;
pub const PRESENT_ETHERTYPE: u32 = 1 << 3;

impl Constraint {
    pub fn named(name: &str) -> Constraint {
        // SAFETY: all-zero is a valid value for every field (integers, arrays, a union of them).
        let mut c: Constraint = unsafe { std::mem::zeroed() };
        for (i, u) in name.encode_utf16().take(NAME_LEN - 1).enumerate() {
            c.name[i] = u;
        }
        c
    }

    pub fn ether_type(name: &str, t: u16) -> Constraint {
        let mut c = Constraint::named(name);
        c.present = PRESENT_ETHERTYPE;
        c.ether_type = t;
        c
    }

    pub fn dest_mac(name: &str, m: [u8; 6]) -> Constraint {
        let mut c = Constraint::named(name);
        c.present = PRESENT_MAC2;
        c.mac2 = m;
        c
    }
}

/// PACKETMONITOR_REALTIME_STREAM_CONFIGURATION.
#[repr(C)]
pub struct StreamConfig {
    pub user_context: *mut c_void,
    pub event_callback: Option<unsafe extern "system" fn(*mut c_void, *const c_void, i32)>,
    pub data_callback: Option<unsafe extern "system" fn(*mut c_void, *const DataDescriptor)>,
    pub buffer_size_multiplier: u16,
    pub truncation_size: u16,
}

/// PACKETMONITOR_STREAM_DATA_DESCRIPTOR.
#[repr(C)]
pub struct DataDescriptor {
    pub data: *const u8,
    pub data_size: u32,
    pub metadata_offset: u32,
    pub packet_offset: u32,
    pub packet_length: u32,
    pub missed_write: u32,
    pub missed_read: u32,
}

/// A data source as the helper needs it, read from the DLL's bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub index: usize,
    pub name: String,
    pub description: String,
    pub id: u32,
    pub parent: u32,
    pub mac: Option<[u8; 6]>,
}

/// One PACKETMONITOR_DATA_SOURCE_SPECIFICATION's fields from its 424 bytes.
pub fn read_source(b: &[u8], index: usize) -> Option<Source> {
    if b.len() < SPEC_SIZE {
        return None;
    }
    let wstr = |at: usize, n: usize| {
        let units: Vec<u16> = b[at..at + n * 2].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|&u| u != 0).collect();
        crate::text::clean(&String::from_utf16_lossy(&units))
    };
    let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let present = u32_at(400);
    let mac = (present & (1 << 3) != 0).then(|| {
        let mut m = [0u8; 6];
        m.copy_from_slice(&b[408..414]);
        m
    });
    Some(Source { index, name: wstr(4, NAME_LEN), description: wstr(132, 128), id: u32_at(388), parent: u32_at(396), mac })
}

/// The data source for the adapter with `mac` and driver description `desc`: among the sources
/// that carry its MAC, the one named after the driver (its miniport, so each frame arrives
/// once); else the one without a parent among them; else the first.
pub fn pick_source(sources: &[Source], mac: [u8; 6], desc: &str) -> Option<usize> {
    let mine: Vec<&Source> = sources.iter().filter(|s| s.mac == Some(mac)).collect();
    let named = |s: &&&Source| s.name.eq_ignore_ascii_case(desc) || s.description.eq_ignore_ascii_case(desc);
    mine.iter().find(named).or_else(|| mine.iter().find(|s| s.parent == 0)).or(mine.first()).map(|s| s.index)
}

/// The packet's direction and payload type from its metadata (PACKETMONITOR_STREAM_METADATA:
/// DirectionName at 12, PacketType at 14).
pub fn meta(md: &[u8]) -> Option<(u16, u16)> {
    let d = md.get(12..14)?;
    let t = md.get(14..16)?;
    Some((u16::from_le_bytes([d[0], d[1]]), u16::from_le_bytes([t[0], t[1]])))
}

/// Received, by any component's name for it (In, Rx, Ingress), or not said.
pub fn inbound(direction: u16) -> bool {
    matches!(direction, 0 | 1 | 3 | 5)
}

/// PktMonPayload_Ethernet.
pub const PAYLOAD_ETHERNET: u16 = 1;

type Initialize = unsafe extern "system" fn(u32, *mut c_void, *mut Handle) -> i32;
type Uninitialize = unsafe extern "system" fn(Handle);
type EnumDataSources = unsafe extern "system" fn(Handle, i32, u8, usize, *mut usize, *mut c_void) -> i32;
type CreateLiveSession = unsafe extern "system" fn(Handle, *const u16, *mut Handle) -> i32;
type CloseSessionHandle = unsafe extern "system" fn(Handle);
type AddSingleDataSourceToSession = unsafe extern "system" fn(Handle, *const c_void) -> i32;
type AddCaptureConstraint = unsafe extern "system" fn(Handle, *const Constraint) -> i32;
type CreateRealtimeStream = unsafe extern "system" fn(Handle, *const StreamConfig, *mut Handle) -> i32;
type CloseRealtimeStream = unsafe extern "system" fn(Handle);
type AttachOutputToSession = unsafe extern "system" fn(Handle, Handle) -> i32;
type SetSessionActive = unsafe extern "system" fn(Handle, u8) -> i32;

/// The API, bound. Dropping it frees the DLL (after everything it handed out is closed).
pub struct Api {
    lib: windows_sys::Win32::Foundation::HMODULE,
    pub initialize: Initialize,
    pub uninitialize: Uninitialize,
    pub enum_data_sources: EnumDataSources,
    pub create_live_session: CreateLiveSession,
    pub close_session_handle: CloseSessionHandle,
    pub add_single_data_source: AddSingleDataSourceToSession,
    pub add_capture_constraint: AddCaptureConstraint,
    pub create_realtime_stream: CreateRealtimeStream,
    pub close_realtime_stream: CloseRealtimeStream,
    pub attach_output: AttachOutputToSession,
    pub set_session_active: SetSessionActive,
}

impl Drop for Api {
    fn drop(&mut self) {
        // SAFETY: loaded in `load`, freed once.
        unsafe { windows_sys::Win32::Foundation::FreeLibrary(self.lib) };
    }
}

/// Load PktMonApi.dll from System32 and bind every function; None when the DLL or any of the
/// eleven functions is missing (older Windows).
pub fn load() -> Option<Api> {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
    let name = crate::host::wide("PktMonApi.dll");
    // SAFETY: a NUL-terminated name, searched in System32 only.
    let lib = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if lib.is_null() {
        return None;
    }
    macro_rules! bind {
        ($n:literal, $t:ty) => {{
            // SAFETY: a NUL-terminated export name.
            match unsafe { GetProcAddress(lib, concat!($n, "\0").as_ptr()) } {
                // SAFETY: the export's signature as Microsoft Learn documents it.
                Some(f) => unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $t>(f) },
                None => {
                    // SAFETY: loaded above; nothing bound from it survives.
                    unsafe { FreeLibrary(lib) };
                    return None;
                }
            }
        }};
    }
    Some(Api {
        lib,
        initialize: bind!("PacketMonitorInitialize", Initialize),
        uninitialize: bind!("PacketMonitorUninitialize", Uninitialize),
        enum_data_sources: bind!("PacketMonitorEnumDataSources", EnumDataSources),
        create_live_session: bind!("PacketMonitorCreateLiveSession", CreateLiveSession),
        close_session_handle: bind!("PacketMonitorCloseSessionHandle", CloseSessionHandle),
        add_single_data_source: bind!("PacketMonitorAddSingleDataSourceToSession", AddSingleDataSourceToSession),
        add_capture_constraint: bind!("PacketMonitorAddCaptureConstraint", AddCaptureConstraint),
        create_realtime_stream: bind!("PacketMonitorCreateRealtimeStream", CreateRealtimeStream),
        close_realtime_stream: bind!("PacketMonitorCloseRealtimeStream", CloseRealtimeStream),
        attach_output: bind!("PacketMonitorAttachOutputToSession", AttachOutputToSession),
        set_session_active: bind!("PacketMonitorSetSessionActive", SetSessionActive),
    })
}

/// Whether this Windows has the capture API (the app asks before the UAC prompt).
pub fn available() -> bool {
    load().is_some()
}

/// The enumeration's buffer and its sources with their spec pointers into it.
pub type Listed = (Vec<u64>, Vec<(Source, *const c_void)>);

/// What `PacketMonitorEnumDataSources` listed, once: the buffer (which must outlive the
/// pointers), and each data source read from it with the DLL's own pointer to its spec (what
/// `PacketMonitorAddSingleDataSourceToSession` takes). A pointer that does not lie inside the
/// buffer is not trusted and its source is left out.
///
/// # Safety
/// `h` must be a handle `PacketMonitorInitialize` of this `api` returned, not uninitialized.
pub unsafe fn enumerate(api: &Api, h: Handle) -> Result<Listed, i32> {
    let mut need: usize = 0;
    // SAFETY: a size query (no buffer); `need` is written.
    let hr = unsafe { (api.enum_data_sources)(h, 0, 0, 0, &mut need, std::ptr::null_mut()) };
    if need == 0 {
        return Err(if hr != 0 { hr } else { -1 });
    }
    let need = need.min(4 * 1024 * 1024);
    let mut buf = vec![0u64; need.div_ceil(8) + 1];
    let cap = buf.len() * 8;
    let mut got: usize = 0;
    // SAFETY: an 8-byte aligned buffer of `cap` bytes.
    let hr = unsafe { (api.enum_data_sources)(h, 0, 0, cap, &mut got, buf.as_mut_ptr().cast()) };
    if hr != 0 {
        return Err(hr);
    }
    let base = buf.as_ptr() as usize;
    // SAFETY: the buffer's own bytes, read while it lives.
    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, cap) };
    let n = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
    let mut out = Vec::new();
    // DataSources[] (pointers) at offset 8.
    for i in 0..n.min((cap - 8) / 8) {
        let p = usize::from_le_bytes(bytes[8 + i * 8..16 + i * 8].try_into().unwrap());
        let Some(spec) = spec_at(bytes, base, p) else { continue };
        if let Some(src) = read_source(spec, i) {
            out.push((src, p as *const c_void));
        }
    }
    Ok((buf, out))
}

/// The SPEC_SIZE bytes a DataSources pointer `p` names inside `bytes` (which start at address
/// `base`), or None when they do not lie wholly inside. Checked arithmetic and a slice `get`:
/// no pointer value, near the top of the address space included, can panic (IN-VibeLink-2).
fn spec_at(bytes: &[u8], base: usize, p: usize) -> Option<&[u8]> {
    let off = p.checked_sub(base)?;
    bytes.get(off..off.checked_add(SPEC_SIZE)?)
}
