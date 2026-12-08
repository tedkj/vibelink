//! Listen: the one step that needs admin rights, in a short-lived helper. The app never runs
//! elevated. It creates a named pipe first (`\\.\pipe\vibelink-<128-bit random>`, one instance,
//! a DACL for the current user's SID plus elevated Administrators, since a standard user who
//! types an administrator's password gets a helper running as that administrator; remote
//! clients rejected), then relaunches its own exe
//! with `ShellExecuteExW` verb `runas`: `VibeLink.exe --capture <ifIndex> <pipe>` (one UAC
//! prompt; declining changes nothing else). The pipe is listening before the launch, so a helper
//! that connects and ends at once is still seen. The client that connects must be that very
//! process (`GetNamedPipeClientProcessId` against the PID ShellExecuteEx returned) running this
//! very exe (`QueryFullProcessImageNameW` on the handle the launch gave back, compared by file
//! identity, not by path). The helper checks the pipe's server the same way, by its id. A helper
//! running as another account's administrator may not open the app's process by default, so the
//! app first lets elevated Administrators ask which exe it runs (that right only); a helper that
//! still cannot ends with its own code, and the app says in plain words what happened and what
//! to do.
//!
//! The helper does one bounded job: it captures LLDP and CDP on one adapter through Pktmon,
//! forwards raw frames (at most 32, each cut to 1600 bytes) and progress, and exits after 65 s,
//! on "stop", when the pipe closes, or at its 80 s hard limit. It never parses a PDU (`Budget`
//! reads only the Ethernet and LLC/SNAP headers, to count real LLDP and CDP per sender): the app
//! does, unelevated, treating everything from the pipe as untrusted (sizes capped, parsed
//! strictly: `Decoder`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How long the helper listens.
pub const LISTEN: Duration = Duration::from_secs(65);
/// The helper ends itself at this age whatever happens.
pub const HARD_LIMIT: Duration = Duration::from_secs(80);
/// How long the app waits for the helper to connect (the UAC prompt may sit there).
pub const CONNECT_WAIT: Duration = Duration::from_secs(120);
pub const MAX_FRAMES: usize = 32;
pub const MAX_FRAME: usize = 1600;
pub const PIPE_PREFIX: &str = r"\\.\pipe\vibelink-";

// ---------- the wire ----------

/// What the helper says, in order: Hello, then Started or Error, then Frames, then Done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Msg {
    Hello { pid: u32 },
    Started,
    Frame { raw: Vec<u8> },
    /// A step failed: which (`Stage`) and its HRESULT or Win32 code.
    Error { stage: u8, code: u32 },
    Done { reason: u8 },
}

pub mod stage {
    pub const LOAD: u8 = 1;
    pub const INITIALIZE: u8 = 2;
    pub const SOURCES: u8 = 3;
    pub const NO_SOURCE: u8 = 4;
    pub const SESSION: u8 = 5;
    pub const ADD_SOURCE: u8 = 6;
    pub const CONSTRAINT: u8 = 7;
    pub const STREAM: u8 = 8;
    pub const ATTACH: u8 = 9;
    pub const ACTIVATE: u8 = 10;
    pub const ADAPTER: u8 = 11;
    pub const STREAM_FAILED: u8 = 12;
}

/// Why the helper ended. There is no "full": a used-up share drops frames, it never ends the
/// Listen early (RW5).
pub mod done {
    pub const TIME: u8 = 1;
    pub const STOP: u8 = 2;
}

/// What the helper forwards (SNB1, RW5, APC4): only LLDP sent to LLDP's group addresses and CDP
/// sent to Cisco's multicast, counted per sender (it reads the headers, never the PDU; DTP, UDLD
/// and VTP to that multicast are not forwarded and count for nothing): at most `PER_SENDER`
/// frames from each, and at most `SENDERS` senders per
/// group. So LLDP sent to this PC or to broadcast never reaches the app, and one device that
/// floods (a hub-mate, or a host behind a switch that passes the group frames on) uses up its
/// own share only: the switch's frame 30 s later still gets through, and the app warns about
/// two claimants. Many made-up senders fill the group's senders, and the app then warns about
/// "at least 8". Nothing here ends the Listen: once a share is used, frames are dropped and the
/// capture runs its 65 s. A device that copies another's source MAC is the same sender here
/// (DECISIONS, "Who is the switch").
#[derive(Debug, Default)]
pub struct Budget {
    /// (group, source MAC, frames forwarded).
    senders: Vec<(crate::frame::Group, crate::frame::Mac, usize)>,
}

impl Budget {
    /// Frames forwarded per sender: a second one lets a sender's newer word replace its first.
    pub const PER_SENDER: usize = 2;
    /// Senders per group: the app keeps as many per protocol.
    pub const SENDERS: usize = crate::switch::MAX_NEIGHBOURS;

    /// Whether to forward this frame (and count it). Only frames the app takes count: real LLDP
    /// and real CDP (`frame::classify`, which reads the headers and never the PDU). DTP, UDLD
    /// and VTP come from the switch's own port MAC to Cisco's multicast too, and Pktmon's CDP
    /// filter is the destination only, so counted they would use up the switch's share before
    /// its CDP (APC4).
    pub fn admit(&mut self, raw: &[u8]) -> bool {
        use crate::frame::{Group, Kind};
        let (group, src) = match crate::frame::classify(raw) {
            Ok(Kind::Lldp { src, .. }) => (Group::Lldp, src),
            Ok(Kind::Cdp { src, .. }) => (Group::Cisco, src),
            _ => return false,
        };
        if let Some(s) = self.senders.iter_mut().find(|s| s.0 == group && s.1 == src) {
            if s.2 >= Self::PER_SENDER {
                return false;
            }
            s.2 += 1;
            return true;
        }
        if self.senders.iter().filter(|s| s.0 == group).count() >= Self::SENDERS {
            return false;
        }
        self.senders.push((group, src, 1));
        true
    }
}

/// The stage of a failure in words.
pub fn stage_words(stage: u8, code: u32) -> String {
    let what = match stage {
        stage::LOAD => "Packet Monitor's capture API is missing",
        stage::INITIALIZE => "Packet Monitor did not start",
        stage::SOURCES => "Packet Monitor did not list the adapters",
        stage::NO_SOURCE => "Packet Monitor does not know this adapter",
        stage::SESSION => "the capture session did not open",
        stage::ADD_SOURCE => "the adapter could not be added to the capture",
        stage::CONSTRAINT => "the LLDP/CDP filter was refused",
        stage::STREAM => "the capture stream did not open",
        stage::ATTACH => "the capture stream could not be attached",
        stage::ACTIVATE => "the capture did not start",
        stage::ADAPTER => "the helper could not read the adapter",
        stage::STREAM_FAILED => "the capture stream failed",
        _ => "the capture failed",
    };
    match (stage, code) {
        (_, 0) => what.to_string(),
        (stage::NO_SOURCE, n) => format!("{what} (it listed {n} data sources, none with this adapter's MAC)"),
        _ => format!("{what} (0x{code:08X})"),
    }
}

const KIND_HELLO: u8 = 1;
const KIND_STARTED: u8 = 2;
const KIND_FRAME: u8 = 3;
const KIND_ERROR: u8 = 4;
const KIND_DONE: u8 = 5;
/// The app's one word to the helper.
pub const STOP_BYTE: u8 = 0x53;

/// A message as bytes: kind, length (u32 LE), payload.
pub fn encode(m: &Msg) -> Vec<u8> {
    let (kind, payload): (u8, Vec<u8>) = match m {
        Msg::Hello { pid } => (KIND_HELLO, pid.to_le_bytes().to_vec()),
        Msg::Started => (KIND_STARTED, vec![]),
        Msg::Frame { raw } => (KIND_FRAME, raw[..raw.len().min(MAX_FRAME)].to_vec()),
        Msg::Error { stage, code } => (KIND_ERROR, [&[*stage][..], &code.to_le_bytes()].concat()),
        Msg::Done { reason } => (KIND_DONE, vec![*reason]),
    };
    let mut out = vec![kind];
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

/// Reads messages out of the byte stream from the helper. Strict: an unknown kind, a size
/// over its cap, a wrong payload size, a message out of order or too many frames end the
/// stream as broken (the helper is ours, so anything else means someone else).
#[derive(Default)]
pub struct Decoder {
    buf: Vec<u8>,
    frames: usize,
    hello: bool,
    broken: bool,
}

impl Decoder {
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Msg>, String> {
        if self.broken {
            return Err("the helper's stream was already broken".into());
        }
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < 5 {
                break;
            }
            let kind = self.buf[0];
            let len = u32::from_le_bytes(self.buf[1..5].try_into().unwrap()) as usize;
            let cap = match kind {
                KIND_HELLO => 4,
                KIND_STARTED => 0,
                KIND_FRAME => MAX_FRAME,
                KIND_ERROR => 5,
                KIND_DONE => 1,
                k => return self.fail(format!("an unknown message ({k})")),
            };
            if len > cap {
                return self.fail(format!("a message of {len} bytes (at most {cap})"));
            }
            if self.buf.len() < 5 + len {
                break;
            }
            let p: Vec<u8> = self.buf[5..5 + len].to_vec();
            self.buf.drain(..5 + len);
            let m = match kind {
                KIND_HELLO if len == 4 => Msg::Hello { pid: u32::from_le_bytes(p[..4].try_into().unwrap()) },
                KIND_STARTED if len == 0 => Msg::Started,
                // Any size up to the cap: a runt is the parser's to drop (`frame::classify`), not a
                // reason to end the Listen (LINK-4).
                KIND_FRAME => Msg::Frame { raw: p },
                KIND_ERROR if len == 5 => Msg::Error { stage: p[0], code: u32::from_le_bytes(p[1..5].try_into().unwrap()) },
                KIND_DONE if len == 1 => Msg::Done { reason: p[0] },
                _ => return self.fail(format!("a malformed message (kind {kind}, {len} bytes)")),
            };
            match (&m, self.hello) {
                (Msg::Hello { .. }, false) => self.hello = true,
                (Msg::Hello { .. }, true) => return self.fail("a second hello".into()),
                (_, false) => return self.fail("a message before hello".into()),
                _ => {}
            }
            if matches!(m, Msg::Frame { .. }) {
                self.frames += 1;
                if self.frames > MAX_FRAMES {
                    return self.fail(format!("more than {MAX_FRAMES} frames"));
                }
            }
            out.push(m);
        }
        Ok(out)
    }

    fn fail(&mut self, why: String) -> Result<Vec<Msg>, String> {
        self.broken = true;
        self.buf.clear();
        Err(format!("the helper sent {why}"))
    }
}

/// The capture helper's command line, `--capture <ifIndex> <pipe>`: the one copy of its shape.
/// Listen's elevated relaunch passes it (joined with spaces: no part has one) and the pe test
/// starts the exe with it, so the two can't drift apart (review RRC-1).
pub fn capture_args(if_index: u32, pipe: &str) -> [String; 3] {
    ["--capture".into(), if_index.to_string(), pipe.into()]
}

/// The helper's arguments: `--capture <ifIndex> <pipe>`, the pipe exactly as the app makes it.
pub fn parse_args(args: &[String]) -> Option<(u32, String)> {
    let [flag, idx, pipe] = args else { return None };
    if flag != "--capture" {
        return None;
    }
    let idx: u32 = idx.parse().ok().filter(|i| *i > 0)?;
    let hex = pipe.strip_prefix(PIPE_PREFIX)?;
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    Some((idx, pipe.clone()))
}

/// The pipe's name: 128 random bits from the system's generator, lower-case hex.
pub fn pipe_name(random: &[u8; 16]) -> String {
    format!("{PIPE_PREFIX}{}", random.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// A file identity: the volume serial and the 128-bit file id.
pub(crate) type FileIdent = (u64, [u8; 16]);

/// Two identities are one file: equal, and neither the serial nor the id is zero (a zero is
/// "unknown", never "the same": VIBEWARE "Identity, not names").
pub(crate) fn same_id(a: FileIdent, b: FileIdent) -> bool {
    a == b && a.0 != 0 && a.1 != [0; 16]
}

/// The identity where a file system has no `FILE_ID_INFO` (FAT, exFAT): the 32-bit serial and the
/// 64-bit index in the low 8 bytes, the high 8 bytes zero.
pub(crate) fn fallback_id(serial: u32, index_high: u32, index_low: u32) -> FileIdent {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&((u64::from(index_high) << 32) | u64::from(index_low)).to_le_bytes());
    (u64::from(serial), id)
}

/// A verbatim path's plain form: `\\?\C:\x` → `C:\x`, `\\?\UNC\srv\share\x` → `\\srv\share\x`.
/// None for anything else (no prefix, or a volume GUID path that has no plain form).
pub(crate) fn strip_verbatim(p: &[u16]) -> Option<Vec<u16>> {
    let s = String::from_utf16(p).ok()?;
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return Some(format!(r"\\{rest}").encode_utf16().collect());
    }
    let rest = s.strip_prefix(r"\\?\")?;
    let b = rest.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\').then(|| rest.encode_utf16().collect())
}

// ---------- the app's side ----------

/// What a Listen run tells the window, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapEvent {
    /// This Windows has no capture API: nothing was asked.
    Unavailable,
    /// The UAC prompt is up (or about to be).
    Asking,
    /// The user said no at the prompt.
    Declined,
    /// The helper connected, is who it should be and said hello: the countdown starts.
    Connected,
    Started,
    Frame(Vec<u8>),
    Done(u8),
    Failed(String),
    /// The helper went away before saying Done (killed, crashed).
    Gone,
    /// Nobody connected within two minutes (the prompt left open), or the helper ended first.
    NeverConnected(String),
}

/// The helper's exit code when it could not open the app's process to check it is VibeLink: it
/// runs as another account's administrator, and Windows kept it out.
pub const EXIT_NO_REACH: u32 = 6;

/// What still works when the helper runs as another account (the end of a sentence).
const OTHER_ACCOUNT: &str = "sign in to Windows as that administrator and run VibeLink there, or use an account that is an administrator itself (Windows then asks only Yes or No)";

/// Why the helper ended before it connected, from its exit code (`EXIT_NO_REACH`: it could not
/// open the app's process). Another administrator's credentials at the prompt run it as that
/// account; the app lets an elevated administrator check it, so that should get through. If it
/// still does not, signing in as that administrator does.
pub fn gone_before_connect(exit: Option<u32>) -> String {
    match exit {
        Some(EXIT_NO_REACH) => format!("the helper ran as the administrator whose password was typed, and Windows did not let it check VibeLink, so nothing was captured. To listen, {OTHER_ACCOUNT}"),
        _ => "the helper ended before it connected".into(),
    }
}

/// The helper Windows started connected, but its exe could not be checked through the handle
/// the launch gave back.
pub fn unchecked_helper() -> String {
    format!("Windows started the helper, but VibeLink could not check that it is VibeLink, so it was closed and nothing was captured. If you typed another account's password, {OTHER_ACCOUNT}")
}

/// The alarm for a process on the capture pipe that is not the one VibeLink started.
pub const STRANGER: &str = "something else connected to the capture pipe: it was closed";

#[cfg(windows)]
mod sys {
    use super::*;
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::IO::*;
    use windows_sys::Win32::System::Pipes::*;
    use windows_sys::Win32::System::Threading::*;

    /// This exe's path, as Windows has it (exact UTF-16 units).
    pub fn own_exe() -> Option<Vec<u16>> {
        use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
        let mut buf = vec![0u16; 32_768];
        // SAFETY: a buffer and its length in units.
        let n = unsafe { GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        (n > 0 && n < buf.len()).then(|| buf[..n].to_vec())
    }

    /// The image path of process `pid` (None when it cannot be opened or asked).
    pub fn image_of(pid: u32) -> Option<Vec<u16>> {
        // SAFETY: a query-only open of a process by id; closed below.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let img = image_of_handle(h);
        // SAFETY: opened above, closed once.
        unsafe { CloseHandle(h) };
        img
    }

    /// The image path of a process we hold a handle to. The app asks the helper it launched this
    /// way: when the helper runs as another account's administrator, opening it again by its id
    /// is refused, while the handle Windows gave back at the launch can still be asked.
    pub fn image_of_handle(h: HANDLE) -> Option<Vec<u16>> {
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32_768];
        let mut n = buf.len() as u32;
        // SAFETY: a process handle the caller holds open, a buffer and its length in units.
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) } != 0;
        ok.then(|| buf[..n as usize].to_vec())
    }

    /// What elevated Administrators may do to this process: ask which exe it runs, nothing more.
    /// The helper opens the app's process with that right alone (`image_of` in `connect`), and
    /// never its token.
    pub const ADMIN_RIGHTS: u32 = PROCESS_QUERY_LIMITED_INFORMATION;

    /// Adds one entry to this process's own access list: Administrators may ask which exe it
    /// runs (`ADMIN_RIGHTS`). A process's default list admits only its own account, SYSTEM and
    /// its logon session, so a helper running as another account's administrator could not check
    /// it is talking to VibeLink. An unelevated administrator holds Administrators deny-only, so
    /// only an elevated one gains this, and an elevated administrator can already do far more.
    /// The entries already there stay as they are. Ok, or the Win32 code (the caller carries on:
    /// the helper then ends with its own code and the app says what to do).
    pub fn admit_admins() -> Result<(), u32> {
        // SAFETY: the pseudo handle of this process, nothing to close.
        admit_admins_to(unsafe { GetCurrentProcess() })
    }

    /// `admit_admins` for the process `me` (a handle with READ_CONTROL and WRITE_DAC).
    pub(super) fn admit_admins_to(me: HANDLE) -> Result<(), u32> {
        use windows_sys::Win32::Security::Authorization::{EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_KERNEL_OBJECT, SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W};
        let mut admins = vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
        let mut admins_len = SECURITY_MAX_SID_SIZE;
        // SAFETY: a buffer of SECURITY_MAX_SID_SIZE bytes for the well-known SID, its size given.
        if unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), admins.as_mut_ptr().cast(), &mut admins_len) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        // SAFETY: a process handle the caller holds with READ_CONTROL and WRITE_DAC; `dacl`
        // points into `sd`, which the system allocated and is freed once below, after the last
        // use of `dacl`; the new list is the system's too, freed once after it is set.
        unsafe {
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let e = GetSecurityInfo(me, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), &mut dacl, std::ptr::null_mut(), &mut sd);
            if e != ERROR_SUCCESS {
                return Err(e);
            }
            if dacl.is_null() {
                // No list at all admits everyone already; a list of one entry would shut out the rest.
                LocalFree(sd as HLOCAL);
                return Ok(());
            }
            let ea = EXPLICIT_ACCESS_W {
                grfAccessPermissions: ADMIN_RIGHTS,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: NO_INHERITANCE,
                Trustee: TRUSTEE_W { pMultipleTrustee: std::ptr::null_mut(), MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE, TrusteeForm: TRUSTEE_IS_SID, TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP, ptstrName: admins.as_mut_ptr().cast() },
            };
            let mut new: *mut ACL = std::ptr::null_mut();
            let e = SetEntriesInAclW(1, &ea, dacl, &mut new);
            LocalFree(sd as HLOCAL);
            if e != ERROR_SUCCESS {
                return Err(e);
            }
            let e = SetSecurityInfo(me, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), new, std::ptr::null());
            LocalFree(new as HLOCAL);
            if e == ERROR_SUCCESS { Ok(()) } else { Err(e) }
        }
    }

    /// A file's identity: its volume's serial number and its 128-bit file id (`FILE_ID_INFO`),
    /// else, where the file system has no `FILE_ID_INFO`, the 32-bit serial and 64-bit index.
    /// None when the file cannot be opened or asked.
    fn file_id(path: &[u16]) -> Option<FileIdent> {
        let mut p = path.to_vec();
        p.push(0);
        // SAFETY: a NUL-terminated path, attributes only, sharing everything; closed below.
        let h = unsafe { CreateFileW(p.as_ptr(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        // SAFETY: plain structs filled by the calls, sizes given.
        let id = unsafe {
            let mut info: FILE_ID_INFO = std::mem::zeroed();
            if GetFileInformationByHandleEx(h, FileIdInfo, (&mut info as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) != 0 {
                Some((info.VolumeSerialNumber, info.FileId.Identifier))
            } else {
                let mut bh: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
                (GetFileInformationByHandle(h, &mut bh) != 0).then(|| fallback_id(bh.dwVolumeSerialNumber, bh.nFileIndexHigh, bh.nFileIndexLow))
            }
        };
        unsafe { CloseHandle(h) };
        id
    }

    /// Two paths name the same file: compared by identity, never by name, so a subst or mapped
    /// drive, a junction or an 8.3 name of the very same exe still matches. A zero serial or id is
    /// unknown, never "the same".
    pub fn same_file(a: &[u16], b: &[u16]) -> bool {
        match (file_id(a), file_id(b)) {
            (Some(x), Some(y)) => same_id(x, y),
            _ => false,
        }
    }

    /// The path the elevated helper is started from: this exe's final path on its volume
    /// (R-LINK-1). The elevated token is another logon session with its own drive letters, so a
    /// subst or mapped letter the app was started through does not exist there; a junction is
    /// resolved too. Falls back to `own_exe()` when the final path cannot be had.
    pub fn launch_path() -> Option<Vec<u16>> {
        own_exe().map(|p| launch_path_of(&p))
    }

    /// `p`'s final path (`GetFinalPathNameByHandleW`, normalized, with its DOS drive letter),
    /// in plain form where that form names the same path; `p` itself when it cannot be opened.
    pub(super) fn launch_path_of(p: &[u16]) -> Vec<u16> {
        final_path(p).map(plain_if_valid).unwrap_or_else(|| p.to_vec())
    }

    fn final_path(path: &[u16]) -> Option<Vec<u16>> {
        let mut p = path.to_vec();
        p.push(0);
        // SAFETY: a NUL-terminated path, attributes only, sharing everything; closed below.
        let h = unsafe { CreateFileW(p.as_ptr(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut buf = vec![0u16; 32_768];
        // SAFETY: a buffer and its length in units.
        let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) } as usize;
        unsafe { CloseHandle(h) };
        (n > 0 && n < buf.len()).then(|| buf[..n].to_vec())
    }

    /// `\\?\C:\x` as `C:\x` and `\\?\UNC\srv\share\x` as `\\srv\share\x`, but only when the plain
    /// form is valid: under MAX_PATH and unchanged by Win32 path normalization (a trailing dot or
    /// space, or a device name like `CON`, would be). Else the verbatim path as it is.
    fn plain_if_valid(verbatim: Vec<u16>) -> Vec<u16> {
        let Some(plain) = super::strip_verbatim(&verbatim) else { return verbatim };
        let mut z = plain.clone();
        z.push(0);
        let mut buf = vec![0u16; 32_768];
        // SAFETY: a NUL-terminated path, a buffer and its length in units.
        let n = unsafe { GetFullPathNameW(z.as_ptr(), buf.len() as u32, buf.as_mut_ptr(), std::ptr::null_mut()) } as usize;
        if plain.len() < MAX_PATH as usize && n > 0 && n < buf.len() && buf[..n] == plain[..] { plain } else { verbatim }
    }

    pub fn random16() -> Option<[u8; 16]> {
        use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
        let mut b = [0u8; 16];
        // SAFETY: a 16-byte buffer; the system's preferred generator.
        (unsafe { BCryptGenRandom(std::ptr::null_mut(), b.as_mut_ptr(), 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) } == 0).then_some(b)
    }

    /// The process runs elevated (its token's TokenElevation).
    pub fn elevated() -> bool {
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: the current process's token, query only; closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
            return false;
        }
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut n = 0u32;
        let ok = unsafe { GetTokenInformation(tok, TokenElevation, (&mut e as *mut TOKEN_ELEVATION).cast(), size_of::<TOKEN_ELEVATION>() as u32, &mut n) } != 0;
        unsafe { CloseHandle(tok) };
        ok && e.TokenIsElevated != 0
    }

    /// This process's user as a SID string ("S-1-5-21-..."), None when it cannot be read.
    pub fn user_sid() -> Option<String> {
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: the current process's token, query only; closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
            return None;
        }
        let mut need = 0u32;
        // SAFETY: a size query (no buffer), then a buffer of the size it gave; the token is ours.
        unsafe { GetTokenInformation(tok, TokenUser, std::ptr::null_mut(), 0, &mut need) };
        let mut tu = vec![0u64; (need as usize).div_ceil(8).max(8)];
        let ok = unsafe { GetTokenInformation(tok, TokenUser, tu.as_mut_ptr().cast(), (tu.len() * 8) as u32, &mut need) } != 0;
        unsafe { CloseHandle(tok) };
        if !ok {
            return None;
        }
        // SAFETY: the buffer holds a TOKEN_USER written by the call above; the string comes
        // from the system, is NUL-terminated and is freed with LocalFree once copied.
        unsafe {
            let sid = (*(tu.as_ptr() as *const TOKEN_USER)).User.Sid;
            let mut s: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut s) == 0 || s.is_null() {
                return None;
            }
            let n = (0..).take_while(|&i| *s.add(i) != 0).count();
            let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
            LocalFree(s as HLOCAL);
            Some(out)
        }
    }

    /// The pipe's permissions: the current user, and elevated Administrators. When a standard
    /// user types an administrator's password at the UAC prompt, the helper runs as that
    /// administrator, not as the user; the Administrators entry lets it connect. It counts only
    /// in an elevated token (in a standard one the group is deny-only), and the real gate stays
    /// the check that the client is the very process the app launched, running this exe.
    pub fn pipe_sddl(user_sid: &str) -> String {
        format!("D:P(A;;GA;;;{user_sid})(A;;GA;;;BA)")
    }

    /// The app's end of the pipe: one instance, overlapped, the current user (and elevated
    /// Administrators) only, no remote clients.
    pub struct Server {
        pub h: HANDLE,
        pub name: String,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            // SAFETY: created in `create`, closed once.
            unsafe { CloseHandle(self.h) };
        }
    }

    // SAFETY: the handle is used by one thread at a time (the listener's).
    unsafe impl Send for Server {}

    pub fn create() -> Result<Server, String> {
        let r = random16().ok_or("no random numbers from the system")?;
        let name = pipe_name(&r);
        use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
        let sid = user_sid().ok_or("this account's identity could not be read")?;
        let sddl = crate::host::wide(&pipe_sddl(&sid));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: a NUL-terminated SDDL string; the descriptor is freed with LocalFree below.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
            return Err("the pipe's access rules could not be made".into());
        }
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let w = crate::host::wide(&name);
        // SAFETY: a NUL-terminated name and attributes that live through the call.
        let h = unsafe {
            CreateNamedPipeW(
                w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                64 * 1024,
                64 * 1024,
                0,
                &sa,
            )
        };
        let made = std::io::Error::last_os_error();
        // SAFETY: allocated by the conversion above, no longer used.
        unsafe { LocalFree(sd as HLOCAL) };
        if h == INVALID_HANDLE_VALUE {
            return Err(format!("the pipe did not open ({made})"));
        }
        Ok(Server { h, name })
    }

    /// How an overlapped wait ended.
    pub enum End {
        Done(u32),
        Deadline,
        Stopped,
        ProcessGone,
        Error(u32),
    }

    /// Wait for an overlapped operation in 100 ms steps until done, `deadline`, `stop`, or
    /// `process` ends; anything but done cancels it first.
    pub fn wait(h: HANDLE, ov: &mut OVERLAPPED, deadline: Instant, stop: &AtomicBool, process: HANDLE) -> End {
        loop {
            let mut n = 0u32;
            // SAFETY: the operation started on `h` with `ov`; a 100 ms wait.
            if unsafe { GetOverlappedResultEx(h, ov, &mut n, 100, 0) } != 0 {
                return End::Done(n);
            }
            let e = unsafe { GetLastError() };
            if e != WAIT_TIMEOUT && e != WAIT_IO_COMPLETION && e != ERROR_IO_INCOMPLETE {
                return End::Error(e);
            }
            let why = if Instant::now() >= deadline {
                Some(End::Deadline)
            } else if stop.load(Ordering::SeqCst) {
                Some(End::Stopped)
            } else if !process.is_null() && unsafe { WaitForSingleObject(process, 0) } == WAIT_OBJECT_0 {
                Some(End::ProcessGone)
            } else {
                None
            };
            if let Some(w) = why {
                // SAFETY: cancel our own operation, then wait for it to finish with `ov`.
                unsafe {
                    CancelIoEx(h, ov);
                    let mut n = 0u32;
                    GetOverlappedResult(h, ov, &mut n, 1);
                }
                return w;
            }
        }
    }

    pub struct Event(pub HANDLE);
    impl Drop for Event {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    pub fn event() -> Event {
        // SAFETY: an unnamed manual-reset event.
        Event(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) })
    }

    pub fn overlapped(ev: &Event) -> OVERLAPPED {
        // SAFETY: all-zero is a valid OVERLAPPED.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = ev.0;
        ov
    }

    /// The relaunch: this exe (from its final path, `launch_path`), elevated, with the capture arguments. Blocks until the UAC
    /// prompt is answered. Ok(process handle), or Err(Win32 code): 1223 is "the user said no".
    pub fn relaunch(if_index: u32, pipe: &str, hwnd: isize) -> Result<HANDLE, u32> {
        use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx};
        use windows_sys::Win32::UI::Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
        let mut file = launch_path().ok_or(2u32)?;
        file.push(0);
        let params = crate::host::wide(&super::capture_args(if_index, pipe).join(" "));
        let verb = crate::host::wide("runas");
        // SAFETY: COM for the shell on this thread; the struct's strings outlive the call.
        unsafe {
            CoInitializeEx(std::ptr::null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32);
            let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
            info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
            info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
            info.hwnd = hwnd as *mut _;
            info.lpVerb = verb.as_ptr();
            info.lpFile = file.as_ptr();
            info.lpParameters = params.as_ptr();
            info.nShow = 0; // SW_HIDE: the helper has no window anyway
            if ShellExecuteExW(&mut info) == 0 {
                return Err(GetLastError());
            }
            if info.hProcess.is_null() {
                return Err(ERROR_INVALID_HANDLE);
            }
            Ok(info.hProcess)
        }
    }

    /// One Listen, start to end, on the calling (worker) thread: everything it learns goes to
    /// `emit`, in order. `stop` asks it to end early (the helper is told, what it sent is kept).
    pub fn listen(if_index: u32, hwnd: isize, stop: Arc<AtomicBool>, emit: &dyn Fn(CapEvent)) {
        if !crate::pktmon::available() {
            return emit(CapEvent::Unavailable);
        }
        let started = Instant::now();
        let server = match create() {
            Ok(s) => s,
            Err(e) => return emit(CapEvent::Failed(e)),
        };
        // The helper may run as another account's administrator (a password typed at the
        // prompt): let it check this process. If that fails, the helper says so by its exit code.
        let _ = admit_admins();
        let listening = match listen_pipe(&server) {
            Ok(l) => l,
            Err(e) => return emit(CapEvent::Failed(e)),
        };
        emit(CapEvent::Asking);
        let process = match relaunch(if_index, &server.name, hwnd) {
            Ok(p) => p,
            Err(1223) => return emit(CapEvent::Declined),
            Err(e) => return emit(CapEvent::Failed(format!("the helper did not start ({})", std::io::Error::from_raw_os_error(e as i32)))),
        };
        struct Proc(HANDLE);
        impl Drop for Proc {
            fn drop(&mut self) {
                unsafe { CloseHandle(self.0) };
            }
        }
        let proc_ = Proc(process);
        let helper_pid = unsafe { GetProcessId(process) };
        if stop.load(Ordering::SeqCst) {
            return; // given up while the prompt was open: the helper finds no pipe and ends
        }
        serve(&server, listening, proc_.0, helper_pid, started + CONNECT_WAIT, &stop, emit);
    }

    /// The app's pipe, listening: the connect is under way before the helper is launched, so a
    /// helper that connects at once, and maybe ends at once, is still seen connecting.
    pub struct Listening {
        h: HANDLE,
        _ev: Event,
        ov: Box<OVERLAPPED>,
        /// The connect is still under way (cancelled when this goes).
        pending: bool,
    }

    impl Drop for Listening {
        fn drop(&mut self) {
            if self.pending {
                // SAFETY: cancel our own connect, then wait for it to finish with `ov`, which
                // lives until the fields go, after this.
                unsafe {
                    CancelIoEx(self.h, &*self.ov);
                    let mut n = 0u32;
                    GetOverlappedResult(self.h, &*self.ov, &mut n, 1);
                }
            }
        }
    }

    /// Start listening on `server` (it must outlive the result). Someone already connected is
    /// fine here: the client check after the launch tells who it is.
    pub fn listen_pipe(server: &Server) -> Result<Listening, String> {
        let ev = event();
        let mut ov = Box::new(overlapped(&ev));
        // SAFETY: an overlapped connect on our pipe; `ov` is boxed, so it stays put until the
        // connect is done or cancelled (`Listening`'s drop).
        let r = unsafe { ConnectNamedPipe(server.h, &mut *ov) };
        let err = unsafe { GetLastError() };
        let pending = if r != 0 || err == ERROR_PIPE_CONNECTED {
            false
        } else if err == ERROR_IO_PENDING {
            true
        } else {
            return Err(format!("the pipe did not wait ({})", std::io::Error::from_raw_os_error(err as i32)));
        };
        Ok(Listening { h: server.h, _ev: ev, ov, pending })
    }

    /// A process's exit code once it has ended (None while it runs, or when it cannot be read).
    fn exit_code(process: HANDLE) -> Option<u32> {
        let mut code = 0u32;
        // SAFETY: a process handle the caller holds open.
        (unsafe { GetExitCodeProcess(process, &mut code) } != 0 && code != 259).then_some(code) // 259: STILL_ACTIVE
    }

    /// How long the app waits for a helper that broke off to end, to read why from its exit code.
    /// Only a failure waits this long; a helper ending on its own takes far less, even on a busy PC.
    const ENDED_WAIT: u32 = 5000;

    /// The exit code of `process` once it has ended, waiting at most `ENDED_WAIT` (None: still
    /// running, no handle, or not readable).
    fn ended(process: HANDLE) -> Option<u32> {
        // SAFETY: a process handle the caller holds open; a bounded wait.
        (!process.is_null() && unsafe { WaitForSingleObject(process, ENDED_WAIT) } == WAIT_OBJECT_0).then(|| exit_code(process)).flatten()
    }

    /// The helper went away. Before its hello, a helper that ended because it could not check
    /// the app never captured anything, so that is said in plain words, not "ended early".
    fn gone(process: HANDLE, hello: bool) -> CapEvent {
        if !hello && ended(process) == Some(EXIT_NO_REACH) {
            return CapEvent::NeverConnected(gone_before_connect(Some(EXIT_NO_REACH)));
        }
        CapEvent::Gone
    }

    /// Wait for the helper (`pid`, started as `process`) to connect on `l` until `deadline`,
    /// check it is that process running this exe, then read what it says until it is done.
    pub fn serve(server: &Server, mut l: Listening, process: HANDLE, pid: u32, deadline: Instant, stop: &AtomicBool, emit: &dyn Fn(CapEvent)) {
        if l.pending {
            let end = wait(server.h, &mut l.ov, deadline, stop, process);
            // Done, or cancelled and finished by `wait`.
            l.pending = false;
            match end {
                End::Done(_) => {}
                End::Deadline => return emit(CapEvent::NeverConnected("the helper did not connect within 2 minutes".into())),
                End::Stopped => return,
                End::ProcessGone => return emit(CapEvent::NeverConnected(gone_before_connect(exit_code(process)))),
                End::Error(e) => return emit(CapEvent::Failed(format!("the pipe failed ({})", std::io::Error::from_raw_os_error(e as i32)))),
            }
        }
        drop(l);
        // Who connected: the process we started (by id), running this exe, asked through the
        // handle the launch gave back (a helper running as another account's administrator
        // refuses to be opened again by its id).
        let mut client = 0u32;
        let ok = unsafe { GetNamedPipeClientProcessId(server.h, &mut client) } != 0;
        let same = match (own_exe(), image_of_handle(process)) {
            (Some(a), Some(b)) => same_file(&a, &b),
            _ => false,
        };
        if !(ok && client == pid && same) {
            if ok && client != pid {
                return emit(CapEvent::Failed(STRANGER.into()));
            }
            // Our helper, or a client already gone: a helper that ended says why by its code.
            return emit(match ended(process) {
                Some(code) => CapEvent::NeverConnected(gone_before_connect(Some(code))),
                None if ok => CapEvent::Failed(unchecked_helper()),
                None => CapEvent::Failed(STRANGER.into()),
            });
        }
        read_loop(server, process, stop, emit);
    }

    fn read_loop(server: &Server, process: HANDLE, stop: &AtomicBool, emit: &dyn Fn(CapEvent)) {
        let mut hello = false;
        let mut dec = Decoder::default();
        let mut buf = vec![0u8; 16 * 1024];
        let mut told_stop = false;
        let end = Instant::now() + HARD_LIMIT;
        let never = AtomicBool::new(false);
        loop {
            if stop.load(Ordering::SeqCst) && !told_stop {
                told_stop = true;
                let ev = event();
                let mut ov = overlapped(&ev);
                let b = [STOP_BYTE];
                // SAFETY: an overlapped one-byte write on our pipe, waited for below.
                let r = unsafe { WriteFile(server.h, b.as_ptr(), 1, std::ptr::null_mut(), &mut ov) };
                if r == 0 && unsafe { GetLastError() } == ERROR_IO_PENDING {
                    let _ = wait(server.h, &mut ov, Instant::now() + Duration::from_secs(2), &never, std::ptr::null_mut());
                }
            }
            let ev = event();
            let mut ov = overlapped(&ev);
            // SAFETY: an overlapped read into `buf`, waited for below before `buf` is touched.
            let r = unsafe { ReadFile(server.h, buf.as_mut_ptr(), buf.len() as u32, std::ptr::null_mut(), &mut ov) };
            let err = unsafe { GetLastError() };
            let n = if r != 0 {
                let mut n = 0u32;
                unsafe { GetOverlappedResult(server.h, &ov, &mut n, 1) };
                n
            } else if err == ERROR_IO_PENDING {
                // A stop request ends the wait so the stop byte can go out; then reading goes on.
                let flag = if told_stop { &never } else { stop };
                match wait(server.h, &mut ov, end, flag, std::ptr::null_mut()) {
                    End::Done(n) => n,
                    End::Stopped => continue,
                    End::Deadline => return emit(CapEvent::Gone),
                    End::ProcessGone | End::Error(_) => return emit(gone(process, hello)),
                }
            } else {
                // ERROR_BROKEN_PIPE: the helper is gone.
                return emit(gone(process, hello));
            };
            if n == 0 {
                continue;
            }
            match dec.push(&buf[..n as usize]) {
                Ok(msgs) => {
                    for m in msgs {
                        match m {
                            // Its first word (the decoder takes one hello, first): only now is
                            // it listening, so a helper that checked in and ended at once never
                            // starts the countdown.
                            Msg::Hello { .. } => {
                                hello = true;
                                emit(CapEvent::Connected);
                            }
                            Msg::Started => emit(CapEvent::Started),
                            Msg::Frame { raw } => emit(CapEvent::Frame(raw)),
                            Msg::Error { stage, code } => return emit(CapEvent::Failed(stage_words(stage, code))),
                            Msg::Done { reason } => return emit(CapEvent::Done(reason)),
                        }
                    }
                }
                Err(e) => return emit(CapEvent::Failed(e)),
            }
        }
    }

    // ---------- the helper's side ----------

    /// The helper's end of the pipe (synchronous: one thread reads and writes).
    pub struct Client(pub HANDLE);
    impl Drop for Client {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    impl Client {
        pub fn send(&self, m: &Msg) -> bool {
            let b = encode(m);
            let mut n = 0u32;
            // SAFETY: a synchronous write of `b`.
            unsafe { WriteFile(self.0, b.as_ptr(), b.len() as u32, &mut n, std::ptr::null_mut()) != 0 && n as usize == b.len() }
        }

        /// Whether the app asked to stop (Some(true)), the pipe broke (None), or neither.
        pub fn poll_stop(&self) -> Option<bool> {
            let mut avail = 0u32;
            // SAFETY: a peek that copies nothing.
            if unsafe { PeekNamedPipe(self.0, std::ptr::null_mut(), 0, std::ptr::null_mut(), &mut avail, std::ptr::null_mut()) } == 0 {
                return None;
            }
            if avail == 0 {
                return Some(false);
            }
            let mut b = [0u8; 64];
            let mut n = 0u32;
            // SAFETY: a read of at most what is waiting.
            if unsafe { ReadFile(self.0, b.as_mut_ptr(), avail.min(64), &mut n, std::ptr::null_mut()) } == 0 {
                return None;
            }
            Some(b[..n as usize].contains(&STOP_BYTE))
        }
    }

    /// Connect to the app's pipe, identification-level only (the app cannot act as us), and
    /// check that its server is this exe. Err: the exit code, `EXIT_NO_REACH` when the app's
    /// process could not be opened to check it, else 5.
    pub fn connect(pipe: &str) -> Result<Client, u32> {
        let w = crate::host::wide(pipe);
        for _ in 0..3 {
            // SAFETY: a NUL-terminated name; the handle is ours.
            let h = unsafe {
                CreateFileW(w.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, std::ptr::null_mut())
            };
            if h == INVALID_HANDLE_VALUE {
                if unsafe { GetLastError() } == ERROR_PIPE_BUSY {
                    unsafe { WaitNamedPipeW(w.as_ptr(), 2000) };
                    continue;
                }
                return Err(5);
            }
            let c = Client(h);
            let mut server = 0u32;
            if unsafe { GetNamedPipeServerProcessId(h, &mut server) } == 0 {
                return Err(5);
            }
            let mine = own_exe().ok_or(5u32)?;
            let theirs = image_of(server).ok_or(EXIT_NO_REACH)?;
            return if same_file(&mine, &theirs) { Ok(c) } else { Err(5) };
        }
        Err(5)
    }
}

#[cfg(windows)]
pub use sys::{Client, connect, elevated, listen, own_exe, same_file, serve};

/// The helper's whole life (`VibeLink.exe --capture <ifIndex> <pipe>`): the exit code.
/// 2: bad arguments, 3: not elevated, 4: the hard limit, 5: the pipe or its server was wrong,
/// 6 (`EXIT_NO_REACH`): the app's process could not be opened to check it (another account's
/// administrator, kept out), before anything was captured.
#[cfg(windows)]
pub fn run_capture(args: &[String]) -> i32 {
    let Some((if_index, pipe)) = parse_args(args) else { return 2 };
    if !elevated() {
        return 3;
    }
    std::thread::spawn(|| {
        std::thread::sleep(HARD_LIMIT);
        // SAFETY: ends this process; the OS closes Pktmon's handles with it.
        unsafe { windows_sys::Win32::System::Threading::ExitProcess(4) };
    });
    let client = match connect(&pipe) {
        Ok(c) => c,
        Err(code) => return code as i32,
    };
    if !client.send(&Msg::Hello { pid: std::process::id() }) {
        return 5;
    }
    crate::capture::run(if_index, &client);
    0
}
