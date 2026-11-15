//! The helper's capture (elevated, no window): Pktmon on one adapter's miniport, filtered to
//! LLDP (EtherType 0x88CC) and CDP (destination 01-00-0C-CC-CC-CC), received frames only,
//! forwarded raw over the pipe when they are real LLDP or CDP sent to their group addresses, a few per sender (`Budget`, SNB1, RW5, APC4). Every Pktmon handle is closed on every way out (`Session`'s
//! Drop), and the frames' shared buffer outlives the stream that writes into it.

#![cfg(windows)]

use crate::helper::{Budget, Client, LISTEN, MAX_FRAME, Msg, done, stage};
use crate::pktmon::{self, Api, Constraint, DataDescriptor, Handle, StreamConfig};
use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What the stream's callbacks hand over (on Pktmon's thread).
#[derive(Default)]
struct Shared {
    frames: Mutex<Queue>,
    /// A fatal stream error's reason (0 none).
    fatal: AtomicU32,
}

/// The stream's `user_context`: a reference of its own to `s`, never given back, so `Shared`
/// outlives every callback, even one Pktmon is still running or has yet to run after
/// `PacketMonitorCloseRealtimeStream` returns (FA1). The API reference does not say that close
/// waits for in-flight callbacks, so nothing here relies on it: one `Shared` (at most 32 queued
/// frames, the budget's cap) leaks per capture, and the helper captures once and exits.
fn callback_context(s: &Arc<Shared>) -> *mut c_void {
    Arc::into_raw(Arc::clone(s)) as *mut c_void
}

unsafe extern "system" fn on_data(ctx: *mut c_void, d: *const DataDescriptor) {
    if ctx.is_null() || d.is_null() {
        return;
    }
    // SAFETY: `ctx` is a `Shared` whose callback reference is never released (`callback_context`); `d` is Pktmon's descriptor for this
    // callback, its `data` valid for `data_size` bytes during it.
    let (s, d) = unsafe { (&*(ctx as *const Shared), &*d) };
    if d.data.is_null() {
        return;
    }
    let all = unsafe { std::slice::from_raw_parts(d.data, d.data_size as usize) };
    let md = all.get(d.metadata_offset as usize..).unwrap_or(&[]);
    let Some((dir, ty)) = pktmon::meta(md) else { return };
    if !pktmon::inbound(dir) || ty != pktmon::PAYLOAD_ETHERNET {
        return;
    }
    let start = d.packet_offset as usize;
    let end = start.saturating_add(d.packet_length as usize).min(all.len());
    let Some(pkt) = all.get(start..end) else { return };
    queue(s, pkt);
}

/// The frames waiting for the loop in `run`, and the budget that let them in.
#[derive(Default)]
struct Queue {
    budget: Budget,
    frames: Vec<Vec<u8>>,
}

/// One received frame into the queue, if the budget lets it in (SNB1, RW5, APC4): only real LLDP
/// and CDP to their group addresses, a few per sender. Counted here, on Pktmon's thread, so a
/// flood between two of the loop's reads never takes the place of the switch's frame; the
/// budget holds the queue to `MAX_FRAMES` in all.
fn queue(s: &Shared, pkt: &[u8]) {
    if let Ok(mut q) = s.frames.lock()
        && q.budget.admit(pkt)
    {
        q.frames.push(pkt[..pkt.len().min(MAX_FRAME)].to_vec());
    }
}

unsafe extern "system" fn on_event(ctx: *mut c_void, info: *const c_void, kind: i32) {
    // PacketMonitorStreamEventFatalError = 2: STOP_INFO_OUT { BOOLEAN IsFatalError; DWORD Reason }.
    if ctx.is_null() || kind != 2 {
        return;
    }
    let s = unsafe { &*(ctx as *const Shared) };
    let reason = if info.is_null() { 1 } else { unsafe { std::ptr::read_unaligned((info as *const u8).add(4) as *const u32) } };
    s.fatal.store(reason.max(1), Ordering::SeqCst);
}

/// Pktmon's handles, closed in reverse order whatever happens.
struct Session<'a> {
    api: &'a Api,
    pm: Handle,
    session: Handle,
    stream: Handle,
    active: bool,
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        // SAFETY: each handle was made by this API and is closed once, deactivation first.
        unsafe {
            if self.active {
                (self.api.set_session_active)(self.session, 0);
            }
            if !self.session.is_null() {
                (self.api.close_session_handle)(self.session);
            }
            if !self.stream.is_null() {
                (self.api.close_realtime_stream)(self.stream);
            }
            if !self.pm.is_null() {
                (self.api.uninitialize)(self.pm);
            }
        }
    }
}

fn fail(c: &Client, st: u8, code: i32) {
    c.send(&Msg::Error { stage: st, code: code as u32 });
}

/// Capture on interface `if_index` until 65 s, the app's stop or a broken pipe.
pub fn run(if_index: u32, c: &Client) {
    let Ok(row) = crate::adapter::if_row(if_index) else { return fail(c, stage::ADAPTER, 0) };
    if row.PhysicalAddressLength != 6 {
        return fail(c, stage::ADAPTER, 0);
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&row.PhysicalAddress[..6]);
    let desc_len = row.Description.iter().position(|&u| u == 0).unwrap_or(row.Description.len());
    let desc = String::from_utf16_lossy(&row.Description[..desc_len]);
    let Some(api) = pktmon::load() else { return fail(c, stage::LOAD, 0) };
    // The callbacks' reference is never given back (`callback_context`, FA1), so they never see it gone.
    let shared = Arc::new(Shared::default());
    let mut s = Session { api: &api, pm: std::ptr::null_mut(), session: std::ptr::null_mut(), stream: std::ptr::null_mut(), active: false };
    // SAFETY (this block): every call is Pktmon's documented API with handles it made and
    // structs laid out as its reference declares them.
    unsafe {
        let hr = (api.initialize)(pktmon::API_VERSION_1_0, std::ptr::null_mut(), &mut s.pm);
        if hr != 0 {
            return fail(c, stage::INITIALIZE, hr);
        }
        let (spec_buf, listed) = match pktmon::enumerate(&api, s.pm) {
            Ok(x) => x,
            Err(hr) => return fail(c, stage::SOURCES, hr),
        };
        let sources: Vec<pktmon::Source> = listed.iter().map(|(src, _)| src.clone()).collect();
        // Not found: how many sources Pktmon listed says whether the list was read at all.
        let Some(index) = pktmon::pick_source(&sources, mac, &desc) else { return fail(c, stage::NO_SOURCE, sources.len() as i32) };
        let Some(&(_, spec)) = listed.iter().find(|(src, _)| src.index == index) else { return fail(c, stage::NO_SOURCE, 0) };
        let name = crate::host::wide("VibeLink");
        let hr = (api.create_live_session)(s.pm, name.as_ptr(), &mut s.session);
        if hr != 0 {
            return fail(c, stage::SESSION, hr);
        }
        let hr = (api.add_single_data_source)(s.session, spec);
        drop(spec_buf);
        if hr != 0 {
            return fail(c, stage::ADD_SOURCE, hr);
        }
        // LLDP by EtherType, in both byte orders (the reference does not say which the field
        // takes; the wrong one matches nothing real), and CDP by its destination MAC.
        for k in [Constraint::ether_type("LLDP", 0x88CC), Constraint::ether_type("LLDP", 0xCC88), Constraint::dest_mac("CDP", crate::frame::CISCO_MULTICAST)] {
            let hr = (api.add_capture_constraint)(s.session, &k);
            if hr != 0 {
                return fail(c, stage::CONSTRAINT, hr);
            }
        }
        let cfg = StreamConfig {
            user_context: callback_context(&shared),
            event_callback: Some(on_event),
            data_callback: Some(on_data),
            buffer_size_multiplier: 1,
            truncation_size: MAX_FRAME as u16,
        };
        let hr = (api.create_realtime_stream)(s.pm, &cfg, &mut s.stream);
        if hr != 0 {
            return fail(c, stage::STREAM, hr);
        }
        let hr = (api.attach_output)(s.session, s.stream);
        if hr != 0 {
            return fail(c, stage::ATTACH, hr);
        }
        let hr = (api.set_session_active)(s.session, 1);
        if hr != 0 {
            return fail(c, stage::ACTIVATE, hr);
        }
        s.active = true;
    }
    if !c.send(&Msg::Started) {
        return;
    }
    let t0 = Instant::now();
    loop {
        // No early stop on a used-up budget (RW5): the Listen runs its 65 s.
        let batch: Vec<Vec<u8>> = shared.frames.lock().map(|mut q| std::mem::take(&mut q.frames)).unwrap_or_default();
        for raw in batch {
            if !c.send(&Msg::Frame { raw }) {
                return;
            }
        }
        let fatal = shared.fatal.load(Ordering::SeqCst);
        if fatal != 0 {
            return fail(c, stage::STREAM_FAILED, fatal as i32);
        }
        match c.poll_stop() {
            None => return, // the app is gone
            Some(true) => {
                c.send(&Msg::Done { reason: done::STOP });
                return;
            }
            Some(false) => {}
        }
        if t0.elapsed() >= LISTEN {
            c.send(&Msg::Done { reason: done::TIME });
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}
