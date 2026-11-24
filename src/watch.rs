//! Network changes: `NotifyIpInterfaceChange` and `NotifyUnicastIpAddressChange` (a cable in or
//! out, a DHCP lease, Wi-Fi joining), each change handed to `on_change` on the system's thread
//! with the interface it is about (`Change`). The controller debounces them (2 s) into one new run
//! and looks at none of that; the command line's `watch` (cli.rs) uses the interface to tell its
//! own adapter's link going down and up. Unregistered on drop.

#![cfg(windows)]

use std::ffi::c_void;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{CancelMibChangeNotify2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyUnicastIpAddressChange};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

/// What changed, as the notification's row says it. Windows fills only the family, the LUID and
/// the interface index of an interface row for sure (Microsoft's docs for
/// NotifyIpInterfaceChange), so the index is all that travels: whoever needs the link's state
/// reads it afresh. 0 when the row was missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// An interface's row changed (connected, disconnected, its settings).
    Interface { index: u32 },
    /// One of an interface's unicast addresses came, went or changed (a DHCP lease, SLAAC).
    Address { index: u32 },
}

type Callback = Box<dyn Fn(Change) + Send + Sync>;

pub struct Watch {
    handles: Vec<HANDLE>,
    // Boxed twice so the pointer the system holds stays put.
    _cb: Box<Callback>,
}

fn changed(ctx: *const c_void, kind: MIB_NOTIFICATION_TYPE, change: Change) {
    // MibInitialNotification (3) is the registration's own call: not a change.
    if kind != 3 && !ctx.is_null() {
        // SAFETY: `ctx` is the boxed callback, alive until the handles are cancelled.
        unsafe { (*(ctx as *const Callback))(change) };
    }
}

unsafe extern "system" fn on_iface(ctx: *const c_void, row: *const MIB_IPINTERFACE_ROW, kind: MIB_NOTIFICATION_TYPE) {
    // SAFETY: Windows hands a row for this call (null for some kinds), read once here.
    let index = if row.is_null() { 0 } else { unsafe { (*row).InterfaceIndex } };
    changed(ctx, kind, Change::Interface { index });
}

unsafe extern "system" fn on_addr(ctx: *const c_void, row: *const MIB_UNICASTIPADDRESS_ROW, kind: MIB_NOTIFICATION_TYPE) {
    // SAFETY: as above.
    let index = if row.is_null() { 0 } else { unsafe { (*row).InterfaceIndex } };
    changed(ctx, kind, Change::Address { index });
}

impl Watch {
    pub fn start(on_change: Callback) -> Watch {
        let cb: Box<Callback> = Box::new(on_change);
        let ctx = &*cb as *const Callback as *const c_void;
        let mut handles = Vec::new();
        let mut h: HANDLE = std::ptr::null_mut();
        // SAFETY: the callback has the documented signature; `ctx` outlives the registration.
        if unsafe { NotifyIpInterfaceChange(AF_UNSPEC, Some(on_iface), ctx, false, &mut h) } == 0 {
            handles.push(h);
        }
        let mut h: HANDLE = std::ptr::null_mut();
        // SAFETY: as above.
        if unsafe { NotifyUnicastIpAddressChange(AF_UNSPEC, Some(on_addr), ctx, false, &mut h) } == 0 {
            handles.push(h);
        }
        Watch { handles, _cb: cb }
    }

    /// Whether Windows took both registrations (a watch that gets no notice still checks on its
    /// clock).
    pub fn registered(&self) -> bool {
        self.handles.len() == 2
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        for h in &self.handles {
            // SAFETY: registered in `start`; this waits for a running callback to finish.
            unsafe { CancelMibChangeNotify2(*h) };
        }
    }
}
