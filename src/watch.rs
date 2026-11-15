//! Network changes: `NotifyIpInterfaceChange` and `NotifyUnicastIpAddressChange` (a cable in or
//! out, a DHCP lease, Wi-Fi joining), each change handed to `on_change` on the system's thread.
//! The controller debounces them (2 s) into one new run. Unregistered on drop.

#![cfg(windows)]

use std::ffi::c_void;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::IpHelper::{CancelMibChangeNotify2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyUnicastIpAddressChange};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

type Callback = Box<dyn Fn() + Send + Sync>;

pub struct Watch {
    handles: Vec<HANDLE>,
    // Boxed twice so the pointer the system holds stays put.
    _cb: Box<Callback>,
}

fn changed(ctx: *const c_void, kind: MIB_NOTIFICATION_TYPE) {
    // MibInitialNotification (3) is the registration's own call: not a change.
    if kind != 3 && !ctx.is_null() {
        // SAFETY: `ctx` is the boxed callback, alive until the handles are cancelled.
        unsafe { (*(ctx as *const Callback))() };
    }
}

unsafe extern "system" fn on_iface(ctx: *const c_void, _row: *const MIB_IPINTERFACE_ROW, kind: MIB_NOTIFICATION_TYPE) {
    changed(ctx, kind);
}

unsafe extern "system" fn on_addr(ctx: *const c_void, _row: *const MIB_UNICASTIPADDRESS_ROW, kind: MIB_NOTIFICATION_TYPE) {
    changed(ctx, kind);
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
}

impl Drop for Watch {
    fn drop(&mut self) {
        for h in &self.handles {
            // SAFETY: registered in `start`; this waits for a running callback to finish.
            unsafe { CancelMibChangeNotify2(*h) };
        }
    }
}
