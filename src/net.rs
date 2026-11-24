//! The outside world behind one trait, so the window tests run on a scripted network
//! (`fake.rs`) and the app on the real one (`System`). Each call is one layer's read or probe;
//! the controller runs them off the UI thread, in parallel where they do not depend on each
//! other, and every answer carries its run's seq.

use crate::adapter::{self, Adapter, Medium};
use crate::dns::{self, Answer};
use crate::gateway::{self, Echo};
use crate::helper::CapEvent;
use crate::http;
use crate::layers::{Basics, DnsRead, GwProbe, GwRead, NetRead, TimeRead};
use crate::sntp;
use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

pub trait Net: Send + Sync {
    /// Every adapter, unfiltered (the controller offers `adapter::offerable` of them).
    fn adapters(&self) -> Result<Vec<Adapter>, String>;
    /// The interface of the default route.
    fn best_interface(&self) -> Option<u32>;
    /// Link, Wi-Fi, addressing and routes of `a` (`all`: to name other adapters' routes).
    fn basics(&self, a: &Adapter, all: &[Adapter]) -> Basics;
    fn gateway(&self, b: &Basics) -> GwRead;
    fn dns(&self, b: &Basics) -> DnsRead;
    fn time(&self) -> TimeRead;
    fn internet(&self, v6: bool) -> NetRead;
    /// One Listen on interface `if_index`, start to end, on the calling worker thread.
    fn listen(&self, if_index: u32, hwnd: isize, stop: Arc<AtomicBool>, emit: &dyn Fn(CapEvent));
}

/// The real network.
pub struct System;

pub const PINGS: usize = 5;

impl Net for System {
    fn adapters(&self) -> Result<Vec<Adapter>, String> {
        adapter::adapters()
    }

    fn best_interface(&self) -> Option<u32> {
        adapter::best_interface()
    }

    fn basics(&self, a: &Adapter, all: &[Adapter]) -> Basics {
        read_basics(a, all, true)
    }

    fn gateway(&self, b: &Basics) -> GwRead {
        let Ok(r) = &b.ip else { return GwRead::default() };
        let src = b.v4().map(|(a, _)| a);
        let v4 = match (r.gateways4.first(), src) {
            (Some(&g), Some(src)) => {
                let arp = Some(gateway::arp(g, src));
                Some(GwProbe { addr: IpAddr::V4(g), arp, echoes: pings(IpAddr::V4(g), 0) })
            }
            _ => None,
        };
        let v6 = r.gateways6.first().map(|&g| GwProbe { addr: IpAddr::V6(g), arp: None, echoes: pings(IpAddr::V6(g), r.scope6) });
        GwRead { v4, v6 }
    }

    fn dns(&self, b: &Basics) -> DnsRead {
        let servers: Vec<IpAddr> = b.ip.as_ref().map(|r| r.dns.clone()).unwrap_or_default();
        let scope = b.ip.as_ref().map(|r| r.scope6).unwrap_or(0);
        let index = b.adapter.index;
        let ask = move |ip: IpAddr| {
            let sa = match ip {
                IpAddr::V4(v4) => SocketAddr::V4(SocketAddrV4::new(v4, 53)),
                IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, 53, 0, if crate::ip::is_link_local6(&v6) { scope } else { 0 })),
            };
            dns::ask(sa, dns::PROBE_NAME, Duration::from_secs(2), 2)
        };
        // Every server, the reference and Windows' resolver at once.
        let handles: Vec<_> = servers.iter().take(8).map(|&s| std::thread::spawn(move || (s, ask(s)))).collect();
        let reference = std::thread::spawn(move || ask(IpAddr::V4(dns::REFERENCE)));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(dns::system(dns::PROBE_NAME, index));
        });
        let system = rx.recv_timeout(Duration::from_secs(6)).unwrap_or_else(|_| Err("Windows' resolver did not answer within 6 s".into()));
        let servers = handles.into_iter().filter_map(|h| h.join().ok()).collect();
        let reference = reference.join().unwrap_or(Answer::Failed("not asked".into()));
        DnsRead { servers, system, reference }
    }

    fn time(&self) -> TimeRead {
        let (ty, server) = sntp::w32time();
        let source = sntp::source(ty.as_deref(), server.as_deref());
        let reply = sntp::ask(&source.server, Duration::from_secs(2));
        TimeRead { source, reply }
    }

    fn internet(&self, v6: bool) -> NetRead {
        let h6 = v6.then(|| std::thread::spawn(|| http::check(http::HOST6, true)));
        let v4 = http::check(http::HOST4, false);
        NetRead { v4, v6: h6.and_then(|h| h.join().ok()) }
    }

    fn listen(&self, if_index: u32, hwnd: isize, stop: Arc<AtomicBool>, emit: &dyn Fn(CapEvent)) {
        crate::helper::listen(if_index, hwnd, stop, emit)
    }
}

/// The basics of `a` as `System::basics` reads them (the window always with `wlan`). The command
/// line's location gate (cli.rs) passes `wlan: false` when Windows' location consent says no:
/// then no WLAN call is made at all and a Wi-Fi adapter's Wi-Fi read is `Denied`, the answer
/// Windows itself gives then.
pub fn read_basics(a: &Adapter, all: &[Adapter], wlan: bool) -> Basics {
    let link = adapter::link(a);
    let wifi = (a.medium == Medium::WiFi).then(|| if wlan { crate::wifi::read(&a.guid) } else { crate::wifi::Wifi::Denied });
    let ip = crate::ip::read(a.index, &a.guid);
    let routes = crate::ip::default_routes();
    let own_metric = routes.iter().filter(|(i, h, _)| *i == a.index && h.is_ipv4()).map(|(_, _, m)| *m).min();
    let other_routes = routes
        .iter()
        .filter(|(i, h, _)| *i != a.index && h.is_ipv4())
        .map(|(i, h, m)| (all.iter().find(|x| x.index == *i).map_or_else(|| format!("interface {i}"), |x| x.name.clone()), *h, *m))
        .collect();
    Basics { adapter: a.clone(), link, wifi, ip, nic_vlan: adapter::nic_vlan(&a.guid), other_routes, own_metric }
}

/// Five echoes, a second each at most, 200 ms apart.
fn pings(ip: IpAddr, scope: u32) -> Vec<Echo> {
    let mut v = Vec::with_capacity(PINGS);
    for i in 0..PINGS {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(200));
        }
        v.push(gateway::ping(ip, scope, 1000));
    }
    v
}
