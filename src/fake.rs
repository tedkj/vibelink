//! A scripted network for the window tests and the snapshots: an office jack (Ethernet at
//! 1 Gbps on a Cisco port, DHCP, a gateway, DNS, NTP, the internet) and a Wi-Fi card. Every
//! answer can be changed between runs; every question is logged. In the library (not under
//! `cfg(test)`) so the window tests, a separate crate, drive the real controller with it; LTO
//! drops it from the exe.

use crate::adapter::{Adapter, Duplex, LinkRead, Medium};
use crate::dns::{self, Answer, Reply as DnsReply};
use crate::gateway::{Arp, Echo};
use crate::helper::CapEvent;
use crate::http::Outcome;
use crate::ip::{Dad, IpRead, V4, V6};
use crate::layers::{Basics, DnsRead, GwProbe, GwRead, NetRead, TimeRead};
use crate::net::Net;
use crate::sntp::{Reply, Source};
use crate::wifi::{Wifi, WifiInfo};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

pub const ETH_GUID: &str = "{00000000-5E00-4053-A001-000000000005}";
pub const WIFI_GUID: &str = "{00000000-5E00-4053-A001-000000000002}";

pub struct FakeNet {
    pub adapters: Mutex<Result<Vec<Adapter>, String>>,
    pub best: Mutex<Option<u32>>,
    /// By adapter GUID.
    pub basics: Mutex<HashMap<String, Basics>>,
    pub gw: Mutex<GwRead>,
    pub dns: Mutex<DnsRead>,
    pub time: Mutex<TimeRead>,
    pub net: Mutex<NetRead>,
    /// Every question, in order ("basics Ethernet", "dns", "listen 16").
    pub asked: Mutex<Vec<String>>,
    /// The stop flag of the last Listen.
    pub last_stop: Mutex<Option<Arc<AtomicBool>>>,
}

fn ip4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

pub fn ethernet() -> Adapter {
    Adapter {
        index: 16,
        guid: ETH_GUID.into(),
        name: "Ethernet".into(),
        desc: "Intel(R) Ethernet Connection (17) I219-LM".into(),
        medium: Medium::Ethernet,
        mac: Some([0x50, 0xEB, 0xF6, 0x00, 0x53, 0x01]),
        hardware: true,
        up: true,
        speed: Some(1_000_000_000),
    }
}

pub fn wifi_adapter() -> Adapter {
    Adapter {
        index: 5,
        guid: WIFI_GUID.into(),
        name: "Wi-Fi".into(),
        desc: "Intel(R) Wi-Fi 6E AX210 160MHz".into(),
        medium: Medium::WiFi,
        mac: Some([0x10, 0x3D, 0x1C, 0x00, 0x53, 0x02]),
        hardware: true,
        up: true,
        speed: Some(1_201_000_000),
    }
}

pub fn link_up(speed: u64, duplex: Duplex) -> LinkRead {
    LinkRead { connected: Ok(Some(true)), rx_bps: Some(speed), tx_bps: Some(speed), duplex: Ok(duplex), max_bps: Ok(Some(1_000_000_000)), autoneg: Some(true), mtu: Some(1500) }
}

pub fn link_down() -> LinkRead {
    LinkRead { connected: Ok(Some(false)), rx_bps: None, tx_bps: None, duplex: Ok(Duplex::Unknown), max_bps: Ok(Some(1_000_000_000)), autoneg: None, mtu: Some(1500) }
}

pub fn office_ip() -> IpRead {
    IpRead {
        v4: vec![V4 { addr: ip4("10.20.30.41"), prefix: 24, origin: 3, dad: Dad::Preferred }],
        v6: vec![
            V6 { addr: "2001:db8:20:30:8d1:9e2f:3a4b:5c6d".parse().unwrap(), prefix: 64, prefix_origin: 4, suffix_origin: 5, dad: Dad::Preferred, valid: 86_400, preferred: 14_400 },
            V6 { addr: "fe80::52eb:f6ff:fe00:5301".parse().unwrap(), prefix: 64, prefix_origin: 2, suffix_origin: 4, dad: Dad::Preferred, valid: u32::MAX, preferred: u32::MAX },
        ],
        dhcp_enabled: true,
        ipv6_enabled: true,
        dhcp_server: Some(ip4("10.20.0.10")),
        lease: Some((1_792_600_000, 1_792_600_000 + 8 * 86_400)),
        gateways4: vec![ip4("10.20.30.1")],
        gateways6: vec!["fe80::1".parse().unwrap()],
        dhcpv6_server: None,
        dns: vec![IpAddr::V4(ip4("10.20.0.53")), IpAddr::V4(ip4("10.20.0.54"))],
        dns_suffix: "corp.example.net".into(),
        scope6: 16,
        other_defaults: vec![],
    }
}

pub fn wifi_info() -> WifiInfo {
    WifiInfo { ssid: "CORP-GUEST".into(), bssid: [0x00, 0x0B, 0x86, 0x00, 0x53, 0x50], phy: 10, auth: 9, cipher: 4, rx_kbps: 1_201_000, tx_kbps: 865_000, quality: 88, rssi: Some(-54), channel: Some(36), freq_khz: Some(5_180_000) }
}

pub fn ok_answer(ms: u32) -> Answer {
    Answer::Reply { reply: DnsReply { rcode: 0, addrs: vec![dns::PROBE_ADDR], truncated: false }, us: ms * 1000, tries: 1 }
}

pub fn gw_ok() -> GwRead {
    GwRead {
        v4: Some(GwProbe { addr: IpAddr::V4(ip4("10.20.30.1")), arp: Some(Ok(Arp::Answered([0x70, 0x18, 0xA7, 0x55, 0x12, 0x80]))), echoes: vec![Echo::Reply(820), Echo::Reply(760), Echo::Reply(910), Echo::Reply(700), Echo::Reply(800)] }),
        v6: Some(GwProbe { addr: "fe80::1".parse().unwrap(), arp: None, echoes: vec![Echo::Reply(900); 5] }),
    }
}

pub fn dns_ok() -> DnsRead {
    DnsRead { servers: vec![(IpAddr::V4(ip4("10.20.0.53")), ok_answer(4)), (IpAddr::V4(ip4("10.20.0.54")), ok_answer(6))], system: Ok((vec![IpAddr::V4(dns::PROBE_ADDR)], 9_000)), reference: ok_answer(11) }
}

pub fn time_ok() -> TimeRead {
    TimeRead { source: Source { server: "ntp.corp.example.net".into(), why: "Windows Time's NTP server".into() }, reply: Ok(Reply::Time { offset: 0.012, delay: 0.004, stratum: 2, leap: 0, refid: "10.20.0.1".into() }) }
}

impl FakeNet {
    /// The office jack, all well, and the Wi-Fi card beside it.
    pub fn office() -> FakeNet {
        let eth = ethernet();
        let wifi = wifi_adapter();
        let mut basics = HashMap::new();
        basics.insert(
            ETH_GUID.to_string(),
            Basics { adapter: eth.clone(), link: link_up(1_000_000_000, Duplex::Full), wifi: None, ip: Ok(office_ip()), nic_vlan: None, other_routes: vec![("Wi-Fi".into(), IpAddr::V4(ip4("192.168.1.1")), 50)], own_metric: Some(25) },
        );
        let mut wip = office_ip();
        wip.v4 = vec![V4 { addr: ip4("192.168.1.91"), prefix: 24, origin: 3, dad: Dad::Preferred }];
        wip.gateways4 = vec![ip4("192.168.1.1")];
        wip.dhcp_server = Some(ip4("192.168.1.1"));
        wip.dns = vec![IpAddr::V4(ip4("192.168.1.1"))];
        wip.v6.clear();
        wip.gateways6.clear();
        wip.dns_suffix.clear();
        basics.insert(
            WIFI_GUID.to_string(),
            Basics {
                adapter: wifi.clone(),
                link: LinkRead { rx_bps: Some(1_201_000_000), tx_bps: Some(865_000_000), duplex: Ok(Duplex::Half), ..link_up(0, Duplex::Half) },
                wifi: Some(Wifi::Connected(wifi_info())),
                ip: Ok(wip),
                nic_vlan: None,
                other_routes: vec![("Ethernet".into(), IpAddr::V4(ip4("10.20.30.1")), 25)],
                own_metric: Some(50),
            },
        );
        FakeNet {
            adapters: Mutex::new(Ok(vec![eth, wifi])),
            best: Mutex::new(Some(16)),
            basics: Mutex::new(basics),
            gw: Mutex::new(gw_ok()),
            dns: Mutex::new(dns_ok()),
            time: Mutex::new(time_ok()),
            net: Mutex::new(NetRead { v4: Outcome::Online { ms: 23 }, v6: Some(Outcome::Online { ms: 26 }) }),
            asked: Mutex::new(Vec::new()),
            last_stop: Mutex::new(None),
        }
    }

    /// Change the basics of one adapter.
    pub fn with_basics(&self, guid: &str, f: impl FnOnce(&mut Basics)) {
        let mut m = self.basics.lock().unwrap();
        if let Some(b) = m.get_mut(guid) {
            f(b);
        }
    }

    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    fn log(&self, s: String) {
        self.asked.lock().unwrap().push(s);
    }
}

impl Net for FakeNet {
    fn adapters(&self) -> Result<Vec<Adapter>, String> {
        self.log("adapters".into());
        self.adapters.lock().unwrap().clone()
    }

    fn best_interface(&self) -> Option<u32> {
        *self.best.lock().unwrap()
    }

    fn basics(&self, a: &Adapter, _all: &[Adapter]) -> Basics {
        self.log(format!("basics {}", a.name));
        let m = self.basics.lock().unwrap();
        match m.get(&a.guid) {
            Some(b) => b.clone(),
            None => Basics { adapter: a.clone(), link: link_down(), wifi: None, ip: Err("the adapter is gone (removed or disabled)".into()), nic_vlan: None, other_routes: vec![], own_metric: None },
        }
    }

    /// The scripted answers, for this adapter's own gateway address.
    fn gateway(&self, b: &Basics) -> GwRead {
        self.log("gateway".into());
        let mut g = self.gw.lock().unwrap().clone();
        if let (Some(p), Some(gw)) = (g.v4.as_mut(), b.ip.as_ref().ok().and_then(|r| r.gateways4.first())) {
            p.addr = IpAddr::V4(*gw);
        }
        g
    }

    fn dns(&self, _b: &Basics) -> DnsRead {
        self.log("dns".into());
        self.dns.lock().unwrap().clone()
    }

    fn time(&self) -> TimeRead {
        self.log("time".into());
        self.time.lock().unwrap().clone()
    }

    fn internet(&self, v6: bool) -> NetRead {
        self.log(format!("internet v6={v6}"));
        let mut n = self.net.lock().unwrap().clone();
        if !v6 {
            n.v6 = None;
        }
        n
    }

    fn listen(&self, if_index: u32, _hwnd: isize, stop: Arc<AtomicBool>, _emit: &dyn Fn(CapEvent)) {
        self.log(format!("listen {if_index}"));
        *self.last_stop.lock().unwrap() = Some(stop);
    }
}
