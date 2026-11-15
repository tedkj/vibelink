//! The layers, top down: what each one read, and what that means. The reads are plain data (the
//! system fills them, the tests script them); `eval_*` turn them into a `Layer`: a state, the
//! row's one-line finding, the sentence the verdict may use, and every field for the detail
//! panel and the report. Pure: no system calls, no clock (the caller hands both in).

use crate::adapter::{Adapter, Duplex, LinkRead, Medium, speed_text};
use crate::dns::{self, Answer};
use crate::gateway::{Arp, Echo};
use crate::http::{self, Outcome};
use crate::ip::{self, Dad, IpRead};
use crate::sntp::{self, Reply, Source};
use crate::text::{clean, mac_text};
use crate::wifi::{self, Wifi};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LayerId {
    Link,
    Switch,
    Wifi,
    Ip,
    Ipv6,
    Gateway,
    Dns,
    Time,
    Internet,
}

impl LayerId {
    pub fn name(self) -> &'static str {
        match self {
            LayerId::Link => "Link",
            LayerId::Switch => "Switch",
            LayerId::Wifi => "Wi-Fi",
            LayerId::Ip => "IPv4",
            LayerId::Ipv6 => "IPv6",
            LayerId::Gateway => "Gateway",
            LayerId::Dns => "DNS",
            LayerId::Time => "Time",
            LayerId::Internet => "Internet",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Checking,
    Ok,
    /// A fact, neither good nor bad ("No IPv6 router on this link").
    Info,
    Warn,
    Fail,
    /// Could not be read or asked: its own answer, never "ok".
    Unknown,
    /// Not asked, because a layer below already failed (no link, no address).
    Skipped,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pair {
    pub key: String,
    pub value: String,
    pub mono: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    pub title: String,
    pub pairs: Vec<Pair>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Settings > Privacy & security > Location.
    LocationSettings,
    /// A captive portal's sign-in page (an http(s) URL `http::safe_url` let through).
    OpenPortal(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layer {
    pub id: LayerId,
    pub state: State,
    /// The row's finding, one line.
    pub line: String,
    /// The row's short value at the right ("1 Gbps", "12 ms").
    pub value: String,
    /// The verdict's sentence: what is broken (Fail), the warning (Warn), why it is unknown.
    pub say: Option<String>,
    /// Longer words for the detail panel's top.
    pub notes: Vec<String>,
    pub sections: Vec<Section>,
    pub action: Option<Action>,
}

impl Layer {
    pub fn new(id: LayerId, state: State, line: impl Into<String>) -> Layer {
        Layer { id, state, line: line.into(), value: String::new(), say: None, notes: Vec::new(), sections: Vec::new(), action: None }
    }

    pub fn checking(id: LayerId) -> Layer {
        Layer::new(id, State::Checking, "Checking…")
    }

    pub fn skipped(id: LayerId, why: &str) -> Layer {
        Layer::new(id, State::Skipped, format!("Not checked: {why}"))
    }

    fn with(mut self, state: State, say: impl Into<String>) -> Layer {
        self.state = state;
        self.say = Some(say.into());
        self
    }

    fn section(&mut self, title: &str, pairs: Vec<Pair>) {
        if !pairs.is_empty() {
            self.sections.push(Section { title: title.into(), pairs });
        }
    }
}

fn kv(k: &str, v: impl Into<String>) -> Pair {
    Pair { key: k.into(), value: v.into(), mono: false }
}

fn km(k: &str, v: impl Into<String>) -> Pair {
    Pair { key: k.into(), value: v.into(), mono: true }
}

/// Local time for Unix seconds ("2026-10-22 14:02"), handed in by the caller.
pub type Clock<'a> = &'a dyn Fn(i64) -> String;

/// "1.2 ms", "0.31 ms", "14 ms".
pub fn ms_text(us: u32) -> String {
    let ms = us as f64 / 1000.0;
    if ms < 1.0 {
        format!("{ms:.2} ms")
    } else if ms < 10.0 {
        format!("{ms:.1} ms")
    } else {
        format!("{} ms", ms.round() as u64)
    }
}

/// "23 h", "45 min", "3 days".
pub fn span_text(secs: i64) -> String {
    let s = secs.max(0);
    if s >= 2 * 86_400 {
        format!("{} days", s / 86_400)
    } else if s >= 3600 {
        format!("{} h", s / 3600)
    } else if s >= 60 {
        format!("{} min", s / 60)
    } else {
        format!("{s} s")
    }
}

// ---------- what the system read ----------

/// The fast reads, done first: the adapter, its link, Wi-Fi, addressing.
#[derive(Clone, Debug, PartialEq)]
pub struct Basics {
    pub adapter: Adapter,
    pub link: LinkRead,
    pub wifi: Option<Wifi>,
    pub ip: Result<IpRead, String>,
    /// The VLAN ID set in the NIC's driver, if any.
    pub nic_vlan: Option<u16>,
    /// Other adapters' default routes: (adapter name, next hop, metric), and this one's metric.
    pub other_routes: Vec<(String, IpAddr, u32)>,
    pub own_metric: Option<u32>,
}

impl Basics {
    pub fn link_up(&self) -> bool {
        matches!(self.link.connected, Ok(Some(true)))
    }

    /// The first usable IPv4 address (not a duplicate, not 169.254.x.x) and its prefix.
    pub fn v4(&self) -> Option<(std::net::Ipv4Addr, u8)> {
        let r = self.ip.as_ref().ok()?;
        r.v4.iter().find(|a| !ip::is_apipa(a.addr) && a.dad != Dad::Duplicate && a.dad != Dad::Invalid).map(|a| (a.addr, a.prefix))
    }

    pub fn has_global6(&self) -> bool {
        self.ip.as_ref().is_ok_and(|r| r.v6.iter().any(|a| ip::is_global6(&a.addr) && a.usable()))
    }

    /// The adapter is gone (unplugged, disabled) between the listing and the read.
    pub fn gone(&self) -> bool {
        let gone = |e: &String| e.contains("gone");
        matches!(&self.link.connected, Err(e) if gone(e)) || matches!(&self.ip, Err(e) if gone(e))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GwProbe {
    pub addr: IpAddr,
    pub arp: Option<Result<Arp, String>>,
    pub echoes: Vec<Echo>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GwRead {
    pub v4: Option<GwProbe>,
    pub v6: Option<GwProbe>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRead {
    pub servers: Vec<(IpAddr, Answer)>,
    pub system: Result<(Vec<IpAddr>, u32), String>,
    pub reference: Answer,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TimeRead {
    pub source: Source,
    pub reply: Result<Reply, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetRead {
    pub v4: Outcome,
    pub v6: Option<Outcome>,
}

// ---------- Link ----------

pub fn eval_link(b: &Basics) -> Layer {
    let a = &b.adapter;
    let l = &b.link;
    let wifi = a.medium == Medium::WiFi;
    let mut out = Layer::new(LayerId::Link, State::Ok, "");
    let maker = a.mac.map(|m| crate::oui::lookup(&m).short()).filter(|m| !m.is_empty());
    let mut pairs = vec![kv("Adapter", format!("{} (interface {})", clean(&a.name), a.index)), kv("Driver", clean(&a.desc))];
    if let Some(m) = a.mac {
        pairs.push(km("MAC", format!("{}{}", mac_text(&m), maker.map(|x| format!(" · {x}")).unwrap_or_default())));
    }
    match &l.connected {
        _ if b.gone() => {
            out = out.with(State::Fail, format!("{} is gone: unplugged or disabled.", clean(&a.name)));
            out.line = "The adapter is gone (unplugged or disabled)".into();
        }
        Err(e) if e.contains("gone") => {
            out = out.with(State::Fail, format!("{} is gone: unplugged or disabled.", clean(&a.name)));
            out.line = "The adapter is gone (unplugged or disabled)".into();
        }
        Err(e) => {
            out = out.with(State::Unknown, format!("The link could not be read ({e})."));
            out.line = format!("Could not read the link: {e}");
        }
        Ok(None) => {
            out = out.with(State::Unknown, "The driver does not say whether the link is up.");
            out.line = "The driver does not say whether the link is up".into();
        }
        Ok(Some(false)) => {
            if wifi {
                let off = matches!(b.wifi, Some(Wifi::NotConnected { radio_on: Some(false) }));
                let say = if off { "Wi-Fi is off." } else { "Wi-Fi is not connected to a network." };
                out = out.with(State::Fail, say);
                out.line = if off { "Wi-Fi is off".into() } else { "Not connected to a Wi-Fi network".into() };
            } else {
                out = out.with(State::Fail, "No link: the cable or the port is dead.");
                out.line = "No link: no cable, a dead cable or a dead port".into();
            }
        }
        Ok(Some(true)) => {
            let rx = l.rx_bps;
            out.value = rx.map(speed_text).unwrap_or_default();
            let duplex = match &l.duplex {
                Ok(Duplex::Full) => Some(true),
                Ok(Duplex::Half) => Some(false),
                _ => None,
            };
            if wifi {
                out.line = match (l.rx_bps, l.tx_bps) {
                    (Some(r), Some(t)) if r != t => format!("Up · {} in, {} out", speed_text(r), speed_text(t)),
                    (Some(r), _) => format!("Up · {}", speed_text(r)),
                    _ => "Up".into(),
                };
            } else {
                out.line = match (rx, duplex) {
                    (Some(r), Some(true)) => format!("Up · {} full duplex", speed_text(r)),
                    (Some(r), Some(false)) => format!("Up · {} half duplex", speed_text(r)),
                    (Some(r), None) => format!("Up · {}", speed_text(r)),
                    (None, _) => "Up".into(),
                };
                let top = l.max_bps.as_ref().ok().copied().flatten();
                let mut warns: Vec<String> = Vec::new();
                if let (Some(r), Some(t)) = (rx, top)
                    && r <= 100_000_000
                    && t >= 1_000_000_000
                {
                    warns.push(format!("Link is {}.", speed_text(r)));
                    out.notes.push(format!(
                        "This card does {}, the link runs at {}. 1000BASE-T needs all four pairs; 100 Mbps usually means a damaged pair, a two-pair cable or an old port.",
                        speed_text(t),
                        speed_text(r)
                    ));
                }
                if duplex == Some(false) {
                    warns.push(if warns.is_empty() { "Link is half duplex.".into() } else { "Half duplex.".into() });
                    out.notes.push("Half duplex usually means a duplex mismatch: one side forced, the other auto. Set both to auto.".into());
                }
                if !warns.is_empty() {
                    out = out.with(State::Warn, warns.join(" "));
                }
            }
        }
    }
    pairs.push(kv(
        "State",
        match &l.connected {
            Ok(Some(true)) => "connected".to_string(),
            Ok(Some(false)) => "disconnected".into(),
            Ok(None) => "unknown".into(),
            Err(e) => format!("unknown ({e})"),
        },
    ));
    if let Some(r) = l.rx_bps {
        pairs.push(km("Receive speed", speed_text(r)));
    }
    if let Some(t) = l.tx_bps {
        pairs.push(km("Transmit speed", speed_text(t)));
    }
    if !wifi {
        pairs.push(kv(
            "Duplex",
            match &l.duplex {
                Ok(Duplex::Full) => "full".to_string(),
                Ok(Duplex::Half) => "half".into(),
                Ok(Duplex::Unknown) => "unknown (the driver does not say)".into(),
                Err(e) => format!("unknown ({e})"),
            },
        ));
        pairs.push(kv(
            "Card's top speed",
            match &l.max_bps {
                Ok(Some(t)) => speed_text(*t),
                Ok(None) => "unknown (the driver does not say)".into(),
                Err(e) => format!("unknown ({e})"),
            },
        ));
        pairs.push(kv(
            "Negotiation",
            match l.autoneg {
                Some(true) => "duplex negotiated (auto)".into(),
                Some(false) => "duplex forced".to_string(),
                None => "the driver does not say".into(),
            },
        ));
    }
    if let Some(m) = l.mtu {
        pairs.push(km("MTU", m.to_string()));
    }
    if let Some(v) = b.nic_vlan.filter(|v| *v != 0) {
        pairs.push(km("VLAN ID in the driver", v.to_string()));
    }
    out.section("LINK", pairs);
    out
}

// ---------- Wi-Fi ----------

pub fn eval_wifi(w: &Wifi) -> Layer {
    let mut out = Layer::new(LayerId::Wifi, State::Ok, "");
    match w {
        Wifi::Denied => {
            out = out.with(State::Unknown, "Wi-Fi details need location access.");
            out.line = "Windows needs location access to show Wi-Fi details".into();
            out.notes.push("Windows 11 24H2 and later show Wi-Fi details (network name, signal, channel) to desktop apps only with location access on. The other layers carry on without it.".into());
            out.action = Some(Action::LocationSettings);
        }
        Wifi::NoService(e) => {
            out = out.with(State::Unknown, format!("Wi-Fi details are not available: {e}."));
            out.line = format!("Wi-Fi details are not available: {e}");
        }
        Wifi::Failed(e) => {
            out = out.with(State::Unknown, format!("Wi-Fi details could not be read ({e})."));
            out.line = format!("Could not read Wi-Fi details: {e}");
        }
        Wifi::NotConnected { radio_on } => {
            let off = *radio_on == Some(false);
            out = out.with(State::Fail, if off { "Wi-Fi is off." } else { "Wi-Fi is not connected to a network." });
            out.line = if off { "The Wi-Fi radio is off".into() } else { "Not connected to a network".into() };
        }
        Wifi::Connected(i) => {
            let band = i.freq_khz.and_then(wifi::band).or_else(|| i.channel.and_then(wifi::band_of_channel));
            let mut parts = vec![if i.ssid.is_empty() { "(hidden network)".to_string() } else { i.ssid.clone() }];
            match (band, i.channel) {
                (Some(b), Some(c)) => parts.push(format!("{b}, channel {c}")),
                (Some(b), None) => parts.push(b.to_string()),
                (None, Some(c)) => parts.push(format!("channel {c}")),
                _ => {}
            }
            match i.rssi {
                Some(r) => parts.push(format!("{r} dBm")),
                None => parts.push(format!("signal {} %", i.quality)),
            }
            out.line = parts.join(" · ");
            out.value = wifi::phy_text(i.phy).split(" (").nth(1).map(|s| s.trim_end_matches(')').to_string()).unwrap_or_default();
            if let Some(r) = i.rssi.filter(|r| wifi::weak_signal(*r)) {
                out = out.with(State::Warn, format!("Wi-Fi signal is weak ({r} dBm)."));
                out.notes.push("Below about −70 dBm calls and video start to stutter and the rate drops: move closer to the access point or add one.".into());
            }
            if matches!(i.auth, 1 | 2) || matches!(i.cipher, 1 | 2 | 5 | 0x101) {
                let say = if i.auth == 1 && i.cipher == 0 { "The Wi-Fi network is open (no encryption)." } else { "The Wi-Fi network uses outdated security (WEP or TKIP)." };
                if out.state == State::Ok {
                    out = out.with(State::Warn, say);
                } else {
                    out.notes.push(say.into());
                }
            }
            let mut pairs = vec![kv("Network (SSID)", if i.ssid.is_empty() { "(hidden)".to_string() } else { i.ssid.clone() })];
            let maker = crate::oui::lookup(&i.bssid).short();
            pairs.push(km("Access point (BSSID)", format!("{}{}", mac_text(&i.bssid), if maker.is_empty() { String::new() } else { format!(" · {maker}") })));
            match (i.freq_khz, band) {
                (Some(f), b) => pairs.push(km("Band", format!("{} ({} MHz)", b.unwrap_or("unknown band"), f / 1000))),
                (None, Some(b)) => pairs.push(km("Band", format!("{b} (from the channel)"))),
                (None, None) => {}
            }
            if let Some(c) = i.channel {
                pairs.push(km("Channel", c.to_string()));
            }
            pairs.push(km("Signal", format!("{} %{}", i.quality, i.rssi.map(|r| format!(" · {r} dBm")).unwrap_or_default())));
            pairs.push(kv("Standard", wifi::phy_text(i.phy)));
            pairs.push(kv("Security", format!("{} · {}", wifi::auth_text(i.auth), wifi::cipher_text(i.cipher))));
            pairs.push(km("Rate", format!("{} in, {} out", speed_text(i.rx_kbps as u64 * 1000), speed_text(i.tx_kbps as u64 * 1000))));
            out.section("WI-FI", pairs);
        }
    }
    out
}

// ---------- IPv4 ----------

pub fn eval_ip(b: &Basics, now: i64, clock: Clock) -> Layer {
    let mut out = Layer::new(LayerId::Ip, State::Ok, "");
    let r = match &b.ip {
        Ok(r) => r,
        Err(e) => {
            let mut l = Layer::new(LayerId::Ip, State::Unknown, format!("Could not read the addresses: {e}"));
            l.say = Some(format!("The addresses could not be read ({e})."));
            return l;
        }
    };
    if !b.link_up() && r.v4.iter().all(|a| ip::is_apipa(a.addr)) {
        return Layer::skipped(LayerId::Ip, "no link");
    }
    let mut pairs = Vec::new();
    for a in &r.v4 {
        let state = match a.dad {
            Dad::Duplicate => " · DUPLICATE (another device has it)",
            Dad::Tentative => " · still being checked (tentative)",
            Dad::Deprecated => " · deprecated",
            _ => "",
        };
        pairs.push(km("Address", format!("{}/{} · network {}{state}", a.addr, a.prefix, ip::net4(a.addr, a.prefix))));
    }
    pairs.push(kv("Configured by", if r.dhcp_enabled { "DHCP" } else { "hand (static)" }));
    if let Some(s) = r.dhcp_server {
        pairs.push(km("DHCP server", s.to_string()));
    }
    if let Some((got, exp)) = r.lease {
        pairs.push(km("Lease obtained", clock(got)));
        pairs.push(km("Lease expires", format!("{} ({})", clock(exp), if exp > now { format!("{} left", span_text(exp - now)) } else { "expired".into() })));
    }
    if !r.dns_suffix.is_empty() {
        pairs.push(km("DNS suffix", r.dns_suffix.clone()));
    }
    let dup = r.v4.iter().find(|a| a.dad == Dad::Duplicate);
    let good = r.v4.iter().find(|a| !ip::is_apipa(a.addr) && matches!(a.dad, Dad::Preferred | Dad::Deprecated));
    let tentative = r.v4.iter().find(|a| !ip::is_apipa(a.addr) && a.dad == Dad::Tentative);
    let apipa = r.v4.iter().find(|a| ip::is_apipa(a.addr));
    if let Some(d) = dup {
        out = out.with(State::Fail, format!("Another device uses this address ({}).", d.addr));
        out.line = format!("{} is taken by another device on this network", d.addr);
        out.notes.push("Windows found the address in use when it checked (duplicate address detection) and does not use it. Find the other device (a static address set twice, or a DHCP scope overlapping static ones).".into());
    } else if let Some(a) = good {
        out.line = format!("{}/{} · {}", a.addr, a.prefix, if r.dhcp_enabled { r.dhcp_server.map(|s| format!("DHCP from {s}")).unwrap_or_else(|| "DHCP".into()) } else { "static".into() });
        if let Some((_, exp)) = r.lease {
            out.value = if exp > now { format!("lease {}", span_text(exp - now)) } else { "lease expired".into() };
            if exp <= now {
                out = out.with(State::Warn, "The DHCP lease has expired.");
            }
        }
    } else if let Some(a) = tentative {
        out = out.with(State::Warn, format!("Windows is still checking that {} is free.", a.addr));
        out.line = format!("{}/{} · still being checked (tentative)", a.addr, a.prefix);
    } else if let Some(a) = apipa {
        if r.dhcp_enabled {
            out = out.with(State::Fail, "DHCP did not answer: Windows gave itself 169.254.x.x.");
            out.line = format!("DHCP did not answer: Windows gave itself {}", a.addr);
            out.notes.push("No DHCP server answered on this link: the port may be on a VLAN without one, the DHCP server or relay (ip helper-address) is down, or the scope is full.".into());
        } else {
            out = out.with(State::Fail, "Only a link-local address (169.254.x.x) is set.");
            out.line = format!("Only a link-local address: {}", a.addr);
        }
    } else {
        out = out.with(State::Fail, "No IPv4 address.");
        out.line = "No IPv4 address".into();
    }
    out.section("IPV4", pairs);
    out
}

// ---------- IPv6 ----------

pub fn eval_ipv6(b: &Basics) -> Layer {
    let mut out = Layer::new(LayerId::Ipv6, State::Info, "");
    let Ok(r) = &b.ip else { return Layer::new(LayerId::Ipv6, State::Unknown, "Could not read the addresses") };
    if !b.link_up() {
        return Layer::skipped(LayerId::Ipv6, "no link");
    }
    if !r.ipv6_enabled {
        out.line = "IPv6 is off on this adapter".into();
        return out;
    }
    let globals: Vec<_> = r.v6.iter().filter(|a| ip::is_global6(&a.addr) && a.usable()).collect();
    let ulas: Vec<_> = r.v6.iter().filter(|a| ip::is_ula(&a.addr) && a.usable()).collect();
    let router = r.gateways6.first();
    let mut pairs = Vec::new();
    for a in &r.v6 {
        let dad = match a.dad {
            Dad::Duplicate => " · DUPLICATE",
            Dad::Tentative => " · tentative",
            Dad::Deprecated => " · deprecated",
            _ => "",
        };
        pairs.push(km("Address", format!("{}/{} · {}{dad}", a.addr, a.prefix, a.origin_words())));
    }
    if let Some(g) = router {
        pairs.push(km("Router", g.to_string()));
    }
    if let Some(s) = r.dhcpv6_server {
        pairs.push(km("DHCPv6 server", s.to_string()));
    }
    if globals.is_empty() && ulas.is_empty() {
        out.line = if router.is_some() { "A router, but no global address".into() } else { "No IPv6 router on this link".into() };
        if r.v6.is_empty() {
            out.line = "No IPv6 addresses".into();
        }
    } else {
        out.state = State::Ok;
        let n = globals.len();
        let mut line = if n > 0 { format!("{n} global address{}", if n == 1 { "" } else { "es" }) } else { format!("ULA only ({})", ulas.len()) };
        if let Some(g) = router {
            line.push_str(&format!(" · router {g}"));
        } else {
            line.push_str(" · no router");
        }
        out.line = line;
        out.value = globals.first().map(|a| a.origin_words()).unwrap_or_default();
    }
    if let Some(d) = r.v6.iter().find(|a| a.dad == Dad::Duplicate) {
        out = out.with(State::Warn, format!("Another device uses the IPv6 address {}.", d.addr));
    }
    out.section("IPV6", pairs);
    out
}

// ---------- Gateway ----------

fn echo_stats(e: &[Echo]) -> (usize, usize, Option<(u32, u32, u32)>) {
    let rtts: Vec<u32> = e.iter().filter_map(|x| if let Echo::Reply(u) = x { Some(*u) } else { None }).collect();
    let stats = (!rtts.is_empty()).then(|| (*rtts.iter().min().unwrap(), (rtts.iter().map(|&x| x as u64).sum::<u64>() / rtts.len() as u64) as u32, *rtts.iter().max().unwrap()));
    (rtts.len(), e.len(), stats)
}

fn echo_text(e: &[Echo]) -> String {
    let (ok, n, s) = echo_stats(e);
    match s {
        Some((min, avg, max)) => format!("{ok} of {n} answered · min/avg/max {} / {} / {}", ms_text(min), ms_text(avg), ms_text(max)),
        None => format!("0 of {n} answered"),
    }
}

pub fn eval_gateway(b: &Basics, g: &GwRead) -> Layer {
    let mut out = Layer::new(LayerId::Gateway, State::Ok, "");
    let Some((addr, prefix)) = b.v4() else { return Layer::skipped(LayerId::Gateway, "no IPv4 address") };
    let mut pairs = Vec::new();
    match &g.v4 {
        None => {
            out = out.with(State::Fail, "No default gateway: only this subnet is reachable.");
            out.line = format!("No default gateway: only {} is reachable", ip::net4(addr, prefix));
        }
        Some(p) => {
            let gw = p.addr;
            pairs.push(km("Gateway", gw.to_string()));
            let (ok, n, stats) = echo_stats(&p.echoes);
            let mac = match &p.arp {
                Some(Ok(Arp::Answered(m))) => Some(*m),
                _ => None,
            };
            let maker = mac.map(|m| crate::oui::lookup(&m).short()).filter(|m| !m.is_empty());
            match &p.arp {
                Some(Ok(Arp::Answered(m))) => pairs.push(km("MAC", format!("{}{}", mac_text(m), maker.as_ref().map(|x| format!(" · {x}")).unwrap_or_default()))),
                Some(Ok(Arp::Silent)) => pairs.push(kv("ARP", "no answer")),
                Some(Err(e)) => pairs.push(kv("ARP", format!("could not ask ({e})"))),
                None => {}
            }
            pairs.push(km("Ping", echo_text(&p.echoes)));
            let who = format!("{gw}{}", maker.as_ref().map(|m| format!(" · {m}")).unwrap_or_default());
            let answered_arp = mac.is_some();
            if ok > 0 {
                let (_, avg, _) = stats.unwrap();
                out.line = format!("{who} · {}", ms_text(avg));
                out.value = format!("{} lost", n - ok);
                if ok < n {
                    out = out.with(State::Warn, format!("The gateway lost {} of {n} pings.", n - ok));
                }
            } else if answered_arp {
                out.line = format!("{who} · present, does not answer ping");
                out.value = "no ping".into();
                out.notes.push("The gateway answers ARP, so it is there; it just does not answer ping (a firewall rule). That is not a fault.".into());
            } else if let Some(Err(e)) = &p.arp {
                out = out.with(State::Unknown, format!("The gateway could not be asked ({e})."));
                out.line = format!("{gw} · could not be asked: {e}");
            } else {
                out = out.with(State::Fail, format!("The gateway {gw} does not answer."));
                out.line = format!("{gw} does not answer ARP or ping");
                out.notes.push("Nothing answers for the gateway's address on this link: a wrong gateway, a port on the wrong VLAN, or the router is down.".into());
            }
            if let IpAddr::V4(g4) = gw
                && !ip::same_net4(addr, prefix, g4)
            {
                out.notes.push(format!("The gateway {g4} is outside this adapter's network {}: it only works with an extra on-link route.", ip::net4(addr, prefix)));
                if out.state == State::Ok {
                    out = out.with(State::Warn, format!("The gateway {g4} is outside {}.", ip::net4(addr, prefix)));
                }
            }
        }
    }
    if let Some(p) = &g.v6 {
        pairs.push(km("IPv6 router", p.addr.to_string()));
        pairs.push(km("IPv6 ping", echo_text(&p.echoes)));
        if echo_stats(&p.echoes).0 == 0 {
            out.notes.push(format!("The IPv6 router {} does not answer ping.", p.addr));
        }
    }
    // Which default route Windows uses: the lowest metric wins.
    let wins = b.other_routes.iter().filter(|(_, hop, _)| hop.is_ipv4()).min_by_key(|(_, _, m)| *m);
    for (name, hop, metric) in &b.other_routes {
        pairs.push(km("Other default route", format!("{hop} via {} (metric {metric})", clean(name))));
    }
    if let (Some((name, _, m)), Some(own)) = (wins, b.own_metric)
        && *m < own
        && g.v4.is_some()
    {
        let msg = format!("Internet traffic leaves through {} (its default route wins), so DNS, time and internet are checked through it.", clean(name));
        out.notes.push(msg.clone());
        if out.state == State::Ok {
            out = out.with(State::Warn, msg);
        }
    }
    if let Some(m) = b.own_metric {
        pairs.push(km("Route metric", m.to_string()));
    }
    out.section("GATEWAY", pairs);
    out
}

// ---------- DNS ----------

fn answer_text(a: &Answer) -> String {
    match a {
        Answer::Reply { reply, us, tries } => {
            let t = format!("{}{}", ms_text(*us), if *tries > 1 { format!(", try {tries}") } else { String::new() });
            if reply.rcode == 0 && !reply.addrs.is_empty() {
                format!("{} in {t}", reply.addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", "))
            } else if reply.rcode == 0 {
                format!("no address in the answer, in {t}")
            } else {
                format!("{} in {t}", dns::rcode_name(reply.rcode))
            }
        }
        Answer::Timeout => "no answer in 2 × 2 s".into(),
        Answer::Failed(e) => format!("not asked: {e}"),
    }
}

/// What is wrong with one server's answer, as the verdict says it, for one server and for
/// several ("does not answer" / "do not answer").
fn problem(a: &Answer) -> (String, String) {
    let both = |one: &str, many: &str| (one.to_string(), many.to_string());
    match a {
        Answer::Reply { reply, .. } if reply.rcode == 5 => both("refuses queries (REFUSED)", "refuse queries (REFUSED)"),
        Answer::Reply { reply, .. } if reply.rcode == 2 => both("fails (SERVFAIL): it cannot get answers itself", "fail (SERVFAIL): they cannot get answers themselves"),
        Answer::Reply { reply, .. } if reply.rcode == 3 => both("says dns.msftncsi.com does not exist (NXDOMAIN)", "say dns.msftncsi.com does not exist (NXDOMAIN)"),
        Answer::Reply { reply, .. } if reply.rcode != 0 => {
            let c = dns::rcode_name(reply.rcode);
            (format!("answers {c}"), format!("answer {c}"))
        }
        Answer::Reply { .. } => both("answers without an address", "answer without an address"),
        Answer::Timeout => both("does not answer", "do not answer"),
        Answer::Failed(e) => (format!("could not be asked ({e})"), format!("could not be asked ({e})")),
    }
}

fn names(v: &[IpAddr]) -> String {
    match v {
        [a] => a.to_string(),
        [a, b] => format!("{a} and {b}"),
        _ => format!("{} and {} more", v[0], v.len() - 1),
    }
}

pub fn eval_dns(d: &DnsRead) -> Layer {
    let mut out = Layer::new(LayerId::Dns, State::Ok, "");
    let mut pairs: Vec<Pair> = d.servers.iter().map(|(s, a)| km(&s.to_string(), answer_text(a))).collect();
    pairs.push(km(
        "Windows' resolver",
        match &d.system {
            Ok((a, us)) if !a.is_empty() => format!("{} in {}", a.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", "), ms_text(*us)),
            Ok((_, us)) => format!("no address, in {}", ms_text(*us)),
            Err(e) => e.clone(),
        },
    ));
    pairs.push(km(&format!("{} (reference, not configured)", dns::REFERENCE), answer_text(&d.reference)));
    let works: Vec<&(IpAddr, Answer)> = d.servers.iter().filter(|(_, a)| a.works()).collect();
    let broken: Vec<&(IpAddr, Answer)> = d.servers.iter().filter(|(_, a)| !a.works()).collect();
    if d.servers.is_empty() {
        out = out.with(State::Fail, "No DNS server is set.");
        out.line = "No DNS server is set on this adapter".into();
    } else if works.is_empty() {
        let first = &broken[0].1;
        let same: Vec<IpAddr> = broken.iter().filter(|(_, a)| problem(a) == problem(first)).map(|(s, _)| *s).collect();
        let (one, many) = problem(first);
        let verb = if same.len() > 1 { many } else { one };
        let reference = if d.reference.works() { format!("; {} does", dns::REFERENCE) } else { format!(" ({} neither)", dns::REFERENCE) };
        let say = if matches!(first, Answer::Timeout) { format!("DNS {} {verb}{reference}.", names(&same)) } else { format!("DNS {} {verb}.", names(&same)) };
        out = out.with(State::Fail, say.clone());
        out.line = say.trim_end_matches('.').to_string();
    } else {
        let fastest = works.iter().filter_map(|(_, a)| if let Answer::Reply { us, .. } = a { Some(*us) } else { None }).min().unwrap_or(0);
        out.value = ms_text(fastest);
        out.line = if works.len() == 1 { format!("{} answers in {}", works[0].0, ms_text(fastest)) } else { format!("{} servers answer · fastest {}", works.len(), ms_text(fastest)) };
        if !broken.is_empty() {
            // What the first broken one does, for every server that does the same.
            let first = &broken[0].1;
            let same: Vec<IpAddr> = broken.iter().filter(|(_, a)| problem(a) == problem(first)).map(|(s, _)| *s).collect();
            let (one, many) = problem(first);
            let verb = if same.len() > 1 { many } else { one };
            out = out.with(State::Warn, format!("DNS {} {verb}; {} answers.", names(&same), works[0].0));
        } else if let Some((s, Answer::Reply { us, .. })) = works.iter().map(|x| (&x.0, &x.1)).find(|(_, a)| matches!(a, Answer::Reply { us, .. } if *us > dns::SLOW_MS * 1000)) {
            out = out.with(State::Warn, format!("DNS {s} is slow ({}).", ms_text(*us)));
        }
        // A rewritten answer: a filter or a portal is in the way.
        for (s, a) in &works {
            if let Answer::Reply { reply, .. } = a
                && !reply.addrs.contains(&dns::PROBE_ADDR)
            {
                out.notes.push(format!("{s} answers dns.msftncsi.com with {}, not {}: a DNS filter or a captive portal rewrites answers.", reply.addrs[0], dns::PROBE_ADDR));
                if out.state == State::Ok {
                    out = out.with(State::Warn, format!("DNS {s} rewrites answers."));
                }
            }
        }
        if let Err(e) = &d.system {
            out.notes.push(format!("Windows' own resolver failed ({e}) though the servers answer: apps may not resolve names."));
            if out.state == State::Ok {
                out = out.with(State::Warn, "Windows' resolver fails though the DNS servers answer.");
            }
        }
    }
    out.section("DNS (A dns.msftncsi.com)", pairs);
    out
}

// ---------- Time ----------

pub fn eval_time(t: &TimeRead) -> Layer {
    let mut out = Layer::new(LayerId::Time, State::Ok, "");
    let mut pairs = vec![km("Server", t.source.server.clone()), kv("Why this server", t.source.why.clone())];
    match &t.reply {
        Err(e) => {
            out = out.with(State::Unknown, format!("The time could not be checked: {e}."));
            out.line = format!("Not checked: {e}");
        }
        Ok(Reply::Kiss(code)) => {
            out = out.with(State::Warn, format!("{} sent a kiss-o'-death: {}.", t.source.server, sntp::kiss_words(code)));
            out.line = format!("{} refuses to give the time ({code})", t.source.server);
            pairs.push(km("Kiss code", code.clone()));
        }
        Ok(Reply::Time { offset, delay, stratum, leap, refid }) => {
            let a = offset.abs();
            let dir = if *offset > 0.0 { "behind" } else { "ahead" };
            out.value = sntp::offset_text(*offset);
            out.line = format!("{} {dir} · {}, stratum {stratum}", sntp::offset_text(*offset), t.source.server);
            if a > 300.0 {
                out = out.with(State::Fail, format!("The clock is {} {dir}: Kerberos sign-in fails beyond 5 minutes.", sntp::offset_text(*offset)));
            } else if a > 1.0 {
                out = out.with(State::Warn, format!("The clock is {} {dir}.", sntp::offset_text(*offset)));
            } else if *leap == 3 {
                out = out.with(State::Warn, format!("{}'s own clock is not synchronized.", t.source.server));
            }
            pairs.push(km("Offset", format!("this PC is {} {dir}", sntp::offset_text(*offset))));
            pairs.push(km("Round trip", format!("{:.1} ms", delay * 1000.0)));
            pairs.push(km("Stratum", stratum.to_string()));
            if !refid.is_empty() {
                pairs.push(km("Reference", refid.clone()));
            }
            pairs.push(kv(
                "Leap indicator",
                match leap {
                    0 => "none",
                    1 => "a leap second will be added",
                    2 => "a leap second will be removed",
                    _ => "the server's clock is not synchronized",
                },
            ));
        }
    }
    out.section("TIME (SNTP)", pairs);
    out
}

// ---------- Internet ----------

fn outcome_text(o: &Outcome) -> String {
    match o {
        Outcome::Online { ms } => format!("\"{}\" in {ms} ms", http::EXPECTED),
        Outcome::Portal { status, url: Some(u) } => format!("HTTP {status}, sent to {u}"),
        Outcome::Portal { status, url: None } => format!("HTTP {status} with another page (a portal's)"),
        Outcome::Unexpected { status } => format!("HTTP {status}"),
        Outcome::Failed(e) => e.clone(),
    }
}

pub fn eval_internet(n: &NetRead) -> Layer {
    let mut out = Layer::new(LayerId::Internet, State::Ok, "");
    let mut pairs = vec![km("IPv4", outcome_text(&n.v4))];
    if let Some(v6) = &n.v6 {
        pairs.push(km("IPv6", outcome_text(v6)));
    }
    pairs.push(km("Test", format!("http://{}{}", http::HOST4, http::PATH)));
    let v6_ok = matches!(n.v6, Some(Outcome::Online { .. }));
    match &n.v4 {
        Outcome::Online { ms } => {
            out.value = format!("{ms} ms");
            out.line = format!("Online · {ms} ms{}", if v6_ok { ", IPv6 too" } else { "" });
            if let Some(v6) = &n.v6
                && !v6_ok
            {
                out = out.with(State::Warn, "The internet over IPv6 does not answer.");
                out.notes.push(format!("IPv4 works; IPv6 got: {}.", outcome_text(v6)));
            }
        }
        Outcome::Portal { url, .. } => {
            let say = match url {
                Some(u) => format!("A captive portal is in the way: sign in at {}.", http::url_host(u)),
                None => "A captive portal is in the way: it answered with its own page.".into(),
            };
            out = out.with(State::Fail, say);
            out.line = match url {
                Some(u) => format!("Captive portal: sign in at {}", http::url_host(u)),
                None => "Captive portal: a sign-in page instead of the internet".into(),
            };
            out.action = Some(Action::OpenPortal(url.clone().unwrap_or_else(|| http::PORTAL_FALLBACK.into())));
        }
        Outcome::Unexpected { status } => {
            out = out.with(State::Fail, format!("The internet check got HTTP {status}: a proxy or filter is in the way."));
            out.line = format!("HTTP {status} instead of Microsoft's answer");
        }
        Outcome::Failed(e) => {
            if v6_ok {
                out = out.with(State::Warn, "The internet over IPv4 does not answer; IPv6 works.");
                out.line = "IPv6 only: IPv4 does not get out".into();
                out.notes.push(format!("IPv4 got: {e}."));
            } else {
                out = out.with(State::Fail, format!("The internet does not answer: {e}."));
                out.line = format!("No internet: {e}");
            }
        }
    }
    out.section("INTERNET", pairs);
    out
}
