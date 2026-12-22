//! What the switch said: the LLDP and CDP frames a capture brought, sorted and decoded, one
//! neighbour per protocol and sender (the newest frame wins), and what they mean together:
//! the switch's name, the port, the VLANs, power, and where the switch and this NIC disagree
//! (duplex, native VLAN). When several devices speak one protocol, that protocol names no
//! switch: each is shown, with a warning. Pure: frames in, words out.

use crate::cdp::{self, Cdp};
use crate::frame::{self, Kind, Mac};
use crate::lldp::{self, Lldp};
use crate::text::mac_text;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Lldp,
    Cdp,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Said {
    Lldp(Lldp),
    Cdp(Cdp),
}

/// One neighbour: who sent it, when (seconds into the capture), the frame as it came, what it said.
#[derive(Clone, Debug, PartialEq)]
pub struct Heard {
    pub src: Mac,
    /// An 802.1Q tag on the frame itself.
    pub tag: Option<u16>,
    pub at_s: u32,
    pub raw: Vec<u8>,
    pub said: Said,
}

impl Heard {
    pub fn proto(&self) -> Proto {
        match self.said {
            Said::Lldp(_) => Proto::Lldp,
            Said::Cdp(_) => Proto::Cdp,
        }
    }
}

/// The most senders kept per protocol (a hub or an unmanaged switch can pass on several). Each
/// protocol has its own share, so CDP, which anyone in the VLAN can send, never crowds out the
/// switch's LLDP.
pub const MAX_NEIGHBOURS: usize = 8;

/// Take one frame: LLDP and CDP from anyone but this NIC (Windows' own LLDP agent may send
/// some) are kept, a newer frame from the same sender and protocol replaces the older one.
/// A sender is its source MAC: a device that copies the switch's MAC is the switch here, and
/// layer 2 has no way to tell.
/// What was taken, if anything.
pub fn take(heard: &mut Vec<Heard>, raw: &[u8], own: Option<Mac>, at_s: u32) -> Option<Proto> {
    let (src, tag, said) = match frame::classify(raw).ok()? {
        Kind::Lldp { src, vlan, pdu } => (src, vlan, Said::Lldp(lldp::parse(pdu))),
        Kind::Cdp { src, vlan, pdu } => (src, vlan, Said::Cdp(cdp::parse(pdu))),
        _ => return None,
    };
    if Some(src) == own {
        return None;
    }
    let h = Heard { src, tag, at_s, raw: raw.to_vec(), said };
    let proto = h.proto();
    if let Some(i) = heard.iter().position(|x| x.src == src && x.proto() == proto) {
        heard[i] = h;
    } else if heard.iter().filter(|x| x.proto() == proto).count() < MAX_NEIGHBOURS {
        heard.push(h);
    } else {
        return None;
    }
    Some(proto)
}

/// What this NIC sees, to compare with what the switch says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nic {
    /// Some(true) full duplex.
    pub full_duplex: Option<bool>,
    pub speed: Option<u64>,
    /// The VLAN ID set in the NIC's driver (frames go out tagged with it); None or 0: untagged.
    pub vlan: Option<u16>,
}

/// The neighbours together, as the Switch row and its details tell them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Summary {
    pub name: Option<String>,
    pub port: Option<String>,
    pub vlan: Option<u16>,
    pub voice_vlan: Option<u16>,
    pub model: Option<String>,
    pub mgmt: Option<String>,
    pub power: Option<String>,
    /// Disagreements, each a sentence.
    pub flags: Vec<String>,
    /// The LLDP neighbour said goodbye (TTL 0).
    pub shutdown: bool,
    /// More than one device spoke the same protocol (that protocol names no switch), or LLDP and
    /// CDP came from two devices (neither names it).
    pub crowd: bool,
}

/// The one LLDP sender's word; None when there is none, or more than one (then nobody can tell
/// which is the switch, and taking the first would let whoever speaks first be it).
fn only_lldp(h: &[Heard]) -> Option<(Mac, &Lldp)> {
    let mut it = h.iter().filter_map(|x| match &x.said {
        Said::Lldp(l) => Some((x.src, l)),
        _ => None,
    });
    let one = it.next();
    if it.next().is_some() { None } else { one }
}

/// The one CDP sender's word, as `only_lldp`.
fn only_cdp(h: &[Heard]) -> Option<(Mac, &Cdp)> {
    let mut it = h.iter().filter_map(|x| match &x.said {
        Said::Cdp(c) => Some((x.src, c)),
        _ => None,
    });
    let one = it.next();
    if it.next().is_some() { None } else { one }
}

/// The warning when several devices spoke one protocol, or None. `take` keeps one entry per
/// sender and protocol, so entries are senders.
fn crowd_flag(h: &[Heard]) -> Option<String> {
    let count = |p: Proto| h.iter().filter(|x| x.proto() == p).count();
    let say = |n: usize, what: &str| if n >= MAX_NEIGHBOURS { format!("at least {n} devices sent {what}") } else { format!("{n} devices sent {what}") };
    let parts: Vec<String> = [(count(Proto::Lldp), "LLDP"), (count(Proto::Cdp), "CDP")].into_iter().filter(|(n, _)| *n > 1).map(|(n, w)| say(n, w)).collect();
    if parts.is_empty() {
        return None;
    }
    let mut t = parts.join(" and ");
    t[..1].make_ascii_uppercase();
    Some(format!("{t}. Only one can be the switch on this port; the others are passed on by a hub or an unmanaged switch, or pretend to be the switch. VibeLink can't tell which is real, so each is listed below and none is taken as the switch."))
}

/// The port as a person names it: LLDP's port ID when it is a name, else its description;
/// CDP's port ID.
fn lldp_port(l: &Lldp) -> Option<String> {
    let id = l.port.as_ref()?;
    match id.subtype {
        // A MAC or a number says less than the description.
        3 | 4 | 7 if l.port_desc.as_ref().is_some_and(|d| !d.is_empty()) => l.port_desc.clone(),
        _ => Some(id.text.clone()),
    }
}

pub fn summarize(heard: &[Heard], nic: &Nic) -> Summary {
    let l = only_lldp(heard);
    let c = only_cdp(heard);
    // A switch sends LLDP and CDP from the same port MAC. LLDP and CDP from two senders are two
    // devices, and either may be the switch: an LLDP switch with a CDP phone, or a CDP-only Cisco
    // port with an LLDP printer on a desk switch. Nothing in the frames tells which, so it is the
    // crowd case: neither is taken as the switch, and the row says why.
    let two = match (l, c) {
        (Some((a, _)), Some((b, _))) if a != b => Some((a, b)),
        _ => None,
    };
    let l = l.filter(|_| two.is_none()).map(|(_, l)| l);
    let c = c.filter(|_| two.is_none()).map(|(_, c)| c);
    let crowd = crowd_flag(heard).or_else(|| two.map(|(a, b)| format!("LLDP came from {} and CDP from {}, two devices; VibeLink can't tell which is the switch, so each is listed below.", mac_text(&a), mac_text(&b))));
    let mut s = Summary {
        name: l.and_then(|l| l.sys_name.clone()).filter(|n| !n.is_empty()).or_else(|| c.and_then(|c| c.device_id.clone())).or_else(|| l.and_then(|l| l.chassis.as_ref().map(|i| i.text.clone()))),
        port: l.and_then(lldp_port).or_else(|| c.and_then(|c| c.port_id.clone())),
        vlan: l.and_then(|l| l.port_vlan()).or_else(|| c.and_then(|c| c.native_vlan)),
        voice_vlan: l.and_then(|l| l.voice_vlan().map(|p| p.vlan)).or_else(|| c.and_then(|c| c.voice_vlan)),
        model: c.and_then(|c| c.platform.clone()).or_else(|| l.and_then(|l| l.sys_desc.as_ref().map(|d| crate::text::clean_max(d.split([',', '\n']).next().unwrap_or(d), 60)))),
        mgmt: l.and_then(|l| l.mgmt.iter().find(|m| m.ip.is_some()).map(|m| m.addr.clone())).or_else(|| c.and_then(|c| c.mgmt_addresses.first().or(c.addresses.first()).map(|a| a.to_string()))),
        power: power_text(l, c),
        flags: crowd.iter().cloned().collect(),
        shutdown: l.is_some_and(|l| l.shutdown()),
        crowd: crowd.is_some(),
    };
    // The two protocols disagree about the VLAN: the port is misconfigured or they are two ports.
    if let (Some(a), Some(b)) = (l.and_then(|l| l.port_vlan()), c.and_then(|c| c.native_vlan))
        && a != b
    {
        s.flags.push(format!("LLDP says VLAN {a}, CDP says native VLAN {b}."));
    }
    // Duplex: the switch's word (CDP, or LLDP's operational MAU) against this NIC's.
    let sw_duplex = c.and_then(|c| c.duplex).or_else(|| l.and_then(|l| l.mac_phy.as_ref()).and_then(|m| lldp::mau_speed_duplex(m.mau).1));
    if let (Some(sw), Some(me)) = (sw_duplex, nic.full_duplex)
        && sw != me
    {
        let w = |f: bool| if f { "full" } else { "half" };
        s.flags.push(format!("Duplex mismatch: the switch port runs {} duplex, this NIC {}. Set both to auto.", w(sw), w(me)));
    }
    // The NIC tags its frames with a VLAN the port does not have untagged.
    if let (Some(v), Some(native)) = (nic.vlan.filter(|v| *v != 0), s.vlan)
        && v != native
    {
        let voice = s.voice_vlan == Some(v);
        if !voice {
            s.flags.push(format!("This NIC tags its frames with VLAN {v}; the port's own VLAN is {native}. That only works on a trunk port that carries VLAN {v}."));
        }
    }
    s
}

fn power_text(l: Option<&Lldp>, c: Option<&Cdp>) -> Option<String> {
    if let Some(p) = l.and_then(|l| l.power.as_ref()) {
        let mut t = format!("{} {}", if p.pse { "PoE from the switch," } else { "PoE device," }, p.class_text());
        if let Some(at) = &p.at {
            t.push_str(&format!(", type {}, {} W allocated", at.type_, fmt_w(at.allocated_w)));
        }
        if !p.enabled {
            t.push_str(" (off)");
        }
        return Some(t);
    }
    if let Some(m) = l.and_then(|l| l.med_power.as_ref()) {
        return Some(format!("{} W, {} priority", fmt_w(m.watts), m.priority));
    }
    if let Some(mw) = c.and_then(|c| c.power_available_mw) {
        return Some(format!("{} W available from the switch", fmt_w(mw as f32 / 1000.0)));
    }
    None
}

/// 30.0 -> "30", 25.5 -> "25.5".
pub fn fmt_w(w: f32) -> String {
    let t = format!("{w:.1}");
    t.strip_suffix(".0").unwrap_or(&t).to_string()
}

/// The row's line: "sw-access-01 · Gi1/0/12 · VLAN 20, voice 30".
pub fn line(s: &Summary) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(n) = &s.name {
        parts.push(n.clone());
    }
    if let Some(p) = &s.port {
        parts.push(p.clone());
    }
    match (s.vlan, s.voice_vlan) {
        (Some(v), Some(vv)) => parts.push(format!("VLAN {v}, voice {vv}")),
        (Some(v), None) => parts.push(format!("VLAN {v}")),
        (None, Some(vv)) => parts.push(format!("voice VLAN {vv}")),
        _ => {}
    }
    match (parts.is_empty(), s.crowd) {
        (true, true) => "More than one device claims to be the switch".into(),
        (true, false) => "A neighbour answered without a name".into(),
        _ => parts.join(" · "),
    }
}

/// Every field of every neighbour, as (section, key, value) rows for the detail panel and the
/// report. Sections: "LLDP from 70:18:A7:55:12:8C", "CDP from ...".
pub fn fields(heard: &[Heard]) -> Vec<(String, Vec<(String, String)>)> {
    let mut out = Vec::new();
    for h in heard {
        let mut v: Vec<(String, String)> = Vec::new();
        let mut kv = |k: &str, val: String| v.push((k.to_string(), val));
        match &h.said {
            Said::Lldp(l) => {
                if let Some(c) = &l.chassis {
                    let maker = c.mac.map(|m| crate::oui::lookup(&m).short()).filter(|m| !m.is_empty());
                    kv("Chassis ID", format!("{} ({}){}", c.text, c.chassis_kind(), maker.map(|m| format!(" · {m}")).unwrap_or_default()));
                }
                if let Some(p) = &l.port {
                    kv("Port ID", format!("{} ({})", p.text, p.port_kind()));
                }
                if let Some(d) = &l.port_desc {
                    kv("Port description", d.clone());
                }
                if let Some(n) = &l.sys_name {
                    kv("System name", n.clone());
                }
                if let Some(d) = &l.sys_desc {
                    kv("System description", d.clone());
                }
                if let Some((sys, en)) = l.caps {
                    kv("Capabilities", format!("{} (enabled: {})", lldp::caps_text(sys), lldp::caps_text(en)));
                }
                for m in &l.mgmt {
                    kv("Management address", if m.interface.is_empty() { m.addr.clone() } else { format!("{} · {}", m.addr, m.interface) });
                }
                if let Some(p) = l.pvid {
                    kv("Port VLAN ID", if p == 0 { "0 (not known)".into() } else { p.to_string() });
                }
                for (vid, name) in &l.vlan_names {
                    kv("VLAN name", format!("{vid} {name}"));
                }
                if !l.ppvids.is_empty() {
                    kv("Protocol VLAN IDs", l.ppvids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", "));
                }
                if let Some(m) = &l.mac_phy {
                    let mau = lldp::mau_name(m.mau).map(String::from).unwrap_or_else(|| format!("MAU type {}", m.mau));
                    kv("MAC/PHY", format!("{mau} · autonegotiation {}", if m.autoneg_enabled { "on" } else if m.autoneg_supported { "off (supported)" } else { "not supported" }));
                    kv("Advertised", lldp::advertised_text(m.advertised));
                }
                if let Some(p) = &l.power {
                    let mut t = format!("{} · {} · {}{}", if p.pse { "PSE (gives power)" } else { "PD (takes power)" }, p.class_text(), if p.pair == 2 { "spare pairs" } else { "signal pairs" }, if p.enabled { "" } else { " · off" });
                    if let Some(at) = &p.at {
                        t.push_str(&format!(" · type {} · {} source · {} priority · {} W requested, {} W allocated", at.type_, at.source, at.priority, fmt_w(at.requested_w), fmt_w(at.allocated_w)));
                    }
                    kv("Power via MDI", t);
                }
                if let Some(f) = l.max_frame {
                    kv("Max frame size", format!("{f} bytes"));
                }
                if let Some((cap, en, id)) = l.aggregation {
                    kv("Link aggregation", format!("{}{}", if en { "in an aggregate" } else if cap { "capable, not aggregated" } else { "not capable" }, if en { format!(" (port {id})") } else { String::new() }));
                }
                if let Some((_, t)) = l.med_caps {
                    kv("LLDP-MED device", ["not defined", "endpoint class I", "endpoint class II", "endpoint class III", "network connectivity"].get(t as usize).copied().unwrap_or("reserved").to_string());
                }
                for p in &l.policies {
                    kv("Network policy", format!("{} · VLAN {}{} · priority {} · DSCP {}{}", p.app_name(), p.vlan, if p.tagged { " tagged" } else { " untagged" }, p.priority, p.dscp, if p.unknown { " · unknown (not to be used)" } else { "" }));
                }
                if let Some(m) = &l.med_power {
                    kv("Extended power", format!("{} · {} W · {} · {} priority", if m.pse { "PSE" } else { "PD" }, fmt_w(m.watts), m.source, m.priority));
                }
                for (what, val) in &l.inventory {
                    kv(&format!("Inventory: {what}"), val.clone());
                }
                if let Some(loc) = &l.location {
                    kv("Location", format!("sent ({loc})"));
                }
                if let Some(t) = l.ttl {
                    kv("TTL", if t == 0 { "0 s: shutting LLDP down on that port".into() } else { format!("{t} s") });
                }
                for u in &l.unknown {
                    kv("Not decoded", u.clone());
                }
                for p in &l.problems {
                    kv("Problem", p.clone());
                }
            }
            Said::Cdp(c) => {
                if let Some(d) = &c.device_id {
                    kv("Device ID", d.clone());
                }
                if let Some(p) = &c.port_id {
                    kv("Port ID", p.clone());
                }
                if let Some(p) = &c.platform {
                    kv("Platform", p.clone());
                }
                if let Some(s) = &c.software {
                    kv("Software", s.clone());
                }
                if let Some(b) = c.caps {
                    kv("Capabilities", cdp::caps_text(b));
                }
                for a in &c.addresses {
                    kv("Address", a.to_string());
                }
                for a in &c.mgmt_addresses {
                    kv("Management address", a.to_string());
                }
                if let Some(n) = c.native_vlan {
                    kv("Native VLAN", n.to_string());
                }
                if let Some(v) = c.voice_vlan {
                    kv("Voice VLAN", v.to_string());
                }
                if let Some(d) = &c.vtp_domain {
                    kv("VTP domain", d.clone());
                }
                if let Some(d) = c.duplex {
                    kv("Duplex", if d { "full".into() } else { "half".into() });
                }
                if let Some(p) = c.power_mw {
                    kv("Power", format!("{} W", fmt_w(p as f32 / 1000.0)));
                }
                if let Some(p) = c.power_available_mw {
                    kv("Power available", format!("{} W", fmt_w(p as f32 / 1000.0)));
                }
                if let Some(m) = c.mtu {
                    kv("MTU", m.to_string());
                }
                if let Some(n) = &c.sys_name {
                    kv("System name", n.clone());
                }
                if let Some(l) = &c.location {
                    kv("Location", l.clone());
                }
                kv("Version, TTL", format!("CDP v{} · {} s · checksum {}", c.version, c.ttl, if c.checksum_ok { "ok" } else { "WRONG" }));
                for u in &c.unknown {
                    kv("Not decoded", u.clone());
                }
                for p in &c.problems {
                    kv("Problem", p.clone());
                }
            }
        }
        if let Some(t) = h.tag {
            v.push(("Frame tagged".into(), format!("VLAN {t}")));
        }
        let proto = match h.proto() {
            Proto::Lldp => "LLDP",
            Proto::Cdp => "CDP",
        };
        out.push((format!("{proto} from {} · {} s in", mac_text(&h.src), h.at_s), v));
    }
    out
}

// ---------- the Switch row ----------

/// Where a Listen is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cap {
    Idle,
    /// No capture API on this Windows.
    Unavailable,
    /// The UAC prompt is up.
    Asking,
    Declined,
    /// The helper listens; seconds left of 65.
    Listening { left: u32, stopping: bool },
    Finished(Fin),
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fin {
    /// The user pressed Stop, after `secs`.
    Stopped(u32),
    /// The full 65 s.
    Time,
    /// The helper went away mid-capture.
    Gone,
    /// The helper never connected (why).
    NeverConnected(String),
}

/// Why nothing heard is not "no switch": said whenever a capture ends empty.
pub const NOTHING_HEARD: &str = "Nothing heard does not mean there is no switch: LLDP or CDP may be off on this port, or this NIC filters them. Windows binds its own LLDP driver to Ethernet adapters, so LLDP frames normally reach the stack; some Intel server NICs consume LLDP in their firmware, and some NICs' hardware filters drop CDP's multicast (Pktmon has no promiscuous mode).";

/// The Switch row from the capture's state and what it heard.
pub fn eval_switch(cap: &Cap, heard: &[Heard], nic: &Nic, wired: bool, link_up: bool) -> crate::layers::Layer {
    use crate::layers::{Layer, LayerId, Pair, Section, State};
    let mut out = Layer::new(LayerId::Switch, State::Info, "");
    let lldp = heard.iter().any(|h| h.proto() == Proto::Lldp);
    let cdp = heard.iter().any(|h| h.proto() == Proto::Cdp);
    let so_far = match (lldp, cdp) {
        (true, true) => "LLDP + CDP",
        (true, false) => "LLDP",
        (false, true) => "CDP",
        _ => "",
    };
    let summary = (!heard.is_empty()).then(|| summarize(heard, nic));
    match cap {
        Cap::Idle if !wired => out.line = "LLDP and CDP stay on the wire: Listen needs a wired adapter".into(),
        Cap::Idle if !link_up => out.line = "Plug in the cable, then press Listen to ask the switch".into(),
        Cap::Idle => {
            out.line = "Press Listen to ask the switch (needs admin once)".into();
            out.notes.push("Listen asks for admin rights once: VibeLink starts a copy of itself elevated, which captures only LLDP and CDP frames on this adapter through Windows' Packet Monitor for up to 65 s and hands them back. The window itself never runs elevated.".into());
            out.notes.push("Windows binds its own LLDP driver to Ethernet adapters, so LLDP frames reach the stack; some NICs' hardware filters drop CDP's multicast (Pktmon has no promiscuous mode), and some Intel server NICs consume LLDP in their firmware.".into());
        }
        Cap::Unavailable => {
            out.line = "Listening needs Windows 11 24H2 or Windows Server 2025".into();
            out.notes.push("Listen uses Packet Monitor's capture API (PktMonApi.dll), which older Windows does not have.".into());
        }
        Cap::Asking => {
            out.state = State::Checking;
            out.line = "Waiting for the admin prompt…".into();
        }
        Cap::Declined => out.line = "Listening was declined at the admin prompt".into(),
        Cap::Listening { left, stopping } => {
            out.state = State::Checking;
            out.line = if *stopping { "Stopping…".into() } else { format!("Listening {}:{:02}. LLDP comes every 30 s, CDP every 60 s.", left / 60, left % 60) };
            out.value = so_far.into();
        }
        Cap::Failed(e) => {
            out.state = State::Unknown;
            out.line = format!("The capture did not work: {e}");
            out.say = Some(format!("Listening did not work: {e}."));
        }
        Cap::Finished(fin) => {
            out.value = so_far.into();
            match &summary {
                Some(s) => {
                    out.state = State::Ok;
                    out.line = line(s);
                    if s.shutdown {
                        out.notes.push("The LLDP neighbour sent a shutdown PDU (TTL 0): LLDP is being turned off on that port.".into());
                    }
                    if !s.flags.is_empty() {
                        out.state = State::Warn;
                        out.say = Some(s.flags[0].clone());
                        out.notes.extend(s.flags.iter().cloned());
                    }
                    if let Fin::Gone = fin {
                        out.notes.push("The capture helper ended early; this is what arrived before.".into());
                    }
                }
                None => {
                    out.line = match fin {
                        Fin::Stopped(secs) => format!("Stopped after {}:{:02}: nothing heard yet", secs / 60, secs % 60),
                        Fin::Gone => "The capture helper ended early: nothing heard".into(),
                        Fin::NeverConnected(why) => format!("Not listened: {why}"),
                        _ => "Nothing heard in 65 s".into(),
                    };
                    if matches!(fin, Fin::Time | Fin::Stopped(_) | Fin::Gone) {
                        out.notes.push(NOTHING_HEARD.into());
                    }
                }
            }
        }
    }
    if let Some(s) = &summary {
        let mut p = Vec::new();
        let mut put = |k: &str, v: &Option<String>| {
            if let Some(v) = v {
                p.push(Pair { key: k.into(), value: v.clone(), mono: false, private: None });
            }
        };
        put("Switch", &s.name);
        put("Port", &s.port);
        put("VLAN", &s.vlan.map(|v| v.to_string()));
        put("Voice VLAN", &s.voice_vlan.map(|v| v.to_string()));
        put("Model", &s.model);
        put("Management", &s.mgmt);
        put("Power", &s.power);
        out.sections.push(Section { title: "SWITCH".into(), pairs: p });
        for (title, rows) in fields(heard) {
            out.sections.push(Section { title, pairs: rows.into_iter().map(|(k, v)| Pair { key: k, value: v, mono: false, private: None }).collect() });
        }
    }
    out
}
