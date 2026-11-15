//! The adapter's addressing: IPv4 address and prefix, DHCP or static, the DHCP server and lease,
//! duplicate address detection; IPv6 addresses by origin (router advertisement, SLAAC or a
//! privacy suffix, DHCPv6, ULA, link-local), the router's link-local address, the DHCPv6
//! server; the DNS servers and gateways Windows has for it, and the other default routes.
//! Read with `GetAdaptersAddresses` (one adapter), `GetAdaptersInfo` (the lease times, matched
//! by the adapter's GUID) and `GetIpForwardTable2` (default routes). No admin rights.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dad {
    Invalid,
    Tentative,
    Duplicate,
    Deprecated,
    Preferred,
}

impl Dad {
    pub fn from_raw(v: i32) -> Dad {
        match v {
            1 => Dad::Tentative,
            2 => Dad::Duplicate,
            3 => Dad::Deprecated,
            4 => Dad::Preferred,
            _ => Dad::Invalid,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V4 {
    pub addr: Ipv4Addr,
    pub prefix: u8,
    /// NL_PREFIX_ORIGIN: 1 manual, 2 well-known (APIPA), 3 DHCP.
    pub origin: i32,
    pub dad: Dad,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V6 {
    pub addr: Ipv6Addr,
    pub prefix: u8,
    /// NL_PREFIX_ORIGIN: 1 manual, 3 DHCP, 4 router advertisement.
    pub prefix_origin: i32,
    /// NL_SUFFIX_ORIGIN: 1 manual, 3 DHCP, 4 link-layer (EUI-64), 5 random.
    pub suffix_origin: i32,
    pub dad: Dad,
    /// Seconds (u32::MAX: forever).
    pub valid: u32,
    pub preferred: u32,
}

/// What Windows has for the adapter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpRead {
    pub v4: Vec<V4>,
    pub v6: Vec<V6>,
    pub dhcp_enabled: bool,
    /// IPv6 is bound to the adapter (unticked in its properties: off).
    pub ipv6_enabled: bool,
    pub dhcp_server: Option<Ipv4Addr>,
    /// Lease obtained and expires, Unix seconds.
    pub lease: Option<(i64, i64)>,
    pub gateways4: Vec<Ipv4Addr>,
    pub gateways6: Vec<Ipv6Addr>,
    pub dhcpv6_server: Option<Ipv6Addr>,
    /// The DNS servers, in order, Windows' fec0:0:0:ffff::1..3 placeholders left out.
    pub dns: Vec<IpAddr>,
    pub dns_suffix: String,
    /// The IPv6 scope (zone) of this adapter's link-local addresses.
    pub scope6: u32,
    /// Default routes through other interfaces: (interface index, next hop, metric).
    pub other_defaults: Vec<(u32, IpAddr, u32)>,
}

/// 169.254.0.0/16.
pub fn is_apipa(a: Ipv4Addr) -> bool {
    a.octets()[0] == 169 && a.octets()[1] == 254
}

/// fe80::/10.
pub fn is_link_local6(a: &Ipv6Addr) -> bool {
    a.segments()[0] & 0xFFC0 == 0xFE80
}

/// fc00::/7.
pub fn is_ula(a: &Ipv6Addr) -> bool {
    a.segments()[0] & 0xFE00 == 0xFC00
}

/// 2000::/3: global unicast.
pub fn is_global6(a: &Ipv6Addr) -> bool {
    a.segments()[0] & 0xE000 == 0x2000
}

/// Windows lists fec0:0:0:ffff::1-3 when no IPv6 DNS server is set: placeholders.
pub fn is_dns_placeholder(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.segments()[..4] == [0xfec0, 0, 0, 0xffff])
}

impl V6 {
    /// How the address came to be, in words: "SLAAC", "privacy suffix", "DHCPv6", "manual",
    /// "link-local", with "ULA" for fc00::/7.
    pub fn origin_words(&self) -> String {
        let how = if is_link_local6(&self.addr) {
            "link-local".to_string()
        } else {
            match (self.prefix_origin, self.suffix_origin) {
                (3, _) | (_, 3) => "DHCPv6".into(),
                (1, _) | (_, 1) => "manual".into(),
                (4, 4) => "SLAAC (from the MAC)".into(),
                (4, 5) => "SLAAC, privacy suffix".into(),
                (4, _) => "SLAAC".into(),
                _ => "other".into(),
            }
        };
        if is_ula(&self.addr) { format!("ULA, {how}") } else { how }
    }

    /// Usable: not a duplicate, not still being checked.
    pub fn usable(&self) -> bool {
        matches!(self.dad, Dad::Preferred | Dad::Deprecated)
    }
}

/// The network an address is in, as text: "192.168.1.0/24".
pub fn net4(a: Ipv4Addr, prefix: u8) -> String {
    let p = prefix.min(32) as u32;
    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
    format!("{}/{}", Ipv4Addr::from(u32::from(a) & mask), p)
}

/// Whether `b` is in `a`/`prefix`.
pub fn same_net4(a: Ipv4Addr, prefix: u8, b: Ipv4Addr) -> bool {
    let p = prefix.min(32) as u32;
    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
    u32::from(a) & mask == u32::from(b) & mask
}

#[cfg(windows)]
mod sys {
    use super::*;
    use crate::adapter::{adapters_buffer, wide_str};
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6};

    /// The address in a SOCKADDR (IPv4 or IPv6), with an IPv6 scope id.
    pub(crate) unsafe fn sockaddr_ip(sa: *const SOCKADDR) -> Option<(IpAddr, u32)> {
        if sa.is_null() {
            return None;
        }
        // SAFETY: a sockaddr of the family it says.
        unsafe {
            match (*sa).sa_family {
                AF_INET => Some((IpAddr::V4(Ipv4Addr::from((*(sa as *const SOCKADDR_IN)).sin_addr.S_un.S_addr.to_ne_bytes())), 0)),
                AF_INET6 => {
                    let s = &*(sa as *const SOCKADDR_IN6);
                    Some((IpAddr::V6(Ipv6Addr::from(s.sin6_addr.u.Byte)), s.Anonymous.sin6_scope_id))
                }
                _ => None,
            }
        }
    }

    pub fn read(index: u32, guid: &str) -> Result<IpRead, String> {
        let buf = adapters_buffer(AF_UNSPEC as u32, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST)?;
        let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !p.is_null() && !buf.is_empty() {
            // SAFETY: a node of the list the API wrote into `buf`, which outlives this loop.
            let a = unsafe { &*p };
            p = a.Next;
            let idx = unsafe { a.Anonymous1.Anonymous.IfIndex };
            if idx != index && a.Ipv6IfIndex != index {
                continue;
            }
            let flags = unsafe { a.Anonymous2.Flags };
            let mut r = IpRead { dhcp_enabled: flags & IP_ADAPTER_DHCP_ENABLED != 0, ipv6_enabled: flags & IP_ADAPTER_IPV6_ENABLED != 0, scope6: a.ZoneIndices[2], ..IpRead::default() };
            r.dns_suffix = crate::text::clean(&unsafe { wide_str(a.DnsSuffix) });
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                // SAFETY: as above.
                let ua = unsafe { &*u };
                u = ua.Next;
                match unsafe { sockaddr_ip(ua.Address.lpSockaddr) } {
                    Some((IpAddr::V4(v4), _)) => r.v4.push(V4 { addr: v4, prefix: ua.OnLinkPrefixLength.min(32), origin: ua.PrefixOrigin, dad: Dad::from_raw(ua.DadState) }),
                    Some((IpAddr::V6(v6), _)) => r.v6.push(V6 {
                        addr: v6,
                        prefix: ua.OnLinkPrefixLength.min(128),
                        prefix_origin: ua.PrefixOrigin,
                        suffix_origin: ua.SuffixOrigin,
                        dad: Dad::from_raw(ua.DadState),
                        valid: ua.ValidLifetime,
                        preferred: ua.PreferredLifetime,
                    }),
                    None => {}
                }
            }
            let mut g = a.FirstGatewayAddress;
            while !g.is_null() {
                let ga = unsafe { &*g };
                g = ga.Next;
                match unsafe { sockaddr_ip(ga.Address.lpSockaddr) } {
                    Some((IpAddr::V4(v4), _)) if !r.gateways4.contains(&v4) => r.gateways4.push(v4),
                    Some((IpAddr::V6(v6), _)) if !r.gateways6.contains(&v6) => r.gateways6.push(v6),
                    _ => {}
                }
            }
            let mut d = a.FirstDnsServerAddress;
            while !d.is_null() {
                let da = unsafe { &*d };
                d = da.Next;
                if let Some((ip, _)) = unsafe { sockaddr_ip(da.Address.lpSockaddr) }
                    && !is_dns_placeholder(&ip)
                    && !r.dns.contains(&ip)
                {
                    r.dns.push(ip);
                }
            }
            if let Some((IpAddr::V4(v4), _)) = unsafe { sockaddr_ip(a.Dhcpv4Server.lpSockaddr) }
                && !v4.is_unspecified()
            {
                r.dhcp_server = Some(v4);
            }
            if let Some((IpAddr::V6(v6), _)) = unsafe { sockaddr_ip(a.Dhcpv6Server.lpSockaddr) }
                && !v6.is_unspecified()
            {
                r.dhcpv6_server = Some(v6);
            }
            r.lease = lease(guid);
            r.other_defaults = default_routes().into_iter().filter(|(i, _, _)| *i != index).collect();
            return Ok(r);
        }
        Err("the adapter is gone (removed or disabled)".into())
    }

    /// The DHCP lease times of the adapter whose name is `guid` (GetAdaptersInfo, IPv4 only).
    fn lease(guid: &str) -> Option<(i64, i64)> {
        let mut size: u32 = 16 * 1024;
        for _ in 0..4 {
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            // SAFETY: an aligned buffer of `size` bytes; the API fills a list inside it.
            let r = unsafe { GetAdaptersInfo(buf.as_mut_ptr().cast(), &mut size) };
            if r == 111 {
                continue; // ERROR_BUFFER_OVERFLOW: `size` says how much now
            }
            if r != 0 {
                return None;
            }
            let mut p = buf.as_ptr() as *const IP_ADAPTER_INFO;
            while !p.is_null() {
                // SAFETY: a node the API wrote into `buf`.
                let a = unsafe { &*p };
                p = a.Next;
                let name: Vec<u8> = a.AdapterName.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
                if String::from_utf8_lossy(&name).eq_ignore_ascii_case(guid) {
                    return (a.DhcpEnabled != 0 && a.LeaseObtained > 0).then_some((a.LeaseObtained, a.LeaseExpires));
                }
            }
            return None;
        }
        None
    }

    /// An interface's own metric for a family (what Windows adds to each route's metric).
    fn if_metric(index: u32, family: u16) -> u32 {
        let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        row.Family = family;
        row.InterfaceIndex = index;
        // SAFETY: a zeroed row with the family and index set, as GetIpInterfaceEntry wants it.
        if unsafe { GetIpInterfaceEntry(&mut row) } == 0 { row.Metric } else { 0 }
    }

    /// Every default route (0.0.0.0/0 and ::/0): (interface index, next hop, metric), the
    /// metric as Windows compares them: the route's plus its interface's.
    pub fn default_routes() -> Vec<(u32, IpAddr, u32)> {
        let mut out = Vec::new();
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        // SAFETY: an out pointer; the table is ours to free with FreeMibTable.
        if unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) } != 0 || table.is_null() {
            return out;
        }
        // SAFETY: NumEntries rows follow the header.
        unsafe {
            let n = (*table).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), n);
            for r in rows {
                if r.DestinationPrefix.PrefixLength != 0 {
                    continue;
                }
                let hop = match r.NextHop.si_family {
                    AF_INET => IpAddr::V4(Ipv4Addr::from(r.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())),
                    AF_INET6 => IpAddr::V6(Ipv6Addr::from(r.NextHop.Ipv6.sin6_addr.u.Byte)),
                    _ => continue,
                };
                if hop.is_unspecified() {
                    continue; // an on-link default (a VPN's own): no next hop to name
                }
                out.push((r.InterfaceIndex, hop, r.Metric.saturating_add(if_metric(r.InterfaceIndex, r.NextHop.si_family))));
            }
            FreeMibTable(table as *const _);
        }
        out
    }
}

#[cfg(windows)]
pub use sys::{default_routes, read};
#[cfg(windows)]
#[allow(unused_imports)]
pub(crate) use sys::sockaddr_ip;
