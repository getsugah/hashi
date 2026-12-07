//! Calculs de sous-réseaux à partir des adresses CIDR des interfaces.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// « 192.168.1.76/24 » → (adresse, préfixe).
pub fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = s.split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    (len <= max).then_some((ip, len))
}

/// Adresse du réseau : « 192.168.1.76/24 » → « 192.168.1.0/24 ».
pub fn network(cidr: &str) -> Option<String> {
    let (ip, len) = parse_cidr(cidr)?;
    Some(match ip {
        IpAddr::V4(v4) => {
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            format!("{}/{len}", Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
            format!("{}/{len}", Ipv6Addr::from(u128::from(v6) & mask))
        }
    })
}

/// IPv6 de lien local (fe80::/10) : inutile dans les règles TCP, couverte à part pour mDNS.
pub fn is_link_local_v6(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks() {
        assert_eq!(network("192.168.1.76/24").as_deref(), Some("192.168.1.0/24"));
        assert_eq!(network("10.1.2.3/8").as_deref(), Some("10.0.0.0/8"));
        assert_eq!(network("172.16.5.4/32").as_deref(), Some("172.16.5.4/32"));
        assert_eq!(
            network("2a01:e0a:a6f:ebc0:be24:11ff:fe73:693/64").as_deref(),
            Some("2a01:e0a:a6f:ebc0::/64")
        );
        assert_eq!(network("x/24"), None);
        assert_eq!(network("10.0.0.1/33"), None);
        assert!(is_link_local_v6(&"fe80::1".parse().unwrap()));
        assert!(!is_link_local_v6(&"fd00::1".parse().unwrap()));
    }
}
