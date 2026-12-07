//! Énumération et classification des interfaces réseau, avec leurs préfixes réels.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::Path;

use hashi_core::config::NetworkConfig;
use hashi_core::control::InterfaceSummary;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceKind {
    Loopback,
    Ethernet,
    Wifi,
    Vpn,
    Bridge,
    Container,
    /// Interface logicielle non reconnue (bond, VLAN, macvlan…).
    Virtual,
    Other,
}

impl InterfaceKind {
    /// Les VPN, bridges de virtualisation, conteneurs et la boucle locale sont exclus par défaut.
    pub fn allowed_by_default(self) -> bool {
        matches!(self, Self::Ethernet | Self::Wifi | Self::Virtual | Self::Other)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "boucle locale",
            Self::Ethernet => "ethernet",
            Self::Wifi => "wi-fi",
            Self::Vpn => "vpn",
            Self::Bridge => "bridge",
            Self::Container => "conteneur",
            Self::Virtual => "virtuelle",
            Self::Other => "autre",
        }
    }
}

impl fmt::Display for InterfaceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Attributs sysfs utiles à la classification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SysAttrs {
    /// `/sys/class/net/<if>/type` (ARPHRD_*).
    pub arp_type: Option<u32>,
    pub is_bridge: bool,
    pub is_tun: bool,
    pub is_wireless: bool,
    /// Interface sans périphérique matériel (`/sys/devices/virtual/net`).
    pub is_virtual: bool,
}

impl SysAttrs {
    pub fn read(name: &str) -> Self {
        let base = Path::new("/sys/class/net").join(name);
        let arp_type = std::fs::read_to_string(base.join("type"))
            .ok()
            .and_then(|s| s.trim().parse().ok());
        let is_virtual = std::fs::canonicalize(&base)
            .map(|p| p.starts_with("/sys/devices/virtual/"))
            .unwrap_or(false);
        Self {
            arp_type,
            is_bridge: base.join("bridge").is_dir(),
            is_tun: base.join("tun_flags").exists(),
            is_wireless: base.join("wireless").is_dir() || base.join("phy80211").exists(),
            is_virtual,
        }
    }
}

const ARPHRD_ETHER: u32 = 1;
const ARPHRD_PPP: u32 = 512;
const ARPHRD_LOOPBACK: u32 = 772;
const ARPHRD_NONE: u32 = 65534;

const VPN_PREFIXES: &[&str] = &[
    "tun",
    "tap",
    "wg",
    "tailscale",
    "zt",
    "ppp",
    "nordlynx",
    "proton",
    "mullvad",
    "ipsec",
    "vti",
    "utun",
    "nebula",
];
const CONTAINER_PREFIXES: &[&str] = &[
    "veth", "docker", "podman", "cni", "flannel", "cali", "weave", "kube", "lxc", "incus", "vnet", "cilium",
];
const BRIDGE_PREFIXES: &[&str] = &["virbr", "vmbr", "br-", "lxcbr", "lxdbr", "incusbr", "vboxnet", "vmnet"];

fn has_prefix(name: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| name.starts_with(p))
}

/// Classification pure, testable sans sysfs.
pub fn classify(name: &str, attrs: &SysAttrs) -> InterfaceKind {
    if name == "lo" || attrs.arp_type == Some(ARPHRD_LOOPBACK) {
        return InterfaceKind::Loopback;
    }
    if attrs.is_tun || has_prefix(name, VPN_PREFIXES) || matches!(attrs.arp_type, Some(ARPHRD_NONE | ARPHRD_PPP)) {
        return InterfaceKind::Vpn;
    }
    // docker0, podman0 sont des bridges, mais relèvent des conteneurs.
    if has_prefix(name, CONTAINER_PREFIXES) {
        return InterfaceKind::Container;
    }
    if attrs.is_bridge || has_prefix(name, BRIDGE_PREFIXES) {
        return InterfaceKind::Bridge;
    }
    if attrs.is_wireless {
        return InterfaceKind::Wifi;
    }
    match (attrs.arp_type, attrs.is_virtual) {
        (Some(ARPHRD_ETHER), false) => InterfaceKind::Ethernet,
        (_, true) => InterfaceKind::Virtual,
        _ => InterfaceKind::Other,
    }
}

/// Décision finale d'autorisation, en tenant compte de la configuration.
pub fn is_allowed(name: &str, kind: InterfaceKind, cfg: &NetworkConfig) -> bool {
    if cfg.denied_interfaces.iter().any(|n| n == name) {
        return false;
    }
    if cfg.allowed_interfaces.iter().any(|n| n == name) {
        return true;
    }
    kind.allowed_by_default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct IfAddress {
    pub ip: IpAddr,
    pub prefix_len: u8,
}

impl IfAddress {
    pub fn contains(&self, other: IpAddr) -> bool {
        in_subnet(other, self.ip, self.prefix_len)
    }
}

impl fmt::Display for IfAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.ip, self.prefix_len)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalInterface {
    pub name: String,
    pub kind: InterfaceKind,
    pub allowed: bool,
    pub addresses: Vec<IfAddress>,
}

impl LocalInterface {
    pub fn summary(&self) -> InterfaceSummary {
        InterfaceSummary {
            name: self.name.clone(),
            kind: self.kind.as_str().to_owned(),
            allowed: self.allowed,
            addresses: self.addresses.iter().map(ToString::to_string).collect(),
        }
    }
}

/// Liste les interfaces actives avec adresse, classées et filtrées selon la configuration.
pub fn list_interfaces(cfg: &NetworkConfig) -> std::io::Result<Vec<LocalInterface>> {
    let mut by_name: BTreeMap<String, Vec<IfAddress>> = BTreeMap::new();
    for intf in if_addrs::get_if_addrs()? {
        let addr = match &intf.addr {
            if_addrs::IfAddr::V4(a) => IfAddress {
                ip: IpAddr::V4(a.ip),
                prefix_len: a.prefixlen,
            },
            if_addrs::IfAddr::V6(a) => IfAddress {
                ip: IpAddr::V6(a.ip),
                prefix_len: a.prefixlen,
            },
        };
        by_name.entry(intf.name.clone()).or_default().push(addr);
    }
    Ok(by_name
        .into_iter()
        .map(|(name, mut addresses)| {
            addresses.sort();
            addresses.dedup();
            let kind = classify(&name, &SysAttrs::read(&name));
            LocalInterface {
                allowed: is_allowed(&name, kind, cfg),
                name,
                kind,
                addresses,
            }
        })
        .collect())
}

/// `ip` appartient-il au réseau `net/prefix` ? Les familles différentes ne correspondent jamais.
pub fn in_subnet(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let p = u32::from(prefix.min(32));
            let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let p = u32::from(prefix.min(128));
            let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => a.segments()[0] & 0xffc0 == 0xfe80,
    }
}

/// Une adresse distante est-elle sur un réseau local autorisé ?
/// Boucle locale acceptée (tests, instances multiples sur la même machine).
pub fn is_local_peer(ip: IpAddr, interfaces: &[LocalInterface]) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    };
    if ip.is_loopback() {
        return true;
    }
    let allowed = interfaces
        .iter()
        .filter(|i| i.allowed && i.kind != InterfaceKind::Loopback);
    let mut any_allowed = false;
    for intf in allowed {
        any_allowed = true;
        if intf.addresses.iter().any(|a| a.contains(ip)) {
            return true;
        }
    }
    any_allowed && is_link_local(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eth() -> SysAttrs {
        SysAttrs {
            arp_type: Some(ARPHRD_ETHER),
            ..Default::default()
        }
    }
    fn virt() -> SysAttrs {
        SysAttrs {
            arp_type: Some(ARPHRD_ETHER),
            is_virtual: true,
            ..Default::default()
        }
    }

    #[test]
    fn classification() {
        use InterfaceKind::*;
        let lo = SysAttrs {
            arp_type: Some(ARPHRD_LOOPBACK),
            is_virtual: true,
            ..Default::default()
        };
        assert_eq!(classify("lo", &lo), Loopback);
        assert_eq!(classify("ens18", &eth()), Ethernet);
        assert_eq!(classify("enp3s0", &eth()), Ethernet);
        let wl = SysAttrs {
            is_wireless: true,
            ..eth()
        };
        assert_eq!(classify("wlp2s0", &wl), Wifi);
        let wg = SysAttrs {
            arp_type: Some(ARPHRD_NONE),
            is_virtual: true,
            ..Default::default()
        };
        assert_eq!(classify("wg0", &wg), Vpn);
        assert_eq!(classify("mon-vpn", &wg), Vpn, "ARPHRD_NONE suffit");
        let tun = SysAttrs { is_tun: true, ..virt() };
        assert_eq!(classify("tap0", &tun), Vpn);
        assert_eq!(classify("tailscale0", &virt()), Vpn);
        let br = SysAttrs {
            is_bridge: true,
            ..virt()
        };
        assert_eq!(classify("docker0", &br), Container);
        assert_eq!(classify("br-13a284f3c639", &br), Bridge);
        assert_eq!(classify("virbr0", &br), Bridge);
        assert_eq!(classify("vmbr0", &br), Bridge);
        assert_eq!(classify("vethdd13489", &virt()), Container);
        assert_eq!(classify("bond0", &virt()), Virtual);
    }

    #[test]
    fn default_policy_and_overrides() {
        let mut cfg = NetworkConfig::default();
        assert!(is_allowed("ens18", InterfaceKind::Ethernet, &cfg));
        assert!(!is_allowed("wg0", InterfaceKind::Vpn, &cfg));
        assert!(!is_allowed("docker0", InterfaceKind::Container, &cfg));
        assert!(!is_allowed("lo", InterfaceKind::Loopback, &cfg));
        cfg.allowed_interfaces.push("wg0".into());
        cfg.denied_interfaces.push("ens18".into());
        assert!(is_allowed("wg0", InterfaceKind::Vpn, &cfg));
        assert!(!is_allowed("ens18", InterfaceKind::Ethernet, &cfg));
    }

    #[test]
    fn subnets_use_real_prefixes() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(in_subnet(ip("192.168.1.200"), ip("192.168.1.76"), 24));
        assert!(!in_subnet(ip("192.168.2.1"), ip("192.168.1.76"), 24));
        assert!(in_subnet(ip("10.0.200.1"), ip("10.0.0.5"), 16));
        assert!(!in_subnet(ip("10.0.200.1"), ip("10.0.0.5"), 20));
        assert!(in_subnet(ip("192.168.1.77"), ip("192.168.1.76"), 31));
        assert!(!in_subnet(ip("192.168.1.78"), ip("192.168.1.76"), 31));
        assert!(in_subnet(ip("8.8.8.8"), ip("1.1.1.1"), 0));
        assert!(in_subnet(
            ip("fdae:610b:99d2:830b::1"),
            ip("fdae:610b:99d2:830b:be24:11ff:fe73:693"),
            64
        ));
        assert!(!in_subnet(
            ip("fdae:610b:99d2:830c::1"),
            ip("fdae:610b:99d2:830b::2"),
            64
        ));
        assert!(!in_subnet(ip("192.168.1.1"), ip("::ffff:192.168.1.1"), 96));
    }

    #[test]
    fn local_peer_filter() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let ifs = vec![
            LocalInterface {
                name: "ens18".into(),
                kind: InterfaceKind::Ethernet,
                allowed: true,
                addresses: vec![IfAddress {
                    ip: ip("192.168.1.76"),
                    prefix_len: 24,
                }],
            },
            LocalInterface {
                name: "docker0".into(),
                kind: InterfaceKind::Container,
                allowed: false,
                addresses: vec![IfAddress {
                    ip: ip("172.17.0.1"),
                    prefix_len: 16,
                }],
            },
        ];
        assert!(is_local_peer(ip("192.168.1.78"), &ifs));
        assert!(is_local_peer(ip("::ffff:192.168.1.78"), &ifs));
        assert!(is_local_peer(ip("127.0.0.1"), &ifs));
        assert!(is_local_peer(ip("fe80::1"), &ifs));
        assert!(!is_local_peer(ip("172.17.0.2"), &ifs), "réseau de conteneurs exclu");
        assert!(!is_local_peer(ip("8.8.8.8"), &ifs));
        assert!(
            !is_local_peer(ip("fe80::1"), &ifs[1..]),
            "lien local refusé sans interface autorisée"
        );
    }
}
