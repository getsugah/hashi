//! Découverte mDNS/DNS-SD embarquée (`mdns-sd`, sans Avahi).
//!
//! Annonce : instance `<hostname>-<id court>`, hôte `hashi-<id court>.local.` (pas de conflit avec
//! le hostname géré par Avahi), TXT `id`, `pv`, `name`. Aucune information sur les partages.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use hashi_core::{PROTOCOL_VERSION, SERVICE_TYPE};
use hashi_security::InstanceId;
use mdns_sd::{IfKind, IfPredicate, ResolvedService, ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::sync::mpsc;

/// Longueur maximale d'un nom de machine reçu ou annoncé (octets).
pub const MAX_NAME_LEN: usize = 63;

#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    #[error("découverte mDNS : {0}")]
    Mdns(#[from] mdns_sd::Error),
    #[error("découverte mDNS : {0}")]
    Thread(#[from] std::io::Error),
}

/// Ce que l'instance locale annonce.
#[derive(Debug, Clone)]
pub struct LocalAnnouncement {
    pub instance_id: InstanceId,
    pub hostname: String,
    pub port: u16,
}

/// Instance distante annoncée et validée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement {
    pub fullname: String,
    pub instance_id: InstanceId,
    pub name: String,
    pub protocol_version: u32,
    pub port: u16,
    pub addresses: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryEvent {
    Resolved(Announcement),
    Removed { fullname: String },
    Invalid { fullname: String, reason: String },
}

pub struct Discovery {
    daemon: ServiceDaemon,
    info: ServiceInfo,
    allowed: Arc<RwLock<HashSet<String>>>,
}

impl Discovery {
    /// Démarre l'annonce et la recherche, limitées aux interfaces `allowed`.
    pub fn start(
        local: &LocalAnnouncement,
        allowed: HashSet<String>,
    ) -> Result<(Self, mpsc::Receiver<DiscoveryEvent>), DiscoveryError> {
        let daemon = ServiceDaemon::new()?;
        let allowed = Arc::new(RwLock::new(allowed));
        // Tout désactiver puis réactiver par prédicat : les sélections suivantes l'emportent.
        daemon.disable_interface(IfKind::All)?;
        let shared = Arc::clone(&allowed);
        daemon.enable_interface(IfKind::Predicate(IfPredicate::new(move |intf| {
            shared.read().map(|set| set.contains(&intf.name)).unwrap_or(false)
        })))?;

        let info = build_service_info(local)?;
        daemon.register(info.clone())?;
        let browse = daemon.browse(SERVICE_TYPE)?;

        let (tx, rx) = mpsc::channel(64);
        std::thread::Builder::new().name("hashi-mdns".into()).spawn(move || {
            while let Ok(event) = browse.recv() {
                let out = match event {
                    ServiceEvent::ServiceResolved(svc) => match parse_resolved(&svc) {
                        Ok(a) => DiscoveryEvent::Resolved(a),
                        Err(reason) => DiscoveryEvent::Invalid {
                            fullname: svc.fullname.clone(),
                            reason,
                        },
                    },
                    ServiceEvent::ServiceRemoved(_, fullname) => DiscoveryEvent::Removed { fullname },
                    _ => continue,
                };
                if tx.blocking_send(out).is_err() {
                    break;
                }
            }
        })?;
        Ok((Self { daemon, info, allowed }, rx))
    }

    pub fn fullname(&self) -> &str {
        self.info.get_fullname()
    }

    /// Met à jour la liste des interfaces autorisées (prise en compte au prochain contrôle d'interfaces).
    pub fn set_allowed(&self, names: HashSet<String>) {
        if let Ok(mut set) = self.allowed.write() {
            *set = names;
        }
    }

    /// Réannonce le service (après une reprise de veille ou un changement de réseau).
    pub fn reannounce(&self) -> Result<(), DiscoveryError> {
        self.daemon.register(self.info.clone())?;
        Ok(())
    }

    /// Retire l'annonce (paquets « goodbye ») puis arrête le démon.
    pub fn shutdown(self) {
        if let Ok(rx) = self.daemon.unregister(self.info.get_fullname()) {
            let _ = rx.recv_timeout(std::time::Duration::from_secs(1));
        }
        let _ = self.daemon.shutdown();
    }
}

/// Nettoie un nom de machine : sans caractères de contrôle, longueur bornée.
pub fn sanitize_name(name: &str) -> String {
    let cleaned: String = name.chars().filter(|c| !c.is_control()).collect();
    truncate_utf8(cleaned.trim(), MAX_NAME_LEN).to_owned()
}

fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn build_service_info(local: &LocalAnnouncement) -> Result<ServiceInfo, mdns_sd::Error> {
    let name = sanitize_name(&local.hostname);
    let short = local.instance_id.short();
    let instance = format!("{}-{short}", truncate_utf8(&name, 40));
    let host = format!("hashi-{short}.local.");
    let pv = PROTOCOL_VERSION.to_string();
    let props = [
        ("id", local.instance_id.as_str()),
        ("pv", pv.as_str()),
        ("name", name.as_str()),
    ];
    Ok(ServiceInfo::new(SERVICE_TYPE, &instance, &host, "", local.port, &props[..])?.enable_addr_auto())
}

/// Valide les données annoncées par une instance distante.
pub fn parse_txt(
    fullname: &str,
    get: impl Fn(&str) -> Option<String>,
    port: u16,
    addresses: Vec<IpAddr>,
) -> Result<Announcement, String> {
    let id = get("id").ok_or("identifiant absent")?;
    let instance_id = InstanceId::parse(&id).ok_or("identifiant invalide")?;
    let protocol_version = get("pv")
        .and_then(|v| v.parse::<u32>().ok())
        .ok_or("version de protocole absente ou invalide")?;
    let name = get("name").map(|n| sanitize_name(&n)).filter(|n| !n.is_empty());
    let name = name.unwrap_or_else(|| format!("hashi-{}", instance_id.short()));
    if port == 0 {
        return Err("port invalide".into());
    }
    Ok(Announcement {
        fullname: fullname.to_owned(),
        instance_id,
        name,
        protocol_version,
        port,
        addresses,
    })
}

fn parse_resolved(svc: &ResolvedService) -> Result<Announcement, String> {
    let mut addresses: Vec<IpAddr> = svc.get_addresses().iter().map(|a| a.to_ip_addr()).collect();
    addresses.sort();
    parse_txt(
        &svc.fullname,
        |k| svc.get_property_val_str(k).map(str::to_owned),
        svc.port,
        addresses,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn txt<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| pairs.iter().find(|(key, _)| *key == k).map(|(_, v)| (*v).to_owned())
    }

    #[test]
    fn valid_announcement() {
        let a = parse_txt(
            "x._hashi._tcp.local.",
            txt(&[("id", ID), ("pv", "1"), ("name", "fedora1")]),
            29821,
            vec![],
        )
        .unwrap();
        assert_eq!(a.instance_id.as_str(), ID);
        assert_eq!(a.name, "fedora1");
        assert_eq!(a.protocol_version, 1);
    }

    #[test]
    fn invalid_announcements_are_rejected() {
        assert!(parse_txt("x", txt(&[("pv", "1")]), 1, vec![]).is_err());
        assert!(parse_txt("x", txt(&[("id", "abc"), ("pv", "1")]), 1, vec![]).is_err());
        assert!(parse_txt("x", txt(&[("id", ID), ("pv", "un")]), 1, vec![]).is_err());
        assert!(parse_txt("x", txt(&[("id", ID), ("pv", "1")]), 0, vec![]).is_err());
    }

    #[test]
    fn names_are_sanitized() {
        let long = "é".repeat(100);
        let a = parse_txt("x", txt(&[("id", ID), ("pv", "1"), ("name", &long)]), 1, vec![]).unwrap();
        assert!(a.name.len() <= MAX_NAME_LEN);
        assert_eq!(sanitize_name("pc\u{1b}[31m\n"), "pc[31m");
        let a = parse_txt("x", txt(&[("id", ID), ("pv", "1"), ("name", "\n")]), 1, vec![]).unwrap();
        assert_eq!(a.name, "hashi-aaaaaaaa");
    }

    #[test]
    fn service_info_contains_only_public_data() {
        let local = LocalAnnouncement {
            instance_id: InstanceId::parse(ID).unwrap(),
            hostname: "veyra-builder".into(),
            port: 29821,
        };
        let info = build_service_info(&local).unwrap();
        assert_eq!(info.get_fullname(), "veyra-builder-aaaaaaaa._hashi._tcp.local.");
        assert_eq!(info.get_hostname(), "hashi-aaaaaaaa.local.");
        let keys: Vec<_> = info.get_properties().iter().map(|p| p.key().to_owned()).collect();
        assert_eq!(keys.len(), 3);
        for k in ["id", "pv", "name"] {
            assert!(keys.iter().any(|x| x == k));
        }
    }
}
