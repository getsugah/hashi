//! Rapport de diagnostic anonymisé, destiné à être copié et partagé pour obtenir de l'aide.
//!
//! Retirés : noms des machines (remplacés par « machine A »…), identifiants, parties hôtes des
//! adresses IP, chemins des dossiers. Jamais de clé ni de secret : le moteur n'en transmet aucun ici.

use std::collections::HashMap;
use std::fmt::Write;
use std::net::{IpAddr, SocketAddr};

use hashi_core::control::{
    FirewallManager, FirewallStatus, Inbound, PeerSummary, ServiceState, Status, TrustedSummary,
};

/// Masque la partie hôte : « 192.168.1.76 » → « 192.168.1.x », IPv6 → préfixe /64 + « ::x ».
pub fn mask_ip(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.x", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::x", s[0], s[1], s[2], s[3])
        }
    }
}

/// Masque une adresse CIDR en conservant le préfixe.
fn mask_cidr(cidr: &str) -> String {
    match crate::net::parse_cidr(cidr) {
        Some((ip, len)) => format!("{}/{len}", mask_ip(&ip)),
        None => "?".into(),
    }
}

/// Remplace les noms connus et masque toute adresse IP présente dans un texte libre.
pub fn scrub(text: &str, names: &HashMap<String, String>) -> String {
    let mut out: Vec<String> = Vec::new();
    for word in text.split(' ') {
        let core = word.trim_matches(|c: char| matches!(c, ',' | ';' | '.' | '(' | ')' | '«' | '»' | '"' | '\''));
        let masked = if let Ok(sa) = core.parse::<SocketAddr>() {
            Some(match sa {
                SocketAddr::V4(_) => format!("{}:{}", mask_ip(&sa.ip()), sa.port()),
                SocketAddr::V6(_) => format!("[{}]:{}", mask_ip(&sa.ip()), sa.port()),
            })
        } else if let Ok(ip) = core.parse::<IpAddr>() {
            Some(mask_ip(&ip))
        } else {
            core.split_once('/')
                .filter(|(ip, _)| ip.parse::<IpAddr>().is_ok())
                .map(|_| mask_cidr(core))
        };
        out.push(match masked {
            Some(m) if !core.is_empty() => word.replacen(core, &m, 1),
            _ => word.to_owned(),
        });
    }
    let mut s = out.join(" ");
    // Noms les plus longs d'abord, pour qu'un nom contenu dans un autre ne casse pas le remplacement.
    let mut known: Vec<(&String, &String)> = names.iter().filter(|(n, _)| !n.is_empty()).collect();
    known.sort_by_key(|(n, _)| std::cmp::Reverse(n.len()));
    for (name, alias) in known {
        s = s.replace(name.as_str(), alias);
    }
    s
}

fn state(s: ServiceState) -> &'static str {
    match s {
        ServiceState::Running => "actif",
        ServiceState::Stopped => "arrêté",
        ServiceState::Failed => "en échec",
    }
}

fn opt(b: Option<bool>) -> &'static str {
    match b {
        Some(true) => "oui",
        Some(false) => "non",
        None => "inconnu",
    }
}

fn manager(m: FirewallManager) -> &'static str {
    match m {
        FirewallManager::Firewalld => "firewalld",
        FirewallManager::Ufw => "UFW",
        FirewallManager::Nftables => "nftables",
        FirewallManager::Iptables => "iptables",
        FirewallManager::None => "aucun détecté",
        FirewallManager::Unknown => "indéterminable",
    }
}

pub fn anonymized_report(
    status: &Status,
    firewall: &FirewallStatus,
    inbound: &Inbound,
    peers: &[PeerSummary],
    trusted: &[TrustedSummary],
) -> String {
    // Alias stables : machine A, B… par ordre d'identifiant.
    let mut ids: Vec<(&str, &str)> = peers
        .iter()
        .map(|p| (p.instance_id.as_str(), p.name.as_str()))
        .chain(trusted.iter().map(|t| (t.instance_id.as_str(), t.name.as_str())))
        .collect();
    ids.sort();
    ids.dedup_by_key(|(id, _)| *id);
    let mut alias_by_id = HashMap::new();
    let mut names = HashMap::from([(status.hostname.clone(), "cet-ordinateur".to_owned())]);
    for (i, (id, name)) in ids.iter().enumerate() {
        let letter = (b'A' + (i % 26) as u8) as char;
        let alias = if i < 26 {
            format!("machine-{letter}")
        } else {
            format!("machine-{i}")
        };
        alias_by_id.insert(id.to_string(), alias.clone());
        if *name != status.hostname {
            names.insert(name.to_string(), alias);
        }
    }
    let mut r = String::new();
    let _ = writeln!(r, "Rapport de diagnostic Hashi {} (anonymisé)", status.version);
    let _ = writeln!(
        r,
        "Serveur : {} · découverte : {} · port TCP : {}",
        state(status.server),
        state(status.discovery),
        status.port
    );
    let _ = writeln!(r, "\nRéseaux :");
    for i in &status.interfaces {
        let addrs: Vec<String> = i.addresses.iter().map(|a| mask_cidr(a)).collect();
        let used = if i.allowed { "utilisé" } else { "ignoré" };
        let _ = writeln!(r, "  {} ({}, {used}) : {}", i.name, i.kind, addrs.join(", "));
    }
    let _ = writeln!(r, "\nPare-feu : {}", manager(firewall.manager));
    if let Some(z) = &firewall.zone {
        let _ = writeln!(r, "  zone : {z}");
    }
    let _ = writeln!(
        r,
        "  port autorisé : {} · mDNS autorisé : {}",
        opt(firewall.port_allowed),
        opt(firewall.mdns_allowed)
    );
    let _ = writeln!(r, "  {}", scrub(&firewall.summary, &names));
    let _ = writeln!(
        r,
        "\nConnexions entrantes : {}",
        match inbound {
            Inbound::Unknown => "non testées".to_owned(),
            Inbound::Ok => "fonctionnent".to_owned(),
            Inbound::Blocked { peers } => format!(
                "bloquées pour {}",
                peers.iter().map(|p| scrub(p, &names)).collect::<Vec<_>>().join(", ")
            ),
        }
    );
    let _ = writeln!(r, "\nMachines découvertes ({}) :", peers.len());
    for p in peers {
        let alias = alias_by_id.get(&p.instance_id).cloned().unwrap_or_default();
        let addrs: Vec<String> = p
            .addresses
            .iter()
            .filter_map(|a| a.parse::<IpAddr>().ok())
            .map(|ip| mask_ip(&ip))
            .collect();
        let _ = writeln!(
            r,
            "  {alias} : {} · joignable : {} · confiance : {} · protocole {} · {}",
            if p.online { "en ligne" } else { "hors ligne" },
            if p.reachable { "oui" } else { "non" },
            if p.trusted { "oui" } else { "non" },
            p.protocol_version,
            addrs.join(", ")
        );
    }
    let _ = writeln!(r, "Machines de confiance : {}", trusted.len());
    if !status.recent_errors.is_empty() {
        let _ = writeln!(r, "\nErreurs récentes :");
        for e in &status.recent_errors {
            let _ = writeln!(r, "  {}", scrub(e, &names));
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashi_core::control::InterfaceSummary;

    #[test]
    fn report_hides_names_hosts_and_ids() {
        let id = "ggreo3skabcdefghijklmnopqrstuvwxyz234567abcdefghijkl";
        let status = Status {
            version: "0.1.0".into(),
            instance_id: "monidentifiantsecretdeinstance234567abcdefghijklmno".into(),
            hostname: "portable-de-camille".into(),
            port: 29821,
            server: ServiceState::Running,
            discovery: ServiceState::Running,
            interfaces: vec![InterfaceSummary {
                name: "wlp2s0".into(),
                kind: "wifi".into(),
                allowed: true,
                addresses: vec![
                    "192.168.1.42/24".into(),
                    "2a01:e0a:a6f:ebc0:be24:11ff:fe73:693/64".into(),
                ],
            }],
            peers_online: 1,
            trusted_count: 1,
            recent_errors: vec!["bureau-salon injoignable : connexion à 192.168.1.78:29821 : délai dépassé".into()],
            notifications: true,
        };
        let peers = vec![PeerSummary {
            instance_id: id.into(),
            name: "bureau-salon".into(),
            addresses: vec!["192.168.1.78".into()],
            port: 29821,
            protocol_version: 1,
            online: true,
            reachable: false,
            trusted: true,
            last_seen_secs: 0,
        }];
        let trusted = vec![TrustedSummary {
            instance_id: id.into(),
            name: "bureau-salon".into(),
            paired_at: 0,
            online: true,
        }];
        let fw = FirewallStatus {
            manager: FirewallManager::Firewalld,
            zone: Some("home".into()),
            port_allowed: Some(false),
            mdns_allowed: Some(true),
            summary: "firewalld actif".into(),
        };
        let inbound = Inbound::Blocked {
            peers: vec!["bureau-salon".into()],
        };
        let r = anonymized_report(&status, &fw, &inbound, &peers, &trusted);
        for secret in [
            "portable-de-camille",
            "bureau-salon",
            "192.168.1.42",
            "192.168.1.78",
            "fe73",
            "ggreo3sk",
            "monidentifiant",
        ] {
            assert!(!r.contains(secret), "« {secret} » dans le rapport :\n{r}");
        }
        for useful in [
            "192.168.1.x/24",
            "2a01:e0a:a6f:ebc0::x/64",
            "machine-A",
            "29821",
            "zone : home",
            "bloquées pour machine-A",
        ] {
            assert!(r.contains(useful), "« {useful} » absent :\n{r}");
        }
        assert!(r.contains("192.168.1.x:29821"), "{r}");
    }

    #[test]
    fn scrub_free_text() {
        let names = HashMap::from([
            ("pc".to_owned(), "machine-A".to_owned()),
            ("pc-salon".to_owned(), "machine-B".to_owned()),
        ]);
        assert_eq!(
            scrub("pc-salon et pc ([fe80::1]:29821, 10.0.0.5).", &names),
            "machine-B et machine-A ([fe80:0:0:0::x]:29821, 10.0.0.x)."
        );
    }
}
