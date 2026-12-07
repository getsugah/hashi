//! Conversion des données du moteur en éléments affichables (fonctions pures, testées).

use std::collections::HashMap;

use hashi_core::control::{
    Connectivity, FileEntry, FileKind, FirewallManager, Inbound, InterfaceSummary, PeerSummary, RemoteShare,
    ServiceState, ShareSummary, Status, TransferKind, TransferState, TransferSummary, TrustedSummary,
};
use slint::SharedString;

use super::{Crumb, EntryItem, PeerItem, RemoteShareItem, ShareItem, TransferItem, TrustedItem};
use crate::fmt::{date, duration, size};

pub fn share_item(s: &ShareSummary) -> ShareItem {
    ShareItem {
        id: s.id.as_str().into(),
        name: s.name.as_str().into(),
        path: s.path.as_str().into(),
        writable: s.writable,
        enabled: s.enabled,
        active: s.active,
        error: s.error.clone().unwrap_or_default().into(),
    }
}

/// Machines découvertes et machines de confiance hors ligne, de confiance et en ligne d'abord.
pub fn peer_items(peers: &[PeerSummary], trusted: &[TrustedSummary], counts: &HashMap<String, i32>) -> Vec<PeerItem> {
    let mut items: Vec<PeerItem> = peers
        .iter()
        .map(|p| PeerItem {
            id: p.instance_id.as_str().into(),
            name: p.name.as_str().into(),
            online: p.online,
            reachable: p.reachable,
            trusted: p.trusted,
            shares: counts.get(&p.instance_id).copied().unwrap_or(-1),
        })
        .collect();
    for t in trusted {
        if !peers.iter().any(|p| p.instance_id == t.instance_id) {
            items.push(PeerItem {
                id: t.instance_id.as_str().into(),
                name: t.name.as_str().into(),
                online: false,
                reachable: false,
                trusted: true,
                shares: -1,
            });
        }
    }
    items.sort_by_key(|p| (!p.online, !p.trusted, p.name.to_lowercase()));
    items
}

pub fn trusted_items(trusted: &[TrustedSummary]) -> Vec<TrustedItem> {
    let mut v: Vec<TrustedItem> = trusted
        .iter()
        .map(|t| TrustedItem {
            id: t.instance_id.as_str().into(),
            name: t.name.as_str().into(),
            online: t.online,
        })
        .collect();
    v.sort_by_key(|t| t.name.to_lowercase());
    v
}

/// Interfaces utilisées, pour les paramètres : « ens18 (192.168.1.76/24) ».
pub fn networks(interfaces: &[InterfaceSummary]) -> String {
    let used: Vec<String> = interfaces
        .iter()
        .filter(|i| i.allowed)
        .map(|i| {
            let v4: Vec<&str> = i
                .addresses
                .iter()
                .filter(|a| !a.contains(':'))
                .map(String::as_str)
                .collect();
            if v4.is_empty() {
                i.name.clone()
            } else {
                format!("{} ({})", i.name, v4.join(", "))
            }
        })
        .collect();
    if used.is_empty() {
        "Aucun réseau local utilisable".into()
    } else {
        used.join(" · ")
    }
}

fn kind_str(k: TransferKind) -> &'static str {
    match k {
        TransferKind::Download => "download",
        TransferKind::Upload => "upload",
        TransferKind::Send => "send",
    }
}

fn state_str(s: TransferState) -> &'static str {
    match s {
        TransferState::Queued => "queued",
        TransferState::Scanning => "scanning",
        TransferState::Running => "running",
        TransferState::Done => "done",
        TransferState::Failed => "failed",
        TransferState::Cancelled => "cancelled",
    }
}

pub fn transfer_detail(t: &TransferSummary) -> String {
    let files = if t.files_total > 1 {
        format!(
            " · fichier {} sur {}",
            (t.files_done + 1).min(t.files_total),
            t.files_total
        )
    } else {
        String::new()
    };
    match t.state {
        TransferState::Queued => "En attente…".into(),
        TransferState::Scanning => "Préparation…".into(),
        TransferState::Running => {
            let mut s = format!("{} sur {}", size(t.bytes_done), size(t.bytes_total));
            if t.rate > 0 {
                s.push_str(&format!(" · {}/s", size(t.rate)));
            }
            if let Some(eta) = t.eta_secs {
                s.push_str(&format!(" · environ {} restant", duration(eta.max(1))));
            }
            s + &files
        }
        TransferState::Done => {
            let n = t.files_done;
            let fichiers = if n > 1 {
                format!("{n} fichiers")
            } else {
                format!("{n} fichier")
            };
            format!(
                "{} · {fichiers} · {}",
                size(t.bytes_done),
                duration(t.elapsed_secs.max(1))
            )
        }
        TransferState::Cancelled => "Annulé".into(),
        TransferState::Failed => t.error.clone().unwrap_or_default(),
    }
}

pub fn transfer_item(t: &TransferSummary) -> TransferItem {
    let progress = if t.bytes_total > 0 {
        (t.bytes_done as f64 / t.bytes_total as f64).clamp(0.0, 1.0) as f32
    } else {
        0.0
    };
    TransferItem {
        id: t.id as i32,
        kind: kind_str(t.kind).into(),
        label: t.label.as_str().into(),
        peer: t.peer_name.as_str().into(),
        state: state_str(t.state).into(),
        progress,
        detail: transfer_detail(t).into(),
        error: t.error.clone().unwrap_or_else(|| "Échec du transfert".into()).into(),
        can_open: t.state == TransferState::Done && t.kind == TransferKind::Download,
    }
}

/// Dossiers d'abord, puis ordre alphabétique sans tenir compte de la casse.
pub fn sort_entries(entries: &mut [FileEntry]) {
    entries.sort_by_key(|e| (e.kind != FileKind::Dir, e.name.to_lowercase()));
}

pub fn entry_item(e: &FileEntry, selected: bool) -> EntryItem {
    let kind = match e.kind {
        FileKind::Dir => "dir",
        FileKind::File => "file",
        FileKind::Symlink => "symlink",
        FileKind::Partial => "partial",
        FileKind::Other => "other",
    };
    EntryItem {
        name: e.name.as_str().into(),
        kind: kind.into(),
        size: if matches!(e.kind, FileKind::File | FileKind::Partial) {
            size(e.size).into()
        } else {
            SharedString::new()
        },
        date: date(e.mtime).into(),
        selected,
    }
}

pub fn remote_share_item(s: &RemoteShare) -> RemoteShareItem {
    RemoteShareItem {
        id: s.id.as_str().into(),
        name: s.name.as_str().into(),
        writable: s.writable,
    }
}

/// Fil d'Ariane : nom du partage, puis chaque dossier du chemin.
pub fn crumbs(share_name: &str, path: &str) -> Vec<Crumb> {
    let mut v = vec![Crumb {
        label: share_name.into(),
        path: SharedString::new(),
    }];
    let mut acc = String::new();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(part);
        v.push(Crumb {
            label: part.into(),
            path: acc.as_str().into(),
        });
    }
    v
}

pub fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

// ---------- Diagnostic ----------

pub fn firewall_name(m: FirewallManager) -> &'static str {
    match m {
        FirewallManager::Firewalld => "firewalld",
        FirewallManager::Ufw => "UFW",
        FirewallManager::Nftables => "nftables",
        FirewallManager::Iptables => "iptables",
        FirewallManager::None => "aucun détecté",
        FirewallManager::Unknown => "indéterminable",
    }
}

pub fn diag_status(s: &Status) -> String {
    let st = |x: ServiceState| match x {
        ServiceState::Running => "actif",
        ServiceState::Stopped => "arrêté",
        ServiceState::Failed => "en échec",
    };
    format!(
        "Nom sur le réseau : {} · serveur {} · découverte {} · port TCP {}",
        s.hostname,
        st(s.server),
        st(s.discovery),
        s.port
    )
}

pub fn diag_networks(interfaces: &[InterfaceSummary]) -> String {
    let lines: Vec<String> = interfaces
        .iter()
        .map(|i| {
            let used = if i.allowed { "utilisée" } else { "ignorée" };
            let addrs = if i.addresses.is_empty() {
                "sans adresse".to_owned()
            } else {
                i.addresses.join(", ")
            };
            format!("{} ({}, {used}) : {addrs}", i.name, i.kind)
        })
        .collect();
    if lines.is_empty() {
        "Aucune interface réseau.".into()
    } else {
        lines.join("\n")
    }
}

/// (état court, explication)
pub fn inbound_text(inbound: &Inbound, firewall: FirewallManager, port: u16) -> (&'static str, String) {
    match inbound {
        Inbound::Unknown => (
            "unknown",
            "Aucun autre ordinateur n'a encore pu tester la connexion vers celui-ci.".into(),
        ),
        Inbound::Ok => (
            "ok",
            "Les autres ordinateurs parviennent à se connecter à celui-ci.".into(),
        ),
        Inbound::Blocked { peers } => {
            let who = peers.join(", ");
            let verb = if peers.len() > 1 {
                "voient cet ordinateur mais ne parviennent"
            } else {
                "voit cet ordinateur mais ne parvient"
            };
            let cause = if firewall == FirewallManager::None {
                "Aucun pare-feu n'est actif ici : le blocage vient sans doute du réseau (isolation des appareils en Wi-Fi, réseau invité) ou d'un pare-feu non reconnu.".to_owned()
            } else {
                format!("Le pare-feu de cet ordinateur bloque probablement le port {port}.")
            };
            ("blocked", format!("{who} {verb} pas à s'y connecter. {cause}"))
        }
    }
}

pub fn diag_peer_state(p: &PeerSummary) -> String {
    let mut parts = vec![if p.online { "En ligne" } else { "Hors ligne" }];
    if p.online {
        parts.push(if p.reachable {
            "joignable depuis cet ordinateur"
        } else {
            "injoignable depuis cet ordinateur"
        });
    }
    if p.trusted {
        parts.push("ordinateur de confiance");
    }
    parts.join(" · ")
}

pub fn connectivity_text(c: &Connectivity) -> (bool, String) {
    match (&c.outbound, &c.inbound) {
        (Ok(ms), Ok(())) => (true, format!("Connexion vérifiée dans les deux sens ({ms} ms)")),
        (Err(e), _) => (
            false,
            format!("Cet ordinateur ne parvient pas à joindre {} : {e}", c.name),
        ),
        (Ok(_), Err(e)) => (
            false,
            format!("{} ne parvient pas à se connecter à cet ordinateur : {e}", c.name),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(id: &str, name: &str, online: bool, trusted: bool) -> PeerSummary {
        PeerSummary {
            instance_id: id.into(),
            name: name.into(),
            addresses: vec![],
            port: 29821,
            protocol_version: 1,
            online,
            reachable: online,
            trusted,
            last_seen_secs: 0,
        }
    }

    #[test]
    fn peers_are_merged_and_sorted() {
        let peers = vec![peer("a", "zeta", true, false), peer("b", "Alpha", true, true)];
        let trusted = vec![
            TrustedSummary {
                instance_id: "b".into(),
                name: "Alpha".into(),
                paired_at: 0,
                online: true,
            },
            TrustedSummary {
                instance_id: "c".into(),
                name: "Bureau".into(),
                paired_at: 0,
                online: false,
            },
        ];
        let counts = HashMap::from([("b".to_owned(), 2)]);
        let items = peer_items(&peers, &trusted, &counts);
        let names: Vec<_> = items.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["Alpha", "zeta", "Bureau"]);
        assert_eq!(items[0].shares, 2);
        assert!(!items[2].online && items[2].trusted);
    }

    #[test]
    fn transfer_texts() {
        let mut t = TransferSummary {
            id: 3,
            kind: TransferKind::Download,
            instance_id: "x".into(),
            peer_name: "Bureau".into(),
            label: "Photos".into(),
            state: TransferState::Running,
            bytes_done: 512 << 20,
            bytes_total: 1 << 30,
            files_done: 2,
            files_total: 10,
            rate: 50 << 20,
            eta_secs: Some(11),
            elapsed_secs: 10,
            current: None,
            destination: "/home/u/Téléchargements".into(),
            error: None,
        };
        let i = transfer_item(&t);
        assert!((i.progress - 0.5).abs() < 0.001);
        assert_eq!(
            i.detail.as_str(),
            "512,0 Mio sur 1,0 Gio · 50,0 Mio/s · environ 11 s restant · fichier 3 sur 10"
        );
        assert!(!i.can_open);
        t.state = TransferState::Done;
        t.files_done = 10;
        assert!(transfer_item(&t).can_open);
        assert!(transfer_detail(&t).starts_with("512,0 Mio · 10 fichiers"));
        t.state = TransferState::Failed;
        t.error = Some("connexion interrompue".into());
        assert_eq!(transfer_detail(&t), "connexion interrompue");
    }

    #[test]
    fn explorer_helpers() {
        let c = crumbs("Photos", "été/2026");
        assert_eq!(c.len(), 3);
        assert_eq!(c[2].path.as_str(), "été/2026");
        assert_eq!(c[0].path.as_str(), "");
        assert_eq!(join("", "a"), "a");
        assert_eq!(join("a/b", "c"), "a/b/c");
        let mut e = vec![
            FileEntry {
                name: "b.txt".into(),
                kind: FileKind::File,
                size: 1,
                mtime: 0,
            },
            FileEntry {
                name: "Zed".into(),
                kind: FileKind::Dir,
                size: 0,
                mtime: 0,
            },
            FileEntry {
                name: "a.txt".into(),
                kind: FileKind::File,
                size: 2048,
                mtime: 0,
            },
        ];
        sort_entries(&mut e);
        assert_eq!(e[0].name, "Zed");
        assert_eq!(e[1].name, "a.txt");
        assert_eq!(entry_item(&e[1], true).size.as_str(), "2,0 Kio");
        assert_eq!(entry_item(&e[0], false).size.as_str(), "");
    }

    #[test]
    fn diagnostic_texts() {
        let blocked = Inbound::Blocked {
            peers: vec!["bureau".into()],
        };
        let (st, t) = inbound_text(&blocked, FirewallManager::Firewalld, 29821);
        assert_eq!(st, "blocked");
        assert!(
            t.starts_with("bureau voit cet ordinateur mais ne parvient pas") && t.contains("29821"),
            "{t}"
        );
        let (_, t) = inbound_text(&blocked, FirewallManager::None, 29821);
        assert!(t.contains("réseau"), "{t}");
        let c = Connectivity {
            name: "bureau".into(),
            outbound: Ok(12),
            inbound: Err("délai dépassé".into()),
        };
        let (ok, t) = connectivity_text(&c);
        assert!(!ok && t == "bureau ne parvient pas à se connecter à cet ordinateur : délai dépassé");
        let c = Connectivity {
            name: "bureau".into(),
            outbound: Ok(12),
            inbound: Ok(()),
        };
        assert_eq!(
            connectivity_text(&c),
            (true, "Connexion vérifiée dans les deux sens (12 ms)".into())
        );
    }

    #[test]
    fn network_summary() {
        let ifs = vec![
            InterfaceSummary {
                name: "ens18".into(),
                kind: "ethernet".into(),
                allowed: true,
                addresses: vec!["192.168.1.76/24".into(), "fe80::1/64".into()],
            },
            InterfaceSummary {
                name: "docker0".into(),
                kind: "bridge".into(),
                allowed: false,
                addresses: vec![],
            },
        ];
        assert_eq!(networks(&ifs), "ens18 (192.168.1.76/24)");
        assert_eq!(networks(&[]), "Aucun réseau local utilisable");
    }
}
