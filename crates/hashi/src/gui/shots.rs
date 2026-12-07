//! Captures des écrans avec des données fictives (rendu logiciel, sans affichage ni moteur).
//! Sert à la vérification visuelle : `cargo run -p hashi --features screenshots -- --screenshots <dossier>`.

use std::collections::HashMap;
use std::path::Path;
use std::process::ExitCode;
use std::rc::Rc;

use hashi_core::control::{
    FileEntry, FileKind, PairingRequest, PeerSummary, RemoteShare, ShareSummary, TransferKind, TransferState,
    TransferSummary, TrustedSummary,
};
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter};
use slint::{ComponentHandle, Rgb8Pixel};

use super::*;

const W: u32 = 1000;
const H: u32 = 680;

/// Préparation d'un écran avant sa capture.
type Shot = Box<dyn Fn(&AppWindow)>;

struct ShotPlatform {
    window: Rc<MinimalSoftwareWindow>,
}

impl Platform for ShotPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.window.clone())
    }
}

fn save(window: &MinimalSoftwareWindow, path: &Path) -> Result<(), String> {
    // Plusieurs passes : mises en page et animations stabilisées.
    for _ in 0..3 {
        slint::platform::update_timers_and_animations();
        window.request_redraw();
        let mut buf = vec![Rgb8Pixel { r: 0, g: 0, b: 0 }; (W * H) as usize];
        window.draw_if_needed(|r| {
            r.render(&mut buf, W as usize);
        });
        let file = std::fs::File::create(path).map_err(|e| e.to_string())?;
        let mut enc = png::Encoder::new(std::io::BufWriter::new(file), W, H);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().map_err(|e| e.to_string())?;
        let bytes: Vec<u8> = buf.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
        w.write_image_data(&bytes).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn fake_data(ui: &AppWindow) {
    let api = ui.global::<Api>();
    api.set_hostname("portable-de-camille".into());
    api.set_instance_short("ggreo3sk".into());
    api.set_port("29821".into());
    api.set_networks("wlp2s0 (192.168.1.42/24)".into());
    api.set_version("0.1.0".into());
    let shares = vec![
        ShareSummary {
            id: "s1".into(),
            name: "Partage".into(),
            path: "/home/camille/Partage".into(),
            writable: false,
            enabled: true,
            active: true,
            error: None,
        },
        ShareSummary {
            id: "s2".into(),
            name: "Photos de famille".into(),
            path: "/home/camille/Images/Famille".into(),
            writable: true,
            enabled: true,
            active: true,
            error: None,
        },
        ShareSummary {
            id: "s3".into(),
            name: "Disque externe".into(),
            path: "/media/camille/Sauvegarde".into(),
            writable: false,
            enabled: true,
            active: false,
            error: Some("introuvable".into()),
        },
    ];
    state(|s| s.settings.first_run_done = true);
    apply_shares(ui, &shares, "/home/camille/Hashi");
    let peer = |id: &str, name: &str, online: bool, trusted: bool| PeerSummary {
        instance_id: id.into(),
        name: name.into(),
        addresses: vec![],
        port: 29821,
        protocol_version: 1,
        online,
        reachable: online,
        trusted,
        last_seen_secs: 0,
    };
    state(|s| {
        s.peers = vec![
            peer("a", "bureau-salon", true, true),
            peer("b", "pc-de-leo", true, false),
            peer("d", "nas-maison", true, true),
        ];
        s.trusted = vec![
            TrustedSummary {
                instance_id: "a".into(),
                name: "bureau-salon".into(),
                paired_at: 0,
                online: true,
            },
            TrustedSummary {
                instance_id: "c".into(),
                name: "vieux-portable".into(),
                paired_at: 0,
                online: false,
            },
            TrustedSummary {
                instance_id: "d".into(),
                name: "nas-maison".into(),
                paired_at: 0,
                online: true,
            },
        ];
        s.share_counts = HashMap::from([("a".into(), 2), ("d".into(), 0)]);
    });
    rebuild_peers(ui);
    let t = |id: u64, kind, label: &str, peer: &str, st, done: u64, total: u64, err: Option<&str>| TransferSummary {
        id,
        kind,
        instance_id: "a".into(),
        peer_name: peer.into(),
        label: label.into(),
        state: st,
        bytes_done: done,
        bytes_total: total,
        files_done: if st == TransferState::Done { 12 } else { 4 },
        files_total: 12,
        rate: if st == TransferState::Running { 87 << 20 } else { 0 },
        eta_secs: (st == TransferState::Running).then_some(19),
        elapsed_secs: 42,
        current: None,
        destination: "/home/camille/Téléchargements".into(),
        error: err.map(str::to_owned),
    };
    state(|s| {
        s.transfers = vec![
            t(
                3,
                TransferKind::Download,
                "Vacances 2026",
                "bureau-salon",
                TransferState::Running,
                1_400 << 20,
                3_100 << 20,
                None,
            ),
            t(
                2,
                TransferKind::Send,
                "rapport-final.pdf",
                "bureau-salon",
                TransferState::Done,
                2 << 20,
                2 << 20,
                None,
            ),
            t(
                1,
                TransferKind::Upload,
                "Musique",
                "nas-maison",
                TransferState::Failed,
                10 << 20,
                900 << 20,
                Some("connexion interrompue"),
            ),
        ];
    });
    rebuild_transfers(ui);
    let e = |name: &str, kind, size: u64| FileEntry {
        name: name.into(),
        kind,
        size,
        mtime: 1_780_000_000,
    };
    state(|s| {
        s.explorer = Explorer {
            peer_id: "a".into(),
            peer_name: "bureau-salon".into(),
            shares: vec![
                RemoteShare {
                    id: "s1".into(),
                    name: "Documents".into(),
                    writable: true,
                },
                RemoteShare {
                    id: "s2".into(),
                    name: "Films".into(),
                    writable: false,
                },
            ],
            share_id: "s1".into(),
            share_name: "Documents".into(),
            path: "Administratif/2026".into(),
            entries: vec![
                (e("Factures", FileKind::Dir, 0), false),
                (e("Impôts", FileKind::Dir, 0), false),
                (e("assurance-habitation.pdf", FileKind::File, 845_000), true),
                (e("contrat de location.odt", FileKind::File, 52_300), true),
                (e("relevé été 2026.ods", FileKind::File, 18_900), false),
                (e("raccourci", FileKind::Symlink, 0), false),
                (
                    e(".gros-fichier.iso.3f2a.hashi-part", FileKind::Partial, 1_200_000_000),
                    false,
                ),
            ],
        };
    });
    set_explorer_header(ui);
    rebuild_entries(ui);
}

fn fake_diagnostic(ui: &AppWindow) {
    use hashi_core::control::{FirewallCommands, FirewallManager, Inbound};
    let a = ui.global::<Api>();
    a.set_diag_status(
        "Nom sur le réseau : portable-de-camille · serveur actif · découverte active · port TCP 29821".into(),
    );
    a.set_diag_networks("wlp2s0 (wifi, utilisée) : 192.168.1.42/24, fe80::1c2:3ff:fe4d:5e6f/64\ndocker0 (bridge, ignorée) : 172.17.0.1/16".into());
    a.set_diag_firewall(view::firewall_name(FirewallManager::Firewalld).into());
    a.set_diag_firewall_summary(
        "firewalld actif (zone home) : le port de Hashi ou la découverte mDNS ne sont pas autorisés explicitement."
            .into(),
    );
    let (st, text) = view::inbound_text(
        &Inbound::Blocked {
            peers: vec!["bureau-salon".into()],
        },
        FirewallManager::Firewalld,
        29821,
    );
    a.set_diag_inbound_state(st.into());
    a.set_diag_inbound(text.into());
    let ctx = hashi_diag_ctx();
    let c: FirewallCommands = ctx;
    a.set_diag_commands_add(c.add.join("\n").into());
    a.set_diag_commands_remove(c.remove.join("\n").into());
    a.set_diag_commands_note(c.note.into());
    a.set_diag_report("rapport".into());
    state(|s| {
        s.diag_peers = s.peers.clone();
        s.diag_results.insert(
            "a".into(),
            (
                false,
                "bureau-salon ne parvient pas à se connecter à cet ordinateur : délai dépassé".into(),
            ),
        );
        s.diag_results.insert(
            "d".into(),
            (true, "Connexion vérifiée dans les deux sens (4 ms)".into()),
        );
    });
    rebuild_diag_peers();
    models(|m| sync(&m.diag_errors, vec!["bureau-salon injoignable : délai dépassé".into()]));
}

/// Commandes firewalld d'exemple (mêmes règles que `hashi-diag`).
fn hashi_diag_ctx() -> hashi_core::control::FirewallCommands {
    let zone = "home";
    let rule = r#"'rule family="ipv4" source address="192.168.1.0/24" port port="29821" protocol="tcp" accept'"#;
    hashi_core::control::FirewallCommands {
        add: vec![
            format!("sudo firewall-cmd --permanent --zone={zone} --add-rich-rule={rule}"),
            format!("sudo firewall-cmd --permanent --zone={zone} --add-service=mdns"),
            "sudo firewall-cmd --reload".into(),
        ],
        remove: vec![
            format!("sudo firewall-cmd --permanent --zone={zone} --remove-rich-rule={rule}"),
            format!("sudo firewall-cmd --permanent --zone={zone} --remove-service=mdns"),
            "sudo firewall-cmd --reload".into(),
        ],
        note: "Autorise le port 29821/tcp depuis le réseau local seulement, et la découverte mDNS, dans la zone home."
            .into(),
    }
}

pub fn run(dir: &Path) -> ExitCode {
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    if slint::platform::set_platform(Box::new(ShotPlatform { window: window.clone() })).is_err() {
        return crate::fail("plateforme de rendu indisponible");
    }
    let ui = match AppWindow::new() {
        Ok(u) => u,
        Err(e) => return crate::fail(&e.to_string()),
    };
    window.set_size(slint::PhysicalSize::new(W, H));
    let _ = ui.show();
    install_models(&ui);
    fake_data(&ui);
    let _ = std::fs::create_dir_all(dir);
    let api = ui.global::<Api>();
    let mut shots: Vec<(String, Shot)> = Vec::new();
    for (theme, suffix) in [(1, "clair"), (2, "sombre")] {
        let set = move |ui: &AppWindow, page: i32| {
            let api = ui.global::<Api>();
            api.set_theme_mode(theme);
            api.set_first_run(false);
            api.set_pairing_visible(false);
            api.set_confirm_visible(false);
            api.set_toast("".into());
            api.set_page(page);
        };
        for (page, name) in [
            (0, "1-dossiers"),
            (1, "2-ordinateurs"),
            (2, "3-transferts"),
            (4, "4-explorateur"),
            (3, "5-parametres"),
        ] {
            shots.push((format!("{name}-{suffix}"), Box::new(move |ui| set(ui, page))));
        }
        shots.push((
            format!("6-association-{suffix}"),
            Box::new(move |ui| {
                set(ui, 1);
                let p = PairingRequest {
                    session: "x".into(),
                    instance_id: "b".into(),
                    name: "pc-de-leo".into(),
                    code: "0583".into(),
                    incoming: true,
                };
                set_pairing(ui, &p, false);
            }),
        ));
        shots.push((
            format!("7-premier-lancement-{suffix}"),
            Box::new(move |ui| {
                set(ui, 0);
                ui.global::<Api>().set_first_run(true);
            }),
        ));
        shots.push((
            format!("8-confirmation-{suffix}"),
            Box::new(move |ui| {
                set(ui, 4);
                ask_confirm(
                    ui,
                    "delete",
                    "Supprimer 2 éléments ?".into(),
                    "Ces éléments seront supprimés définitivement de bureau-salon, dossiers compris. Cette action est irréversible.".into(),
                    "Supprimer",
                    String::new(),
                );
                let a = ui.global::<Api>();
                a.set_toast("Téléchargement de 2 éléments vers /home/camille/Téléchargements".into());
                a.set_toast_error(false);
            }),
        ));
    }
    for (theme, suffix) in [(1, "clair"), (2, "sombre")] {
        shots.push((
            format!("10-diagnostic-{suffix}"),
            Box::new(move |ui| {
                let a = ui.global::<Api>();
                a.set_theme_mode(theme);
                a.set_confirm_visible(false);
                a.set_first_run(false);
                a.set_pairing_visible(false);
                a.set_toast("".into());
                a.set_page(5);
                fake_diagnostic(ui);
            }),
        ));
    }
    shots.push((
        "9-moteur-arrete-clair".into(),
        Box::new(|ui| {
            let a = ui.global::<Api>();
            a.set_theme_mode(1);
            a.set_confirm_visible(false);
            a.set_toast("".into());
            a.set_page(1);
            a.set_engine_ok(false);
            a.set_engine_message("Hashi s'est arrêté : vos dossiers ne sont plus partagés.".into());
        }),
    ));
    for (name, setup) in &shots {
        setup(&ui);
        let path = dir.join(format!("{name}.png"));
        if let Err(e) = save(&window, &path) {
            return crate::fail(&format!("{} : {e}", path.display()));
        }
        println!("{}", path.display());
    }
    let _ = api;
    ExitCode::SUCCESS
}
