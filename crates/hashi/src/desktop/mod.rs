//! Intégration au bureau, dans le processus du moteur (qui reste actif sans fenêtre) :
//! notifications (`org.freedesktop.Notifications`) et icône de zone de notification
//! (StatusNotifierItem). Les deux sont facultatives : sans service compatible (GNOME sans
//! extension, gestionnaire de fenêtres minimal), Hashi fonctionne normalement.

pub mod autostart;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hashi_core::control::Event;
use hashi_engine::EngineHandle;
use tokio::sync::broadcast;

/// Icône embarquée (64 × 64), en attendant l'installation dans le thème d'icônes (phase 6).
const ICON_PNG: &[u8] = include_bytes!("../../../../assets/icons/hicolor/64x64/apps/hashi.png");

/// Ouvre la fenêtre de Hashi (ou montre celle qui est déjà ouverte), éventuellement sur une page.
pub fn open_gui(page: Option<&str>) {
    let Some(exe) = autostart::executable() else { return };
    let mut cmd = std::process::Command::new(exe);
    if let Some(p) = page {
        cmd.arg("--page").arg(p);
    }
    use std::os::unix::process::CommandExt;
    let _ = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .process_group(0)
        .spawn();
}

/// Démarre les notifications et l'icône de zone de notification. À conserver jusqu'à l'arrêt.
pub async fn start(engine: EngineHandle, runtime_dir: &Path) -> Desktop {
    let icon = runtime_dir.join("hashi.png");
    let icon = std::fs::write(&icon, ICON_PNG).ok().map(|_| icon);
    tokio::spawn(notifier(engine.subscribe(), engine.clone(), icon));
    let tray = tray::spawn(engine).await;
    Desktop { _tray: tray }
}

pub struct Desktop {
    _tray: Option<ksni::Handle<tray::HashiTray>>,
}

struct Notice {
    summary: String,
    body: String,
    page: Option<&'static str>,
    critical: bool,
}

fn show(n: Notice, icon: Option<PathBuf>) {
    // Bloquant (attente d'une action) : fil dédié, une notification à la fois par fil.
    tokio::task::spawn_blocking(move || {
        let mut builder = notify_rust::Notification::new();
        builder
            .appname("Hashi")
            .summary(&n.summary)
            .body(&n.body)
            .action("default", "Ouvrir Hashi")
            .action("open", "Ouvrir Hashi");
        if let Some(i) = &icon {
            builder.icon(&i.display().to_string());
        }
        if n.critical {
            builder.urgency(notify_rust::Urgency::Critical);
        }
        match builder.show() {
            Ok(handle) => handle.wait_for_action(|action| {
                if action == "default" || action == "open" {
                    open_gui(n.page);
                }
            }),
            Err(e) => tracing::debug!("notification impossible : {e}"),
        }
    });
}

/// Réceptions regroupées par expéditeur : une notification après 2 s sans nouveau fichier.
#[derive(Default)]
struct Received {
    by_sender: HashMap<String, (u32, String, Instant)>,
}

impl Received {
    fn add(&mut self, sender: String, file: String) {
        let e = self
            .by_sender
            .entry(sender)
            .or_insert((0, String::new(), Instant::now()));
        e.0 += 1;
        e.1 = file;
        e.2 = Instant::now();
    }

    fn due(&mut self) -> Vec<Notice> {
        let ready: Vec<String> = self
            .by_sender
            .iter()
            .filter(|(_, (_, _, t))| t.elapsed() >= Duration::from_secs(2))
            .map(|(k, _)| k.clone())
            .collect();
        ready
            .into_iter()
            .filter_map(|sender| {
                let (n, file, _) = self.by_sender.remove(&sender)?;
                Some(if n == 1 {
                    Notice {
                        summary: format!("Fichier reçu de {sender}"),
                        body: file,
                        page: None,
                        critical: false,
                    }
                } else {
                    Notice {
                        summary: format!("{n} fichiers reçus de {sender}"),
                        body: format!("Dernier : {file}"),
                        page: None,
                        critical: false,
                    }
                })
            })
            .collect()
    }
}

async fn notifier(mut rx: broadcast::Receiver<Event>, engine: EngineHandle, icon: Option<PathBuf>) {
    let mut received = Received::default();
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    loop {
        let notice = tokio::select! {
            e = rx.recv() => match e {
                Ok(e) => notice_for(e, &mut received),
                Err(broadcast::error::RecvError::Lagged(_)) => None,
                Err(broadcast::error::RecvError::Closed) => return,
            },
            _ = tick.tick() => {
                for n in received.due() {
                    if engine.notifications_enabled() {
                        show(n, icon.clone());
                    }
                }
                None
            }
        };
        if let Some(n) = notice
            && engine.notifications_enabled()
        {
            show(n, icon.clone());
        }
    }
}

fn notice_for(e: Event, received: &mut Received) -> Option<Notice> {
    match e {
        Event::FileReceived { name, path, .. } => {
            let file = Path::new(&path)
                .file_name()
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or(path);
            received.add(name, file);
            None
        }
        Event::PairingRequested { request } if request.incoming => Some(Notice {
            summary: "Demande d'association".into(),
            body: format!(
                "{} souhaite s'associer à cet ordinateur (code {}). Ouvrez Hashi pour répondre.",
                request.name, request.code
            ),
            page: Some("ordinateurs"),
            critical: true,
        }),
        Event::FirewallSuspected { message } => Some(Notice {
            summary: "Connexion bloquée".into(),
            body: format!("{message} Ouvrez le diagnostic pour la commande adaptée."),
            page: Some("diagnostic"),
            critical: false,
        }),
        _ => None,
    }
}

mod tray {
    use super::*;

    pub struct HashiTray {
        engine: EngineHandle,
        icon: Vec<ksni::Icon>,
    }

    /// PNG RGBA → ARGB32 (ordre réseau), format attendu par StatusNotifierItem.
    pub fn argb_icon(png_bytes: &[u8]) -> Option<ksni::Icon> {
        let mut dec = png::Decoder::new(std::io::Cursor::new(png_bytes));
        dec.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
        let mut reader = dec.read_info().ok()?;
        let mut buf = vec![0; reader.output_buffer_size()?];
        let info = reader.next_frame(&mut buf).ok()?;
        let px = &buf[..info.buffer_size()];
        let data: Vec<u8> = match info.color_type {
            png::ColorType::Rgba => px
                .as_chunks::<4>()
                .0
                .iter()
                .flat_map(|p| [p[3], p[0], p[1], p[2]])
                .collect(),
            png::ColorType::Rgb => px
                .as_chunks::<3>()
                .0
                .iter()
                .flat_map(|p| [255, p[0], p[1], p[2]])
                .collect(),
            _ => return None,
        };
        Some(ksni::Icon {
            width: info.width as i32,
            height: info.height as i32,
            data,
        })
    }

    impl ksni::Tray for HashiTray {
        fn id(&self) -> String {
            "hashi".into()
        }

        fn title(&self) -> String {
            "Hashi".into()
        }

        fn icon_name(&self) -> String {
            "hashi".into()
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            self.icon.clone()
        }

        fn tool_tip(&self) -> ksni::ToolTip {
            let n = self.engine.active_transfers();
            ksni::ToolTip {
                title: "Hashi".into(),
                description: match n {
                    0 => "Partage actif".into(),
                    1 => "1 transfert en cours".into(),
                    n => format!("{n} transferts en cours"),
                },
                ..Default::default()
            }
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            open_gui(None);
        }

        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            use ksni::menu::StandardItem;
            vec![
                StandardItem {
                    label: "Ouvrir Hashi".into(),
                    activate: Box::new(|_: &mut Self| open_gui(None)),
                    ..Default::default()
                }
                .into(),
                StandardItem {
                    label: "Transferts".into(),
                    activate: Box::new(|_: &mut Self| open_gui(Some("transferts"))),
                    ..Default::default()
                }
                .into(),
                ksni::MenuItem::Separator,
                StandardItem {
                    label: "Quitter Hashi".into(),
                    activate: Box::new(|t: &mut Self| t.engine.request_shutdown()),
                    ..Default::default()
                }
                .into(),
            ]
        }
    }

    pub async fn spawn(engine: EngineHandle) -> Option<ksni::Handle<HashiTray>> {
        use ksni::TrayMethods;
        let tray = HashiTray {
            engine,
            icon: argb_icon(ICON_PNG).into_iter().collect(),
        };
        match tokio::time::timeout(Duration::from_secs(5), tray.spawn()).await {
            Ok(Ok(h)) => {
                tracing::info!("icône de zone de notification enregistrée (visible si le bureau la prend en charge)");
                Some(h)
            }
            Ok(Err(e)) => {
                tracing::info!("zone de notification indisponible ({e}) : Hashi reste accessible par son lanceur");
                None
            }
            Err(_) => None,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn embedded_icon_converts_to_argb() {
            let i = argb_icon(ICON_PNG).unwrap();
            assert_eq!((i.width, i.height), (64, 64));
            assert_eq!(i.data.len(), 64 * 64 * 4);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashi_core::control::PairingRequest;

    #[test]
    fn notices() {
        let mut r = Received::default();
        assert!(
            notice_for(
                Event::FileReceived {
                    instance_id: "x".into(),
                    name: "bureau".into(),
                    path: "/home/u/Hashi/bureau/a.txt".into(),
                    size: 1,
                },
                &mut r
            )
            .is_none()
        );
        r.add("bureau".into(), "b.txt".into());
        assert!(r.due().is_empty(), "regroupement pendant 2 s");
        r.by_sender.get_mut("bureau").unwrap().2 -= Duration::from_secs(3);
        let n = r.due();
        assert_eq!(n[0].summary, "2 fichiers reçus de bureau");
        let p = notice_for(
            Event::PairingRequested {
                request: PairingRequest {
                    session: "s".into(),
                    instance_id: "x".into(),
                    name: "pc-de-leo".into(),
                    code: "0583".into(),
                    incoming: true,
                },
            },
            &mut r,
        )
        .unwrap();
        assert!(p.body.contains("0583") && p.critical);
        assert!(notice_for(Event::SharesChanged, &mut r).is_none());
    }
}
