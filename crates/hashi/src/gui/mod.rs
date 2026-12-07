//! Interface graphique (Slint). Processus distinct du moteur : toutes les actions passent par
//! le socket de contrôle local ; fermer la fenêtre laisse le moteur actif.

mod settings;
#[cfg(feature = "screenshots")]
pub mod shots;
mod view;

slint::include_modules!();

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;
use std::time::{Duration, Instant};

use hashi_core::control::{
    Event, FileEntry, FileKind, PairingRequest, PeerSummary, RemoteShare, Request, Response, TransferKind,
    TransferSummary, TrustedSummary,
};
use hashi_core::paths::Paths;
use hashi_engine::control as ctl;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use settings::UiSettings;

// ---------- État côté interface (fil de l'interface uniquement) ----------

#[derive(Default)]
struct Explorer {
    peer_id: String,
    peer_name: String,
    shares: Vec<RemoteShare>,
    share_id: String,
    share_name: String,
    path: String,
    entries: Vec<(FileEntry, bool)>,
}

#[derive(Default)]
struct UiState {
    peers: Vec<PeerSummary>,
    trusted: Vec<TrustedSummary>,
    share_counts: HashMap<String, i32>,
    transfers: Vec<TransferSummary>,
    hidden: HashSet<u64>,
    explorer_uploads: HashMap<u64, (String, String, String)>,
    explorer: Explorer,
    pairing: Option<(PairingRequest, bool)>,
    pairing_queue: VecDeque<PairingRequest>,
    settings: UiSettings,
    settings_file: PathBuf,
    shares_known: bool,
    received: Option<(String, u32, Instant)>,
    diag_peers: Vec<PeerSummary>,
    diag_results: HashMap<String, (bool, String)>,
    diag_testing: HashSet<String>,
    toast_gen: u64,
}

thread_local! {
    static STATE: RefCell<UiState> = RefCell::new(UiState::default());
    static MODELS: RefCell<Option<Models>> = const { RefCell::new(None) };
}

fn state<R>(f: impl FnOnce(&mut UiState) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

/// Modèles persistants : mis à jour ligne par ligne pour ne pas perdre le défilement.
struct Models {
    shares: Rc<VecModel<ShareItem>>,
    peers: Rc<VecModel<PeerItem>>,
    trusted: Rc<VecModel<TrustedItem>>,
    transfers: Rc<VecModel<TransferItem>>,
    entries: Rc<VecModel<EntryItem>>,
    ex_shares: Rc<VecModel<RemoteShareItem>>,
    crumbs: Rc<VecModel<Crumb>>,
    diag_peers: Rc<VecModel<DiagPeer>>,
    diag_errors: Rc<VecModel<SharedString>>,
}

fn models<R>(f: impl FnOnce(&Models) -> R) -> R {
    MODELS.with(|m| f(m.borrow().as_ref().expect("modèles initialisés")))
}

/// Remplace le contenu d'un modèle en ne touchant que les lignes modifiées.
fn sync<T: Clone + PartialEq + 'static>(model: &VecModel<T>, items: Vec<T>) {
    if model.row_count() != items.len() {
        model.set_vec(items);
        return;
    }
    for (i, item) in items.into_iter().enumerate() {
        if model.row_data(i).as_ref() != Some(&item) {
            model.set_row_data(i, item);
        }
    }
}

// ---------- Contexte d'exécution ----------

#[derive(Clone)]
struct Ctx {
    rt: tokio::runtime::Handle,
    ui: slint::Weak<AppWindow>,
    socket: PathBuf,
    paths: Paths,
}

impl Ctx {
    /// Requête au moteur ; `then` s'exécute dans le fil de l'interface.
    fn request(&self, req: Request, then: impl FnOnce(&Ctx, &AppWindow, Result<Response, String>) + Send + 'static) {
        let ctx = self.clone();
        self.rt.spawn(async move {
            let r = ask(&ctx.socket, &req).await;
            let c = ctx.clone();
            let _ = ctx.ui.upgrade_in_event_loop(move |ui| then(&c, &ui, r));
        });
    }

    /// Opération bloquante (sélecteur de fichiers du portail) hors du fil de l'interface.
    fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
        then: impl FnOnce(&Ctx, &AppWindow, T) + Send + 'static,
    ) {
        let ctx = self.clone();
        self.rt.spawn(async move {
            if let Ok(v) = tokio::task::spawn_blocking(f).await {
                let c = ctx.clone();
                let _ = ctx.ui.upgrade_in_event_loop(move |ui| then(&c, &ui, v));
            }
        });
    }
}

async fn ask(socket: &Path, req: &Request) -> Result<Response, String> {
    match ctl::request(socket, req).await {
        Ok(Response::Error { message }) => Err(message),
        Ok(r) => Ok(r),
        Err(_) => Err("Hashi ne répond pas. Relancez-le depuis la bannière en haut de la fenêtre.".into()),
    }
}

fn toast(ui: &AppWindow, message: impl Into<SharedString>, error: bool) {
    let api = ui.global::<Api>();
    api.set_toast(message.into());
    api.set_toast_error(error);
    let generation = state(|s| {
        s.toast_gen += 1;
        s.toast_gen
    });
    let weak = ui.as_weak();
    slint::Timer::single_shot(Duration::from_secs(if error { 7 } else { 4 }), move || {
        if state(|s| s.toast_gen) == generation
            && let Some(ui) = weak.upgrade()
        {
            ui.global::<Api>().set_toast(SharedString::new());
        }
    });
}

fn report(ui: &AppWindow, r: Result<Response, String>) -> Option<Response> {
    match r {
        Ok(r) => Some(r),
        Err(e) => {
            toast(ui, e, true);
            None
        }
    }
}

fn open_with_system(path: &str) {
    // Application par défaut de l'environnement (gestionnaire de fichiers, visionneuse…).
    let _ = std::process::Command::new("xdg-open")
        .arg(path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

fn downloads_dir() -> PathBuf {
    directories::UserDirs::new()
        .and_then(|d| {
            d.download_dir()
                .map(Path::to_path_buf)
                .or_else(|| Some(d.home_dir().to_path_buf()))
        })
        .unwrap_or_else(|| PathBuf::from("."))
}

fn home_dir() -> PathBuf {
    directories::BaseDirs::new()
        .map(|d| d.home_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn pick_folder(title: &str) -> Option<PathBuf> {
    rfd::FileDialog::new()
        .set_title(title)
        .set_directory(home_dir())
        .pick_folder()
}

fn pick_files(title: &str) -> Option<Vec<PathBuf>> {
    rfd::FileDialog::new()
        .set_title(title)
        .set_directory(home_dir())
        .pick_files()
}

fn paths_to_strings(v: &[PathBuf]) -> Vec<String> {
    v.iter().map(|p| p.display().to_string()).collect()
}

// ---------- Moteur ----------

/// Le moteur répond-il ? Sinon, le lance en arrière-plan et attend son socket.
fn ensure_engine(paths: &Paths) -> Result<(), String> {
    let socket = paths.control_socket();
    if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
        return Ok(());
    }
    paths.ensure().map_err(|e| e.to_string())?;
    let exe = crate::desktop::autostart::executable().ok_or("chemin du programme introuvable")?;
    let log = std::fs::File::create(paths.data_dir.join("engine.log")).map_err(|e| e.to_string())?;
    use std::os::unix::process::CommandExt;
    let log_err = log.try_clone().map_err(|e| e.to_string())?;
    std::process::Command::new(exe)
        .arg("--background")
        .stdin(std::process::Stdio::null())
        .stdout(log)
        .stderr(log_err)
        // Groupe de processus distinct : fermer le terminal ou l'interface n'arrête pas le moteur.
        .process_group(0)
        .spawn()
        .map_err(|e| format!("lancement du moteur : {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            return Ok(());
        }
    }
    Err(format!(
        "le moteur ne démarre pas ; voir {}",
        paths.data_dir.join("engine.log").display()
    ))
}

/// Écoute les événements du moteur ; se reconnecte s'il redémarre.
async fn watch_loop(ctx: Ctx) {
    loop {
        match ctl::watch(&ctx.socket).await {
            Ok(mut stream) => {
                let c = ctx.clone();
                let _ = ctx.ui.upgrade_in_event_loop(move |ui| {
                    ui.global::<Api>().set_engine_ok(true);
                    refresh_all(&c);
                });
                while let Ok(Some(resp)) = stream.next().await {
                    if let Response::Event(e) = resp {
                        let c = ctx.clone();
                        let _ = ctx.ui.upgrade_in_event_loop(move |ui| on_event(&c, &ui, e));
                    }
                }
                let _ = ctx.ui.upgrade_in_event_loop(|ui| {
                    let api = ui.global::<Api>();
                    api.set_engine_ok(false);
                    api.set_engine_message("Hashi s'est arrêté : vos dossiers ne sont plus partagés.".into());
                });
            }
            Err(_) => {
                let _ = ctx.ui.upgrade_in_event_loop(|ui| {
                    let api = ui.global::<Api>();
                    if api.get_engine_ok() {
                        api.set_engine_ok(false);
                        api.set_engine_message("Hashi ne fonctionne pas en arrière-plan.".into());
                    }
                });
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

// ---------- Rafraîchissements ----------

fn refresh_all(ctx: &Ctx) {
    refresh_status(ctx);
    refresh_shares(ctx);
    refresh_peers(ctx);
    refresh_transfers(ctx);
}

fn refresh_status(ctx: &Ctx) {
    ctx.request(Request::Status, |_, ui, r| {
        if let Ok(Response::Status(s)) = r {
            let api = ui.global::<Api>();
            api.set_hostname(s.hostname.as_str().into());
            api.set_instance_short(s.instance_id.chars().take(8).collect::<String>().into());
            api.set_port(s.port.to_string().into());
            api.set_networks(view::networks(&s.interfaces).into());
            api.set_version(s.version.as_str().into());
            api.set_notifications(s.notifications);
        }
    });
}

fn refresh_shares(ctx: &Ctx) {
    ctx.request(Request::Shares, |_, ui, r| {
        if let Ok(Response::Shares { shares, inbox }) = r {
            apply_shares(ui, &shares, &inbox);
        }
    });
}

fn apply_shares(ui: &AppWindow, shares: &[hashi_core::control::ShareSummary], inbox: &str) {
    let api = ui.global::<Api>();
    api.set_inbox(inbox.into());
    models(|m| sync(&m.shares, shares.iter().map(view::share_item).collect()));
    // Premier lancement : proposé tant qu'aucun dossier n'est partagé et que l'étape n'a pas été ignorée.
    let show = state(|s| {
        s.shares_known = true;
        if !shares.is_empty() && !s.settings.first_run_done {
            s.settings.first_run_done = true;
            let _ = s.settings.save(&s.settings_file);
        }
        !s.settings.first_run_done && shares.is_empty()
    });
    api.set_first_run(show);
}

fn refresh_peers(ctx: &Ctx) {
    ctx.request(Request::Peers, |ctx, _, r| {
        if let Ok(Response::Peers { peers }) = r {
            state(|s| s.peers = peers);
            ctx.request(Request::Trusted, |ctx, ui, r| {
                if let Ok(Response::Trusted { peers }) = r {
                    state(|s| s.trusted = peers);
                }
                rebuild_peers(ui);
                fetch_share_counts(ctx);
            });
        }
    });
}

fn rebuild_peers(ui: &AppWindow) {
    let (items, trusted) = state(|s| {
        (
            view::peer_items(&s.peers, &s.trusted, &s.share_counts),
            view::trusted_items(&s.trusted),
        )
    });
    let _ = ui;
    models(|m| {
        sync(&m.peers, items);
        sync(&m.trusted, trusted);
    });
}

/// Nombre de dossiers accessibles chez chaque machine de confiance joignable.
fn fetch_share_counts(ctx: &Ctx) {
    let ids: Vec<String> = state(|s| {
        s.peers
            .iter()
            .filter(|p| p.trusted && p.reachable)
            .map(|p| p.instance_id.clone())
            .collect()
    });
    for id in ids {
        let key = id.clone();
        ctx.request(Request::RemoteShares { instance_id: id }, move |_, ui, r| {
            let n = match r {
                Ok(Response::RemoteShares { shares }) => shares.len() as i32,
                _ => -1,
            };
            state(|s| s.share_counts.insert(key, n));
            rebuild_peers(ui);
        });
    }
}

fn refresh_transfers(ctx: &Ctx) {
    ctx.request(Request::Transfers, |_, ui, r| {
        if let Ok(Response::Transfers { transfers }) = r {
            state(|s| s.transfers = transfers);
            rebuild_transfers(ui);
        }
    });
}

fn rebuild_transfers(ui: &AppWindow) {
    let (items, active) = state(|s| {
        let mut v: Vec<&TransferSummary> = s.transfers.iter().filter(|t| !s.hidden.contains(&t.id)).collect();
        v.sort_by_key(|t| std::cmp::Reverse(t.id));
        let active = v.iter().filter(|t| !t.state.is_finished()).count();
        (v.into_iter().map(view::transfer_item).collect::<Vec<_>>(), active)
    });
    ui.global::<Api>().set_active_transfers(active as i32);
    models(|m| sync(&m.transfers, items));
}

// ---------- Diagnostic ----------

fn refresh_diagnostic(ctx: &Ctx) {
    if let Some(ui) = ctx.ui.upgrade() {
        ui.global::<Api>().set_diag_loading(true);
    }
    ctx.request(Request::Diagnostic, |_, ui, r| {
        let api = ui.global::<Api>();
        api.set_diag_loading(false);
        let Some(Response::Diagnostic(d)) = report(ui, r) else {
            return;
        };
        api.set_diag_status(view::diag_status(&d.status).into());
        api.set_diag_networks(view::diag_networks(&d.status.interfaces).into());
        api.set_diag_firewall(view::firewall_name(d.firewall.manager).into());
        api.set_diag_firewall_summary(d.firewall.summary.as_str().into());
        let (st, text) = view::inbound_text(&d.inbound, d.firewall.manager, d.status.port);
        api.set_diag_inbound_state(st.into());
        api.set_diag_inbound(text.into());
        let (add, remove, note) = match &d.commands {
            Some(c) => (c.add.join("\n"), c.remove.join("\n"), c.note.clone()),
            None => Default::default(),
        };
        api.set_diag_commands_add(add.into());
        api.set_diag_commands_remove(remove.into());
        api.set_diag_commands_note(note.into());
        api.set_diag_report(d.report.as_str().into());
        state(|s| s.diag_peers = d.peers.clone());
        rebuild_diag_peers();
        models(|m| {
            sync(
                &m.diag_errors,
                d.status
                    .recent_errors
                    .iter()
                    .rev()
                    .map(|e| SharedString::from(e.as_str()))
                    .collect(),
            )
        });
    });
}

fn rebuild_diag_peers() {
    let items = state(|s| {
        s.diag_peers
            .iter()
            .map(|p| {
                let (tested, ok, result) = match s.diag_results.get(&p.instance_id) {
                    Some((ok, text)) => (true, *ok, text.clone()),
                    None => (false, false, String::new()),
                };
                DiagPeer {
                    id: p.instance_id.as_str().into(),
                    name: p.name.as_str().into(),
                    state: view::diag_peer_state(p).into(),
                    result: result.into(),
                    ok,
                    tested,
                    testing: s.diag_testing.contains(&p.instance_id),
                }
            })
            .collect::<Vec<_>>()
    });
    models(|m| sync(&m.diag_peers, items));
}

// ---------- Événements du moteur ----------

fn on_event(ctx: &Ctx, ui: &AppWindow, e: Event) {
    match e {
        Event::PeerUp { .. }
        | Event::PeerDown { .. }
        | Event::PeerUpdated { .. }
        | Event::TrustRevoked { .. }
        | Event::NetworkChanged { .. }
        | Event::Resumed { .. } => {
            refresh_peers(ctx);
            if matches!(e, Event::NetworkChanged { .. } | Event::Resumed { .. }) {
                refresh_status(ctx);
            }
        }
        Event::PairingRequested { request } => {
            if request.incoming {
                state(|s| s.pairing_queue.push_back(request));
                show_next_pairing(ui);
            }
        }
        Event::PairingFinished {
            session,
            name,
            success,
            message,
            ..
        } => {
            let current = state(|s| {
                let cur = s.pairing.as_ref().is_some_and(|(p, _)| p.session == session);
                if cur {
                    s.pairing = None;
                }
                s.pairing_queue.retain(|p| p.session != session);
                cur
            });
            if current {
                ui.global::<Api>().set_pairing_visible(false);
                show_next_pairing(ui);
            }
            if success {
                toast(ui, format!("{name} est maintenant un ordinateur de confiance."), false);
            } else if current {
                toast(ui, format!("Association avec {name} non aboutie : {message}"), true);
            }
            refresh_peers(ctx);
        }
        Event::SharesChanged => refresh_shares(ctx),
        Event::TransferUpdated { transfer } => on_transfer(ctx, ui, transfer),
        Event::FileReceived { name, path, .. } => {
            let n = state(|s| {
                let n = match &s.received {
                    Some((who, n, at)) if *who == name && at.elapsed() < Duration::from_secs(5) => n + 1,
                    _ => 1,
                };
                s.received = Some((name.clone(), n, Instant::now()));
                n
            });
            let file = Path::new(&path)
                .file_name()
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_default();
            if n == 1 {
                toast(ui, format!("Reçu de {name} : {file}"), false);
            } else {
                toast(ui, format!("{n} fichiers reçus de {name}"), false);
            }
        }
        Event::FirewallSuspected { message } => {
            toast(ui, message, true);
            if ui.global::<Api>().get_diag_report() != "" {
                refresh_diagnostic(ctx);
            }
        }
        Event::Error { .. } => {}
        Event::ShuttingDown => {
            let api = ui.global::<Api>();
            api.set_engine_ok(false);
            api.set_engine_message("Hashi s'est arrêté : vos dossiers ne sont plus partagés.".into());
        }
    }
}

fn on_transfer(ctx: &Ctx, ui: &AppWindow, t: TransferSummary) {
    let finished_now = state(|s| {
        let before = s.transfers.iter().find(|x| x.id == t.id).map(|x| x.state);
        let finished_now = t.state.is_finished() && before.is_none_or(|b| !b.is_finished());
        match s.transfers.iter_mut().find(|x| x.id == t.id) {
            Some(x) => *x = t.clone(),
            None => s.transfers.push(t.clone()),
        }
        finished_now
    });
    rebuild_transfers(ui);
    if !finished_now {
        return;
    }
    use hashi_core::control::TransferState as S;
    match t.state {
        S::Done => {
            let what = match t.kind {
                TransferKind::Download => "Téléchargement terminé",
                TransferKind::Upload | TransferKind::Send => "Envoi terminé",
            };
            toast(ui, format!("{what} : {}", t.label), false);
        }
        S::Failed => toast(
            ui,
            format!("{} : {}", t.label, t.error.clone().unwrap_or_default()),
            true,
        ),
        _ => {}
    }
    // Un envoi depuis l'explorateur : actualiser le dossier affiché.
    let refresh = state(|s| {
        s.explorer_uploads.remove(&t.id).is_some_and(|(peer, share, path)| {
            s.explorer.peer_id == peer && s.explorer.share_id == share && s.explorer.path == path
        })
    });
    if refresh {
        load_dir(ctx, ui, None);
    }
}

fn show_next_pairing(ui: &AppWindow) {
    let next = state(|s| {
        if s.pairing.is_some() {
            return None;
        }
        let p = s.pairing_queue.pop_front()?;
        s.pairing = Some((p.clone(), false));
        Some(p)
    });
    if let Some(p) = next {
        set_pairing(ui, &p, false);
    }
}

fn set_pairing(ui: &AppWindow, p: &PairingRequest, waiting: bool) {
    let api = ui.global::<Api>();
    api.set_pairing(PairingInfo {
        session: p.session.as_str().into(),
        peer: p.name.as_str().into(),
        code: p.code.as_str().into(),
        incoming: p.incoming,
        waiting,
    });
    api.set_pairing_visible(true);
}

// ---------- Explorateur ----------

fn set_explorer_header(ui: &AppWindow) {
    let api = ui.global::<Api>();
    state(|s| {
        let e = &s.explorer;
        api.set_ex_peer_id(e.peer_id.as_str().into());
        api.set_ex_peer(e.peer_name.as_str().into());
        api.set_ex_share_id(e.share_id.as_str().into());
        api.set_ex_share(e.share_name.as_str().into());
        api.set_ex_path(e.path.as_str().into());
        api.set_ex_writable(e.shares.iter().any(|x| x.id == e.share_id && x.writable));
        models(|m| {
            sync(&m.crumbs, view::crumbs(&e.share_name, &e.path));
            sync(&m.ex_shares, e.shares.iter().map(view::remote_share_item).collect());
        });
    });
}

fn rebuild_entries(ui: &AppWindow) {
    let (items, selected) = state(|s| {
        let items: Vec<EntryItem> = s
            .explorer
            .entries
            .iter()
            .map(|(e, sel)| view::entry_item(e, *sel))
            .collect();
        let n = s.explorer.entries.iter().filter(|(_, sel)| *sel).count();
        (items, n)
    });
    ui.global::<Api>().set_ex_selected(selected as i32);
    models(|m| sync(&m.entries, items));
}

fn browse(ctx: &Ctx, ui: &AppWindow, peer_id: String) {
    let name = state(|s| {
        let name = s
            .peers
            .iter()
            .find(|p| p.instance_id == peer_id)
            .map(|p| p.name.clone())
            .unwrap_or_default();
        s.explorer = Explorer {
            peer_id: peer_id.clone(),
            peer_name: name.clone(),
            ..Explorer::default()
        };
        name
    });
    let api = ui.global::<Api>();
    api.set_ex_error(SharedString::new());
    api.set_ex_loading(true);
    set_explorer_header(ui);
    rebuild_entries(ui);
    api.set_page(4);
    let _ = name;
    ctx.request(Request::RemoteShares { instance_id: peer_id }, |ctx, ui, r| {
        let api = ui.global::<Api>();
        api.set_ex_loading(false);
        match r {
            Ok(Response::RemoteShares { shares }) => {
                let single = (shares.len() == 1).then(|| shares[0].id.clone());
                state(|s| s.explorer.shares = shares);
                set_explorer_header(ui);
                if let Some(id) = single {
                    open_share(ctx, ui, id);
                }
            }
            Err(e) => api.set_ex_error(e.into()),
            _ => {}
        }
    });
}

fn open_share(ctx: &Ctx, ui: &AppWindow, id: String) {
    state(|s| {
        let name = s
            .explorer
            .shares
            .iter()
            .find(|x| x.id == id)
            .map(|x| x.name.clone())
            .unwrap_or_default();
        s.explorer.share_id = id;
        s.explorer.share_name = name;
    });
    load_dir(ctx, ui, Some(String::new()));
}

/// Charge un dossier (`None` : actualise le dossier courant).
fn load_dir(ctx: &Ctx, ui: &AppWindow, path: Option<String>) {
    let (peer, share, path) = state(|s| {
        if let Some(p) = path {
            s.explorer.path = p;
            s.explorer.entries.clear();
        }
        (
            s.explorer.peer_id.clone(),
            s.explorer.share_id.clone(),
            s.explorer.path.clone(),
        )
    });
    if peer.is_empty() || share.is_empty() {
        return;
    }
    let api = ui.global::<Api>();
    api.set_ex_loading(true);
    api.set_ex_error(SharedString::new());
    set_explorer_header(ui);
    rebuild_entries(ui);
    let req = Request::RemoteList {
        instance_id: peer.clone(),
        share: share.clone(),
        path: path.clone(),
    };
    ctx.request(req, move |_, ui, r| {
        let current = state(|s| s.explorer.peer_id == peer && s.explorer.share_id == share && s.explorer.path == path);
        if !current {
            return;
        }
        let api = ui.global::<Api>();
        api.set_ex_loading(false);
        match r {
            Ok(Response::Listing { mut entries }) => {
                view::sort_entries(&mut entries);
                state(|s| {
                    let previous: HashSet<String> = s
                        .explorer
                        .entries
                        .iter()
                        .filter(|(_, sel)| *sel)
                        .map(|(e, _)| e.name.clone())
                        .collect();
                    s.explorer.entries = entries
                        .into_iter()
                        .map(|e| {
                            let sel = previous.contains(&e.name);
                            (e, sel)
                        })
                        .collect();
                });
            }
            Err(e) => {
                state(|s| s.explorer.entries.clear());
                api.set_ex_error(e.into());
            }
            _ => {}
        }
        rebuild_entries(ui);
    });
}

fn selected_entries() -> Vec<FileEntry> {
    state(|s| {
        s.explorer
            .entries
            .iter()
            .filter(|(_, sel)| *sel)
            .map(|(e, _)| e.clone())
            .collect()
    })
}

fn download(ctx: &Ctx, ui: &AppWindow, entries: Vec<FileEntry>, dest: PathBuf) {
    let (peer, share, dir) = state(|s| {
        for (_, sel) in s.explorer.entries.iter_mut() {
            *sel = false;
        }
        (
            s.explorer.peer_id.clone(),
            s.explorer.share_id.clone(),
            s.explorer.path.clone(),
        )
    });
    rebuild_entries(ui);
    let n = entries.len();
    for e in entries {
        let req = Request::Download {
            instance_id: peer.clone(),
            share: share.clone(),
            path: view::join(&dir, &e.name),
            dest: dest.display().to_string(),
        };
        ctx.request(req, |_, ui, r| {
            report(ui, r);
        });
    }
    let what = if n > 1 {
        format!("{n} éléments")
    } else {
        "1 élément".into()
    };
    toast(ui, format!("Téléchargement de {what} vers {}", dest.display()), false);
}

fn upload(ctx: &Ctx, paths: Vec<PathBuf>) {
    let (peer, share, dir) = state(|s| {
        (
            s.explorer.peer_id.clone(),
            s.explorer.share_id.clone(),
            s.explorer.path.clone(),
        )
    });
    let key = (peer.clone(), share.clone(), dir.clone());
    let req = Request::Upload {
        instance_id: peer,
        share,
        dir,
        paths: paths_to_strings(&paths),
    };
    ctx.request(req, move |_, ui, r| {
        if let Some(Response::Transfer { id }) = report(ui, r) {
            state(|s| s.explorer_uploads.insert(id, key));
            toast(ui, "Envoi lancé : suivez-le dans « Transferts ».", false);
        }
    });
}

fn remote_done(ctx: &Ctx, ui: &AppWindow, r: Result<Response, String>) {
    if report(ui, r).is_some() {
        load_dir(ctx, ui, None);
    }
}

// ---------- Actions de l'interface ----------

fn add_share(ctx: &Ctx, path: PathBuf, name: Option<String>) {
    let req = Request::ShareAdd {
        path: path.display().to_string(),
        name,
        writable: false,
    };
    ctx.request(req, |_, ui, r| {
        if let Some(Response::Shares { shares, inbox }) = report(ui, r) {
            apply_shares(ui, &shares, &inbox);
            if let Some(s) = shares.last() {
                toast(ui, format!("« {} » est partagé en lecture seule.", s.name), false);
            }
        }
    });
}

fn update_share(ctx: &Ctx, id: SharedString, writable: Option<bool>, enabled: Option<bool>) {
    let req = Request::ShareUpdate {
        id: id.into(),
        name: None,
        writable,
        enabled,
    };
    ctx.request(req, |ctx, ui, r| {
        match report(ui, r) {
            Some(Response::Shares { shares, inbox }) => apply_shares(ui, &shares, &inbox),
            // Rétablit l'affichage réel après un refus.
            _ => refresh_shares(ctx),
        }
    });
}

fn ask_confirm(ui: &AppWindow, action: &str, title: String, message: String, button: &str, target: String) {
    let api = ui.global::<Api>();
    api.set_confirm(Confirm {
        action: action.into(),
        title: title.into(),
        message: message.into(),
        button: button.into(),
        target: target.into(),
    });
    api.set_confirm_visible(true);
}

fn on_confirm(ctx: &Ctx, ui: &AppWindow, ok: bool) {
    let api = ui.global::<Api>();
    api.set_confirm_visible(false);
    if !ok {
        return;
    }
    let c = api.get_confirm();
    let target = c.target.to_string();
    match c.action.as_str() {
        "remove-share" => ctx.request(Request::ShareRemove { id: target }, |_, ui, r| {
            if let Some(Response::Shares { shares, inbox }) = report(ui, r) {
                apply_shares(ui, &shares, &inbox);
            }
        }),
        "revoke" => ctx.request(Request::Revoke { instance_id: target }, |ctx, ui, r| {
            if report(ui, r).is_some() {
                refresh_peers(ctx);
            }
        }),
        "delete" => {
            let (peer, share, dir) = state(|s| {
                (
                    s.explorer.peer_id.clone(),
                    s.explorer.share_id.clone(),
                    s.explorer.path.clone(),
                )
            });
            for e in selected_entries() {
                let req = Request::RemoteDelete {
                    instance_id: peer.clone(),
                    share: share.clone(),
                    path: view::join(&dir, &e.name),
                };
                ctx.request(req, remote_done);
            }
        }
        "quit" => ctx.request(Request::Shutdown, |_, _, _| {
            let _ = slint::quit_event_loop();
        }),
        _ => {}
    }
}

fn on_prompt(ctx: &Ctx, ui: &AppWindow, ok: bool, value: SharedString) {
    let api = ui.global::<Api>();
    api.set_prompt_visible(false);
    let value = value.trim().to_owned();
    if !ok || value.is_empty() {
        return;
    }
    if value.contains('/') || value == "." || value == ".." {
        toast(ui, "Ce nom n'est pas valide.", true);
        return;
    }
    let p = api.get_prompt();
    let (peer, share, dir) = state(|s| {
        (
            s.explorer.peer_id.clone(),
            s.explorer.share_id.clone(),
            s.explorer.path.clone(),
        )
    });
    let req = match p.action.as_str() {
        "mkdir" => Request::RemoteMkdir {
            instance_id: peer,
            share,
            path: view::join(&dir, &value),
        },
        "rename" if value != p.target.as_str() => Request::RemoteRename {
            instance_id: peer,
            share,
            from: view::join(&dir, &p.target),
            to: view::join(&dir, &value),
        },
        _ => return,
    };
    ctx.request(req, remote_done);
}

fn connect_callbacks(ctx: &Ctx, ui: &AppWindow) {
    let api = ui.global::<Api>();

    let c = ctx.clone();
    api.on_restart_engine(move || {
        let paths = c.paths.clone();
        c.blocking(
            move || ensure_engine(&paths),
            |_, ui, r| {
                if let Err(e) = r {
                    toast(ui, e, true);
                }
            },
        );
    });

    // Partages
    let c = ctx.clone();
    api.on_add_share(move || {
        c.blocking(
            || pick_folder("Choisir un dossier à partager"),
            |ctx, ui, p| {
                if let Some(p) = p {
                    ui.global::<Api>().set_first_run(false);
                    add_share(ctx, p, None);
                }
            },
        );
    });
    let c = ctx.clone();
    api.on_create_default_share(move || {
        let dir = home_dir().join("Partage");
        if let Err(e) = std::fs::create_dir_all(&dir) {
            if let Some(ui) = c.ui.upgrade() {
                toast(&ui, format!("Création de {} impossible : {e}", dir.display()), true);
            }
            return;
        }
        if let Some(ui) = c.ui.upgrade() {
            ui.global::<Api>().set_first_run(false);
        }
        add_share(&c, dir, Some("Partage".into()));
    });
    let c = ctx.clone();
    api.on_skip_first_run(move || {
        state(|s| {
            s.settings.first_run_done = true;
            let _ = s.settings.save(&s.settings_file);
        });
        if let Some(ui) = c.ui.upgrade() {
            ui.global::<Api>().set_first_run(false);
        }
    });
    let c = ctx.clone();
    api.on_set_share_enabled(move |id, on| update_share(&c, id, None, Some(on)));
    let c = ctx.clone();
    api.on_set_share_writable(move |id, on| update_share(&c, id, Some(on), None));
    let c = ctx.clone();
    api.on_remove_share(move |id| {
        let Some(ui) = c.ui.upgrade() else { return };
        let name = models(|m| m.shares.iter().find(|s| s.id == id).map(|s| s.name.to_string())).unwrap_or_default();
        ask_confirm(
            &ui,
            "remove-share",
            format!("Ne plus partager « {name} » ?"),
            "Le dossier et son contenu restent sur cet ordinateur ; les autres ordinateurs n'y auront plus accès."
                .into(),
            "Ne plus partager",
            id.into(),
        );
    });
    api.on_open_local(|p| open_with_system(&p));
    let c = ctx.clone();
    api.on_change_inbox(move || {
        c.blocking(
            || pick_folder("Choisir le dossier de réception"),
            |ctx, _, p| {
                if let Some(p) = p {
                    ctx.request(
                        Request::SetInbox {
                            path: p.display().to_string(),
                        },
                        |_, ui, r| {
                            if let Some(Response::Shares { shares, inbox }) = report(ui, r) {
                                apply_shares(ui, &shares, &inbox);
                            }
                        },
                    );
                }
            },
        );
    });

    // Ordinateurs et association
    let c = ctx.clone();
    api.on_pair(move |id| {
        c.request(Request::Pair { instance_id: id.into() }, |_, ui, r| {
            if let Some(Response::Pairing(p)) = report(ui, r) {
                state(|s| s.pairing = Some((p.clone(), false)));
                set_pairing(ui, &p, false);
            }
        });
    });
    let c = ctx.clone();
    api.on_pairing_respond(move |session, accept| {
        let Some(ui) = c.ui.upgrade() else { return };
        let waiting = state(|s| {
            s.pairing
                .as_ref()
                .is_some_and(|(p, w)| p.session == session.as_str() && *w)
        });
        if waiting {
            // « Fermer » pendant l'attente : la décision est déjà transmise.
            state(|s| s.pairing = None);
            ui.global::<Api>().set_pairing_visible(false);
            show_next_pairing(&ui);
            return;
        }
        if accept {
            let p = state(|s| {
                s.pairing.as_mut().map(|(p, w)| {
                    *w = true;
                    p.clone()
                })
            });
            if let Some(p) = p {
                set_pairing(&ui, &p, true);
            }
        } else {
            state(|s| s.pairing = None);
            ui.global::<Api>().set_pairing_visible(false);
        }
        c.request(
            Request::PairRespond {
                session: session.into(),
                accept,
            },
            |_, ui, r| {
                if report(ui, r).is_none() {
                    state(|s| s.pairing = None);
                    ui.global::<Api>().set_pairing_visible(false);
                }
                show_next_pairing(ui);
            },
        );
    });
    let c = ctx.clone();
    api.on_revoke(move |id| {
        let Some(ui) = c.ui.upgrade() else { return };
        let name = state(|s| {
            s.trusted
                .iter()
                .find(|t| t.instance_id == id.as_str())
                .map(|t| t.name.clone())
                .unwrap_or_default()
        });
        ask_confirm(
            &ui,
            "revoke",
            format!("Retirer {name} des ordinateurs de confiance ?"),
            format!("{name} ne pourra plus consulter vos dossiers ni vous envoyer de fichiers. Une nouvelle association sera nécessaire."),
            "Retirer",
            id.into(),
        );
    });
    let c = ctx.clone();
    api.on_browse(move |id| {
        if let Some(ui) = c.ui.upgrade() {
            browse(&c, &ui, id.into());
        }
    });
    let c = ctx.clone();
    api.on_send_files(move |id| {
        let id = id.to_string();
        c.blocking(
            || pick_files("Choisir les fichiers à envoyer"),
            move |ctx, _, files| send_to(ctx, id, files),
        );
    });
    let c = ctx.clone();
    api.on_send_folder(move |id| {
        let id = id.to_string();
        c.blocking(
            || pick_folder("Choisir le dossier à envoyer").map(|p| vec![p]),
            move |ctx, _, files| send_to(ctx, id, files),
        );
    });

    // Explorateur
    let c = ctx.clone();
    api.on_open_share(move |id| {
        if let Some(ui) = c.ui.upgrade() {
            open_share(&c, &ui, id.into());
        }
    });
    let c = ctx.clone();
    api.on_navigate(move |path| {
        if let Some(ui) = c.ui.upgrade() {
            load_dir(&c, &ui, Some(path.into()));
        }
    });
    let c = ctx.clone();
    api.on_refresh_explorer(move || {
        if let Some(ui) = c.ui.upgrade() {
            load_dir(&c, &ui, None);
        }
    });
    let c = ctx.clone();
    api.on_toggle_entry(move |i| {
        state(|s| {
            if let Some((_, sel)) = s.explorer.entries.get_mut(i as usize) {
                *sel = !*sel;
            }
        });
        if let Some(ui) = c.ui.upgrade() {
            rebuild_entries(&ui);
        }
    });
    let c = ctx.clone();
    api.on_open_entry(move |i| {
        let Some(ui) = c.ui.upgrade() else { return };
        let Some(entry) = state(|s| s.explorer.entries.get(i as usize).map(|(e, _)| e.clone())) else {
            return;
        };
        match entry.kind {
            FileKind::Dir => {
                let path = state(|s| view::join(&s.explorer.path, &entry.name));
                load_dir(&c, &ui, Some(path));
            }
            // Double-clic sur un fichier : téléchargement dans « Téléchargements ».
            FileKind::File => download(&c, &ui, vec![entry], downloads_dir()),
            _ => {}
        }
    });
    let c = ctx.clone();
    api.on_download_selected(move |choose| {
        let entries = selected_entries();
        if entries.is_empty() {
            return;
        }
        if choose {
            c.blocking(
                || pick_folder("Choisir la destination"),
                move |ctx, ui, dest| {
                    if let Some(d) = dest {
                        download(ctx, ui, entries, d);
                    }
                },
            );
        } else if let Some(ui) = c.ui.upgrade() {
            download(&c, &ui, entries, downloads_dir());
        }
    });
    let c = ctx.clone();
    api.on_upload_files(move || {
        c.blocking(
            || pick_files("Choisir les fichiers à envoyer"),
            |ctx, _, files| {
                if let Some(f) = files {
                    upload(ctx, f);
                }
            },
        );
    });
    let c = ctx.clone();
    api.on_upload_folder(move || {
        c.blocking(
            || pick_folder("Choisir le dossier à envoyer"),
            |ctx, _, dir| {
                if let Some(d) = dir {
                    upload(ctx, vec![d]);
                }
            },
        );
    });
    let c = ctx.clone();
    api.on_ask_mkdir(move || {
        let Some(ui) = c.ui.upgrade() else { return };
        let api = ui.global::<Api>();
        api.set_prompt(Prompt {
            action: "mkdir".into(),
            title: "Nouveau dossier".into(),
            label: "Nom du dossier".into(),
            value: "Nouveau dossier".into(),
            target: SharedString::new(),
        });
        api.set_prompt_visible(true);
    });
    let c = ctx.clone();
    api.on_ask_rename(move || {
        let Some(ui) = c.ui.upgrade() else { return };
        let Some(e) = selected_entries().into_iter().next() else {
            return;
        };
        let api = ui.global::<Api>();
        api.set_prompt(Prompt {
            action: "rename".into(),
            title: "Renommer".into(),
            label: format!("Nouveau nom de « {} »", e.name).into(),
            value: e.name.as_str().into(),
            target: e.name.as_str().into(),
        });
        api.set_prompt_visible(true);
    });
    let c = ctx.clone();
    api.on_ask_delete(move || {
        let Some(ui) = c.ui.upgrade() else { return };
        let sel = selected_entries();
        let (title, what) = match sel.as_slice() {
            [] => return,
            [one] => (format!("Supprimer « {} » ?", one.name), "Cet élément".to_owned()),
            many => (
                format!("Supprimer {} éléments ?", many.len()),
                "Ces éléments".to_owned(),
            ),
        };
        let peer = state(|s| s.explorer.peer_name.clone());
        ask_confirm(
            &ui,
            "delete",
            title,
            format!(
                "{what} seront supprimés définitivement de {peer}, dossiers compris. Cette action est irréversible."
            ),
            "Supprimer",
            String::new(),
        );
    });

    // Transferts
    let c = ctx.clone();
    api.on_cancel_transfer(move |id| {
        c.request(Request::CancelTransfer { id: id as u64 }, |_, ui, r| {
            report(ui, r);
        });
    });
    api.on_open_transfer(|id| {
        let dest = state(|s| {
            s.transfers
                .iter()
                .find(|t| t.id == id as u64)
                .map(|t| t.destination.clone())
        });
        if let Some(d) = dest {
            open_with_system(&d);
        }
    });
    let c = ctx.clone();
    api.on_clear_transfers(move || {
        state(|s| {
            let done: Vec<u64> = s
                .transfers
                .iter()
                .filter(|t| t.state.is_finished())
                .map(|t| t.id)
                .collect();
            s.hidden.extend(done);
        });
        if let Some(ui) = c.ui.upgrade() {
            rebuild_transfers(&ui);
        }
    });

    // Dialogues et paramètres
    let c = ctx.clone();
    api.on_prompt_done(move |ok, value| {
        if let Some(ui) = c.ui.upgrade() {
            on_prompt(&c, &ui, ok, value);
        }
    });
    let c = ctx.clone();
    api.on_confirm_done(move |ok| {
        if let Some(ui) = c.ui.upgrade() {
            on_confirm(&c, &ui, ok);
        }
    });
    let c = ctx.clone();
    api.on_set_theme(move |mode| {
        state(|s| {
            s.settings.theme = mode.clamp(0, 2) as u8;
            let _ = s.settings.save(&s.settings_file);
        });
        if let Some(ui) = c.ui.upgrade() {
            ui.global::<Api>().set_theme_mode(mode);
        }
    });
    let c = ctx.clone();
    api.on_set_autostart(move |on| {
        let Some(ui) = c.ui.upgrade() else { return };
        match crate::desktop::autostart::set(on) {
            Ok(()) => toast(
                &ui,
                if on {
                    "Hashi se lancera à l'ouverture de session, sans fenêtre."
                } else {
                    "Hashi ne se lancera plus à l'ouverture de session."
                },
                false,
            ),
            Err(e) => toast(&ui, format!("Démarrage automatique : {e}"), true),
        }
        ui.global::<Api>()
            .set_autostart(crate::desktop::autostart::is_enabled());
    });
    let c = ctx.clone();
    api.on_set_notifications(move |on| {
        c.request(Request::SetNotifications { enabled: on }, |_, ui, r| {
            let api = ui.global::<Api>();
            match report(ui, r) {
                Some(Response::Status(s)) => api.set_notifications(s.notifications),
                _ => api.set_notifications(!api.get_notifications()),
            }
        });
    });
    let c = ctx.clone();
    api.on_open_diagnostic(move || {
        if let Some(ui) = c.ui.upgrade() {
            ui.global::<Api>().set_page(5);
        }
        refresh_diagnostic(&c);
    });
    let c = ctx.clone();
    api.on_refresh_diagnostic(move || refresh_diagnostic(&c));
    let c = ctx.clone();
    api.on_test_peer(move |id| {
        let id = id.to_string();
        state(|s| s.diag_testing.insert(id.clone()));
        rebuild_diag_peers();
        let key = id.clone();
        c.request(Request::TestConnectivity { instance_id: id }, move |ctx, ui, r| {
            state(|s| s.diag_testing.remove(&key));
            let result = match r {
                Ok(Response::Connectivity(c)) => view::connectivity_text(&c),
                Ok(_) => (false, "réponse inattendue".into()),
                Err(e) => (false, e),
            };
            state(|s| s.diag_results.insert(key, result));
            rebuild_diag_peers();
            let _ = ui;
            // Le résultat peut changer l'état des connexions entrantes.
            refresh_diagnostic(ctx);
        });
    });
    let c = ctx.clone();
    api.on_copied(move || {
        if let Some(ui) = c.ui.upgrade() {
            toast(&ui, "Copié dans le presse-papiers.", false);
        }
    });
    let c = ctx.clone();
    api.on_quit_hashi(move || {
        let Some(ui) = c.ui.upgrade() else { return };
        ask_confirm(
            &ui,
            "quit",
            "Quitter complètement Hashi ?".into(),
            "Vos dossiers ne seront plus partagés et vous ne recevrez plus de fichiers jusqu'au prochain lancement de Hashi.".into(),
            "Quitter",
            String::new(),
        );
    });
}

fn send_to(ctx: &Ctx, peer: String, files: Option<Vec<PathBuf>>) {
    let Some(files) = files.filter(|f| !f.is_empty()) else {
        return;
    };
    let req = Request::Send {
        instance_id: peer,
        paths: paths_to_strings(&files),
    };
    ctx.request(req, |_, ui, r| {
        if report(ui, r).is_some() {
            toast(ui, "Envoi lancé : suivez-le dans « Transferts ».", false);
        }
    });
}

/// Crée les modèles et les relie aux propriétés de l'interface.
fn install_models(ui: &AppWindow) {
    let m = Models {
        shares: Rc::new(VecModel::default()),
        peers: Rc::new(VecModel::default()),
        trusted: Rc::new(VecModel::default()),
        transfers: Rc::new(VecModel::default()),
        entries: Rc::new(VecModel::default()),
        ex_shares: Rc::new(VecModel::default()),
        crumbs: Rc::new(VecModel::default()),
        diag_peers: Rc::new(VecModel::default()),
        diag_errors: Rc::new(VecModel::default()),
    };
    let api = ui.global::<Api>();
    api.set_shares(ModelRc::from(m.shares.clone()));
    api.set_peers(ModelRc::from(m.peers.clone()));
    api.set_trusted(ModelRc::from(m.trusted.clone()));
    api.set_transfers(ModelRc::from(m.transfers.clone()));
    api.set_ex_entries(ModelRc::from(m.entries.clone()));
    api.set_ex_shares(ModelRc::from(m.ex_shares.clone()));
    api.set_ex_crumbs(ModelRc::from(m.crumbs.clone()));
    api.set_diag_peers(ModelRc::from(m.diag_peers.clone()));
    api.set_diag_errors(ModelRc::from(m.diag_errors.clone()));
    api.set_autostart(crate::desktop::autostart::is_enabled());
    api.set_page(-1);
    MODELS.with(|cell| *cell.borrow_mut() = Some(m));
}

// ---------- Instance unique de l'interface ----------

/// Si une fenêtre Hashi est déjà ouverte, lui demande de se montrer.
fn signal_existing(path: &Path, page: Option<i32>) -> bool {
    use std::io::Write;
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(mut s) => s.write_all(format!("show {}\n", page.unwrap_or(-1)).as_bytes()).is_ok(),
        Err(_) => false,
    }
}

/// Nom de page de la ligne de commande (`hashi --page diagnostic`).
fn page_index(name: &str) -> Option<i32> {
    match name {
        "dossiers" => Some(0),
        "ordinateurs" => Some(1),
        "transferts" => Some(2),
        "parametres" | "paramètres" => Some(3),
        "diagnostic" => Some(5),
        _ => None,
    }
}

async fn instance_listener(path: PathBuf, ui: slint::Weak<AppWindow>) {
    let _ = std::fs::remove_file(&path);
    let Ok(listener) = tokio::net::UnixListener::bind(&path) else {
        return;
    };
    let uid = rustix::process::getuid().as_raw();
    while let Ok((stream, _)) = listener.accept().await {
        if stream.peer_cred().map(|c| c.uid()).ok() != Some(uid) {
            continue;
        }
        // Une simple connexion sans message (sonde) ne fait rien.
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        let mut reader = tokio::io::BufReader::new(stream);
        let read = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line)).await;
        let Some(rest) = read
            .ok()
            .and_then(Result::ok)
            .and_then(|_| line.trim().strip_prefix("show").map(str::to_owned))
        else {
            continue;
        };
        let page: i32 = rest.trim().parse().unwrap_or(-1);
        let ui2 = ui.clone();
        let _ = ui.upgrade_in_event_loop(move |w| {
            let _ = w.show();
            if page >= 0 {
                go_to(&ui2, &w, page);
            }
        });
    }
}

// ---------- Point d'entrée ----------

/// Affiche une page ; la page de diagnostic se charge à l'ouverture.
fn go_to(_weak: &slint::Weak<AppWindow>, ui: &AppWindow, page: i32) {
    ui.global::<Api>().set_page(page);
    if page == 5 {
        ui.global::<Api>().invoke_open_diagnostic();
    }
}

pub fn run(rt: &tokio::runtime::Runtime, page: Option<&str>) -> ExitCode {
    let page = match page {
        None => None,
        Some(p) => match page_index(p) {
            Some(i) => Some(i),
            None => {
                return crate::fail(&format!(
                    "page inconnue : {p} (dossiers, ordinateurs, transferts, parametres, diagnostic)"
                ));
            }
        },
    };
    if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        eprintln!("hashi : aucun affichage graphique disponible. Commandes en ligne : hashi help");
        return ExitCode::from(2);
    }
    let paths = match Paths::from_env() {
        Ok(p) => p,
        Err(e) => return crate::fail(&e.to_string()),
    };
    let _ = paths.ensure();
    let gui_socket = paths.runtime_dir.join("gui");
    if signal_existing(&gui_socket, page) {
        println!("Hashi est déjà ouvert.");
        return ExitCode::SUCCESS;
    }
    let engine_error = ensure_engine(&paths).err();

    let ui = match AppWindow::new() {
        Ok(ui) => ui,
        Err(e) => return crate::fail(&format!("ouverture de la fenêtre impossible : {e}")),
    };
    // Associe la fenêtre au fichier desktop (icône et nom dans le dock sous Wayland et X11).
    let _ = slint::set_xdg_app_id(crate::APP_ID);
    let settings_file = settings::file(&paths.config_dir);
    let settings = UiSettings::load(&settings_file);
    ui.global::<Api>().set_theme_mode(settings.theme as i32);
    state(|s| {
        s.settings = settings;
        s.settings_file = settings_file;
    });
    install_models(&ui);
    let ctx = Ctx {
        rt: rt.handle().clone(),
        ui: ui.as_weak(),
        socket: paths.control_socket(),
        paths: paths.clone(),
    };
    if let Some(e) = engine_error {
        let api = ui.global::<Api>();
        api.set_engine_ok(false);
        api.set_engine_message(format!("Hashi ne fonctionne pas en arrière-plan : {e}").into());
    }
    connect_callbacks(&ctx, &ui);
    rt.spawn(watch_loop(ctx.clone()));
    rt.spawn(instance_listener(gui_socket.clone(), ui.as_weak()));
    if let Some(p) = page {
        go_to(&ui.as_weak(), &ui, p);
    }

    let r = ui.run();
    let _ = std::fs::remove_file(&gui_socket);
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => crate::fail(&format!("interface : {e}")),
    }
}
