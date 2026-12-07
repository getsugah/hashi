//! Transferts initiés localement : file d'attente, progression, débit, temps restant, annulation,
//! dossiers complets. Les opérations distantes ponctuelles (liste, création, renommage,
//! suppression) passent aussi par ici.

use std::collections::VecDeque;
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hashi_core::control::{Event, RemoteShare, TransferKind, TransferState, TransferSummary};
use hashi_fs::{Conflict, Entry, EntryKind, RelPath, Root};
use hashi_net::body::{MTIME_HEADER, SIZE_HEADER, channel, format_mtime, parse_mtime};
use hashi_net::client::{full, uri};
use hashi_security::InstanceId;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Limited};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::{Semaphore, watch};

use crate::engine::Shared;
use crate::files::{MkdirBody, PathQuery, Placed, PutQuery, RenameBody};
use crate::stream::{self, Incoming, cancelled};

/// Transferts simultanés ; les suivants attendent dans la file.
const MAX_CONCURRENT: usize = 3;
/// Transferts terminés conservés dans l'historique récent.
const HISTORY: usize = 50;
/// Nombre maximal d'éléments dans un dossier transféré.
const MAX_ITEMS: usize = 1_000_000;
const CALL_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_LISTING: usize = 64 * 1024 * 1024;

pub(crate) struct Transfers {
    next: AtomicU64,
    list: Mutex<VecDeque<Arc<Transfer>>>,
    slots: Arc<Semaphore>,
}

impl Default for Transfers {
    fn default() -> Self {
        Self {
            next: AtomicU64::new(1),
            list: Mutex::new(VecDeque::new()),
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT)),
        }
    }
}

pub(crate) enum Job {
    Download {
        share: String,
        path: RelPath,
        dest: PathBuf,
    },
    Upload {
        share: String,
        dir: RelPath,
        paths: Vec<PathBuf>,
    },
    Send {
        paths: Vec<PathBuf>,
    },
}

struct Inner {
    state: TransferState,
    bytes_total: u64,
    files_total: u64,
    files_done: u64,
    current: Option<String>,
    error: Option<String>,
    started: Option<Instant>,
    finished: Option<Instant>,
    rate: f64,
    last: (Instant, u64),
}

pub(crate) struct Transfer {
    id: u64,
    kind: TransferKind,
    peer: InstanceId,
    peer_name: String,
    label: String,
    destination: String,
    bytes: Arc<AtomicU64>,
    inner: Mutex<Inner>,
    cancel: watch::Sender<bool>,
}

impl Transfer {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().expect("verrou transfert")
    }

    fn is_cancelled(&self) -> bool {
        *self.cancel.borrow()
    }

    fn check_cancel(&self) -> Result<(), String> {
        if self.is_cancelled() {
            Err("annulé".into())
        } else {
            Ok(())
        }
    }

    fn summary(&self) -> TransferSummary {
        let done = self.bytes.load(Ordering::Relaxed);
        let i = self.lock();
        let rate = i.rate.max(0.0) as u64;
        let now = Instant::now();
        TransferSummary {
            id: self.id,
            kind: self.kind,
            instance_id: self.peer.to_string(),
            peer_name: self.peer_name.clone(),
            label: self.label.clone(),
            state: i.state,
            bytes_done: done,
            bytes_total: i.bytes_total,
            files_done: i.files_done,
            files_total: i.files_total,
            rate: if i.state == TransferState::Running { rate } else { 0 },
            eta_secs: (i.state == TransferState::Running && rate > 0)
                .then(|| i.bytes_total.saturating_sub(done).div_ceil(rate)),
            elapsed_secs: i
                .started
                .map_or(0, |s| i.finished.unwrap_or(now).duration_since(s).as_secs()),
            current: i.current.clone(),
            destination: self.destination.clone(),
            error: i.error.clone(),
        }
    }

    /// Débit instantané : moyenne glissante exponentielle sur des fenêtres d'au moins 200 ms.
    fn tick(&self) {
        let done = self.bytes.load(Ordering::Relaxed);
        let now = Instant::now();
        let mut i = self.lock();
        let dt = now.duration_since(i.last.0).as_secs_f64();
        if dt < 0.2 {
            return;
        }
        let inst = done.saturating_sub(i.last.1) as f64 / dt;
        i.rate = if i.rate == 0.0 { inst } else { 0.6 * i.rate + 0.4 * inst };
        i.last = (now, done);
    }

    fn set_state(&self, state: TransferState) {
        let mut i = self.lock();
        i.state = state;
        if state == TransferState::Running {
            i.last = (Instant::now(), self.bytes.load(Ordering::Relaxed));
        }
    }
}

fn emit(shared: &Shared, t: &Transfer) {
    shared.emit(Event::TransferUpdated { transfer: t.summary() });
}

pub(crate) fn list(shared: &Shared) -> Vec<TransferSummary> {
    let l = shared.transfers.list.lock().expect("verrou transferts");
    l.iter().map(|t| t.summary()).collect()
}

pub(crate) fn cancel(shared: &Shared, id: u64) -> Result<(), String> {
    let t = {
        let l = shared.transfers.list.lock().expect("verrou transferts");
        l.iter().find(|t| t.id == id).cloned()
    }
    .ok_or_else(|| format!("transfert inconnu : {id}"))?;
    if t.lock().state.is_finished() {
        return Err("ce transfert est déjà terminé".into());
    }
    t.cancel.send_replace(true);
    Ok(())
}

pub(crate) fn cancel_all(shared: &Shared) {
    let l = shared.transfers.list.lock().expect("verrou transferts");
    for t in l.iter() {
        t.cancel.send_replace(true);
    }
}

/// Émet la progression des transferts actifs deux fois par seconde.
pub(crate) async fn ticker(shared: Arc<Shared>, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = crate::stopped(&mut stop) => break,
        }
        let active: Vec<Arc<Transfer>> = {
            let l = shared.transfers.list.lock().expect("verrou transferts");
            l.iter()
                .filter(|t| matches!(t.lock().state, TransferState::Running | TransferState::Scanning))
                .cloned()
                .collect()
        };
        for t in active {
            t.tick();
            emit(&shared, &t);
        }
    }
}

fn valid_share_id(share: &str) -> Result<(), String> {
    if !share.is_empty() && share.len() <= 32 && share.chars().all(|c| c.is_ascii_alphanumeric()) {
        Ok(())
    } else {
        Err(format!("identifiant de partage invalide : {share}"))
    }
}

fn file_label(paths: &[PathBuf]) -> String {
    let first = paths
        .first()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    match paths.len() {
        0 | 1 => first,
        n => format!("{first} (+{})", n - 1),
    }
}

/// Met un transfert en file d'attente ; retourne son identifiant.
pub(crate) fn start(shared: &Arc<Shared>, peer: InstanceId, job: Job) -> Result<u64, String> {
    if !shared.is_trusted(&peer) {
        return Err("cette machine n'est pas une machine de confiance".into());
    }
    let (kind, label, destination) = match &job {
        Job::Download { share, path, dest } => {
            valid_share_id(share)?;
            if !dest.is_absolute() || !dest.is_dir() {
                return Err(format!("destination invalide : {}", dest.display()));
            }
            let label = path.name().map_or_else(|| share.clone(), str::to_owned);
            (TransferKind::Download, label, dest.display().to_string())
        }
        Job::Upload { share, dir, paths } => {
            valid_share_id(share)?;
            check_sources(paths)?;
            (TransferKind::Upload, file_label(paths), format!("{share}:/{dir}"))
        }
        Job::Send { paths } => {
            check_sources(paths)?;
            (TransferKind::Send, file_label(paths), "dossier de réception".to_owned())
        }
    };
    let id = shared.transfers.next.fetch_add(1, Ordering::Relaxed);
    let t = Arc::new(Transfer {
        id,
        kind,
        peer_name: shared.peer_name(&peer),
        peer,
        label,
        destination,
        bytes: Arc::new(AtomicU64::new(0)),
        inner: Mutex::new(Inner {
            state: TransferState::Queued,
            bytes_total: 0,
            files_total: 0,
            files_done: 0,
            current: None,
            error: None,
            started: None,
            finished: None,
            rate: 0.0,
            last: (Instant::now(), 0),
        }),
        cancel: watch::channel(false).0,
    });
    {
        let mut l = shared.transfers.list.lock().expect("verrou transferts");
        l.push_back(Arc::clone(&t));
        // Historique borné : seuls les transferts terminés sont retirés.
        while l.len() > HISTORY {
            match l.iter().position(|x| x.lock().state.is_finished()) {
                Some(i) => {
                    l.remove(i);
                }
                None => break,
            }
        }
    }
    emit(shared, &t);
    tokio::spawn(run(Arc::clone(shared), t, job));
    Ok(id)
}

fn check_sources(paths: &[PathBuf]) -> Result<(), String> {
    if paths.is_empty() {
        return Err("aucun fichier à envoyer".into());
    }
    for p in paths {
        if !p.is_absolute() {
            return Err(format!("chemin non absolu : {}", p.display()));
        }
        if !p.exists() {
            return Err(format!("introuvable : {}", p.display()));
        }
    }
    Ok(())
}

async fn run(shared: Arc<Shared>, t: Arc<Transfer>, job: Job) {
    let permit = {
        let mut c = Some(t.cancel.subscribe());
        tokio::select! {
            p = Arc::clone(&shared.transfers.slots).acquire_owned() => p.ok(),
            _ = cancelled(&mut c) => None,
        }
    };
    let result = match permit {
        None => Err("annulé".to_owned()),
        Some(_permit) => {
            {
                let mut i = t.lock();
                i.started = Some(Instant::now());
                i.state = TransferState::Scanning;
            }
            emit(&shared, &t);
            let r = match job {
                Job::Download { share, path, dest } => run_download(&shared, &t, &share, path, dest).await,
                Job::Upload { share, dir, paths } => run_upload(&shared, &t, Target::Share { share, dir }, paths).await,
                Job::Send { paths } => run_upload(&shared, &t, Target::Inbox, paths).await,
            };
            t.tick();
            r
        }
    };
    {
        let mut i = t.lock();
        i.finished = Some(Instant::now());
        i.current = None;
        i.state = match &result {
            Ok(()) => TransferState::Done,
            Err(_) if t.is_cancelled() => TransferState::Cancelled,
            Err(_) => TransferState::Failed,
        };
        if let Err(e) = &result
            && !t.is_cancelled()
        {
            i.error = Some(e.clone());
        }
    }
    match &result {
        Ok(()) => tracing::info!(id = t.id, label = %t.label, "transfert terminé"),
        Err(e) => tracing::info!(id = t.id, label = %t.label, "transfert interrompu : {e}"),
    }
    emit(&shared, &t);
}

// --- Appels à l'API du pair ---

fn query<T: Serialize>(q: &T) -> String {
    serde_urlencoded::to_string(q).expect("paramètres sérialisables")
}

fn peer_error(status: StatusCode, body: &[u8]) -> String {
    let text = String::from_utf8_lossy(&body[..body.len().min(512)]).trim().to_owned();
    let text = if text.is_empty() {
        status.canonical_reason().unwrap_or("erreur").to_owned()
    } else {
        text
    };
    format!("{text} ({})", status.as_u16())
}

async fn api_raw(
    shared: &Shared,
    peer: &InstanceId,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
    timeout: Duration,
    max: usize,
) -> Result<Bytes, String> {
    let (status, bytes) = shared
        .call(peer, method, path, body, timeout, max)
        .await
        .map_err(|e| e.to_string())?;
    if status.is_success() {
        Ok(bytes)
    } else {
        Err(peer_error(status, &bytes))
    }
}

async fn api_get<T: DeserializeOwned>(shared: &Shared, peer: &InstanceId, path: &str) -> Result<T, String> {
    let bytes = api_raw(shared, peer, Method::GET, path, None, CALL_TIMEOUT, MAX_LISTING).await?;
    serde_json::from_slice(&bytes).map_err(|e| format!("réponse invalide : {e}"))
}

async fn api_post<B: Serialize>(
    shared: &Shared,
    peer: &InstanceId,
    path: &str,
    body: &B,
    timeout: Duration,
) -> Result<(), String> {
    let json = serde_json::to_vec(body).expect("JSON sérialisable");
    api_raw(shared, peer, Method::POST, path, Some(json), timeout, 4096)
        .await
        .map(drop)
}

pub(crate) async fn remote_shares(shared: &Shared, peer: &InstanceId) -> Result<Vec<RemoteShare>, String> {
    api_get(shared, peer, "/v1/shares").await
}

pub(crate) async fn remote_list(
    shared: &Shared,
    peer: &InstanceId,
    share: &str,
    path: &RelPath,
) -> Result<Vec<Entry>, String> {
    valid_share_id(share)?;
    let q = query(&PathQuery { path: path.to_string() });
    api_get(shared, peer, &format!("/v1/shares/{share}/list?{q}")).await
}

async fn remote_stat(shared: &Shared, peer: &InstanceId, share: &str, path: &RelPath) -> Result<Entry, String> {
    let q = query(&PathQuery { path: path.to_string() });
    api_get(shared, peer, &format!("/v1/shares/{share}/stat?{q}")).await
}

pub(crate) async fn remote_mkdir(
    shared: &Shared,
    peer: &InstanceId,
    share: &str,
    path: &RelPath,
    parents: bool,
) -> Result<(), String> {
    valid_share_id(share)?;
    let body = MkdirBody {
        path: path.to_string(),
        parents,
    };
    api_post(shared, peer, &format!("/v1/shares/{share}/mkdir"), &body, CALL_TIMEOUT).await
}

pub(crate) async fn remote_rename(
    shared: &Shared,
    peer: &InstanceId,
    share: &str,
    from: &RelPath,
    to: &RelPath,
) -> Result<(), String> {
    valid_share_id(share)?;
    let body = RenameBody {
        from: from.to_string(),
        to: to.to_string(),
    };
    api_post(shared, peer, &format!("/v1/shares/{share}/rename"), &body, CALL_TIMEOUT).await
}

pub(crate) async fn remote_delete(
    shared: &Shared,
    peer: &InstanceId,
    share: &str,
    path: &RelPath,
) -> Result<(), String> {
    valid_share_id(share)?;
    let body = PathQuery { path: path.to_string() };
    // Suppression récursive : délai plus long.
    api_post(
        shared,
        peer,
        &format!("/v1/shares/{share}/delete"),
        &body,
        Duration::from_secs(300),
    )
    .await
}

/// Vérifie l'accès (et rafraîchit une connexion périmée) avant un transfert.
async fn preflight(shared: &Shared, peer: &InstanceId) -> Result<(), String> {
    api_raw(shared, peer, Method::GET, "/v1/ping", None, CALL_TIMEOUT, 64)
        .await
        .map(drop)
}

async fn read_error(resp: http::Response<hyper::body::Incoming>) -> String {
    let status = resp.status();
    let body = Limited::new(resp.into_body(), 4096)
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();
    peer_error(status, &body)
}

// --- Téléchargement ---

async fn run_download(
    shared: &Arc<Shared>,
    t: &Arc<Transfer>,
    share: &str,
    path: RelPath,
    dest: PathBuf,
) -> Result<(), String> {
    preflight(shared, &t.peer).await?;
    let root = tokio::task::spawn_blocking(move || Root::open(&dest))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("destination : {e}"))?;
    let root = Arc::new(root);
    let top_name = match path.name() {
        Some(n) => n.to_owned(),
        None => remote_shares(shared, &t.peer)
            .await?
            .into_iter()
            .find(|s| s.id == share)
            .map(|s| crate::files::safe_folder_name(&s.name))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("partage-{share}")),
    };
    let top = RelPath::root().join(&top_name).map_err(|e| e.to_string())?;
    let entry = remote_stat(shared, &t.peer, share, &path).await?;

    // Inventaire.
    let mut dirs = Vec::new();
    let mut files: Vec<(RelPath, RelPath, u64)> = Vec::new();
    match entry.kind {
        EntryKind::File => files.push((path.clone(), top.clone(), entry.size)),
        EntryKind::Dir => {
            dirs.push(top.clone());
            let mut queue = VecDeque::from([(path.clone(), top.clone())]);
            while let Some((remote, local)) = queue.pop_front() {
                t.check_cancel()?;
                for e in remote_list(shared, &t.peer, share, &remote).await? {
                    let (r, l) = (
                        remote.join(&e.name).map_err(|e| e.to_string())?,
                        local.join(&e.name).map_err(|e| e.to_string())?,
                    );
                    match e.kind {
                        EntryKind::Dir => {
                            dirs.push(l.clone());
                            queue.push_back((r, l));
                        }
                        EntryKind::File => files.push((r, l, e.size)),
                        // Liens, fichiers incomplets et fichiers spéciaux ne sont pas transférés.
                        _ => {}
                    }
                    if dirs.len() + files.len() > MAX_ITEMS {
                        return Err("dossier trop volumineux (plus d'un million d'éléments)".into());
                    }
                }
            }
        }
        _ => return Err("élément non transférable (lien symbolique ou fichier spécial)".into()),
    }
    {
        let mut i = t.lock();
        i.files_total = files.len() as u64;
        i.bytes_total = files.iter().map(|f| f.2).sum();
    }
    t.set_state(TransferState::Running);
    emit(shared, t);

    let r = Arc::clone(&root);
    tokio::task::spawn_blocking(move || dirs.iter().try_for_each(|d| r.mkdir_all(d)))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("création des dossiers : {e}"))?;

    for (remote, local, _) in files {
        t.check_cancel()?;
        t.lock().current = Some(local.to_string());
        download_file(shared, t, share, &remote, &root, local)
            .await
            .map_err(|e| format!("{remote} : {e}"))?;
        t.lock().files_done += 1;
    }
    Ok(())
}

async fn download_file(
    shared: &Shared,
    t: &Transfer,
    share: &str,
    remote: &RelPath,
    root: &Arc<Root>,
    local: RelPath,
) -> Result<(), String> {
    let conn = shared.connection(&t.peer).await.map_err(|e| e.to_string())?;
    let q = query(&PathQuery {
        path: remote.to_string(),
    });
    let req = Request::get(uri(&format!("/v1/shares/{share}/file?{q}")))
        .body(full(Bytes::new()))
        .map_err(|e| e.to_string())?;
    let mut c = Some(t.cancel.subscribe());
    let resp = tokio::select! {
        r = tokio::time::timeout(CALL_TIMEOUT, conn.send(req)) => r
            .map_err(|_| "délai dépassé".to_owned())?
            .map_err(|e| e.to_string())?,
        _ = cancelled(&mut c) => return Err("annulé".into()),
    };
    if !resp.status().is_success() {
        return Err(read_error(resp).await);
    }
    let header = |name: &str| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let expected = header(SIZE_HEADER).and_then(|s| s.parse().ok());
    let mtime = header(MTIME_HEADER).and_then(|s| parse_mtime(&s));
    stream::receive(
        Incoming {
            root: Arc::clone(root),
            rel: local,
            expected,
            mkdirs: true,
            mtime,
            conflict: Conflict::Rename,
            progress: Some(&t.bytes),
            cancel: Some(t.cancel.subscribe()),
        },
        resp.into_body(),
    )
    .await
    .map(drop)
    .map_err(|e| e.to_string())
}

// --- Envoi (partage distant ou dossier de réception) ---

enum Target {
    Share { share: String, dir: RelPath },
    Inbox,
}

struct LocalItems {
    dirs: Vec<RelPath>,
    files: Vec<(PathBuf, RelPath, u64)>,
}

/// Inventaire local. Les éléments choisis explicitement sont suivis s'il s'agit de liens ;
/// à l'intérieur des dossiers, les liens ne sont jamais suivis (pas de boucle, pas de fuite).
fn scan_local(paths: &[PathBuf], cancel: &watch::Receiver<bool>) -> Result<LocalItems, String> {
    let mut items = LocalItems {
        dirs: Vec::new(),
        files: Vec::new(),
    };
    for p in paths {
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("nom de fichier non pris en charge : {}", p.display()))?;
        let rel = RelPath::root().join(name).map_err(|e| e.to_string())?;
        let meta = std::fs::metadata(p).map_err(|e| format!("{} : {e}", p.display()))?;
        if meta.is_dir() {
            items.dirs.push(rel.clone());
            walk(p, &rel, &mut items, cancel)?;
        } else if meta.is_file() {
            items.files.push((p.clone(), rel, meta.len()));
        } else {
            return Err(format!("fichier spécial non transférable : {}", p.display()));
        }
    }
    Ok(items)
}

fn walk(dir: &Path, rel: &RelPath, items: &mut LocalItems, cancel: &watch::Receiver<bool>) -> Result<(), String> {
    if *cancel.borrow() {
        return Err("annulé".into());
    }
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("{} : {e}", dir.display()))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let Ok(ft) = e.file_type() else { continue };
        let Some(name) = e.file_name().to_str().map(str::to_owned) else {
            tracing::warn!(path = %e.path().display(), "nom non UTF-8 ignoré");
            continue;
        };
        let Ok(r) = rel.join(&name) else { continue };
        if ft.is_dir() {
            items.dirs.push(r.clone());
            walk(&e.path(), &r, items, cancel)?;
        } else if ft.is_file() {
            let size = e.metadata().map(|m| m.len()).unwrap_or(0);
            items.files.push((e.path(), r, size));
        }
        if items.dirs.len() + items.files.len() > MAX_ITEMS {
            return Err("dossier trop volumineux (plus d'un million d'éléments)".into());
        }
    }
    Ok(())
}

async fn run_upload(
    shared: &Arc<Shared>,
    t: &Arc<Transfer>,
    target: Target,
    paths: Vec<PathBuf>,
) -> Result<(), String> {
    preflight(shared, &t.peer).await?;
    let cancel = t.cancel.subscribe();
    let items = tokio::task::spawn_blocking(move || scan_local(&paths, &cancel))
        .await
        .map_err(|e| e.to_string())??;
    {
        let mut i = t.lock();
        i.files_total = items.files.len() as u64;
        i.bytes_total = items.files.iter().map(|f| f.2).sum();
    }
    t.set_state(TransferState::Running);
    emit(shared, t);
    for d in &items.dirs {
        t.check_cancel()?;
        match &target {
            Target::Share { share, dir } => {
                let p = dir.join_all(d).map_err(|e| e.to_string())?;
                remote_mkdir(shared, &t.peer, share, &p, true).await?;
            }
            Target::Inbox => {
                let body = MkdirBody {
                    path: d.to_string(),
                    parents: true,
                };
                api_post(shared, &t.peer, "/v1/inbox/mkdir", &body, CALL_TIMEOUT).await?;
            }
        }
    }
    for (local, rel, _) in items.files {
        t.check_cancel()?;
        t.lock().current = Some(rel.to_string());
        let (route, remote) = match &target {
            Target::Share { share, dir } => (
                format!("/v1/shares/{share}/file"),
                dir.join_all(&rel).map_err(|e| e.to_string())?,
            ),
            Target::Inbox => ("/v1/inbox/file".to_owned(), rel.clone()),
        };
        upload_file(shared, t, &route, &local, &remote)
            .await
            .map_err(|e| format!("{rel} : {e}"))?;
        t.lock().files_done += 1;
    }
    Ok(())
}

async fn upload_file(
    shared: &Shared,
    t: &Transfer,
    route: &str,
    local: &Path,
    remote: &RelPath,
) -> Result<String, String> {
    let file = File::open(local).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("fichier spécial non transférable".into());
    }
    let q = query(&PutQuery {
        path: remote.to_string(),
        size: Some(meta.len()),
        mtime: Some(format_mtime(
            meta.mtime(),
            meta.mtime_nsec().clamp(0, 999_999_999) as u32,
        )),
        conflict: Conflict::Rename,
    });
    let conn = shared.connection(&t.peer).await.map_err(|e| e.to_string())?;
    let (tx, body) = channel(8);
    let reader = stream::spawn_reader(file, tx, Some(Arc::clone(&t.bytes)), Some(t.cancel.subscribe()));
    let req = Request::put(uri(&format!("{route}?{q}")))
        .header(http::header::CONTENT_TYPE, "application/octet-stream")
        .body(body.boxed())
        .map_err(|e| e.to_string())?;
    let mut c = Some(t.cancel.subscribe());
    let resp = tokio::select! {
        r = conn.send(req) => r.map_err(|e| e.to_string())?,
        _ = cancelled(&mut c) => return Err("annulé".into()),
    };
    if !resp.status().is_success() {
        reader.abort();
        return Err(read_error(resp).await);
    }
    let bytes = Limited::new(resp.into_body(), 4096)
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    let _ = reader.await;
    let placed: Placed = serde_json::from_slice(&bytes).map_err(|e| format!("réponse invalide : {e}"))?;
    Ok(placed.name)
}
