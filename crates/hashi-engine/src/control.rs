//! Socket de contrôle local (serveur côté moteur, client pour la CLI et l'interface).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use std::path::PathBuf;

use hashi_core::control::{Event, FileEntry, FileKind, MAX_REQUEST_LINE, Request, Response};
use hashi_fs::{Entry, EntryKind, RelPath};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, watch};

use hashi_security::InstanceId;

use crate::engine::{EngineError, Shared};
use crate::shares::Shares;
use crate::transfers::{self, Job};

/// Une instance répond-elle sur ce socket ? Supprime un socket orphelin.
pub async fn is_engine_running(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Err(_) => false,
        Ok(meta) => {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() {
                return false;
            }
            match tokio::time::timeout(Duration::from_secs(2), UnixStream::connect(path)).await {
                Ok(Ok(_)) => true,
                _ => {
                    let _ = fs::remove_file(path);
                    false
                }
            }
        }
    }
}

pub(crate) fn bind(path: &Path) -> Result<UnixListener, EngineError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        use std::os::unix::fs::FileTypeExt;
        if !meta.file_type().is_socket() {
            return Err(EngineError::Io {
                context: format!("{} existe et n'est pas un socket", path.display()),
                source: std::io::Error::from(std::io::ErrorKind::AlreadyExists),
            });
        }
        let _ = fs::remove_file(path);
    }
    let listener = UnixListener::bind(path).map_err(|source| EngineError::Io {
        context: format!("création du socket de contrôle {}", path.display()),
        source,
    })?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| EngineError::Io {
        context: format!("droits du socket {}", path.display()),
        source,
    })?;
    Ok(listener)
}

pub(crate) async fn serve(listener: UnixListener, shared: Arc<Shared>, mut stop: watch::Receiver<bool>) {
    let uid = rustix::process::getuid().as_raw();
    loop {
        let stream = tokio::select! {
            r = listener.accept() => match r {
                Ok((s, _)) => s,
                Err(e) => { tracing::warn!("socket de contrôle : {e}"); continue; }
            },
            _ = crate::stopped(&mut stop) => break,
        };
        match stream.peer_cred() {
            Ok(cred) if cred.uid() == uid => {}
            _ => {
                tracing::warn!("connexion de contrôle refusée : autre utilisateur");
                continue;
            }
        }
        let shared = Arc::clone(&shared);
        let stop = stop.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(stream, shared, stop).await {
                tracing::debug!("client de contrôle : {e}");
            }
        });
    }
}

async fn read_line_limited<R: AsyncRead + Unpin>(reader: R) -> std::io::Result<Option<String>> {
    let mut line = String::new();
    let mut limited = BufReader::new(reader.take(MAX_REQUEST_LINE as u64 + 1));
    let n = limited.read_line(&mut line).await?;
    if n == 0 {
        return Ok(None);
    }
    if n > MAX_REQUEST_LINE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "requête trop longue",
        ));
    }
    Ok(Some(line))
}

async fn write_response(w: &mut (impl AsyncWriteExt + Unpin), r: &Response) -> std::io::Result<()> {
    let mut s = serde_json::to_string(r).map_err(std::io::Error::other)?;
    s.push('\n');
    w.write_all(s.as_bytes()).await
}

async fn handle(stream: UnixStream, shared: Arc<Shared>, mut stop: watch::Receiver<bool>) -> std::io::Result<()> {
    let (read, mut write) = stream.into_split();
    let Some(line) = tokio::time::timeout(Duration::from_secs(10), read_line_limited(read))
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??
    else {
        return Ok(());
    };
    let request: Request = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("requête invalide : {e}");
            return write_response(&mut write, &Response::Error { message: msg }).await;
        }
    };
    match request {
        Request::Shutdown => {
            write_response(&mut write, &Response::Ok).await?;
            shared.request_shutdown();
            Ok(())
        }
        Request::Watch => {
            let mut rx = shared.events.subscribe();
            write_response(&mut write, &Response::Ok).await?;
            loop {
                tokio::select! {
                    e = rx.recv() => match e {
                        Ok(ev) => write_response(&mut write, &Response::Event(ev)).await?,
                        Err(broadcast::error::RecvError::Lagged(n)) => tracing::debug!("{n} événements perdus pour un client lent"),
                        Err(broadcast::error::RecvError::Closed) => return Ok(()),
                    },
                    _ = crate::stopped(&mut stop) => return Ok(()),
                }
            }
        }
        other => write_response(&mut write, &dispatch(&shared, other).await).await,
    }
}

fn error(message: impl Into<String>) -> Response {
    Response::Error {
        message: message.into(),
    }
}

fn result(r: Result<Response, String>) -> Response {
    r.unwrap_or_else(error)
}

fn peer_id(s: &str) -> Result<InstanceId, String> {
    InstanceId::parse(s).ok_or_else(|| "identifiant de machine invalide".to_owned())
}

fn rel(s: &str) -> Result<RelPath, String> {
    RelPath::parse(s).map_err(|e| e.to_string())
}

fn abs_paths(paths: &[String]) -> Vec<PathBuf> {
    paths.iter().map(PathBuf::from).collect()
}

fn shares_response(shared: &Shared) -> Response {
    let s = shared.shares.read().expect("verrou partages");
    Response::Shares {
        shares: s.summaries(),
        inbox: s.inbox().map(|p| p.display().to_string()).unwrap_or_default(),
    }
}

/// Modification de la configuration des partages, puis état à jour.
fn change_shares(shared: &Shared, f: impl FnOnce(&mut Shares) -> Result<(), String>) -> Response {
    let r = f(&mut shared.shares.write().expect("verrou partages"));
    shared.emit(Event::SharesChanged);
    match r {
        Ok(()) => shares_response(shared),
        Err(e) => error(e),
    }
}

fn share_key(shared: &Shared, key: &str) -> Result<String, String> {
    shared
        .shares
        .read()
        .expect("verrou partages")
        .resolve_id(key)
        .ok_or_else(|| format!("partage inconnu : {key}"))
}

fn file_entry(e: Entry) -> FileEntry {
    FileEntry {
        name: e.name,
        kind: match e.kind {
            EntryKind::File => FileKind::File,
            EntryKind::Dir => FileKind::Dir,
            EntryKind::Symlink => FileKind::Symlink,
            EntryKind::Partial => FileKind::Partial,
            EntryKind::Other => FileKind::Other,
        },
        size: e.size,
        mtime: e.mtime,
    }
}

/// Traitement d'une requête de contrôle (hors flux d'événements).
pub(crate) async fn dispatch(shared: &Arc<Shared>, request: Request) -> Response {
    match request {
        Request::Status => Response::Status(shared.status()),
        Request::Peers => Response::Peers { peers: shared.peers() },
        Request::Pair { instance_id } => result(
            async {
                let id = peer_id(&instance_id)?;
                crate::pairing::initiate(shared, id)
                    .await
                    .map(Response::Pairing)
                    .map_err(|m| format!("appairage impossible : {m}"))
            }
            .await,
        ),
        Request::PairRespond { session, accept } => match crate::pairing::respond(shared, &session, accept) {
            Ok(()) => Response::Ok,
            Err(message) => error(message),
        },
        Request::Trusted => Response::Trusted {
            peers: shared.trusted(),
        },
        Request::Revoke { instance_id } => result(
            async {
                let id = peer_id(&instance_id)?;
                match shared.revoke(&id).await {
                    Ok(true) => Ok(Response::Ok),
                    Ok(false) => Err("cette machine n'est pas une machine de confiance".into()),
                    Err(e) => Err(e.to_string()),
                }
            }
            .await,
        ),
        Request::Shutdown => {
            shared.request_shutdown();
            Response::Ok
        }
        Request::Watch => error("le flux d'événements n'est disponible que sur le socket de contrôle"),
        Request::Shares => shares_response(shared),
        Request::ShareAdd { path, name, writable } => {
            change_shares(shared, |s| s.add(Path::new(&path), name, writable).map(drop))
        }
        Request::ShareUpdate {
            id,
            name,
            writable,
            enabled,
        } => match share_key(shared, &id) {
            Ok(id) => change_shares(shared, |s| s.update(&id, name, writable, enabled)),
            Err(e) => error(e),
        },
        Request::ShareRemove { id } => match share_key(shared, &id) {
            Ok(id) => change_shares(shared, |s| s.remove(&id)),
            Err(e) => error(e),
        },
        Request::SetInbox { path } => change_shares(shared, |s| s.set_inbox(Path::new(&path))),
        Request::RemoteShares { instance_id } => result(
            async {
                let id = peer_id(&instance_id)?;
                let shares = transfers::remote_shares(shared, &id).await?;
                Ok(Response::RemoteShares { shares })
            }
            .await,
        ),
        Request::RemoteList {
            instance_id,
            share,
            path,
        } => result(
            async {
                let entries = transfers::remote_list(shared, &peer_id(&instance_id)?, &share, &rel(&path)?).await?;
                Ok(Response::Listing {
                    entries: entries.into_iter().map(file_entry).collect(),
                })
            }
            .await,
        ),
        Request::RemoteMkdir {
            instance_id,
            share,
            path,
        } => result(
            async {
                transfers::remote_mkdir(shared, &peer_id(&instance_id)?, &share, &rel(&path)?, false).await?;
                Ok(Response::Ok)
            }
            .await,
        ),
        Request::RemoteRename {
            instance_id,
            share,
            from,
            to,
        } => result(
            async {
                transfers::remote_rename(shared, &peer_id(&instance_id)?, &share, &rel(&from)?, &rel(&to)?).await?;
                Ok(Response::Ok)
            }
            .await,
        ),
        Request::RemoteDelete {
            instance_id,
            share,
            path,
        } => result(
            async {
                transfers::remote_delete(shared, &peer_id(&instance_id)?, &share, &rel(&path)?).await?;
                Ok(Response::Ok)
            }
            .await,
        ),
        Request::Download {
            instance_id,
            share,
            path,
            dest,
        } => result((|| {
            let job = Job::Download {
                share,
                path: rel(&path)?,
                dest: PathBuf::from(dest),
            };
            transfers::start(shared, peer_id(&instance_id)?, job).map(|id| Response::Transfer { id })
        })()),
        Request::Upload {
            instance_id,
            share,
            dir,
            paths,
        } => result((|| {
            let job = Job::Upload {
                share,
                dir: rel(&dir)?,
                paths: abs_paths(&paths),
            };
            transfers::start(shared, peer_id(&instance_id)?, job).map(|id| Response::Transfer { id })
        })()),
        Request::Send { instance_id, paths } => result((|| {
            let job = Job::Send {
                paths: abs_paths(&paths),
            };
            transfers::start(shared, peer_id(&instance_id)?, job).map(|id| Response::Transfer { id })
        })()),
        Request::Transfers => Response::Transfers {
            transfers: transfers::list(shared),
        },
        Request::CancelTransfer { id } => match transfers::cancel(shared, id) {
            Ok(()) => Response::Ok,
            Err(e) => error(e),
        },
        Request::Diagnostic => Response::Diagnostic(Box::new(crate::diag::diagnostic(shared).await)),
        Request::TestConnectivity { instance_id } => match peer_id(&instance_id) {
            Ok(id) => Response::Connectivity(crate::diag::test_connectivity(shared, &id).await),
            Err(e) => error(e),
        },
        Request::SetNotifications { enabled } => match shared.set_notifications(enabled) {
            Ok(()) => Response::Status(shared.status()),
            Err(e) => error(e),
        },
    }
}

/// Client : envoie une requête et lit la première réponse.
pub async fn request(path: &Path, req: &Request) -> std::io::Result<Response> {
    let mut lines = connect_and_send(path, req).await?;
    next_response(&mut lines)
        .await?
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "pas de réponse du moteur"))
}

/// Client : flux d'événements (`Watch`).
pub async fn watch(path: &Path) -> std::io::Result<ResponseStream> {
    let mut lines = connect_and_send(path, &Request::Watch).await?;
    match next_response(&mut lines).await? {
        Some(Response::Ok) => Ok(ResponseStream { lines }),
        other => Err(std::io::Error::other(format!("réponse inattendue : {other:?}"))),
    }
}

pub struct ResponseStream {
    lines: tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
}

impl ResponseStream {
    pub async fn next(&mut self) -> std::io::Result<Option<Response>> {
        next_response(&mut self.lines).await
    }
}

async fn connect_and_send(
    path: &Path,
    req: &Request,
) -> std::io::Result<tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>> {
    let stream = UnixStream::connect(path).await?;
    let (read, mut write) = stream.into_split();
    let mut s = serde_json::to_string(req).map_err(std::io::Error::other)?;
    s.push('\n');
    write.write_all(s.as_bytes()).await?;
    Ok(BufReader::new(read).lines())
}

async fn next_response(
    lines: &mut tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>,
) -> std::io::Result<Option<Response>> {
    match lines.next_line().await? {
        None => Ok(None),
        Some(l) => serde_json::from_str(&l)
            .map(Some)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn line_limit_is_enforced() {
        let ok = read_line_limited(&b"{\"cmd\":\"status\"}\n"[..]).await.unwrap();
        assert_eq!(ok.as_deref(), Some("{\"cmd\":\"status\"}\n"));
        let long = vec![b'a'; MAX_REQUEST_LINE + 10];
        assert!(read_line_limited(&long[..]).await.is_err());
        assert_eq!(read_line_limited(&b""[..]).await.unwrap(), None);
    }

    #[tokio::test]
    async fn stale_socket_is_detected_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ctl");
        drop(std::os::unix::net::UnixListener::bind(&p).unwrap());
        assert!(p.exists());
        assert!(!is_engine_running(&p).await);
        assert!(!p.exists());
        // Un fichier ordinaire n'est jamais supprimé.
        fs::write(&p, b"x").unwrap();
        assert!(!is_engine_running(&p).await);
        assert!(p.exists());
        assert!(bind(&p).is_err());
    }
}
