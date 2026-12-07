//! Fichiers en flux : réception vérifiée (temporaire, BLAKE3, renommage) et émission avec trailer.
//! Utilisé à l'identique par le serveur (envois reçus) et par le client (téléchargements).

use std::fs::File;
use std::io::{self, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use hashi_fs::{Conflict, FsError, PartialFile, RelPath, Root};
use hashi_net::body::{CHUNK, FrameResult, hash_trailer, parse_hash_trailer};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// Délai maximal sans aucune donnée reçue.
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Blocs en attente entre le réseau et le disque (borne mémoire : 8 × 256 Kio par transfert).
const PIPE_DEPTH: usize = 8;

#[derive(Debug, thiserror::Error)]
pub(crate) enum StreamError {
    #[error("{0}")]
    Fs(#[from] FsError),
    #[error("{0}")]
    Aborted(String),
    #[error("intégrité : {0}")]
    Integrity(&'static str),
    #[error("annulé")]
    Cancelled,
}

/// Attend l'annulation ; ne se termine jamais sans récepteur.
pub(crate) async fn cancelled(rx: &mut Option<watch::Receiver<bool>>) {
    match rx {
        Some(rx) => {
            let _ = rx.wait_for(|c| *c).await;
        }
        None => std::future::pending().await,
    }
}

pub(crate) struct Incoming<'a> {
    pub root: Arc<Root>,
    pub rel: RelPath,
    /// Taille annoncée : contrôle de l'espace disque et de la longueur reçue.
    pub expected: Option<u64>,
    /// Crée les dossiers parents manquants.
    pub mkdirs: bool,
    pub mtime: Option<(i64, u32)>,
    pub conflict: Conflict,
    pub progress: Option<&'a AtomicU64>,
    pub cancel: Option<watch::Receiver<bool>>,
}

/// Écrit le flux `body` ; le fichier n'apparaît sous son nom qu'après vérification du condensat.
/// Retourne le nom final.
pub(crate) async fn receive<B>(target: Incoming<'_>, mut body: B) -> Result<String, StreamError>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Display,
{
    let Incoming {
        root,
        rel,
        expected,
        mkdirs,
        mtime,
        conflict,
        progress,
        mut cancel,
    } = target;
    let (tx, mut rx) = mpsc::channel::<Bytes>(PIPE_DEPTH);
    let writer = tokio::task::spawn_blocking(move || -> Result<PartialFile, FsError> {
        if mkdirs && let Some(parent) = rel.parent() {
            root.mkdir_all(&parent)?;
        }
        let mut part = root.create_partial(&rel, expected)?;
        while let Some(chunk) = rx.blocking_recv() {
            part.write(&chunk)?;
        }
        Ok(part)
    });
    let mut received = 0u64;
    let mut hash = None;
    let pumped: Result<(), StreamError> = loop {
        let next = tokio::select! {
            f = tokio::time::timeout(IDLE_TIMEOUT, body.frame()) => f,
            _ = cancelled(&mut cancel) => break Err(StreamError::Cancelled),
        };
        let frame = match next {
            Err(_) => break Err(StreamError::Aborted("délai d'inactivité dépassé".into())),
            Ok(None) => break Ok(()),
            Ok(Some(Err(e))) => break Err(StreamError::Aborted(format!("flux interrompu : {e}"))),
            Ok(Some(Ok(f))) => f,
        };
        match frame.into_data() {
            Ok(data) => {
                received += data.len() as u64;
                if expected.is_some_and(|n| received > n) {
                    break Err(StreamError::Integrity("plus de données que la taille annoncée"));
                }
                if let Some(p) = progress {
                    p.fetch_add(data.len() as u64, Ordering::Relaxed);
                }
                if tx.send(data).await.is_err() {
                    // L'écriture a échoué : son erreur est remontée ci-dessous.
                    break Ok(());
                }
            }
            Err(frame) => {
                if let Ok(t) = frame.into_trailers() {
                    hash = parse_hash_trailer(&t);
                }
            }
        }
    };
    drop(tx);
    let part = writer
        .await
        .map_err(|e| StreamError::Aborted(format!("tâche d'écriture : {e}")))??;
    pumped?;
    if expected.is_some_and(|n| n != received) {
        return Err(StreamError::Integrity("transfert incomplet"));
    }
    let hash = hash.ok_or(StreamError::Integrity("condensat absent"))?;
    if part.hash() != hash {
        return Err(StreamError::Integrity("condensat incorrect, données altérées"));
    }
    let name = tokio::task::spawn_blocking(move || part.commit(mtime, conflict))
        .await
        .map_err(|e| StreamError::Aborted(format!("tâche d'écriture : {e}")))??;
    Ok(name)
}

/// Lit `file` par blocs dans le canal, puis envoie le trailer BLAKE3.
/// Une erreur de lecture ou une annulation interrompt le flux côté récepteur.
pub(crate) fn spawn_reader(
    mut file: File,
    tx: mpsc::Sender<FrameResult>,
    progress: Option<Arc<AtomicU64>>,
    cancel: Option<watch::Receiver<bool>>,
) -> JoinHandle<io::Result<u64>> {
    tokio::task::spawn_blocking(move || {
        let mut hasher = blake3::Hasher::new();
        let mut total = 0u64;
        loop {
            if cancel.as_ref().is_some_and(|c| *c.borrow()) {
                let _ = tx.blocking_send(Err(io::Error::new(io::ErrorKind::Interrupted, "annulé")));
                return Err(io::ErrorKind::Interrupted.into());
            }
            let mut buf = BytesMut::zeroed(CHUNK);
            let n = match file.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let _ = tx.blocking_send(Err(io::Error::new(e.kind(), e.to_string())));
                    return Err(e);
                }
            };
            if n == 0 {
                break;
            }
            buf.truncate(n);
            hasher.update(&buf);
            total += n as u64;
            if let Some(p) = &progress {
                p.fetch_add(n as u64, Ordering::Relaxed);
            }
            if tx.blocking_send(Ok(Frame::data(buf.freeze()))).is_err() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
        let _ = tx.blocking_send(Ok(hash_trailer(hasher.finalize().as_bytes())));
        Ok(total)
    })
}
