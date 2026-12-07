//! Routes de fichiers de l'API entre instances (machines de confiance uniquement, contrôlé en amont).
//!
//! Les permissions sont appliquées ici, côté serveur : partage actif, écriture autorisée,
//! confinement par `hashi-fs`. Le dossier de réception n'accepte que des ajouts.

use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use hashi_core::control::{Event, RemoteShare};
use hashi_fs::{Conflict, Entry, FsError, RelPath, Root};
use hashi_net::body::{MTIME_HEADER, SIZE_HEADER, channel, format_mtime};
use hashi_net::server::PeerInfo;
use hashi_security::InstanceId;
use serde::{Deserialize, Serialize};

use crate::engine::Shared;
use crate::stream::{self, Incoming, StreamError};

pub(crate) type Router = axum::Router<Arc<Shared>>;

pub(crate) fn routes() -> Router {
    Router::new()
        .route("/v1/shares", get(list_shares))
        .route("/v1/shares/{id}/list", get(list))
        .route("/v1/shares/{id}/stat", get(stat))
        .route("/v1/shares/{id}/file", get(download).put(upload))
        .route("/v1/shares/{id}/mkdir", post(mkdir))
        .route("/v1/shares/{id}/rename", post(rename))
        .route("/v1/shares/{id}/delete", post(delete))
        .route("/v1/inbox/file", put(inbox_put))
        .route("/v1/inbox/mkdir", post(inbox_mkdir))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathQuery {
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutQuery {
    pub path: String,
    pub size: Option<u64>,
    /// « secondes.nanosecondes »
    pub mtime: Option<String>,
    #[serde(default)]
    pub conflict: Conflict,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MkdirBody {
    pub path: String,
    /// Crée les parents et accepte un dossier existant.
    #[serde(default)]
    pub parents: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameBody {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Placed {
    /// Nom final (après renommage automatique éventuel).
    pub name: String,
}

pub(crate) struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, self.1).into_response()
    }
}

impl From<FsError> for ApiError {
    fn from(e: FsError) -> Self {
        let code = match &e {
            FsError::InvalidPath(_) => StatusCode::BAD_REQUEST,
            FsError::NotFound => StatusCode::NOT_FOUND,
            FsError::Denied(_) => StatusCode::FORBIDDEN,
            FsError::Exists | FsError::NotADirectory | FsError::IsADirectory | FsError::NotEmpty => {
                StatusCode::CONFLICT
            }
            FsError::NoSpace => StatusCode::INSUFFICIENT_STORAGE,
            FsError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self(code, e.to_string())
    }
}

impl From<StreamError> for ApiError {
    fn from(e: StreamError) -> Self {
        match e {
            StreamError::Fs(e) => e.into(),
            StreamError::Integrity(_) => Self(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()),
            StreamError::Aborted(_) | StreamError::Cancelled => Self(StatusCode::BAD_REQUEST, e.to_string()),
        }
    }
}

type ApiResult<T> = Result<T, ApiError>;

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, FsError> + Send + 'static) -> ApiResult<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(ApiError::from)
}

fn rel(s: &str) -> ApiResult<RelPath> {
    Ok(RelPath::parse(s)?)
}

/// Partage actif ; `write` exige le droit d'écriture.
fn share(shared: &Shared, id: &str, write: bool) -> ApiResult<Arc<Root>> {
    let found = shared.shares.read().expect("verrou partages").root(id);
    match found {
        None => Err(ApiError(StatusCode::NOT_FOUND, "partage introuvable".into())),
        Some((_, false)) if write => Err(ApiError(StatusCode::FORBIDDEN, "partage en lecture seule".into())),
        Some((root, _)) => Ok(root),
    }
}

async fn list_shares(State(shared): State<Arc<Shared>>) -> Json<Vec<RemoteShare>> {
    Json(shared.shares.read().expect("verrou partages").visible())
}

async fn list(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<String>,
    Query(q): Query<PathQuery>,
) -> ApiResult<Json<Vec<Entry>>> {
    let root = share(&shared, &id, false)?;
    let p = rel(&q.path)?;
    Ok(Json(blocking(move || root.list(&p)).await?))
}

async fn stat(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<String>,
    Query(q): Query<PathQuery>,
) -> ApiResult<Json<Entry>> {
    let root = share(&shared, &id, false)?;
    let p = rel(&q.path)?;
    Ok(Json(blocking(move || root.stat(&p)).await?))
}

async fn download(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<String>,
    Query(q): Query<PathQuery>,
) -> ApiResult<Response> {
    let root = share(&shared, &id, false)?;
    let p = rel(&q.path)?;
    let (file, entry) = blocking(move || root.open_file(&p)).await?;
    let (tx, body) = channel(4);
    // La tâche s'arrête d'elle-même si le client abandonne (canal fermé).
    drop(stream::spawn_reader(file, tx, None, None));
    let mut resp = Body::new(body).into_response();
    let h = resp.headers_mut();
    h.insert(SIZE_HEADER, HeaderValue::from(entry.size));
    if let Ok(v) = HeaderValue::from_str(&format_mtime(entry.mtime, entry.mtime_nsec)) {
        h.insert(MTIME_HEADER, v);
    }
    h.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    Ok(resp)
}

fn parse_put(q: &PutQuery) -> ApiResult<(RelPath, Option<(i64, u32)>)> {
    let p = rel(&q.path)?;
    if p.is_root() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "nom de fichier manquant".into()));
    }
    let mtime = match &q.mtime {
        None => None,
        Some(s) => Some(
            hashi_net::body::parse_mtime(s).ok_or_else(|| ApiError(StatusCode::BAD_REQUEST, "date invalide".into()))?,
        ),
    };
    Ok((p, mtime))
}

async fn upload(
    State(shared): State<Arc<Shared>>,
    Extension(peer): Extension<PeerInfo>,
    Path(id): Path<String>,
    Query(q): Query<PutQuery>,
    body: Body,
) -> ApiResult<Json<Placed>> {
    let root = share(&shared, &id, true)?;
    let (p, mtime) = parse_put(&q)?;
    let shown = p.to_string();
    let name = stream::receive(
        Incoming {
            root,
            rel: p,
            expected: q.size,
            mkdirs: false,
            mtime,
            conflict: q.conflict,
            progress: None,
            cancel: None,
        },
        body,
    )
    .await
    .inspect_err(|e| tracing::info!(peer = %peer.id, path = %shown, "envoi refusé : {e}"))?;
    tracing::info!(peer = %peer.id, share = %id, path = %shown, "fichier reçu dans un partage");
    Ok(Json(Placed { name }))
}

async fn mkdir(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<String>,
    Json(b): Json<MkdirBody>,
) -> ApiResult<StatusCode> {
    let root = share(&shared, &id, true)?;
    let p = rel(&b.path)?;
    blocking(move || if b.parents { root.mkdir_all(&p) } else { root.mkdir(&p) }).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn rename(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<String>,
    Json(b): Json<RenameBody>,
) -> ApiResult<StatusCode> {
    let root = share(&shared, &id, true)?;
    let (from, to) = (rel(&b.from)?, rel(&b.to)?);
    blocking(move || root.rename(&from, &to)).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete(
    State(shared): State<Arc<Shared>>,
    Extension(peer): Extension<PeerInfo>,
    Path(id): Path<String>,
    Json(b): Json<PathQuery>,
) -> ApiResult<StatusCode> {
    let root = share(&shared, &id, true)?;
    let p = rel(&b.path)?;
    let shown = p.to_string();
    blocking(move || root.delete(&p)).await?;
    tracing::info!(peer = %peer.id, share = %id, path = %shown, "suppression à distance");
    Ok(StatusCode::NO_CONTENT)
}

// --- Dossier de réception : ajout seulement ---

/// Nom de dossier sûr pour une machine : sans « / », caractère de contrôle ni point initial.
pub(crate) fn safe_folder_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| if c == '/' || c.is_control() { '_' } else { c })
        .collect();
    let trimmed = cleaned.trim().trim_start_matches('.').trim();
    let mut end = trimmed.len().min(100);
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

/// Sous-dossier de l'expéditeur, unique même si deux machines portent le même nom.
fn sender_folder(shared: &Shared, peer: &InstanceId) -> String {
    let mut name = safe_folder_name(&shared.peer_name(peer));
    if name.is_empty() || name.ends_with(hashi_fs::PARTIAL_SUFFIX) {
        name = format!("hashi-{}", peer.short());
    }
    let clash = shared
        .trusted()
        .iter()
        .any(|t| t.instance_id != peer.as_str() && safe_folder_name(&t.name).eq_ignore_ascii_case(&name));
    if clash {
        format!("{name} ({})", peer.short())
    } else {
        name
    }
}

/// Ouvre (et crée au besoin) le dossier de réception.
fn inbox_root(shared: &Shared) -> ApiResult<(PathBuf, Arc<Root>)> {
    let dir = shared
        .shares
        .read()
        .expect("verrou partages")
        .inbox()
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| ApiError::from(FsError::Io(e)))?;
    let root = Root::open(&dir)?;
    Ok((dir, Arc::new(root)))
}

async fn inbox_put(
    State(shared): State<Arc<Shared>>,
    Extension(peer): Extension<PeerInfo>,
    Query(q): Query<PutQuery>,
    body: Body,
) -> ApiResult<Json<Placed>> {
    let (p, mtime) = parse_put(&q)?;
    let folder = sender_folder(&shared, &peer.id);
    let full = rel(&folder)?.join_all(&p)?;
    let (dir, root) = inbox_root(&shared)?;
    let name = stream::receive(
        Incoming {
            root,
            rel: full.clone(),
            expected: q.size,
            mkdirs: true,
            mtime,
            // Ajout uniquement : jamais d'écrasement.
            conflict: Conflict::Rename,
            progress: None,
            cancel: None,
        },
        body,
    )
    .await
    .inspect_err(|e| tracing::info!(peer = %peer.id, "réception refusée : {e}"))?;
    let parent = full.parent().unwrap_or_default().to_string();
    let path = dir.join(parent).join(&name);
    let size = std::fs::symlink_metadata(&path).map(|m| m.len()).unwrap_or(0);
    let from = shared.peer_name(&peer.id);
    tracing::info!(peer = %peer.id, path = %path.display(), "fichier reçu");
    shared.emit(Event::FileReceived {
        instance_id: peer.id.to_string(),
        name: from,
        path: path.display().to_string(),
        size,
    });
    Ok(Json(Placed { name }))
}

async fn inbox_mkdir(
    State(shared): State<Arc<Shared>>,
    Extension(peer): Extension<PeerInfo>,
    Json(b): Json<MkdirBody>,
) -> ApiResult<StatusCode> {
    let p = rel(&b.path)?;
    let full = rel(&sender_folder(&shared, &peer.id))?.join_all(&p)?;
    let (_, root) = inbox_root(&shared)?;
    blocking(move || root.mkdir_all(&full)).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_names_are_safe() {
        assert_eq!(safe_folder_name("portable-de-marie"), "portable-de-marie");
        assert_eq!(safe_folder_name("../../etc"), "_.._etc");
        assert_eq!(safe_folder_name(".cache"), "cache");
        assert_eq!(safe_folder_name("a/b\nc"), "a_b_c");
        assert_eq!(safe_folder_name(".."), "");
        assert!(safe_folder_name(&"é".repeat(200)).len() <= 100);
    }
}
