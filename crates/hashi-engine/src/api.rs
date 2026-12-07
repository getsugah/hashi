//! API HTTPS entre instances (v1).
//!
//! Ouvert à toute instance authentifiée par TLS : `GET /v1/hello`, `POST /v1/pair/*`.
//! Réservé aux machines de confiance : tout le reste (partages, dossier de réception), vérifié à chaque requête.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Extension, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hashi_net::server::PeerInfo;
use serde::{Deserialize, Serialize};

use crate::engine::Shared;
use crate::pairing;

/// Taille maximale des corps de requête de l'API de contrôle (JSON).
const MAX_BODY: usize = 4 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub instance_id: String,
    pub name: String,
    pub protocol_version: u32,
    pub app_version: String,
    /// Le serveur considère-t-il l'appelant comme machine de confiance ?
    pub trusts_you: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairStart {
    pub commitment: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairStarted {
    pub session: String,
    pub nonce: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairReveal {
    pub session: String,
    pub nonce: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairConfirm {
    pub session: String,
    pub accepted: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairWait {
    pub session: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairOutcome {
    Accepted,
    Rejected,
    Expired,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairResult {
    pub status: PairOutcome,
}

pub(crate) fn router(shared: Arc<Shared>) -> Router {
    let trusted_only = Router::new()
        .route("/v1/ping", get(ping))
        .merge(crate::files::routes())
        .route_layer(middleware::from_fn_with_state(Arc::clone(&shared), require_trusted));
    Router::new()
        .route("/v1/hello", get(hello))
        .route("/v1/pair/start", post(pairing::http_start))
        .route("/v1/pair/reveal", post(pairing::http_reveal))
        .route("/v1/pair/confirm", post(pairing::http_confirm))
        .route("/v1/pair/wait", post(pairing::http_wait))
        .route("/v1/reach", post(crate::diag::http_reach))
        .merge(trusted_only)
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(shared)
}

/// Contrôle d'autorisation, à chaque requête : une révocation prend effet immédiatement.
async fn require_trusted(
    State(shared): State<Arc<Shared>>,
    Extension(peer): Extension<PeerInfo>,
    req: Request,
    next: Next,
) -> Response {
    if shared.is_trusted(&peer.id) {
        next.run(req).await
    } else {
        tracing::debug!(peer = %peer.id, addr = %peer.addr, "accès refusé : machine non autorisée");
        (StatusCode::FORBIDDEN, "machine non autorisée").into_response()
    }
}

async fn hello(State(shared): State<Arc<Shared>>, Extension(peer): Extension<PeerInfo>) -> Json<Hello> {
    Json(Hello {
        instance_id: shared.id.to_string(),
        name: shared.hostname.clone(),
        protocol_version: hashi_core::PROTOCOL_VERSION,
        app_version: hashi_core::APP_VERSION.to_owned(),
        trusts_you: shared.is_trusted(&peer.id),
    })
}

async fn ping() -> &'static str {
    "pong"
}
