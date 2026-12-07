//! Appairage par comparaison d'un code à 4 chiffres (voir `hashi_security::pairing`).
//!
//! Répondeur (B) : sessions créées par `/v1/pair/start`, code calculé après `/v1/pair/reveal`,
//! confiance enregistrée quand l'utilisateur local ET la machine distante ont accepté.
//! Initiateur (A) : `Request::Pair` → start + reveal → code affiché → décision locale →
//! `/v1/pair/confirm` → `/v1/pair/wait` (décision de B) → confiance enregistrée.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use hashi_core::control::{Event, PairingRequest};
use hashi_net::server::PeerInfo;
use hashi_security::InstanceId;
use hashi_security::pairing::{Nonce, commitment, from_hex, random_nonce, random_session_id, sas_code, to_hex};
use http::Method;
use tokio::sync::{oneshot, watch};

use crate::api::{PairConfirm, PairOutcome, PairResult, PairReveal, PairStart, PairStarted, PairWait};
use crate::engine::Shared;

/// Durée de vie d'une demande d'appairage.
pub const SESSION_TTL: Duration = Duration::from_secs(120);
/// Demandes entrantes simultanées (toutes machines confondues).
const MAX_INCOMING: usize = 3;
/// Demandes entrantes par adresse IP et par fenêtre.
const MAX_STARTS_PER_IP: usize = 5;
const RATE_WINDOW: Duration = Duration::from_secs(600);

struct Incoming {
    peer: InstanceId,
    name: String,
    commitment: [u8; 32],
    nb: Nonce,
    code: Option<String>,
    remote: Option<bool>,
    local: watch::Sender<Option<bool>>,
    /// Terminée : conservée jusqu'à expiration pour répondre à `/v1/pair/wait`.
    done: bool,
    created: Instant,
}

struct Outgoing {
    peer: InstanceId,
    decision: Option<oneshot::Sender<bool>>,
    created: Instant,
}

#[derive(Default)]
pub(crate) struct PairingState {
    incoming: HashMap<String, Incoming>,
    outgoing: HashMap<String, Outgoing>,
    starts: HashMap<IpAddr, VecDeque<Instant>>,
}

impl PairingState {
    fn purge(&mut self) {
        let now = Instant::now();
        self.incoming
            .retain(|_, s| now.duration_since(s.created) < SESSION_TTL + Duration::from_secs(10));
        self.outgoing
            .retain(|_, s| now.duration_since(s.created) < SESSION_TTL + Duration::from_secs(20));
        self.starts.retain(|_, v| {
            while v.front().is_some_and(|t| now.duration_since(*t) > RATE_WINDOW) {
                v.pop_front();
            }
            !v.is_empty()
        });
    }

    /// Abandonne toute session avec ce pair (révocation).
    pub(crate) fn abort_peer(&mut self, peer: &InstanceId) {
        self.incoming.retain(|_, s| &s.peer != peer);
        self.outgoing.retain(|_, s| &s.peer != peer);
    }
}

type HttpResult<T> = Result<Json<T>, (StatusCode, &'static str)>;

fn lock(shared: &Shared) -> std::sync::MutexGuard<'_, PairingState> {
    shared.pairing.lock().expect("verrou appairage")
}

// ---------------------------------------------------------------- Répondeur (serveur HTTP)

pub(crate) async fn http_start(
    State(shared): State<Arc<Shared>>,
    Extension(peer): Extension<PeerInfo>,
    Json(req): Json<PairStart>,
) -> HttpResult<PairStarted> {
    let commitment = from_hex::<32>(&req.commitment).ok_or((StatusCode::BAD_REQUEST, "engagement invalide"))?;
    let name = shared.peer_name(&peer.id);
    let mut st = lock(&shared);
    st.purge();
    let starts = st.starts.entry(peer.addr.ip()).or_default();
    if starts.len() >= MAX_STARTS_PER_IP {
        return Err((StatusCode::TOO_MANY_REQUESTS, "trop de demandes d'appairage"));
    }
    starts.push_back(Instant::now());
    // Une seule demande à la fois par machine : la nouvelle remplace l'ancienne.
    st.incoming.retain(|_, s| s.peer != peer.id);
    if st.incoming.values().filter(|s| !s.done).count() >= MAX_INCOMING {
        return Err((StatusCode::TOO_MANY_REQUESTS, "trop de demandes d'appairage en cours"));
    }
    let session = random_session_id();
    let nb = random_nonce();
    st.incoming.insert(
        session.clone(),
        Incoming {
            peer: peer.id.clone(),
            name,
            commitment,
            nb,
            code: None,
            remote: None,
            local: watch::channel(None).0,
            done: false,
            created: Instant::now(),
        },
    );
    Ok(Json(PairStarted {
        session,
        nonce: to_hex(&nb),
    }))
}

pub(crate) async fn http_reveal(
    State(shared): State<Arc<Shared>>,
    Extension(peer): Extension<PeerInfo>,
    Json(req): Json<PairReveal>,
) -> HttpResult<()> {
    let na = from_hex::<32>(&req.nonce).ok_or((StatusCode::BAD_REQUEST, "aléa invalide"))?;
    let request = {
        let mut st = lock(&shared);
        st.purge();
        let s = st
            .incoming
            .get_mut(&req.session)
            .filter(|s| s.peer == peer.id && s.code.is_none())
            .ok_or((StatusCode::NOT_FOUND, "session inconnue"))?;
        if !hashi_security::pairing::verify_commitment(&peer.id, &shared.id, &na, &s.commitment) {
            st.incoming.remove(&req.session);
            tracing::warn!(peer = %peer.id, "appairage interrompu : engagement incorrect");
            return Err((StatusCode::BAD_REQUEST, "engagement incorrect"));
        }
        let code = sas_code(&peer.id, &shared.id, &na, &s.nb);
        s.code = Some(code.clone());
        PairingRequest {
            session: req.session.clone(),
            instance_id: peer.id.to_string(),
            name: s.name.clone(),
            code,
            incoming: true,
        }
    };
    tracing::info!(name = %request.name, "demande d'appairage reçue");
    shared.emit(Event::PairingRequested { request });
    Ok(Json(()))
}

pub(crate) async fn http_confirm(
    State(shared): State<Arc<Shared>>,
    Extension(peer): Extension<PeerInfo>,
    Json(req): Json<PairConfirm>,
) -> HttpResult<()> {
    {
        let mut st = lock(&shared);
        let s = st
            .incoming
            .get_mut(&req.session)
            .filter(|s| s.peer == peer.id && s.code.is_some())
            .ok_or((StatusCode::NOT_FOUND, "session inconnue"))?;
        if s.done {
            // Déjà conclue ici (refus local, par exemple) : `/v1/pair/wait` donnera le résultat.
            return Ok(Json(()));
        }
        s.remote = Some(req.accepted);
    }
    if req.accepted {
        try_complete_incoming(&shared, &req.session);
    } else {
        finish_incoming(&shared, &req.session, false, "appairage refusé sur l'autre machine");
    }
    Ok(Json(()))
}

pub(crate) async fn http_wait(
    State(shared): State<Arc<Shared>>,
    Extension(peer): Extension<PeerInfo>,
    Json(req): Json<PairWait>,
) -> HttpResult<PairResult> {
    let mut rx = {
        let st = lock(&shared);
        let s = st
            .incoming
            .get(&req.session)
            .filter(|s| s.peer == peer.id && s.code.is_some())
            .ok_or((StatusCode::NOT_FOUND, "session inconnue"))?;
        s.local.subscribe()
    };
    let decision = tokio::time::timeout(SESSION_TTL, async {
        match rx.wait_for(Option::is_some).await {
            Ok(v) => *v,
            Err(_) => None, // Session retirée (expiration, révocation, refus distant).
        }
    })
    .await
    .ok()
    .flatten();
    let status = match decision {
        Some(true) => PairOutcome::Accepted,
        Some(false) => PairOutcome::Rejected,
        None => PairOutcome::Expired,
    };
    Ok(Json(PairResult { status }))
}

fn try_complete_incoming(shared: &Arc<Shared>, session: &str) {
    let ready = {
        let st = lock(shared);
        st.incoming
            .get(session)
            .is_some_and(|s| !s.done && s.remote == Some(true) && *s.local.borrow() == Some(true))
    };
    if ready {
        finish_incoming(shared, session, true, "machine ajoutée aux machines de confiance");
    }
}

fn finish_incoming(shared: &Arc<Shared>, session: &str, success: bool, message: &str) {
    let (peer, name) = {
        let mut st = lock(shared);
        let Some(s) = st.incoming.get_mut(session).filter(|s| !s.done) else {
            return;
        };
        s.done = true;
        (s.peer.clone(), s.name.clone())
    };
    let mut message = message.to_owned();
    let mut success = success;
    if success && let Err(e) = shared.trust_add(&peer, &name) {
        success = false;
        message = format!("enregistrement impossible : {e}");
    }
    shared.emit(Event::PairingFinished {
        session: session.to_owned(),
        instance_id: peer.to_string(),
        name,
        success,
        message,
    });
}

// ---------------------------------------------------------------- Décision locale

/// Réponse de l'utilisateur local à une demande (entrante ou sortante).
pub(crate) fn respond(shared: &Arc<Shared>, session: &str, accept: bool) -> Result<(), String> {
    let mut st = lock(shared);
    if let Some(s) = st.incoming.get(session) {
        if s.code.is_none() || s.done || s.local.borrow().is_some() {
            return Err("demande incomplète ou déjà traitée".into());
        }
        s.local.send_replace(Some(accept));
        drop(st);
        if accept {
            try_complete_incoming(shared, session);
        } else {
            finish_incoming(shared, session, false, "appairage refusé");
        }
        return Ok(());
    }
    if let Some(s) = st.outgoing.get_mut(session) {
        let tx = s.decision.take().ok_or("décision déjà donnée")?;
        let _ = tx.send(accept);
        return Ok(());
    }
    Err("demande d'appairage inconnue ou expirée".into())
}

// ---------------------------------------------------------------- Initiateur

async fn call_json<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
    shared: &Arc<Shared>,
    peer: &InstanceId,
    path: &str,
    body: &Req,
    timeout: Duration,
) -> Result<Resp, String> {
    let body = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    let (status, bytes) = shared
        .call(peer, Method::POST, path, Some(body), timeout, 4096)
        .await
        .map_err(|e| e.to_string())?;
    if !status.is_success() {
        let detail = String::from_utf8_lossy(&bytes);
        return Err(format!("{status} {}", detail.chars().take(200).collect::<String>()));
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("réponse invalide : {e}"))
}

/// Démarre un appairage vers `peer` et retourne le code à comparer.
pub(crate) async fn initiate(shared: &Arc<Shared>, peer: InstanceId) -> Result<PairingRequest, String> {
    if peer == shared.id {
        return Err("impossible de s'appairer avec soi-même".into());
    }
    let name = shared.peer_name(&peer);
    let t = Duration::from_secs(10);
    let na = random_nonce();
    let c = commitment(&shared.id, &peer, &na);
    let started: PairStarted = call_json(
        shared,
        &peer,
        "/v1/pair/start",
        &PairStart { commitment: to_hex(&c) },
        t,
    )
    .await?;
    let nb = from_hex::<32>(&started.nonce).ok_or("aléa invalide reçu")?;
    let session = started.session;
    if session.len() != 32 || !session.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("identifiant de session invalide reçu".into());
    }
    let () = call_json(
        shared,
        &peer,
        "/v1/pair/reveal",
        &PairReveal {
            session: session.clone(),
            nonce: to_hex(&na),
        },
        t,
    )
    .await?;
    let code = sas_code(&shared.id, &peer, &na, &nb);
    let (tx, rx) = oneshot::channel();
    {
        let mut st = lock(shared);
        st.purge();
        st.outgoing.insert(
            session.clone(),
            Outgoing {
                peer: peer.clone(),
                decision: Some(tx),
                created: Instant::now(),
            },
        );
    }
    let request = PairingRequest {
        session: session.clone(),
        instance_id: peer.to_string(),
        name: name.clone(),
        code,
        incoming: false,
    };
    shared.emit(Event::PairingRequested {
        request: request.clone(),
    });
    let shared = Arc::clone(shared);
    tokio::spawn(async move {
        let (success, message) = conclude(&shared, &peer, &name, &session, rx).await;
        lock(&shared).outgoing.remove(&session);
        if success && let Err(e) = shared.trust_add(&peer, &name) {
            shared.emit_finished(
                &session,
                &peer,
                &name,
                false,
                format!("enregistrement impossible : {e}"),
            );
            return;
        }
        shared.emit_finished(&session, &peer, &name, success, message);
    });
    Ok(request)
}

async fn conclude(
    shared: &Arc<Shared>,
    peer: &InstanceId,
    name: &str,
    session: &str,
    decision: oneshot::Receiver<bool>,
) -> (bool, String) {
    let accepted = matches!(tokio::time::timeout(SESSION_TTL, decision).await, Ok(Ok(true)));
    let confirm = PairConfirm {
        session: session.to_owned(),
        accepted,
    };
    let sent: Result<(), String> = call_json(shared, peer, "/v1/pair/confirm", &confirm, Duration::from_secs(10)).await;
    if !accepted {
        return (false, "appairage annulé".into());
    }
    if let Err(e) = sent {
        return (false, format!("{name} injoignable : {e}"));
    }
    let wait = PairWait {
        session: session.to_owned(),
    };
    match call_json::<_, PairResult>(
        shared,
        peer,
        "/v1/pair/wait",
        &wait,
        SESSION_TTL + Duration::from_secs(10),
    )
    .await
    {
        Ok(PairResult {
            status: PairOutcome::Accepted,
        }) => (true, "machine ajoutée aux machines de confiance".into()),
        Ok(PairResult {
            status: PairOutcome::Rejected,
        }) => (false, format!("appairage refusé sur {name}")),
        Ok(PairResult {
            status: PairOutcome::Expired,
        }) => (false, "demande expirée".into()),
        Err(e) => (false, format!("{name} injoignable : {e}")),
    }
}

/// Retire les demandes entrantes expirées et le signale (appelé périodiquement).
pub(crate) fn expire(shared: &Arc<Shared>) {
    let expired: Vec<(String, InstanceId, String)> = {
        let mut st = lock(shared);
        let now = Instant::now();
        let ids: Vec<String> = st
            .incoming
            .iter()
            .filter(|(_, s)| !s.done && now.duration_since(s.created) >= SESSION_TTL)
            .map(|(k, _)| k.clone())
            .collect();
        let out = ids
            .into_iter()
            .filter_map(|k| st.incoming.remove(&k).map(|s| (k, s.peer, s.name)))
            .collect();
        st.purge();
        out
    };
    for (session, peer, name) in expired {
        shared.emit_finished(&session, &peer, &name, false, "demande expirée".into());
    }
}
