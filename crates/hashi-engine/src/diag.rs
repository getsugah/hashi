//! Test de rappel (« pouvez-vous me joindre ? ») et diagnostic réseau.
//!
//! Un pare-feu actif ne prouve pas un blocage. Un blocage n'est affirmé que si une machine qui
//! voit Hashi par mDNS échoue à ouvrir une connexion TLS neuve vers lui.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Extension, State};
use hashi_core::control::{Connectivity, Diagnostic, Event, Inbound};
use hashi_diag::CommandContext;
use hashi_net::client::PeerConnection;
use hashi_net::server::PeerInfo;
use hashi_security::InstanceId;
use http::{Method, StatusCode};
use serde::{Deserialize, Serialize};

use crate::engine::Shared;

/// Un test de rappel au plus par machine et par intervalle.
const REACH_INTERVAL: Duration = Duration::from_secs(10);
const REACH_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReachResult {
    pub reachable: bool,
    pub error: Option<String>,
}

#[derive(Default)]
pub(crate) struct ReachLimiter {
    last: HashMap<InstanceId, Instant>,
}

impl ReachLimiter {
    fn allow(&mut self, id: &InstanceId) -> bool {
        self.last.retain(|_, t| t.elapsed() < REACH_INTERVAL);
        if self.last.contains_key(id) {
            return false;
        }
        self.last.insert(id.clone(), Instant::now());
        true
    }
}

/// `POST /v1/reach` : se connecter à l'appelant par une connexion neuve, vers les adresses
/// annoncées par mDNS pour son identité (jamais vers une adresse fournie par la requête).
pub(crate) async fn http_reach(
    State(shared): State<Arc<Shared>>,
    Extension(peer): Extension<PeerInfo>,
) -> Result<Json<ReachResult>, StatusCode> {
    if !shared.reach_limiter.lock().expect("verrou rappel").allow(&peer.id) {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let candidates = shared.candidates(&peer.id);
    if candidates.is_empty() {
        // Pas encore découverte (ou pas sur un réseau local) : aucune conclusion possible.
        return Err(StatusCode::CONFLICT);
    }
    let r = async {
        let conn = PeerConnection::connect(&shared.tls, &peer.id, &candidates)
            .await
            .map_err(|e| e.to_string())?;
        let (status, _) = conn
            .call(Method::GET, "/v1/hello", None, Duration::from_secs(5), 4096)
            .await
            .map_err(|e| e.to_string())?;
        conn.close();
        if status.is_success() {
            Ok(())
        } else {
            Err(format!("réponse {status}"))
        }
    };
    let result = match tokio::time::timeout(Duration::from_secs(10), r).await {
        Ok(Ok(())) => ReachResult {
            reachable: true,
            error: None,
        },
        Ok(Err(e)) => ReachResult {
            reachable: false,
            error: Some(e),
        },
        Err(_) => ReachResult {
            reachable: false,
            error: Some("délai dépassé".into()),
        },
    };
    tracing::debug!(peer = %peer.id, reachable = result.reachable, "test de rappel");
    Ok(Json(result))
}

#[derive(Debug)]
pub(crate) enum ReachError {
    /// L'autre machine a essayé et n'a pas pu se connecter : blocage constaté.
    Unreachable(String),
    /// Le test n'a pas pu avoir lieu : aucune conclusion.
    Inconclusive(String),
}

impl std::fmt::Display for ReachError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable(e) | Self::Inconclusive(e) => f.write_str(e),
        }
    }
}

/// Demande à `peer` de se connecter à cette machine.
pub(crate) async fn ask_reach(shared: &Shared, peer: &InstanceId) -> Result<(), ReachError> {
    let (status, body) = shared
        .call(peer, Method::POST, "/v1/reach", None, REACH_TIMEOUT, 4096)
        .await
        .map_err(|e| ReachError::Inconclusive(e.to_string()))?;
    match status {
        StatusCode::NOT_FOUND => {
            return Err(ReachError::Inconclusive(
                "l'autre machine ne propose pas ce test (version plus ancienne)".into(),
            ));
        }
        StatusCode::CONFLICT => {
            return Err(ReachError::Inconclusive(
                "l'autre machine n'a pas encore découvert celle-ci, réessayer dans quelques secondes".into(),
            ));
        }
        StatusCode::TOO_MANY_REQUESTS => {
            return Err(ReachError::Inconclusive(
                "test trop rapproché, réessayer dans quelques secondes".into(),
            ));
        }
        s if !s.is_success() => return Err(ReachError::Inconclusive(format!("réponse {s}"))),
        _ => {}
    }
    let r: ReachResult =
        serde_json::from_slice(&body).map_err(|e| ReachError::Inconclusive(format!("réponse invalide : {e}")))?;
    if r.reachable {
        Ok(())
    } else {
        Err(ReachError::Unreachable(
            r.error.unwrap_or_else(|| "connexion impossible".into()),
        ))
    }
}

/// Après une vérification réussie : test de rappel, une fois par machine (jusqu'au prochain
/// changement de réseau). Un échec est signalé une seule fois.
pub(crate) fn spawn_inbound_check(shared: &Arc<Shared>, peer: InstanceId) {
    {
        let mut st = shared.state.write().expect("verrou d'état");
        let Some(p) = st.peers.get_mut(&peer) else { return };
        if p.inbound.is_some() || p.inbound_checking {
            return;
        }
        p.inbound_checking = true;
    }
    let shared = Arc::clone(shared);
    tokio::spawn(async move {
        // Un test non concluant (découverte pas encore réciproque, limitation) est retenté.
        for attempt in 0..4 {
            if attempt > 0 {
                tokio::time::sleep(REACH_INTERVAL + Duration::from_secs(2)).await;
            }
            let r = ask_reach(&shared, &peer).await;
            let inconclusive = matches!(r, Err(ReachError::Inconclusive(_)));
            record_inbound(&shared, &peer, &r);
            if !inconclusive {
                break;
            }
        }
        if let Some(p) = shared.state.write().expect("verrou d'état").peers.get_mut(&peer) {
            p.inbound_checking = false;
        }
    });
}

fn record_inbound(shared: &Shared, peer: &InstanceId, r: &Result<(), ReachError>) {
    let name = {
        let mut st = shared.state.write().expect("verrou d'état");
        let Some(p) = st.peers.get_mut(peer) else { return };
        match r {
            Ok(()) => p.inbound = Some(true),
            Err(ReachError::Unreachable(_)) => p.inbound = Some(false),
            // Pas de conclusion : l'état précédent est conservé.
            Err(ReachError::Inconclusive(_)) => {}
        }
        (p.inbound == Some(false)).then(|| p.name.clone())
    };
    match (r, name) {
        (Err(e @ ReachError::Unreachable(_)), Some(name)) => {
            tracing::warn!(%name, "cette machine ne parvient pas à se connecter ici : {e}");
            let first = !shared.firewall_warned.swap(true, std::sync::atomic::Ordering::Relaxed);
            if first {
                shared.emit(Event::FirewallSuspected {
                    message: format!(
                        "Votre pare-feu semble empêcher les autres ordinateurs de se connecter à Hashi ({name} n'y parvient pas)."
                    ),
                });
            }
        }
        (Ok(()), _) => tracing::debug!(%peer, "connexions entrantes vérifiées"),
        _ => {}
    }
}

pub(crate) fn inbound(shared: &Shared) -> Inbound {
    let st = shared.state.read().expect("verrou d'état");
    let blocked: Vec<String> = st
        .peers
        .values()
        .filter(|p| p.online && p.inbound == Some(false))
        .map(|p| p.name.clone())
        .collect();
    if !blocked.is_empty() {
        Inbound::Blocked { peers: blocked }
    } else if st.peers.values().any(|p| p.inbound == Some(true)) {
        Inbound::Ok
    } else {
        Inbound::Unknown
    }
}

/// Oublie les résultats des tests de rappel (réseau modifié, reprise après veille).
pub(crate) fn reset_inbound(shared: &Shared) {
    let mut st = shared.state.write().expect("verrou d'état");
    for p in st.peers.values_mut() {
        p.inbound = None;
    }
    shared
        .firewall_warned
        .store(false, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) async fn diagnostic(shared: &Shared) -> Diagnostic {
    let status = shared.status();
    // Interface principale : la première utilisée qui porte une adresse IPv4.
    let used: Vec<_> = status.interfaces.iter().filter(|i| i.allowed).collect();
    let primary = used
        .iter()
        .find(|i| i.addresses.iter().any(|a| !a.contains(':')))
        .or(used.first())
        .map(|i| i.name.clone());
    let firewall = hashi_diag::detect(primary.as_deref(), status.port).await;
    let mut ctx = CommandContext {
        port: status.port,
        interface: primary.clone(),
        zone: firewall.zone.clone(),
        ..Default::default()
    };
    for i in &used {
        for a in &i.addresses {
            let Some((ip, _)) = hashi_diag::net::parse_cidr(a) else {
                continue;
            };
            let Some(net) = hashi_diag::net::network(a) else {
                continue;
            };
            let list = if ip.is_ipv4() { &mut ctx.v4 } else { &mut ctx.v6 };
            if !hashi_diag::net::is_link_local_v6(&ip) && !list.contains(&net) {
                list.push(net);
            }
        }
    }
    let commands = hashi_diag::commands(firewall.manager, &ctx);
    let inbound = inbound(shared);
    let peers = shared.peers();
    let trusted = shared.trusted();
    let report = hashi_diag::anonymized_report(&status, &firewall, &inbound, &peers, &trusted);
    Diagnostic {
        status,
        firewall,
        commands,
        inbound,
        peers,
        trusted,
        report,
    }
}

/// Test complet avec une machine découverte : sortant (TLS + hello) puis rappel.
pub(crate) async fn test_connectivity(shared: &Shared, peer: &InstanceId) -> Connectivity {
    let name = shared.peer_name(peer);
    let start = Instant::now();
    let outbound = match shared
        .call(peer, Method::GET, "/v1/hello", None, Duration::from_secs(5), 4096)
        .await
    {
        Ok((s, _)) if s.is_success() => Ok(start.elapsed().as_millis() as u64),
        Ok((s, _)) => Err(format!("réponse {s}")),
        Err(e) => Err(e.to_string()),
    };
    let inbound = if outbound.is_ok() {
        // Un test manuel n'attend pas la fenêtre de limitation automatique.
        let r = ask_reach(shared, peer).await;
        record_inbound(shared, peer, &r);
        r.map_err(|e| e.to_string())
    } else {
        Err("non testé : cet ordinateur ne joint pas l'autre".into())
    };
    Connectivity {
        name,
        outbound,
        inbound,
    }
}
