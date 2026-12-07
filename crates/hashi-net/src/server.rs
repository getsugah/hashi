//! Serveur HTTPS de Hashi : TLS 1.3 mutuel, HTTP/2, limites de ressources.
//!
//! Chaque requête reçoit l'extension [`PeerInfo`] (identifiant authentifié par TLS et adresse).
//! L'autorisation est décidée par le routeur fourni, requête par requête.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::Router;
use hashi_security::InstanceId;
use hashi_security::tls::peer_id;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};
use tokio_rustls::TlsAcceptor;
use tower::Service;

use crate::interfaces::{LocalInterface, is_local_peer};

/// Identité authentifiée du client, insérée dans chaque requête.
#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub id: InstanceId,
    pub addr: SocketAddr,
}

#[derive(Debug, Clone)]
pub struct ServerLimits {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub handshake_timeout: Duration,
    pub max_concurrent_streams: u32,
    pub max_header_list_size: u32,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_connections: 128,
            max_connections_per_ip: 16,
            handshake_timeout: Duration::from_secs(10),
            max_concurrent_streams: 64,
            max_header_list_size: 16 * 1024,
        }
    }
}

/// Signaux de fermeture des connexions d'un pair, par numéro de connexion.
type PeerConnections = HashMap<u64, Arc<Notify>>;

/// Connexions entrantes actives, par pair, pour pouvoir les fermer (révocation).
#[derive(Clone, Default)]
pub struct ConnectionRegistry {
    inner: Arc<Mutex<HashMap<InstanceId, PeerConnections>>>,
    next: Arc<AtomicU64>,
}

impl ConnectionRegistry {
    fn register(&self, id: &InstanceId) -> (u64, Arc<Notify>) {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let notify = Arc::new(Notify::new());
        if let Ok(mut map) = self.inner.lock() {
            map.entry(id.clone()).or_default().insert(n, Arc::clone(&notify));
        }
        (n, notify)
    }

    fn unregister(&self, id: &InstanceId, n: u64) {
        if let Ok(mut map) = self.inner.lock()
            && let Some(conns) = map.get_mut(id)
        {
            conns.remove(&n);
            if conns.is_empty() {
                map.remove(id);
            }
        }
    }

    /// Ferme immédiatement toutes les connexions entrantes de ce pair. Retourne leur nombre.
    pub fn close_peer(&self, id: &InstanceId) -> usize {
        let conns = self
            .inner
            .lock()
            .ok()
            .and_then(|mut m| m.remove(id))
            .unwrap_or_default();
        for n in conns.values() {
            n.notify_one();
        }
        conns.len()
    }

    pub fn count(&self, id: &InstanceId) -> usize {
        self.inner
            .lock()
            .map(|m| m.get(id).map_or(0, HashMap::len))
            .unwrap_or(0)
    }
}

/// Compteurs de connexions (global et par adresse) libérés automatiquement.
#[derive(Default)]
struct ConnCounter {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

struct ConnSlot {
    counter: Arc<Mutex<ConnCounter>>,
    ip: IpAddr,
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        if let Ok(mut c) = self.counter.lock() {
            c.total = c.total.saturating_sub(1);
            if let Some(n) = c.per_ip.get_mut(&self.ip) {
                *n -= 1;
                if *n == 0 {
                    c.per_ip.remove(&self.ip);
                }
            }
        }
    }
}

fn acquire(counter: &Arc<Mutex<ConnCounter>>, ip: IpAddr, limits: &ServerLimits) -> Option<ConnSlot> {
    let mut c = counter.lock().ok()?;
    let per_ip = c.per_ip.get(&ip).copied().unwrap_or(0);
    if c.total >= limits.max_connections || per_ip >= limits.max_connections_per_ip {
        return None;
    }
    c.total += 1;
    c.per_ip.insert(ip, per_ip + 1);
    Some(ConnSlot {
        counter: Arc::clone(counter),
        ip,
    })
}

pub struct ServerParams {
    pub tls: Arc<rustls::ServerConfig>,
    pub router: Router,
    pub interfaces: Arc<RwLock<Vec<LocalInterface>>>,
    pub registry: ConnectionRegistry,
    pub limits: ServerLimits,
}

/// Attend la demande d'arrêt sans garder de référence non `Send`.
async fn stopped(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|s| *s).await;
}

/// Accepte les connexions jusqu'à la demande d'arrêt.
pub async fn serve(listener: TcpListener, params: ServerParams, mut shutdown: watch::Receiver<bool>) {
    let acceptor = TlsAcceptor::from(params.tls);
    let counter = Arc::new(Mutex::new(ConnCounter::default()));
    let params = Arc::new((params.router, params.interfaces, params.registry, params.limits));
    loop {
        let (tcp, addr) = tokio::select! {
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("acceptation de connexion : {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = stopped(&mut shutdown) => break,
        };
        let (router, interfaces, registry, limits) = &*params;
        let local = interfaces
            .read()
            .map(|ifs| is_local_peer(addr.ip(), &ifs))
            .unwrap_or(false);
        if !local {
            tracing::debug!(%addr, "connexion refusée : hors des réseaux locaux autorisés");
            continue;
        }
        let Some(slot) = acquire(&counter, addr.ip(), limits) else {
            tracing::debug!(%addr, "connexion refusée : limite de connexions atteinte");
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let (acceptor, router, registry, limits) = (acceptor.clone(), router.clone(), registry.clone(), limits.clone());
        let mut stop = shutdown.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let tls = match tokio::time::timeout(limits.handshake_timeout, acceptor.accept(tcp)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    tracing::debug!(%addr, "poignée de main TLS refusée : {e}");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%addr, "poignée de main TLS trop longue");
                    return;
                }
            };
            let Some(id) = peer_id(tls.get_ref().1) else { return };
            let (conn_no, close) = registry.register(&id);
            let peer = PeerInfo { id: id.clone(), addr };
            let svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
                req.extensions_mut().insert(peer.clone());
                let mut router = router.clone();
                async move { router.call(req).await }
            });
            let conn = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .timer(TokioTimer::new())
                .max_concurrent_streams(limits.max_concurrent_streams)
                .max_header_list_size(limits.max_header_list_size)
                .keep_alive_interval(Some(Duration::from_secs(30)))
                .keep_alive_timeout(Duration::from_secs(20))
                .adaptive_window(true)
                .serve_connection(TokioIo::new(tls), svc);
            tokio::select! {
                r = conn => if let Err(e) = r { tracing::debug!(%addr, "connexion terminée : {e}") },
                _ = close.notified() => tracing::info!(%addr, peer = %id, "connexion fermée (autorisation révoquée)"),
                _ = stopped(&mut stop) => {}
            }
            registry.unregister(&id, conn_no);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_limits() {
        let limits = ServerLimits {
            max_connections: 3,
            max_connections_per_ip: 2,
            ..Default::default()
        };
        let c = Arc::new(Mutex::new(ConnCounter::default()));
        let ip1: IpAddr = "192.168.1.10".parse().unwrap();
        let ip2: IpAddr = "192.168.1.11".parse().unwrap();
        let a = acquire(&c, ip1, &limits).unwrap();
        let _b = acquire(&c, ip1, &limits).unwrap();
        assert!(acquire(&c, ip1, &limits).is_none(), "limite par adresse");
        let _d = acquire(&c, ip2, &limits).unwrap();
        assert!(acquire(&c, ip2, &limits).is_none(), "limite globale");
        drop(a);
        assert!(acquire(&c, ip1, &limits).is_some(), "place libérée");
    }

    #[test]
    fn registry_close_peer() {
        let r = ConnectionRegistry::default();
        let id = InstanceId::parse(&format!("{}a", "b".repeat(51))).unwrap();
        let (n1, w1) = r.register(&id);
        let (_n2, _w2) = r.register(&id);
        assert_eq!(r.count(&id), 2);
        r.unregister(&id, n1);
        assert_eq!(r.count(&id), 1);
        assert_eq!(r.close_peer(&id), 1);
        assert_eq!(r.count(&id), 0);
        drop(w1);
    }
}
