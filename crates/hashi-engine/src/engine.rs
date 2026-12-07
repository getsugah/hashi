use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use hashi_core::config::Config;
use hashi_core::control::{Event, InterfaceSummary, PeerSummary, ServiceState, Status, TrustedSummary};
use hashi_core::paths::Paths;
use hashi_core::{APP_VERSION, PROTOCOL_VERSION};
use hashi_net::client::{ClientError, PeerConnection};
use hashi_net::discovery::{Announcement, Discovery, DiscoveryEvent, LocalAnnouncement};
use hashi_net::interfaces::{LocalInterface, is_local_peer, list_interfaces};
use hashi_net::netwatch::{self, NetEvent};
use hashi_net::server::{self, ConnectionRegistry, ServerLimits, ServerParams};
use hashi_security::identity::IdentityError;
use hashi_security::tls::TlsSetupError;
use hashi_security::trust::TrustError;
use hashi_security::{Identity, InstanceId, TlsIdentity, TrustStore};
use http::Method;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;

use crate::api::{self, Hello};
use crate::control;
use crate::pairing::{self, PairingState};
use crate::shares::Shares;
use crate::state::{Peer, State};
use crate::transfers::{self, Transfers};

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error(transparent)]
    Core(#[from] hashi_core::Error),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Tls(#[from] TlsSetupError),
    #[error(transparent)]
    Trust(#[from] TrustError),
    #[error("Hashi est déjà en cours d'exécution pour cet utilisateur ({0})")]
    AlreadyRunning(PathBuf),
    #[error("le port TCP {0} est déjà utilisé par un autre programme ; choisir un autre port dans config.toml")]
    PortInUse(u16),
    #[error("{context} : {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
}

fn io_err(context: impl Into<String>) -> impl FnOnce(std::io::Error) -> EngineError {
    let context = context.into();
    move |source| EngineError::Io { context, source }
}

pub(crate) struct Shared {
    pub id: InstanceId,
    pub hostname: String,
    pub port: u16,
    pub config: Config,
    pub interfaces: Arc<RwLock<Vec<LocalInterface>>>,
    pub state: RwLock<State>,
    pub events: broadcast::Sender<Event>,
    pub discovery: Mutex<Option<Discovery>>,
    pub tls: TlsIdentity,
    pub trust: RwLock<TrustStore>,
    /// Connexions entrantes (fermées à la révocation).
    pub registry: ConnectionRegistry,
    /// Connexions sortantes, une par pair.
    pub conns: tokio::sync::Mutex<HashMap<InstanceId, Arc<PeerConnection>>>,
    pub pairing: Mutex<PairingState>,
    pub shares: RwLock<Shares>,
    pub transfers: Transfers,
    pub reach_limiter: Mutex<crate::diag::ReachLimiter>,
    /// Blocage déjà signalé depuis le dernier changement de réseau.
    pub firewall_warned: std::sync::atomic::AtomicBool,
    pub notifications: std::sync::atomic::AtomicBool,
    pub config_file: PathBuf,
    pub shutdown: watch::Sender<bool>,
}

impl Shared {
    pub fn emit(&self, event: Event) {
        let _ = self.events.send(event);
    }

    pub fn record_error(&self, message: String) {
        tracing::warn!("{message}");
        if let Ok(mut st) = self.state.write() {
            st.push_error(message.clone());
        }
        self.emit(Event::Error { message });
    }

    pub fn status(&self) -> Status {
        let st = self.state.read().expect("verrou d'état");
        let interfaces = self.interface_summaries();
        Status {
            version: APP_VERSION.to_owned(),
            instance_id: self.id.to_string(),
            hostname: self.hostname.clone(),
            port: self.port,
            server: st.server,
            discovery: st.discovery,
            interfaces,
            peers_online: st.peers.values().filter(|p| p.online).count(),
            trusted_count: self.trust.read().map(|t| t.list().count()).unwrap_or(0),
            recent_errors: st.errors.iter().cloned().collect(),
            notifications: self.notifications.load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    pub fn peers(&self) -> Vec<PeerSummary> {
        let st = self.state.read().expect("verrou d'état");
        st.peer_summaries(|id| self.is_trusted(id))
    }

    pub fn is_trusted(&self, id: &InstanceId) -> bool {
        self.trust.read().map(|t| t.is_trusted(id)).unwrap_or(false)
    }

    /// Nom d'affichage d'un pair : découverte, sinon magasin de confiance, sinon identifiant court.
    pub fn peer_name(&self, id: &InstanceId) -> String {
        if let Some(p) = self.state.read().expect("verrou d'état").peers.get(id) {
            return p.name.clone();
        }
        if let Some(t) = self.trust.read().ok().and_then(|t| t.get(id).cloned()) {
            return t.name;
        }
        format!("hashi-{}", id.short())
    }

    pub fn peer_summary(&self, id: &InstanceId) -> Option<PeerSummary> {
        let trusted = self.is_trusted(id);
        self.state
            .read()
            .expect("verrou d'état")
            .peers
            .get(id)
            .map(|p| p.summary(trusted))
    }

    pub fn trust_add(&self, id: &InstanceId, name: &str) -> Result<(), TrustError> {
        self.trust
            .write()
            .expect("verrou confiance")
            .add(id.clone(), name.to_owned())?;
        tracing::info!(%name, %id, "machine de confiance ajoutée");
        if let Some(peer) = self.peer_summary(id) {
            self.emit(Event::PeerUpdated { peer });
        }
        Ok(())
    }

    pub fn trusted(&self) -> Vec<TrustedSummary> {
        let st = self.state.read().expect("verrou d'état");
        let trust = self.trust.read().expect("verrou confiance");
        trust
            .list()
            .map(|(id, t)| {
                let peer = st.peers.get(id);
                TrustedSummary {
                    instance_id: id.to_string(),
                    name: peer.map_or_else(|| t.name.clone(), |p| p.name.clone()),
                    paired_at: t.paired_at,
                    online: peer.is_some_and(|p| p.online),
                }
            })
            .collect()
    }

    /// Révocation : retrait du magasin, fermeture immédiate des connexions, abandon des appairages.
    pub async fn revoke(&self, id: &InstanceId) -> Result<bool, TrustError> {
        let removed = self.trust.write().expect("verrou confiance").remove(id)?;
        let Some(t) = removed else { return Ok(false) };
        let closed = self.registry.close_peer(id);
        if let Some(c) = self.conns.lock().await.remove(id) {
            c.close();
        }
        self.pairing.lock().expect("verrou appairage").abort_peer(id);
        tracing::info!(name = %t.name, %id, closed, "autorisation révoquée");
        self.emit(Event::TrustRevoked {
            instance_id: id.to_string(),
            name: t.name,
        });
        if let Some(peer) = self.peer_summary(id) {
            self.emit(Event::PeerUpdated { peer });
        }
        Ok(true)
    }

    pub fn emit_finished(&self, session: &str, peer: &InstanceId, name: &str, success: bool, message: String) {
        if success {
            tracing::info!(%name, "appairage réussi");
        } else {
            tracing::info!(%name, %message, "appairage non abouti");
        }
        self.emit(Event::PairingFinished {
            session: session.to_owned(),
            instance_id: peer.to_string(),
            name: name.to_owned(),
            success,
            message,
        });
    }

    /// Connexion sortante vers un pair découvert, réutilisée tant qu'elle est ouverte.
    pub async fn connection(&self, id: &InstanceId) -> Result<Arc<PeerConnection>, ClientError> {
        {
            let mut conns = self.conns.lock().await;
            if let Some(c) = conns.get(id)
                && !c.is_closed()
            {
                return Ok(Arc::clone(c));
            }
            conns.remove(id);
        }
        let candidates = self.candidates(id);
        if candidates.is_empty() {
            return Err(ClientError::NoAddress);
        }
        // Poignée de main hors verrou : une machine lente ne bloque pas les autres.
        let conn = Arc::new(PeerConnection::connect(&self.tls, id, &candidates).await?);
        let mut conns = self.conns.lock().await;
        if let Some(existing) = conns.get(id)
            && !existing.is_closed()
        {
            return Ok(Arc::clone(existing));
        }
        conns.insert(id.clone(), Arc::clone(&conn));
        Ok(conn)
    }

    /// Requête vers un pair ; en cas de connexion rompue (fermée par le pair, réseau changé),
    /// une seule nouvelle tentative avec une connexion neuve.
    pub async fn call(
        &self,
        id: &InstanceId,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        timeout: Duration,
        max_response: usize,
    ) -> Result<(http::StatusCode, bytes::Bytes), ClientError> {
        let conn = self.connection(id).await?;
        match conn
            .call(method.clone(), path, body.clone(), timeout, max_response)
            .await
        {
            Err(ClientError::Http(e)) => {
                tracing::debug!(peer = %id, "connexion rompue ({e}), nouvelle tentative");
                self.drop_connection(id).await;
                self.connection(id)
                    .await?
                    .call(method, path, body, timeout, max_response)
                    .await
            }
            r => r,
        }
    }

    /// Adresses annoncées par mDNS pour cette identité, filtrées sur les réseaux locaux.
    pub fn candidates(&self, id: &InstanceId) -> Vec<SocketAddr> {
        let Some((addrs, port)) = self
            .state
            .read()
            .expect("verrou d'état")
            .peers
            .get(id)
            .map(|p| (p.addresses.clone(), p.port))
        else {
            return Vec::new();
        };
        let ifs = self.interfaces.read().expect("verrou interfaces");
        candidate_addrs(&addrs, port, &ifs)
    }

    /// Active ou désactive les notifications et l'enregistre dans `config.toml`.
    pub fn set_notifications(&self, enabled: bool) -> Result<(), String> {
        let mut cfg = Config::load(&self.config_file).map_err(|e| e.to_string())?;
        cfg.notifications = enabled;
        cfg.save(&self.config_file).map_err(|e| e.to_string())?;
        self.notifications.store(enabled, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }

    async fn drop_connection(&self, id: &InstanceId) {
        if let Some(c) = self.conns.lock().await.remove(id) {
            c.close();
        }
    }

    fn interface_summaries(&self) -> Vec<InterfaceSummary> {
        self.interfaces
            .read()
            .map(|ifs| ifs.iter().map(LocalInterface::summary).collect())
            .unwrap_or_default()
    }

    pub fn request_shutdown(&self) {
        self.shutdown.send_replace(true);
    }
}

/// Accès partageable au moteur pour l'intégration au bureau (notifications, zone de notification).
#[derive(Clone)]
pub struct EngineHandle(Arc<Shared>);

impl EngineHandle {
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.0.events.subscribe()
    }

    pub fn notifications_enabled(&self) -> bool {
        self.0.notifications.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn request_shutdown(&self) {
        self.0.request_shutdown();
    }

    /// Transferts en cours (pour l'infobulle de la zone de notification).
    pub fn active_transfers(&self) -> usize {
        crate::transfers::list(&self.0)
            .iter()
            .filter(|t| !t.state.is_finished())
            .count()
    }
}

/// Moteur en cours d'exécution.
pub struct Engine {
    shared: Arc<Shared>,
    socket_path: PathBuf,
    tasks: Vec<JoinHandle<()>>,
}

impl Engine {
    /// Démarre toutes les briques. Échoue explicitement si une instance tourne déjà ou si le port est pris.
    pub async fn start(paths: Paths, config: Config) -> Result<Self, EngineError> {
        paths.ensure()?;
        let socket_path = paths.control_socket();
        if control::is_engine_running(&socket_path).await {
            return Err(EngineError::AlreadyRunning(socket_path));
        }
        let (identity, created) = Identity::load_or_create(&paths.identity_file())?;
        let id = identity.id().clone();
        let tls = TlsIdentity::new(&identity)?;
        drop(identity);
        let server_tls = tls.server_config()?;
        let trust = TrustStore::load(&paths.trust_file())?;
        // Les dossiers internes de Hashi (clé privée, configuration) ne sont jamais partageables.
        let private = vec![
            paths.config_dir.clone(),
            paths.data_dir.clone(),
            paths.runtime_dir.clone(),
        ];
        let (shares, shares_problem) = Shares::load(paths.shares_file(), private);
        let hostname = hashi_net::hostname();
        tracing::info!(%id, %hostname, created, "identité chargée");

        let interfaces = list_interfaces(&config.network).map_err(io_err("lecture des interfaces réseau"))?;
        let allowed = allowed_names(&interfaces);
        if allowed.is_empty() {
            tracing::warn!("aucune interface réseau autorisée : Hashi reste invisible sur le réseau");
        }
        let port = config.port;
        let listener = bind_listener(port).await?;

        let (shutdown, shutdown_rx) = watch::channel(false);
        let notifications = config.notifications;
        let shared = Arc::new(Shared {
            id: id.clone(),
            hostname: hostname.clone(),
            port,
            config,
            interfaces: Arc::new(RwLock::new(interfaces)),
            state: RwLock::new(State::default()),
            events: broadcast::channel(256).0,
            discovery: Mutex::new(None),
            tls,
            trust: RwLock::new(trust),
            registry: ConnectionRegistry::default(),
            conns: tokio::sync::Mutex::new(HashMap::new()),
            pairing: Mutex::new(PairingState::default()),
            shares: RwLock::new(shares),
            transfers: Transfers::default(),
            reach_limiter: Mutex::new(crate::diag::ReachLimiter::default()),
            firewall_warned: std::sync::atomic::AtomicBool::new(false),
            notifications: std::sync::atomic::AtomicBool::new(notifications),
            config_file: paths.config_file(),
            shutdown,
        });
        if let Some(msg) = shares_problem {
            shared.record_error(msg);
        }
        let mut tasks = Vec::new();
        tasks.push(tokio::spawn(transfers::ticker(
            Arc::clone(&shared),
            shutdown_rx.clone(),
        )));

        // Serveur HTTPS (TLS 1.3 mutuel, HTTP/2).
        shared.state.write().expect("verrou d'état").server = ServiceState::Running;
        let params = ServerParams {
            tls: server_tls,
            router: api::router(Arc::clone(&shared)),
            interfaces: Arc::clone(&shared.interfaces),
            registry: shared.registry.clone(),
            limits: ServerLimits::default(),
        };
        tasks.push(tokio::spawn({
            let shared = Arc::clone(&shared);
            let rx = shutdown_rx.clone();
            async move {
                server::serve(listener, params, rx).await;
                shared.state.write().expect("verrou d'état").server = ServiceState::Stopped;
            }
        }));

        // Expiration des demandes d'appairage.
        tasks.push(tokio::spawn({
            let shared = Arc::clone(&shared);
            let mut rx = shutdown_rx.clone();
            async move {
                let mut tick = tokio::time::interval(Duration::from_secs(5));
                loop {
                    tokio::select! {
                        _ = tick.tick() => pairing::expire(&shared),
                        _ = crate::stopped(&mut rx) => break,
                    }
                }
            }
        }));

        // Découverte.
        let local = LocalAnnouncement {
            instance_id: id,
            hostname,
            port,
        };
        match Discovery::start(&local, allowed) {
            Ok((discovery, events)) => {
                tracing::info!(name = discovery.fullname(), "annonce mDNS active");
                *shared.discovery.lock().expect("verrou découverte") = Some(discovery);
                shared.state.write().expect("verrou d'état").discovery = ServiceState::Running;
                tasks.push(tokio::spawn(discovery_loop(
                    Arc::clone(&shared),
                    events,
                    shutdown_rx.clone(),
                )));
            }
            Err(e) => {
                shared.state.write().expect("verrou d'état").discovery = ServiceState::Failed;
                shared.record_error(format!("découverte indisponible : {e}"));
            }
        }

        // Surveillance réseau.
        match netwatch::spawn() {
            Ok(events) => tasks.push(tokio::spawn(netwatch_loop(
                Arc::clone(&shared),
                events,
                shutdown_rx.clone(),
            ))),
            Err(e) => shared.record_error(format!("surveillance des changements réseau indisponible : {e}")),
        }

        // Socket de contrôle local.
        let ctl = control::bind(&socket_path)?;
        tasks.push(tokio::spawn(control::serve(ctl, Arc::clone(&shared), shutdown_rx)));

        tracing::info!(port, socket = %socket_path.display(), "moteur Hashi démarré");
        Ok(Self {
            shared,
            socket_path,
            tasks,
        })
    }

    pub fn instance_id(&self) -> &InstanceId {
        &self.shared.id
    }

    pub fn status(&self) -> Status {
        self.shared.status()
    }

    pub fn peers(&self) -> Vec<PeerSummary> {
        self.shared.peers()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.shared.events.subscribe()
    }

    pub fn trusted(&self) -> Vec<TrustedSummary> {
        self.shared.trusted()
    }

    /// Démarre un appairage ; retourne le code à comparer.
    pub async fn pair(&self, peer: &InstanceId) -> Result<hashi_core::control::PairingRequest, String> {
        pairing::initiate(&self.shared, peer.clone()).await
    }

    /// Décision locale sur une demande d'appairage.
    pub fn respond_pairing(&self, session: &str, accept: bool) -> Result<(), String> {
        pairing::respond(&self.shared, session, accept)
    }

    /// Retire la confiance ; `Ok(false)` si la machine n'était pas de confiance.
    pub async fn revoke(&self, peer: &InstanceId) -> Result<bool, String> {
        self.shared.revoke(peer).await.map_err(|e| e.to_string())
    }

    /// Test de connectivité authentifié vers un pair (requête protégée). Retourne la latence.
    pub async fn check_peer(&self, peer: &InstanceId) -> Result<Duration, String> {
        let start = Instant::now();
        let (status, _) = self
            .shared
            .call(peer, Method::GET, "/v1/ping", None, Duration::from_secs(5), 64)
            .await
            .map_err(|e| e.to_string())?;
        match status {
            s if s.is_success() => Ok(start.elapsed()),
            http::StatusCode::FORBIDDEN => Err("accès refusé : machine non autorisée (403)".into()),
            s => Err(format!("réponse {s}")),
        }
    }

    /// Demande l'arrêt (équivalent de la commande `shutdown`).
    pub fn request_shutdown(&self) {
        self.shared.request_shutdown();
    }

    /// Attend une demande d'arrêt.
    pub async fn wait_for_shutdown_request(&self) {
        let mut rx = self.shared.shutdown.subscribe();
        let _ = rx.wait_for(|s| *s).await;
    }

    /// Arrêt propre : retrait de l'annonce mDNS, arrêt du serveur, suppression du socket.
    /// Requête du protocole de contrôle, traitée comme si elle venait du socket local
    /// (sauf `Watch`, voir [`Engine::subscribe`]).
    pub async fn request(&self, req: hashi_core::control::Request) -> hashi_core::control::Response {
        control::dispatch(&self.shared, req).await
    }

    pub fn handle(&self) -> EngineHandle {
        EngineHandle(Arc::clone(&self.shared))
    }

    /// Les notifications du bureau sont-elles activées ?
    pub fn notifications_enabled(&self) -> bool {
        self.shared.notifications.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub async fn shutdown(self) {
        self.shared.emit(Event::ShuttingDown);
        transfers::cancel_all(&self.shared);
        self.shared.request_shutdown();
        let discovery = self.shared.discovery.lock().expect("verrou découverte").take();
        if let Some(d) = discovery {
            let _ = tokio::task::spawn_blocking(move || d.shutdown()).await;
        }
        for t in self.tasks {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), t).await;
        }
        for (_, c) in self.shared.conns.lock().await.drain() {
            c.close();
        }
        let _ = std::fs::remove_file(&self.socket_path);
        tracing::info!("moteur Hashi arrêté");
    }
}

fn allowed_names(interfaces: &[LocalInterface]) -> HashSet<String> {
    interfaces
        .iter()
        .filter(|i| i.allowed)
        .map(|i| i.name.clone())
        .collect()
}

/// Durée pendant laquelle un port occupé est réessayé (connexion sortante en TIME_WAIT : 60 s sous Linux).
const PORT_RETRY: std::time::Duration = std::time::Duration::from_secs(65);

async fn bind_listener(port: u16) -> Result<TcpListener, EngineError> {
    let deadline = Instant::now() + PORT_RETRY;
    let mut warned = false;
    loop {
        match try_bind(port).await {
            Err(e)
                if e.kind() == std::io::ErrorKind::AddrInUse
                    && Instant::now() < deadline
                    && !port_has_listener(port) =>
            {
                if !warned {
                    tracing::warn!(
                        port,
                        "port occupé, nouvelle tentative pendant 60 s (connexion récente en cours de fermeture ?)"
                    );
                    warned = true;
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            Ok(l) => return Ok(l),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => return Err(EngineError::PortInUse(port)),
            Err(e) => {
                return Err(EngineError::Io {
                    context: format!("écoute sur le port {port}"),
                    source: e,
                });
            }
        }
    }
}

/// Un programme écoute-t-il déjà sur ce port TCP ? (`/proc/net/tcp*`, état 0A = LISTEN)
fn port_has_listener(port: u16) -> bool {
    ["/proc/net/tcp", "/proc/net/tcp6"].iter().any(|f| {
        std::fs::read_to_string(f)
            .map(|text| proc_net_has_listener(&text, port))
            .unwrap_or(false)
    })
}

fn proc_net_has_listener(text: &str, port: u16) -> bool {
    text.lines().skip(1).any(|line| {
        let mut cols = line.split_whitespace();
        let local = cols.nth(1);
        let state = cols.nth(1);
        let local_port = local
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| u16::from_str_radix(p, 16).ok());
        local_port == Some(port) && state == Some("0A")
    })
}

/// Double pile IPv6/IPv4 si possible, sinon IPv4 seul.
async fn try_bind(port: u16) -> std::io::Result<TcpListener> {
    match TcpListener::bind(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port))).await {
        Err(e) if e.kind() != std::io::ErrorKind::AddrInUse => {
            TcpListener::bind(SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port))).await
        }
        r => r,
    }
}

async fn discovery_loop(
    shared: Arc<Shared>,
    mut events: mpsc::Receiver<DiscoveryEvent>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let event = tokio::select! {
            e = events.recv() => match e { Some(e) => e, None => break },
            _ = crate::stopped(&mut stop) => break,
        };
        match event {
            DiscoveryEvent::Resolved(a) => on_resolved(&shared, a),
            DiscoveryEvent::Removed { fullname } => on_removed(&shared, &fullname),
            DiscoveryEvent::Invalid { fullname, reason } => {
                tracing::debug!(%fullname, %reason, "annonce mDNS ignorée");
            }
        }
    }
}

fn on_resolved(shared: &Arc<Shared>, a: Announcement) {
    if a.instance_id == shared.id {
        return;
    }
    let mut st = shared.state.write().expect("verrou d'état");
    // Une même identité peut changer de nom d'instance (renommage de la machine).
    if let Some(old) = st.peers.get(&a.instance_id).map(|p| p.fullname.clone())
        && old != a.fullname
    {
        st.by_fullname.remove(&old);
    }
    st.by_fullname.insert(a.fullname.clone(), a.instance_id.clone());
    let (is_new, needs_check) = match st.peers.get_mut(&a.instance_id) {
        Some(p) => {
            let changed = p.addresses != a.addresses || p.port != a.port;
            let was_online = p.online;
            p.fullname = a.fullname;
            p.addresses = a.addresses;
            p.port = a.port;
            p.protocol_version = a.protocol_version;
            p.online = true;
            p.last_seen = Instant::now();
            if !was_online {
                p.name = a.name;
            }
            (!was_online, !p.verifying && (changed || !p.reachable))
        }
        None => {
            st.peers.insert(
                a.instance_id.clone(),
                Peer {
                    id: a.instance_id.clone(),
                    fullname: a.fullname,
                    name: a.name,
                    addresses: a.addresses,
                    port: a.port,
                    protocol_version: a.protocol_version,
                    online: true,
                    reachable: false,
                    verifying: false,
                    last_seen: Instant::now(),
                    inbound: None,
                    inbound_checking: false,
                },
            );
            (true, true)
        }
    };
    let trusted = shared.is_trusted(&a.instance_id);
    let summary = st.peers[&a.instance_id].summary(trusted);
    drop(st);
    if is_new {
        tracing::info!(name = %summary.name, id = %summary.instance_id, "machine découverte");
        shared.emit(Event::PeerUp { peer: summary });
    }
    if needs_check {
        spawn_verify(shared, a.instance_id, true);
    }
}

fn on_removed(shared: &Arc<Shared>, fullname: &str) {
    let mut st = shared.state.write().expect("verrou d'état");
    let Some(id) = st.by_fullname.get(fullname).cloned() else {
        return;
    };
    let Some(p) = st.peers.get_mut(&id) else { return };
    if !p.online {
        return;
    }
    p.online = false;
    p.reachable = false;
    let name = p.name.clone();
    drop(st);
    tracing::info!(%name, %id, "machine partie");
    shared.emit(Event::PeerDown {
        instance_id: id.to_string(),
        name,
    });
}

/// Adresses à essayer pour joindre un pair : IPv4 d'abord, sans lien local IPv6 (portée requise).
fn candidate_addrs(addresses: &[IpAddr], port: u16, interfaces: &[LocalInterface]) -> Vec<SocketAddr> {
    let mut v: Vec<IpAddr> = addresses
        .iter()
        .copied()
        .filter(|ip| match ip {
            IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 != 0xfe80,
            IpAddr::V4(_) => true,
        })
        .filter(|ip| is_local_peer(*ip, interfaces))
        .collect();
    v.sort_by_key(|ip| ip.is_ipv6());
    v.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
}

/// Vérifie l'identité d'un pair : connexion TLS épinglée sur l'identifiant annoncé, puis `hello`.
fn spawn_verify(shared: &Arc<Shared>, id: InstanceId, reconnect: bool) {
    {
        let mut st = shared.state.write().expect("verrou d'état");
        let Some(p) = st.peers.get_mut(&id) else { return };
        if p.verifying {
            return;
        }
        p.verifying = true;
    }
    let shared = Arc::clone(shared);
    tokio::spawn(async move {
        if reconnect {
            shared.drop_connection(&id).await;
        }
        let outcome = fetch_hello(&shared, &id).await;
        enum After {
            Verified,
            Incompatible(String),
            Unreachable {
                was_online: bool,
                name: String,
                error: String,
            },
        }
        let after = {
            let mut st = shared.state.write().expect("verrou d'état");
            let Some(p) = st.peers.get_mut(&id) else { return };
            p.verifying = false;
            match outcome {
                Ok(h) if h.instance_id == id.as_str() && h.protocol_version == p.protocol_version => {
                    let name = hashi_net::discovery::sanitize_name(&h.name);
                    if !name.is_empty() {
                        p.name = name;
                    }
                    p.reachable = true;
                    p.online = true;
                    p.last_seen = Instant::now();
                    tracing::info!(name = %p.name, trusts_us = h.trusts_you, "identité vérifiée par TLS");
                    After::Verified
                }
                Ok(h) => {
                    p.reachable = false;
                    After::Incompatible(format!(
                        "{} : version de protocole incompatible ({} au lieu de {PROTOCOL_VERSION})",
                        h.name, h.protocol_version
                    ))
                }
                Err(error) => {
                    let was_online = p.online;
                    p.reachable = false;
                    p.online = false;
                    After::Unreachable {
                        was_online,
                        name: p.name.clone(),
                        error,
                    }
                }
            }
        };
        match after {
            After::Verified => {
                if let Some(peer) = shared.peer_summary(&id) {
                    shared.emit(Event::PeerUpdated { peer });
                }
                crate::diag::spawn_inbound_check(&shared, id);
            }
            After::Incompatible(msg) => shared.record_error(msg),
            After::Unreachable {
                was_online,
                name,
                error,
            } => {
                shared.drop_connection(&id).await;
                shared.record_error(format!("{name} injoignable : {error}"));
                if was_online {
                    shared.emit(Event::PeerDown {
                        instance_id: id.to_string(),
                        name,
                    });
                }
            }
        }
    });
}

async fn fetch_hello(shared: &Arc<Shared>, id: &InstanceId) -> Result<Hello, String> {
    let (status, body) = shared
        .call(id, Method::GET, "/v1/hello", None, Duration::from_secs(5), 4096)
        .await
        .map_err(|e| e.to_string())?;
    if !status.is_success() {
        return Err(format!("réponse {status}"));
    }
    serde_json::from_slice(&body).map_err(|e| format!("réponse invalide : {e}"))
}

async fn netwatch_loop(shared: Arc<Shared>, mut events: mpsc::Receiver<NetEvent>, mut stop: watch::Receiver<bool>) {
    loop {
        let event = tokio::select! {
            e = events.recv() => match e { Some(e) => e, None => break },
            _ = crate::stopped(&mut stop) => break,
        };
        match event {
            NetEvent::InterfacesChanged => refresh_interfaces(&shared),
            NetEvent::Resumed { slept_secs } => {
                tracing::info!(slept_secs, "reprise après veille détectée");
                crate::diag::reset_inbound(&shared);
                refresh_interfaces(&shared);
                if let Some(d) = shared.discovery.lock().expect("verrou découverte").as_ref()
                    && let Err(e) = d.reannounce()
                {
                    shared.record_error(format!("réannonce mDNS impossible : {e}"));
                }
                let ids: Vec<InstanceId> = {
                    let mut st = shared.state.write().expect("verrou d'état");
                    st.peers
                        .values_mut()
                        .filter(|p| p.online)
                        .map(|p| {
                            p.reachable = false;
                            p.id.clone()
                        })
                        .collect()
                };
                for id in ids {
                    spawn_verify(&shared, id, true);
                }
                shared.emit(Event::Resumed { slept_secs });
            }
        }
    }
}

fn refresh_interfaces(shared: &Arc<Shared>) {
    let new = match list_interfaces(&shared.config.network) {
        Ok(v) => v,
        Err(e) => {
            shared.record_error(format!("lecture des interfaces réseau : {e}"));
            return;
        }
    };
    let changed = {
        let mut ifs = shared.interfaces.write().expect("verrou interfaces");
        let changed = *ifs != new;
        *ifs = new.clone();
        changed
    };
    if !changed {
        return;
    }
    crate::diag::reset_inbound(shared);
    if let Some(d) = shared.discovery.lock().expect("verrou découverte").as_ref() {
        d.set_allowed(allowed_names(&new));
    }
    let summaries: Vec<_> = new.iter().map(LocalInterface::summary).collect();
    tracing::info!(
        interfaces = ?summaries.iter().filter(|s| s.allowed).map(|s| (&s.name, &s.addresses)).collect::<Vec<_>>(),
        "réseau modifié"
    );
    shared.emit(Event::NetworkChanged { interfaces: summaries });
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashi_net::interfaces::{IfAddress, InterfaceKind};

    #[test]
    fn proc_net_listener_detection() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:BAAD 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1
   1: 4C01A8C0:BAAE 2F206812:01BB 06 00000000:00000000 03:00000000 00000000     0        0 0 3";
        assert!(proc_net_has_listener(text, 0xBAAD));
        assert!(!proc_net_has_listener(text, 0xBAAE), "TIME_WAIT n'est pas une écoute");
        assert!(!proc_net_has_listener(text, 80));
    }

    #[test]
    fn candidates_prefer_ipv4_and_skip_foreign_and_link_local() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let ifs = vec![LocalInterface {
            name: "ens18".into(),
            kind: InterfaceKind::Ethernet,
            allowed: true,
            addresses: vec![
                IfAddress {
                    ip: ip("192.168.1.76"),
                    prefix_len: 24,
                },
                IfAddress {
                    ip: ip("fdae::1"),
                    prefix_len: 64,
                },
            ],
        }];
        let addrs = [ip("fdae::2"), ip("fe80::2"), ip("10.0.0.2"), ip("192.168.1.78")];
        let c = candidate_addrs(&addrs, 29821, &ifs);
        assert_eq!(
            c,
            vec![
                SocketAddr::new(ip("192.168.1.78"), 29821),
                SocketAddr::new(ip("fdae::2"), 29821)
            ]
        );
    }
}
