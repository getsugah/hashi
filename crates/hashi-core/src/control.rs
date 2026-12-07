//! Protocole de contrôle local entre le moteur et ses clients (interface, CLI).
//!
//! Transport : socket Unix dans `$XDG_RUNTIME_DIR/hashi/ctl`, une requête JSON par ligne,
//! une ou plusieurs réponses JSON par ligne. Seul l'utilisateur propriétaire est accepté.

use serde::{Deserialize, Serialize};

/// Taille maximale d'une ligne de requête.
pub const MAX_REQUEST_LINE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    Peers,
    /// Flux d'événements jusqu'à la déconnexion.
    Watch,
    /// Arrêt complet du moteur.
    Shutdown,
    /// Demande d'appairage vers une machine découverte. Réponse : `Pairing` (code à comparer).
    Pair {
        instance_id: String,
    },
    /// Décision de l'utilisateur sur une demande d'appairage (entrante ou sortante).
    PairRespond {
        session: String,
        accept: bool,
    },
    /// Machines de confiance.
    Trusted,
    /// Retire la confiance accordée à une machine.
    Revoke {
        instance_id: String,
    },
    /// Partages locaux et dossier de réception.
    Shares,
    /// Nouveau partage (lecture seule sauf `writable`).
    ShareAdd {
        path: String,
        name: Option<String>,
        #[serde(default)]
        writable: bool,
    },
    ShareUpdate {
        id: String,
        name: Option<String>,
        writable: Option<bool>,
        enabled: Option<bool>,
    },
    /// Retire un partage ; le contenu du dossier n'est jamais touché.
    ShareRemove {
        id: String,
    },
    SetInbox {
        path: String,
    },
    /// Partages d'une machine de confiance.
    RemoteShares {
        instance_id: String,
    },
    RemoteList {
        instance_id: String,
        share: String,
        #[serde(default)]
        path: String,
    },
    RemoteMkdir {
        instance_id: String,
        share: String,
        path: String,
    },
    RemoteRename {
        instance_id: String,
        share: String,
        from: String,
        to: String,
    },
    RemoteDelete {
        instance_id: String,
        share: String,
        path: String,
    },
    /// Téléchargement d'un fichier ou d'un dossier distant vers `dest` (dossier local existant).
    Download {
        instance_id: String,
        share: String,
        path: String,
        dest: String,
    },
    /// Envoi de fichiers ou de dossiers locaux dans le dossier `dir` d'un partage distant.
    Upload {
        instance_id: String,
        share: String,
        #[serde(default)]
        dir: String,
        paths: Vec<String>,
    },
    /// Envoi direct vers le dossier de réception d'une machine de confiance.
    Send {
        instance_id: String,
        paths: Vec<String>,
    },
    Transfers,
    CancelTransfer {
        id: u64,
    },
    /// Diagnostic réseau complet (pare-feu, réseaux, machines, rapport anonymisé).
    Diagnostic,
    /// Test de connectivité dans les deux sens avec une machine découverte.
    TestConnectivity {
        instance_id: String,
    },
    SetNotifications {
        enabled: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Status(Status),
    Peers { peers: Vec<PeerSummary> },
    Event(Event),
    Pairing(PairingRequest),
    Trusted { peers: Vec<TrustedSummary> },
    Shares { shares: Vec<ShareSummary>, inbox: String },
    RemoteShares { shares: Vec<RemoteShare> },
    Listing { entries: Vec<FileEntry> },
    Transfer { id: u64 },
    Transfers { transfers: Vec<TransferSummary> },
    Diagnostic(Box<Diagnostic>),
    Connectivity(Connectivity),
    Ok,
    Error { message: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub instance_id: String,
    pub hostname: String,
    pub port: u16,
    pub server: ServiceState,
    pub discovery: ServiceState,
    pub interfaces: Vec<InterfaceSummary>,
    pub peers_online: usize,
    pub trusted_count: usize,
    pub recent_errors: Vec<String>,
    /// Notifications du bureau activées.
    #[serde(default = "yes")]
    pub notifications: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallManager {
    Firewalld,
    Ufw,
    Nftables,
    Iptables,
    /// Aucun gestionnaire de pare-feu actif détecté.
    None,
    /// Impossible à déterminer sans privilèges.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallStatus {
    pub manager: FirewallManager,
    /// Zone firewalld de l'interface principale.
    pub zone: Option<String>,
    /// Port TCP de Hashi autorisé (None : inconnu).
    pub port_allowed: Option<bool>,
    /// Découverte mDNS (UDP 5353) autorisée (None : inconnu).
    pub mdns_allowed: Option<bool>,
    /// Explication lisible.
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallCommands {
    pub add: Vec<String>,
    pub remove: Vec<String>,
    pub note: String,
}

/// Les autres machines peuvent-elles joindre celle-ci ? Établi par des tests de rappel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Inbound {
    /// Aucun test possible (aucune autre machine joignable).
    Unknown,
    Ok,
    /// Blocage constaté : ces machines voient Hashi (mDNS) mais ne peuvent pas s'y connecter.
    Blocked {
        peers: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub status: Status,
    pub firewall: FirewallStatus,
    pub commands: Option<FirewallCommands>,
    pub inbound: Inbound,
    pub peers: Vec<PeerSummary>,
    pub trusted: Vec<TrustedSummary>,
    /// Rapport texte anonymisé, à copier.
    pub report: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connectivity {
    pub name: String,
    /// Cet ordinateur joint l'autre (TLS vérifié).
    pub outbound: Result<u64, String>,
    /// L'autre ordinateur joint celui-ci (test de rappel).
    pub inbound: Result<(), String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Running,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceSummary {
    pub name: String,
    pub kind: String,
    pub allowed: bool,
    /// Adresses au format CIDR (`192.168.1.10/24`).
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerSummary {
    pub instance_id: String,
    pub name: String,
    pub addresses: Vec<String>,
    pub port: u16,
    pub protocol_version: u32,
    pub online: bool,
    /// Identité prouvée par une connexion TLS mutuelle (clé correspondant à l'identifiant annoncé).
    pub reachable: bool,
    /// Machine de confiance (appairée).
    pub trusted: bool,
    /// Secondes depuis la dernière information reçue.
    pub last_seen_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingRequest {
    pub session: String,
    pub instance_id: String,
    pub name: String,
    /// Code à 4 chiffres à comparer avec celui affiché sur l'autre machine.
    pub code: String,
    /// Demande reçue d'une autre machine (sinon : initiée ici).
    pub incoming: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedSummary {
    pub instance_id: String,
    pub name: String,
    pub paired_at: u64,
    pub online: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareSummary {
    pub id: String,
    pub name: String,
    pub path: String,
    pub writable: bool,
    pub enabled: bool,
    /// Partage actif et accessible.
    pub active: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteShare {
    pub id: String,
    pub name: String,
    pub writable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    File,
    Dir,
    Symlink,
    /// Fichier incomplet (`.hashi-part`).
    Partial,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub kind: FileKind,
    pub size: u64,
    pub mtime: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferKind {
    Download,
    Upload,
    Send,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Queued,
    /// Inventaire des fichiers en cours.
    Scanning,
    Running,
    Done,
    Failed,
    Cancelled,
}

impl TransferState {
    pub fn is_finished(self) -> bool {
        matches!(self, Self::Done | Self::Failed | Self::Cancelled)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferSummary {
    pub id: u64,
    pub kind: TransferKind,
    pub instance_id: String,
    pub peer_name: String,
    /// Nom affiché (premier élément transféré).
    pub label: String,
    pub state: TransferState,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub files_done: u64,
    pub files_total: u64,
    /// Débit instantané (octets par seconde).
    pub rate: u64,
    /// Temps restant estimé (secondes).
    pub eta_secs: Option<u64>,
    pub elapsed_secs: u64,
    /// Fichier en cours.
    pub current: Option<String>,
    /// Emplacement de destination (dossier local ou chemin distant).
    pub destination: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    PairingRequested {
        request: PairingRequest,
    },
    PairingFinished {
        session: String,
        instance_id: String,
        name: String,
        success: bool,
        message: String,
    },
    TrustRevoked {
        instance_id: String,
        name: String,
    },
    PeerUp {
        peer: PeerSummary,
    },
    PeerDown {
        instance_id: String,
        name: String,
    },
    PeerUpdated {
        peer: PeerSummary,
    },
    NetworkChanged {
        interfaces: Vec<InterfaceSummary>,
    },
    Resumed {
        slept_secs: u64,
    },
    Error {
        message: String,
    },
    SharesChanged,
    /// Une machine voit Hashi sur le réseau mais ne parvient pas à s'y connecter.
    FirewallSuspected {
        message: String,
    },
    TransferUpdated {
        transfer: TransferSummary,
    },
    /// Fichier reçu d'une machine de confiance dans le dossier de réception.
    FileReceived {
        instance_id: String,
        name: String,
        path: String,
        size: u64,
    },
    ShuttingDown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_wire_format() {
        assert_eq!(serde_json::to_string(&Request::Peers).unwrap(), r#"{"cmd":"peers"}"#);
        let r: Request = serde_json::from_str(r#"{"cmd":"shutdown"}"#).unwrap();
        assert_eq!(r, Request::Shutdown);
        assert!(serde_json::from_str::<Request>(r#"{"cmd":"rm -rf"}"#).is_err());
    }

    #[test]
    fn response_roundtrip() {
        let r = Response::Event(Event::Resumed { slept_secs: 42 });
        let s = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<Response>(&s).unwrap(), r);
    }
}
