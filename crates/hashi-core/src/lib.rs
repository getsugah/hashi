//! Types communs, chemins XDG, configuration et protocole de contrôle local de Hashi.

pub mod config;
pub mod control;
pub mod fsutil;
pub mod paths;
pub mod shares;

/// Type de service DNS-SD annoncé par chaque instance.
pub const SERVICE_TYPE: &str = "_hashi._tcp.local.";
/// Version du protocole réseau entre instances.
pub const PROTOCOL_VERSION: u32 = 1;
/// Port TCP par défaut.
pub const DEFAULT_PORT: u16 = 29821;
/// Version de l'application.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Erreurs communes.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("répertoire personnel introuvable : impossible de déterminer les chemins XDG")]
    NoHome,
    #[error("{context} : {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
    #[error("configuration invalide ({path}) : {message}")]
    Config { path: String, message: String },
}

impl Error {
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
