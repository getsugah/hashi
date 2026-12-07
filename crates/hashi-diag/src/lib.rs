//! Diagnostic réseau : détection du pare-feu (lecture seule), commandes proposées, rapport anonymisé.
//!
//! Hashi ne modifie jamais les règles du pare-feu : il propose des commandes à copier, avec leur
//! retrait, et n'affirme un blocage qu'après un test de connectivité réel (voir `hashi-engine`).

pub mod commands;
pub mod firewall;
pub mod net;
pub mod report;

pub use commands::{CommandContext, commands};
pub use firewall::detect;
pub use report::anonymized_report;

/// Port UDP de la découverte mDNS.
pub const MDNS_PORT: u16 = 5353;
