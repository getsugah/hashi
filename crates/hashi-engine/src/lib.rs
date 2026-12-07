//! Moteur Hashi : orchestre l'identité, le serveur, la découverte, la surveillance réseau
//! les partages, les transferts et le socket de contrôle local.

mod api;
pub mod control;
mod diag;
mod engine;
mod files;
mod pairing;
mod shares;
mod state;
mod stream;
mod transfers;

pub use engine::{Engine, EngineError, EngineHandle};

/// Attend la demande d'arrêt sans conserver de référence non `Send`.
pub(crate) async fn stopped(rx: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = rx.wait_for(|s| *s).await;
}
