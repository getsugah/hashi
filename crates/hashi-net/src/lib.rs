//! Moteur réseau de Hashi : interfaces, découverte mDNS, surveillance réseau, transport TLS.

pub mod body;
pub mod client;
pub mod discovery;
pub mod interfaces;
pub mod netwatch;
pub mod server;

/// Nom d'hôte de la machine (`uname`), utilisé uniquement pour l'affichage.
pub fn hostname() -> String {
    let uts = rustix::system::uname();
    let name = uts.nodename().to_string_lossy();
    let name = discovery::sanitize_name(&name);
    if name.is_empty() { "linux".to_owned() } else { name }
}
