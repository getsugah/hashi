//! Détection du gestionnaire de pare-feu actif, sans privilèges et sans rien modifier.
//!
//! Ordre : firewalld (D-Bus système), UFW, nftables, iptables. nftables et iptables servent aussi
//! de moteurs aux deux premiers : seul le gestionnaire le plus spécifique est retenu. Quand l'état
//! réel ne peut pas être lu, il reste « inconnu » plutôt que deviné.

use std::path::Path;
use std::time::Duration;

use hashi_core::control::{FirewallManager, FirewallStatus};

const FIREWALLD: &str = "org.fedoraproject.FirewallD1";
const FIREWALLD_PATH: &str = "/org/fedoraproject/FirewallD1";
const FIREWALLD_ZONE: &str = "org.fedoraproject.FirewallD1.zone";
const DBUS_TIMEOUT: Duration = Duration::from_secs(3);

/// État d'une unité systemd : `Some(actif)`, `None` si systemd est indisponible.
fn unit_active(unit: &str) -> Option<bool> {
    let status = std::process::Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?;
    // 0 : actif ; 3 et 4 : inactif ou inconnu ; autre : systemd ne répond pas.
    match status.code() {
        Some(0) => Some(true),
        Some(_) if Path::new("/run/systemd/system").exists() => Some(false),
        _ => None,
    }
}

/// `ENABLED=yes` dans la configuration d'UFW (lisible sans privilèges).
pub fn ufw_enabled_in(conf: &str) -> bool {
    conf.lines()
        .map(str::trim)
        .any(|l| l.replace(' ', "").eq_ignore_ascii_case("ENABLED=yes"))
}

struct FirewalldInfo {
    zone: Option<String>,
    port_allowed: Option<bool>,
    mdns_allowed: Option<bool>,
}

async fn firewalld(interface: Option<&str>, port: u16) -> Result<Option<FirewalldInfo>, zbus::Error> {
    let conn = zbus::Connection::system().await?;
    let dbus = zbus::fdo::DBusProxy::new(&conn).await?;
    let name = zbus::names::BusName::try_from(FIREWALLD).map_err(zbus::Error::from)?;
    if !dbus.name_has_owner(name).await? {
        return Ok(None);
    }
    async fn call<B, R>(conn: &zbus::Connection, iface: &str, method: &str, body: &B) -> Option<R>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
        R: for<'d> serde::Deserialize<'d> + zbus::zvariant::Type,
    {
        let reply = conn
            .call_method(Some(FIREWALLD), FIREWALLD_PATH, Some(iface), method, body)
            .await
            .ok()?;
        reply.body().deserialize::<R>().ok()
    }
    let mut zone: Option<String> = match interface {
        Some(i) => call(&conn, FIREWALLD_ZONE, "getZoneOfInterface", &(i,)).await,
        None => None,
    };
    if zone.as_deref().is_none_or(str::is_empty) {
        zone = call(&conn, FIREWALLD, "getDefaultZone", &()).await;
    }
    let (port_allowed, mdns_allowed) = match zone.as_deref() {
        // La zone « trusted » accepte tout.
        Some("trusted") => (Some(true), Some(true)),
        Some(z) => (
            call(&conn, FIREWALLD_ZONE, "queryPort", &(z, port.to_string(), "tcp")).await,
            call(&conn, FIREWALLD_ZONE, "queryService", &(z, "mdns")).await,
        ),
        None => (None, None),
    };
    Ok(Some(FirewalldInfo {
        zone,
        port_allowed,
        mdns_allowed,
    }))
}

fn status(manager: FirewallManager, summary: impl Into<String>) -> FirewallStatus {
    FirewallStatus {
        manager,
        zone: None,
        port_allowed: None,
        mdns_allowed: None,
        summary: summary.into(),
    }
}

/// Détecte le pare-feu pour l'interface principale et le port TCP de Hashi.
pub async fn detect(interface: Option<&str>, port: u16) -> FirewallStatus {
    match tokio::time::timeout(DBUS_TIMEOUT, firewalld(interface, port)).await {
        Ok(Ok(Some(info))) => {
            let zone_txt = info.zone.clone().unwrap_or_else(|| "inconnue".into());
            let summary = match (info.port_allowed, info.mdns_allowed) {
                (Some(true), Some(true)) => format!("firewalld actif (zone {zone_txt}) : Hashi est autorisé."),
                (Some(false), _) | (_, Some(false)) => format!(
                    "firewalld actif (zone {zone_txt}) : le port de Hashi ou la découverte mDNS ne sont pas autorisés explicitement. \
                     Une règle avancée peut toutefois les autoriser ; seul le test de connectivité le confirme."
                ),
                _ => format!("firewalld actif (zone {zone_txt}) : règles illisibles sans autorisation supplémentaire."),
            };
            return FirewallStatus {
                manager: FirewallManager::Firewalld,
                zone: info.zone,
                port_allowed: info.port_allowed,
                mdns_allowed: info.mdns_allowed,
                summary,
            };
        }
        Ok(Ok(None)) => {}
        Ok(Err(e)) => tracing::debug!("bus système indisponible pour firewalld : {e}"),
        Err(_) => tracing::debug!("firewalld ne répond pas"),
    }
    let units = tokio::task::spawn_blocking(|| {
        let ufw_conf = std::fs::read_to_string("/etc/ufw/ufw.conf").ok();
        (
            unit_active("ufw.service"),
            ufw_conf.as_deref().is_some_and(ufw_enabled_in),
            unit_active("nftables.service"),
            unit_active("iptables.service"),
            unit_active("netfilter-persistent.service"),
        )
    })
    .await;
    let Ok((ufw, ufw_conf, nft, ipt, persistent)) = units else {
        return status(FirewallManager::Unknown, "État du pare-feu indéterminable.");
    };
    // UFW : service actif et activé dans sa configuration (sans systemd : la configuration seule).
    if (ufw == Some(true) || ufw.is_none()) && ufw_conf {
        return status(
            FirewallManager::Ufw,
            "UFW actif. Ses règles ne sont lisibles qu'avec les droits administrateur : l'autorisation de Hashi est inconnue.",
        );
    }
    if nft == Some(true) {
        return status(
            FirewallManager::Nftables,
            "nftables actif. Ses règles ne sont lisibles qu'avec les droits administrateur : l'autorisation de Hashi est inconnue.",
        );
    }
    if ipt == Some(true) || persistent == Some(true) {
        return status(
            FirewallManager::Iptables,
            "iptables actif. Ses règles ne sont lisibles qu'avec les droits administrateur : l'autorisation de Hashi est inconnue.",
        );
    }
    if ufw.is_none() && nft.is_none() {
        return status(
            FirewallManager::Unknown,
            "Gestionnaire de pare-feu indéterminable sur ce système (systemd indisponible).",
        );
    }
    status(
        FirewallManager::None,
        "Aucun gestionnaire de pare-feu actif détecté. Des règles peuvent exister sans gestionnaire (Docker, scripts) ; \
         seul le test de connectivité le confirme.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ufw_conf_parsing() {
        assert!(ufw_enabled_in("# commentaire\nENABLED=yes\nLOGLEVEL=low\n"));
        assert!(ufw_enabled_in("ENABLED = yes"));
        assert!(!ufw_enabled_in("ENABLED=no\n"));
        assert!(!ufw_enabled_in("#ENABLED=yes\n"));
    }

    #[tokio::test]
    async fn detection_never_fails() {
        // Sur la machine de test : un état est toujours rendu, sans privilèges.
        let s = detect(Some("lo"), 29821).await;
        assert!(!s.summary.is_empty());
    }
}
