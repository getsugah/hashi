//! Commandes de diagnostic et d'intégration au bureau.

use std::process::ExitCode;

use hashi_core::control::{FirewallManager, Inbound, Request, Response};

use super::{ask, fail, resolve};
use crate::desktop::autostart;

fn manager_fr(m: FirewallManager) -> &'static str {
    match m {
        FirewallManager::Firewalld => "firewalld",
        FirewallManager::Ufw => "UFW",
        FirewallManager::Nftables => "nftables",
        FirewallManager::Iptables => "iptables",
        FirewallManager::None => "aucun détecté",
        FirewallManager::Unknown => "indéterminable",
    }
}

pub(crate) async fn cmd_diag() -> ExitCode {
    let d = match ask(Request::Diagnostic).await {
        Ok(Response::Diagnostic(d)) => d,
        Ok(Response::Error { message }) => return fail(&message),
        Ok(other) => return fail(&format!("réponse inattendue : {other:?}")),
        Err(e) => return fail(&e),
    };
    println!("Pare-feu : {}", manager_fr(d.firewall.manager));
    println!("  {}", d.firewall.summary);
    match &d.inbound {
        Inbound::Unknown => println!("Connexions entrantes : non testées (aucune autre machine joignable)"),
        Inbound::Ok => println!("Connexions entrantes : fonctionnent"),
        Inbound::Blocked { peers } => println!(
            "Connexions entrantes : BLOQUÉES ({} ne parvient pas à se connecter ici)",
            peers.join(", ")
        ),
    }
    if let Some(c) = &d.commands {
        let blocked = matches!(d.inbound, Inbound::Blocked { .. });
        println!(
            "\n{} :",
            if blocked {
                "Pour autoriser Hashi (à exécuter vous-même)"
            } else {
                "Si nécessaire, pour autoriser Hashi"
            }
        );
        for l in &c.add {
            println!("  {l}");
        }
        println!("Pour retirer cette autorisation :");
        for l in &c.remove {
            println!("  {l}");
        }
        println!("{}", c.note);
    } else if matches!(d.inbound, Inbound::Blocked { .. }) && d.firewall.manager == FirewallManager::None {
        println!(
            "\nAucun pare-feu sur cet ordinateur : le blocage vient sans doute du réseau (isolation des clients Wi-Fi, \
             réseau invité) ou d'un pare-feu non reconnu."
        );
    }
    println!("\n--- Rapport anonymisé ---\n{}", d.report);
    ExitCode::SUCCESS
}

pub(crate) async fn cmd_test(machine: &str) -> ExitCode {
    let peers = match ask(Request::Peers).await {
        Ok(Response::Peers { peers }) => peers,
        Ok(other) => return fail(&format!("réponse inattendue : {other:?}")),
        Err(e) => return fail(&e),
    };
    let peer = match resolve(&peers, machine, |p| (p.name.as_str(), p.instance_id.as_str())) {
        Ok(p) => p.clone(),
        Err(e) => return fail(&e),
    };
    match ask(Request::TestConnectivity {
        instance_id: peer.instance_id,
    })
    .await
    {
        Ok(Response::Connectivity(c)) => {
            match &c.outbound {
                Ok(ms) => println!("✓ cet ordinateur → {} : connexion vérifiée ({ms} ms)", c.name),
                Err(e) => println!("✗ cet ordinateur → {} : {e}", c.name),
            }
            match &c.inbound {
                Ok(()) => println!("✓ {} → cet ordinateur : connexion vérifiée", c.name),
                Err(e) => println!("✗ {} → cet ordinateur : {e}", c.name),
            }
            if c.outbound.is_ok() && c.inbound.is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Ok(Response::Error { message }) => fail(&message),
        Ok(other) => fail(&format!("réponse inattendue : {other:?}")),
        Err(e) => fail(&e),
    }
}

pub(crate) fn cmd_autostart(enable: Option<bool>) -> ExitCode {
    if let Some(on) = enable
        && let Err(e) = autostart::set(on)
    {
        return fail(&e);
    }
    let path = autostart::file().map(|p| p.display().to_string()).unwrap_or_default();
    if autostart::is_enabled() {
        println!("Démarrage automatique : activé ({path})");
    } else {
        println!("Démarrage automatique : désactivé");
    }
    ExitCode::SUCCESS
}

pub(crate) async fn cmd_notifications(on: bool) -> ExitCode {
    match ask(Request::SetNotifications { enabled: on }).await {
        Ok(Response::Status(s)) => {
            println!(
                "Notifications : {}",
                if s.notifications { "activées" } else { "désactivées" }
            );
            ExitCode::SUCCESS
        }
        Ok(Response::Error { message }) => fail(&message),
        Ok(other) => fail(&format!("réponse inattendue : {other:?}")),
        Err(e) => fail(&e),
    }
}
