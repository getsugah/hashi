//! Commandes de partage et de transfert (en attendant l'interface graphique de la phase 4).

use std::path::Path;
use std::process::ExitCode;

use hashi_core::control::{
    Event, FileKind, RemoteShare, Request, Response, TransferKind, TransferState, TransferSummary, TrustedSummary,
};
use hashi_engine::control;

use super::{ask, ask_yes_no, control_path, fail, resolve};
use crate::fmt::{duration, size};

fn unexpected(r: &Response) -> ExitCode {
    match r {
        Response::Error { message } => fail(message),
        other => fail(&format!("réponse inattendue : {other:?}")),
    }
}

fn abs(p: &str) -> Result<String, String> {
    std::path::absolute(Path::new(p))
        .map(|p| p.display().to_string())
        .map_err(|e| format!("{p} : {e}"))
}

// --- Partages locaux ---

fn print_shares(r: &Response) -> ExitCode {
    let Response::Shares { shares, inbox } = r else {
        return unexpected(r);
    };
    if shares.is_empty() {
        println!("Aucun partage. Ajouter un dossier : hashi share add <dossier> [--name NOM] [--rw]");
    }
    for s in shares {
        let mode = if s.writable {
            "lecture et écriture"
        } else {
            "lecture seule"
        };
        let state = match (s.enabled, s.active) {
            (false, _) => "désactivé",
            (true, true) => "actif",
            (true, false) => "inaccessible",
        };
        println!("{:<4} {:<20} {state:<12} {mode:<20} {}", s.id, s.name, s.path);
        if let Some(e) = &s.error {
            println!("       ↳ {e}");
        }
    }
    println!("Dossier de réception : {inbox}");
    ExitCode::SUCCESS
}

pub(crate) async fn cmd_share(args: &[&str]) -> ExitCode {
    let req = match args {
        [] | ["list"] => Request::Shares,
        ["add", rest @ ..] => {
            let (mut path, mut name, mut writable) = (None, None, false);
            let mut it = rest.iter();
            while let Some(a) = it.next() {
                match *a {
                    "--rw" => writable = true,
                    "--name" => name = it.next().map(|s| s.to_string()),
                    p if path.is_none() => path = Some(p),
                    _ => return fail("utilisation : hashi share add <dossier> [--name NOM] [--rw]"),
                }
            }
            let Some(p) = path else {
                return fail("utilisation : hashi share add <dossier> [--name NOM] [--rw]");
            };
            match abs(p) {
                Ok(path) => Request::ShareAdd { path, name, writable },
                Err(e) => return fail(&e),
            }
        }
        ["remove", id] => Request::ShareRemove { id: id.to_string() },
        [action @ ("enable" | "disable" | "ro" | "rw"), id] => Request::ShareUpdate {
            id: id.to_string(),
            name: None,
            writable: match *action {
                "ro" => Some(false),
                "rw" => Some(true),
                _ => None,
            },
            enabled: match *action {
                "enable" => Some(true),
                "disable" => Some(false),
                _ => None,
            },
        },
        ["rename", id, name] => Request::ShareUpdate {
            id: id.to_string(),
            name: Some(name.to_string()),
            writable: None,
            enabled: None,
        },
        _ => return fail("utilisation : hashi share [add|remove|enable|disable|ro|rw|rename] …"),
    };
    match ask(req).await {
        Ok(r) => print_shares(&r),
        Err(e) => fail(&e),
    }
}

pub(crate) async fn cmd_inbox(path: Option<&str>) -> ExitCode {
    let req = match path {
        None => Request::Shares,
        Some(p) => match abs(p) {
            Ok(path) => Request::SetInbox { path },
            Err(e) => return fail(&e),
        },
    };
    match ask(req).await {
        Ok(Response::Shares { inbox, .. }) => {
            println!("Dossier de réception : {inbox}");
            ExitCode::SUCCESS
        }
        Ok(r) => unexpected(&r),
        Err(e) => fail(&e),
    }
}

// --- Machines et partages distants ---

async fn trusted_peer(target: &str) -> Result<TrustedSummary, String> {
    let peers = match ask(Request::Trusted).await? {
        Response::Trusted { peers } => peers,
        other => return Err(format!("réponse inattendue : {other:?}")),
    };
    resolve(&peers, target, |p| (p.name.as_str(), p.instance_id.as_str())).cloned()
}

async fn remote_shares(peer: &TrustedSummary) -> Result<Vec<RemoteShare>, String> {
    match ask(Request::RemoteShares {
        instance_id: peer.instance_id.clone(),
    })
    .await?
    {
        Response::RemoteShares { shares } => Ok(shares),
        Response::Error { message } => Err(message),
        other => Err(format!("réponse inattendue : {other:?}")),
    }
}

/// « Partage/chemin/vers » → (identifiant du partage, chemin relatif).
async fn remote_target(peer: &TrustedSummary, spec: &str) -> Result<(RemoteShare, String), String> {
    let spec = spec.trim_matches('/');
    let (name, path) = spec.split_once('/').unwrap_or((spec, ""));
    let shares = remote_shares(peer).await?;
    let share = shares
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(name) || s.id == name)
        .cloned()
        .ok_or_else(|| {
            let names: Vec<_> = shares.iter().map(|s| s.name.as_str()).collect();
            format!(
                "partage « {name} » introuvable sur {} (partages : {})",
                peer.name,
                names.join(", ")
            )
        })?;
    Ok((share, path.to_owned()))
}

pub(crate) async fn cmd_ls(machine: &str, spec: Option<&str>) -> ExitCode {
    let peer = match trusted_peer(machine).await {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let Some(spec) = spec else {
        return match remote_shares(&peer).await {
            Ok(shares) => {
                if shares.is_empty() {
                    println!("{} ne partage aucun dossier.", peer.name);
                }
                for s in shares {
                    let mode = if s.writable {
                        "lecture et écriture"
                    } else {
                        "lecture seule"
                    };
                    println!("{:<24} {mode}", s.name);
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        };
    };
    let (share, path) = match remote_target(&peer, spec).await {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    match ask(Request::RemoteList {
        instance_id: peer.instance_id.clone(),
        share: share.id,
        path,
    })
    .await
    {
        Ok(Response::Listing { mut entries }) => {
            entries.sort_by_key(|e| (e.kind != FileKind::Dir, e.name.to_lowercase()));
            for e in entries {
                let (kind, sz) = match e.kind {
                    FileKind::Dir => ("dossier", String::new()),
                    FileKind::File => ("", size(e.size)),
                    FileKind::Symlink => ("lien", String::new()),
                    FileKind::Partial => ("incomplet", size(e.size)),
                    FileKind::Other => ("spécial", String::new()),
                };
                println!("{kind:<10} {sz:>10}  {}", e.name);
            }
            ExitCode::SUCCESS
        }
        Ok(r) => unexpected(&r),
        Err(e) => fail(&e),
    }
}

/// mkdir, mv, rm sur un partage distant.
pub(crate) async fn cmd_remote_op(op: &str, machine: &str, spec: &str, to: Option<&str>) -> ExitCode {
    let peer = match trusted_peer(machine).await {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let (share, path) = match remote_target(&peer, spec).await {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    let instance_id = peer.instance_id.clone();
    let req = match (op, to) {
        ("mkdir", None) => Request::RemoteMkdir {
            instance_id,
            share: share.id,
            path,
        },
        ("mv", Some(to)) => Request::RemoteRename {
            instance_id,
            share: share.id,
            from: path,
            to: to.trim_matches('/').to_owned(),
        },
        ("rm", None) => {
            let q = format!(
                "Supprimer définitivement « {path} » sur {} ({}) ?",
                peer.name, share.name
            );
            if !ask_yes_no(q).await {
                println!("Suppression annulée.");
                return ExitCode::SUCCESS;
            }
            Request::RemoteDelete {
                instance_id,
                share: share.id,
                path,
            }
        }
        _ => return fail("commande invalide"),
    };
    match ask(req).await {
        Ok(Response::Ok) => ExitCode::SUCCESS,
        Ok(r) => unexpected(&r),
        Err(e) => fail(&e),
    }
}

// --- Transferts ---

fn progress_line(t: &TransferSummary) -> String {
    let pct = t.bytes_done.saturating_mul(100).checked_div(t.bytes_total).unwrap_or(0);
    let mut s = format!(
        "#{} {} {}/{} ({pct} %) {}/{} fichiers",
        t.id,
        t.label,
        size(t.bytes_done),
        size(t.bytes_total),
        t.files_done,
        t.files_total
    );
    if t.state == TransferState::Running && t.rate > 0 {
        s.push_str(&format!(" — {}/s", size(t.rate)));
        if let Some(eta) = t.eta_secs {
            s.push_str(&format!(", reste {}", duration(eta)));
        }
    }
    s
}

fn state_fr(s: TransferState) -> &'static str {
    match s {
        TransferState::Queued => "en attente",
        TransferState::Scanning => "inventaire",
        TransferState::Running => "en cours",
        TransferState::Done => "terminé",
        TransferState::Failed => "échec",
        TransferState::Cancelled => "annulé",
    }
}

/// Démarre un transfert et suit sa progression jusqu'à la fin.
async fn follow(req: Request) -> ExitCode {
    let path = match control_path() {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    // Abonnement avant le lancement, pour ne manquer aucun événement.
    let mut stream = match control::watch(&path).await {
        Ok(s) => s,
        Err(_) => return fail("le moteur Hashi n'est pas lancé (hashi --background)"),
    };
    let id = match ask(req).await {
        Ok(Response::Transfer { id }) => id,
        Ok(r) => return unexpected(&r),
        Err(e) => return fail(&e),
    };
    eprintln!("Transfert #{id} lancé (Ctrl+C le laisse continuer en arrière-plan ; « hashi cancel {id} » l'annule).");
    loop {
        match stream.next().await {
            Ok(Some(Response::Event(Event::TransferUpdated { transfer: t }))) if t.id == id => {
                if t.state.is_finished() {
                    eprintln!("\r\x1b[2K{}", progress_line(&t));
                    return match t.state {
                        TransferState::Done => {
                            println!(
                                "Terminé : {} fichier(s), {} en {} → {}",
                                t.files_done,
                                size(t.bytes_done),
                                duration(t.elapsed_secs),
                                t.destination
                            );
                            ExitCode::SUCCESS
                        }
                        TransferState::Cancelled => fail("transfert annulé"),
                        _ => fail(&format!("échec : {}", t.error.unwrap_or_default())),
                    };
                }
                eprint!("\r\x1b[2K{} [{}]", progress_line(&t), state_fr(t.state));
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => return fail("connexion au moteur perdue"),
        }
    }
}

pub(crate) async fn cmd_get(machine: &str, spec: &str, dest: Option<&str>) -> ExitCode {
    let peer = match trusted_peer(machine).await {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let (share, path) = match remote_target(&peer, spec).await {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    let dest = match abs(dest.unwrap_or(".")) {
        Ok(d) => d,
        Err(e) => return fail(&e),
    };
    follow(Request::Download {
        instance_id: peer.instance_id,
        share: share.id,
        path,
        dest,
    })
    .await
}

fn local_paths(files: &[&str]) -> Result<Vec<String>, String> {
    files.iter().map(|f| abs(f)).collect()
}

pub(crate) async fn cmd_put(machine: &str, spec: &str, files: &[&str]) -> ExitCode {
    let peer = match trusted_peer(machine).await {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let (share, dir) = match remote_target(&peer, spec).await {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    let paths = match local_paths(files) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    follow(Request::Upload {
        instance_id: peer.instance_id,
        share: share.id,
        dir,
        paths,
    })
    .await
}

pub(crate) async fn cmd_send(machine: &str, files: &[&str]) -> ExitCode {
    let peer = match trusted_peer(machine).await {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let paths = match local_paths(files) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    follow(Request::Send {
        instance_id: peer.instance_id,
        paths,
    })
    .await
}

pub(crate) async fn cmd_transfers() -> ExitCode {
    match ask(Request::Transfers).await {
        Ok(Response::Transfers { transfers }) => {
            if transfers.is_empty() {
                println!("Aucun transfert récent.");
            }
            for t in transfers {
                let dir = match t.kind {
                    TransferKind::Download => format!("← {}", t.peer_name),
                    TransferKind::Upload | TransferKind::Send => format!("→ {}", t.peer_name),
                };
                println!("{} [{}] {dir}", progress_line(&t), state_fr(t.state));
                if let Some(e) = t.error {
                    println!("    ↳ {e}");
                }
            }
            ExitCode::SUCCESS
        }
        Ok(r) => unexpected(&r),
        Err(e) => fail(&e),
    }
}

pub(crate) async fn cmd_cancel(id: &str) -> ExitCode {
    let Ok(id) = id.trim_start_matches('#').parse() else {
        return fail("numéro de transfert invalide");
    };
    match ask(Request::CancelTransfer { id }).await {
        Ok(Response::Ok) => {
            println!("Transfert #{id} annulé.");
            ExitCode::SUCCESS
        }
        Ok(r) => unexpected(&r),
        Err(e) => fail(&e),
    }
}
