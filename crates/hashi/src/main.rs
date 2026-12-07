//! Point d'entrée de Hashi.
//!
//! Moteur sans interface graphique et commandes de contrôle (l'interface arrive en phase 4).

mod desktop;
mod diag_cli;
mod files_cli;
mod fmt;
mod gui;

use std::process::ExitCode;

use hashi_core::config::Config;
use hashi_core::control::{Event, PairingRequest, PeerSummary, Request, Response, ServiceState, Status};
use hashi_core::paths::Paths;
use hashi_engine::{Engine, control};

const HELP: &str = "\
Hashi — partage de fichiers en réseau local

Utilisation :
  hashi                  Ouvre la fenêtre de Hashi (lance le moteur si besoin)
  hashi --background     Lance le moteur Hashi sans fenêtre
  hashi status           État du moteur en cours d'exécution
  hashi peers [--watch]  Machines Hashi découvertes (--watch : suivre les changements)
  hashi pair <machine>   Appaire cette machine avec une autre (nom ou début d'identifiant)
  hashi pairing          Attend les demandes d'appairage et y répond
  hashi trusted          Machines de confiance
  hashi revoke <machine> Retire la confiance accordée à une machine

Partages (lecture seule par défaut) :
  hashi share                              Partages de cette machine et dossier de réception
  hashi share add <dossier> [--name N] [--rw]
  hashi share remove|enable|disable|ro|rw <partage>
  hashi share rename <partage> <nom>
  hashi inbox [dossier]                    Affiche ou change le dossier de réception

Fichiers d'une machine de confiance :
  hashi ls <machine> [partage[/chemin]]    Partages ou contenu d'un dossier
  hashi get <machine> <partage/chemin> [destination]   Télécharge un fichier ou un dossier
  hashi put <machine> <partage[/dossier]> <fichier>…  Envoie dans un partage
  hashi send <machine> <fichier>…          Envoie dans son dossier de réception
  hashi mkdir <machine> <partage/chemin>
  hashi mv <machine> <partage/chemin> <nouveau chemin dans le partage>
  hashi rm <machine> <partage/chemin>      Supprime (avec confirmation)
  hashi transfers                          Transferts en cours et récents
  hashi cancel <n>                         Annule un transfert
  hashi quit             Arrête complètement Hashi
  hashi diag             Diagnostic réseau : pare-feu, commandes proposées, rapport anonymisé
  hashi test <machine>   Teste la connexion dans les deux sens avec une machine
  hashi autostart [on|off]       Démarrage automatique à l'ouverture de session (moteur seul)
  hashi notifications on|off     Notifications du bureau
  hashi identity         Affiche l'identifiant public de cette machine
  hashi interfaces       Interfaces réseau et leur prise en compte par Hashi
  hashi --version        Version

Variables : HASHI_CONFIG_DIR (répertoire de test isolé), HASHI_PORT, HASHI_LOG (error, warn, info, debug).
";

/// Identifiant d'application (fichier desktop, AppStream, app_id Wayland).
pub(crate) const APP_ID: &str = "org.hashi.Hashi";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if !matches!(args.as_slice(), [] | ["--page", _] | ["--background" | "daemon"]) {
        // Commandes en ligne : arrêt silencieux quand la sortie est fermée (`hashi peers | head`),
        // comme les outils Unix. Le moteur et la fenêtre gardent SIGPIPE ignoré (écritures réseau).
        // SAFETY: appelé au démarrage, avant la création de tout autre fil.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("hashi")
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => return fail(&format!("démarrage impossible : {e}")),
    };
    let code = match args.as_slice() {
        [] => gui::run(&runtime, None),
        ["--page", page] => gui::run(&runtime, Some(page)),
        ["diag"] => runtime.block_on(diag_cli::cmd_diag()),
        ["test", m] => runtime.block_on(diag_cli::cmd_test(m)),
        ["autostart"] => diag_cli::cmd_autostart(None),
        ["autostart", v @ ("on" | "off")] => diag_cli::cmd_autostart(Some(*v == "on")),
        ["notifications", v @ ("on" | "off")] => runtime.block_on(diag_cli::cmd_notifications(*v == "on")),
        #[cfg(feature = "screenshots")]
        ["--screenshots", dir] => gui::shots::run(std::path::Path::new(dir)),
        ["--help" | "-h" | "help"] => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        ["--version" | "-V"] => {
            println!("hashi {}", hashi_core::APP_VERSION);
            ExitCode::SUCCESS
        }
        ["--background" | "daemon"] => runtime.block_on(run_engine()),
        ["status"] => runtime.block_on(cmd_status()),
        ["peers"] => runtime.block_on(cmd_peers(false)),
        ["peers", "--watch"] => runtime.block_on(cmd_peers(true)),
        ["quit"] => runtime.block_on(cmd_quit()),
        ["pair", target] => runtime.block_on(cmd_pair(target)),
        ["pairing"] => runtime.block_on(cmd_pairing()),
        ["trusted"] => runtime.block_on(cmd_trusted()),
        ["revoke", target] => runtime.block_on(cmd_revoke(target)),
        ["share", rest @ ..] => runtime.block_on(files_cli::cmd_share(rest)),
        ["inbox"] => runtime.block_on(files_cli::cmd_inbox(None)),
        ["inbox", dir] => runtime.block_on(files_cli::cmd_inbox(Some(dir))),
        ["ls", m] => runtime.block_on(files_cli::cmd_ls(m, None)),
        ["ls", m, spec] => runtime.block_on(files_cli::cmd_ls(m, Some(spec))),
        ["get", m, spec] => runtime.block_on(files_cli::cmd_get(m, spec, None)),
        ["get", m, spec, dest] => runtime.block_on(files_cli::cmd_get(m, spec, Some(dest))),
        ["put", m, spec, files @ ..] if !files.is_empty() => runtime.block_on(files_cli::cmd_put(m, spec, files)),
        ["send", m, files @ ..] if !files.is_empty() => runtime.block_on(files_cli::cmd_send(m, files)),
        [op @ ("mkdir" | "rm"), m, spec] => runtime.block_on(files_cli::cmd_remote_op(op, m, spec, None)),
        ["mv", m, spec, to] => runtime.block_on(files_cli::cmd_remote_op("mv", m, spec, Some(to))),
        ["transfers"] => runtime.block_on(files_cli::cmd_transfers()),
        ["cancel", id] => runtime.block_on(files_cli::cmd_cancel(id)),
        ["identity"] => cmd_identity(),
        ["interfaces"] => cmd_interfaces(),
        _ => {
            eprintln!("{HELP}");
            ExitCode::from(2)
        }
    };
    // Le moteur est déjà arrêté proprement ici. Une notification encore affichée occupe un fil
    // bloquant (attente de « Ouvrir Hashi ») : ne pas attendre sa fermeture pour quitter.
    runtime.shutdown_timeout(std::time::Duration::from_millis(500));
    code
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("hashi : {msg}");
    ExitCode::FAILURE
}

fn init_logging() {
    let level = match std::env::var("HASHI_LOG").as_deref() {
        Ok("error") => tracing::Level::ERROR,
        Ok("warn") => tracing::Level::WARN,
        Ok("debug") => tracing::Level::DEBUG,
        Ok("trace") => tracing::Level::TRACE,
        _ => tracing::Level::INFO,
    };
    use std::io::IsTerminal;
    tracing_subscriber::fmt()
        .with_max_level(level)
        // Pas de couleurs dans engine.log quand le moteur est lancé par l'interface.
        .with_ansi(std::io::stdout().is_terminal())
        .with_target(false)
        .init();
}

fn load() -> Result<(Paths, Config), String> {
    let paths = Paths::from_env().map_err(|e| e.to_string())?;
    let config = Config::load(&paths.config_file())
        .and_then(Config::with_env_overrides)
        .map_err(|e| e.to_string())?;
    Ok((paths, config))
}

async fn run_engine() -> ExitCode {
    init_logging();
    if rustix::process::geteuid().is_root() {
        return fail("Hashi ne doit pas être lancé en tant que root.");
    }
    let (paths, config) = match load() {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    let runtime_dir = paths.runtime_dir.clone();
    let engine = match Engine::start(paths, config).await {
        Ok(e) => e,
        Err(e) => return fail(&e.to_string()),
    };
    // Notifications et zone de notification : facultatives, sans effet si le bureau ne les propose pas.
    let _desktop = desktop::start(engine.handle(), &runtime_dir).await;
    let mut sigterm = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => return fail(&format!("signaux indisponibles : {e}")),
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
        _ = engine.wait_for_shutdown_request() => {}
    }
    engine.shutdown().await;
    ExitCode::SUCCESS
}

async fn ask(req: Request) -> Result<Response, String> {
    let paths = Paths::from_env().map_err(|e| e.to_string())?;
    control::request(&paths.control_socket(), &req)
        .await
        .map_err(|_| "le moteur Hashi n'est pas lancé (hashi --background)".to_owned())
}

fn state_fr(s: ServiceState) -> &'static str {
    match s {
        ServiceState::Running => "actif",
        ServiceState::Stopped => "arrêté",
        ServiceState::Failed => "en échec",
    }
}

fn print_status(s: &Status) {
    println!("Hashi {}", s.version);
    println!("  Machine       : {}", s.hostname);
    println!("  Identifiant   : {}", s.instance_id);
    println!("  Port TCP      : {}", s.port);
    println!("  Serveur       : {}", state_fr(s.server));
    println!("  Découverte    : {}", state_fr(s.discovery));
    println!("  Machines en ligne : {}", s.peers_online);
    println!("  Machines de confiance : {}", s.trusted_count);
    println!("  Interfaces utilisées :");
    let used: Vec<_> = s.interfaces.iter().filter(|i| i.allowed).collect();
    if used.is_empty() {
        println!("    (aucune)");
    }
    for i in used {
        println!("    {} ({}) {}", i.name, i.kind, i.addresses.join(" "));
    }
    if !s.recent_errors.is_empty() {
        println!("  Dernières erreurs :");
        for e in &s.recent_errors {
            println!("    - {e}");
        }
    }
}

async fn cmd_status() -> ExitCode {
    match ask(Request::Status).await {
        Ok(Response::Status(s)) => {
            print_status(&s);
            ExitCode::SUCCESS
        }
        Ok(other) => fail(&format!("réponse inattendue : {other:?}")),
        Err(e) => fail(&e),
    }
}

fn peer_line(p: &PeerSummary, all: &[PeerSummary]) -> String {
    // Noms identiques : l'identifiant court les distingue.
    let homonym = all.iter().filter(|o| o.name == p.name).count() > 1;
    let name = if homonym {
        format!("{} ({})", p.name, &p.instance_id[..8])
    } else {
        p.name.clone()
    };
    let state = match (p.online, p.reachable) {
        (true, true) => "en ligne",
        (true, false) => "annoncée, pas encore jointe",
        (false, _) => "hors ligne",
    };
    let trust = if p.trusted { "de confiance" } else { "non autorisée" };
    format!(
        "{name:<24} {state:<28} {trust:<14} id {}  {}",
        &p.instance_id[..8],
        p.addresses.join(" ")
    )
}

async fn cmd_peers(watch: bool) -> ExitCode {
    let peers = match ask(Request::Peers).await {
        Ok(Response::Peers { peers }) => peers,
        Ok(other) => return fail(&format!("réponse inattendue : {other:?}")),
        Err(e) => return fail(&e),
    };
    if peers.is_empty() {
        println!("Aucune autre machine Hashi détectée pour l'instant.");
    }
    for p in &peers {
        println!("{}", peer_line(p, &peers));
    }
    if !watch {
        return ExitCode::SUCCESS;
    }
    let paths = match Paths::from_env() {
        Ok(p) => p,
        Err(e) => return fail(&e.to_string()),
    };
    let mut stream = match control::watch(&paths.control_socket()).await {
        Ok(s) => s,
        Err(e) => return fail(&e.to_string()),
    };
    println!("— suivi des changements (Ctrl+C pour quitter) —");
    loop {
        match stream.next().await {
            Ok(Some(Response::Event(e))) => match e {
                Event::PeerUp { peer } => println!("+ {} découverte", peer.name),
                Event::PeerUpdated { peer } => println!("~ {}", peer_line(&peer, &[])),
                Event::PeerDown { name, .. } => println!("- {name} hors ligne"),
                Event::NetworkChanged { interfaces } => {
                    let used: Vec<_> = interfaces
                        .iter()
                        .filter(|i| i.allowed)
                        .map(|i| i.name.as_str())
                        .collect();
                    println!("! réseau modifié : {}", used.join(", "));
                }
                Event::Resumed { slept_secs } => println!("! reprise après {slept_secs} s de veille"),
                Event::Error { message } => println!("! {message}"),
                Event::PairingRequested { request } => println!(
                    "? demande d'appairage {} {} — code {} (répondre avec : hashi pairing)",
                    if request.incoming { "de" } else { "vers" },
                    request.name,
                    request.code
                ),
                Event::PairingFinished {
                    name, success, message, ..
                } => {
                    println!("{} appairage avec {name} : {message}", if success { "✓" } else { "✗" })
                }
                Event::TrustRevoked { name, .. } => println!("- {name} n'est plus une machine de confiance"),
                Event::FirewallSuspected { message } => println!("! {message} (hashi diag)"),
                Event::FileReceived { name, path, size, .. } => {
                    println!("↓ reçu de {name} : {path} ({})", fmt::size(size))
                }
                Event::SharesChanged | Event::TransferUpdated { .. } => {}
                Event::ShuttingDown => {
                    println!("Le moteur s'arrête.");
                    return ExitCode::SUCCESS;
                }
            },
            Ok(Some(_)) => {}
            Ok(None) => return ExitCode::SUCCESS,
            Err(e) => return fail(&e.to_string()),
        }
    }
}

async fn cmd_quit() -> ExitCode {
    match ask(Request::Shutdown).await {
        Ok(Response::Ok) => {
            println!("Hashi s'arrête.");
            ExitCode::SUCCESS
        }
        Ok(other) => fail(&format!("réponse inattendue : {other:?}")),
        Err(e) => fail(&e),
    }
}

fn cmd_identity() -> ExitCode {
    let paths = match Paths::from_env() {
        Ok(p) => p,
        Err(e) => return fail(&e.to_string()),
    };
    match hashi_security::Identity::load(&paths.identity_file()) {
        Ok(Some(id)) => {
            println!("{}", id.id());
            ExitCode::SUCCESS
        }
        Ok(None) => fail("aucune identité : elle sera créée au premier lancement (hashi --background)"),
        Err(e) => fail(&e.to_string()),
    }
}

fn cmd_interfaces() -> ExitCode {
    let (_, config) = match load() {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    match hashi_net::interfaces::list_interfaces(&config.network) {
        Ok(list) => {
            for i in list {
                let mark = if i.allowed { "utilisée" } else { "ignorée " };
                let addrs: Vec<String> = i.addresses.iter().map(ToString::to_string).collect();
                println!("{mark}  {:<18} {:<13} {}", i.name, i.kind.as_str(), addrs.join(" "));
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&format!("lecture des interfaces : {e}")),
    }
}

/// Lit une réponse oui/non au terminal (non par défaut).
async fn ask_yes_no(question: String) -> bool {
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        print!("{question} [o/N] ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            return false;
        }
        matches!(line.trim().to_lowercase().as_str(), "o" | "oui" | "y" | "yes")
    })
    .await
    .unwrap_or(false)
}

fn control_path() -> Result<std::path::PathBuf, String> {
    Paths::from_env().map(|p| p.control_socket()).map_err(|e| e.to_string())
}

/// Trouve une machine par nom exact (insensible à la casse) ou début d'identifiant (4 caractères min.).
fn resolve<'a, T>(items: &'a [T], target: &str, key: impl Fn(&T) -> (&str, &str)) -> Result<&'a T, String> {
    let t = target.to_lowercase();
    let matches: Vec<&T> = items
        .iter()
        .filter(|i| {
            let (name, id) = key(i);
            name.to_lowercase() == t || (t.len() >= 4 && id.starts_with(&t))
        })
        .collect();
    match matches.as_slice() {
        [one] => Ok(one),
        [] => Err(format!("aucune machine ne correspond à « {target} »")),
        _ => Err(format!(
            "plusieurs machines correspondent à « {target} » : préciser le début de l'identifiant"
        )),
    }
}

/// Attend la fin d'un appairage dans un flux d'événements déjà ouvert.
async fn wait_finished(stream: &mut control::ResponseStream, session: &str) -> ExitCode {
    loop {
        match stream.next().await {
            Ok(Some(Response::Event(Event::PairingFinished {
                session: s,
                name,
                success,
                message,
                ..
            }))) if s == session => {
                return if success {
                    println!("✓ {name} : {message}.");
                    ExitCode::SUCCESS
                } else {
                    println!("✗ {name} : {message}.");
                    ExitCode::FAILURE
                };
            }
            Ok(Some(_)) => {}
            Ok(None) => return fail("le moteur s'est arrêté"),
            Err(e) => return fail(&e.to_string()),
        }
    }
}

async fn answer(request: &PairingRequest, stream: &mut control::ResponseStream) -> ExitCode {
    let other = if request.incoming {
        "l'autre machine"
    } else {
        request.name.as_str()
    };
    println!();
    println!("  Code de vérification : {}", request.code);
    println!();
    let ok = ask_yes_no(format!("Le même code s'affiche-t-il sur {other} ?")).await;
    match ask(Request::PairRespond {
        session: request.session.clone(),
        accept: ok,
    })
    .await
    {
        Ok(Response::Ok) => {}
        Ok(Response::Error { message }) => return fail(&message),
        Ok(other) => return fail(&format!("réponse inattendue : {other:?}")),
        Err(e) => return fail(&e),
    }
    if ok {
        println!("En attente de la confirmation sur l'autre machine…");
    }
    wait_finished(stream, &request.session).await
}

async fn cmd_pair(target: &str) -> ExitCode {
    let peers = match ask(Request::Peers).await {
        Ok(Response::Peers { peers }) => peers,
        Ok(other) => return fail(&format!("réponse inattendue : {other:?}")),
        Err(e) => return fail(&e),
    };
    let peer = match resolve(&peers, target, |p| (p.name.as_str(), p.instance_id.as_str())) {
        Ok(p) => p.clone(),
        Err(e) => return fail(&e),
    };
    if !peer.reachable {
        return fail(&format!("{} n'est pas joignable pour l'instant", peer.name));
    }
    let path = match control_path() {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let mut stream = match control::watch(&path).await {
        Ok(s) => s,
        Err(e) => return fail(&e.to_string()),
    };
    println!("Demande d'appairage envoyée à {}…", peer.name);
    let request = match ask(Request::Pair {
        instance_id: peer.instance_id.clone(),
    })
    .await
    {
        Ok(Response::Pairing(r)) => r,
        Ok(Response::Error { message }) => return fail(&message),
        Ok(other) => return fail(&format!("réponse inattendue : {other:?}")),
        Err(e) => return fail(&e),
    };
    answer(&request, &mut stream).await
}

async fn cmd_pairing() -> ExitCode {
    let path = match control_path() {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let mut stream = match control::watch(&path).await {
        Ok(s) => s,
        Err(_) => return fail("le moteur Hashi n'est pas lancé (hashi --background)"),
    };
    println!("En attente de demandes d'appairage (Ctrl+C pour quitter)…");
    loop {
        match stream.next().await {
            Ok(Some(Response::Event(Event::PairingRequested { request }))) if request.incoming => {
                println!("Demande d'appairage de {}.", request.name);
                let _ = answer(&request, &mut stream).await;
                println!("En attente de demandes d'appairage (Ctrl+C pour quitter)…");
            }
            Ok(Some(Response::Event(Event::ShuttingDown)) | None) => return ExitCode::SUCCESS,
            Ok(Some(_)) => {}
            Err(e) => return fail(&e.to_string()),
        }
    }
}

async fn cmd_trusted() -> ExitCode {
    match ask(Request::Trusted).await {
        Ok(Response::Trusted { peers }) => {
            if peers.is_empty() {
                println!("Aucune machine de confiance. Appairer une machine : hashi pair <machine>");
            }
            for p in peers {
                let state = if p.online { "en ligne" } else { "hors ligne" };
                println!("{:<24} {state:<11} id {}", p.name, &p.instance_id[..8]);
            }
            ExitCode::SUCCESS
        }
        Ok(other) => fail(&format!("réponse inattendue : {other:?}")),
        Err(e) => fail(&e),
    }
}

async fn cmd_revoke(target: &str) -> ExitCode {
    let peers = match ask(Request::Trusted).await {
        Ok(Response::Trusted { peers }) => peers,
        Ok(other) => return fail(&format!("réponse inattendue : {other:?}")),
        Err(e) => return fail(&e),
    };
    let peer = match resolve(&peers, target, |p| (p.name.as_str(), p.instance_id.as_str())) {
        Ok(p) => p.clone(),
        Err(e) => return fail(&e),
    };
    match ask(Request::Revoke {
        instance_id: peer.instance_id.clone(),
    })
    .await
    {
        Ok(Response::Ok) => {
            println!(
                "{} n'est plus une machine de confiance. Ses connexions ont été fermées.",
                peer.name
            );
            ExitCode::SUCCESS
        }
        Ok(Response::Error { message }) => fail(&message),
        Ok(other) => fail(&format!("réponse inattendue : {other:?}")),
        Err(e) => fail(&e),
    }
}
