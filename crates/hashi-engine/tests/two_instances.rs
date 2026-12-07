//! Intégration : deux moteurs sur la même machine, configurations et ports distincts.
//! Nécessite une interface réseau autorisée avec multicast (désactiver avec HASHI_SKIP_NET_TESTS=1).

use std::time::{Duration, Instant};

use hashi_core::config::Config;
use hashi_core::control::{Request, Response, ServiceState};
use hashi_core::paths::Paths;
use hashi_engine::{Engine, EngineError, control};

fn skip() -> bool {
    std::env::var_os("HASHI_SKIP_NET_TESTS").is_some()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("0.0.0.0:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn config(port: u16) -> Config {
    Config {
        port,
        ..Config::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_instances_discover_and_greet_each_other() {
    if skip() {
        return;
    }
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let a = Engine::start(Paths::under(da.path()), config(free_port()))
        .await
        .unwrap();
    let b = Engine::start(Paths::under(db.path()), config(free_port()))
        .await
        .unwrap();
    assert_ne!(a.instance_id(), b.instance_id());

    let deadline = Instant::now() + Duration::from_secs(30);
    let sees = |e: &Engine, other: &Engine| {
        e.peers()
            .iter()
            .any(|p| p.instance_id == other.instance_id().as_str() && p.online && p.reachable)
    };
    while !(sees(&a, &b) && sees(&b, &a)) {
        assert!(
            Instant::now() < deadline,
            "découverte incomplète après 30 s\nA: {:#?}\nB: {:#?}\nerreurs A: {:?}",
            a.peers(),
            b.peers(),
            a.status().recent_errors
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let st = a.status();
    assert_eq!(st.server, ServiceState::Running);
    assert_eq!(st.discovery, ServiceState::Running);
    assert!(st.peers_online >= 1);

    // Le contrôle local fonctionne sur le socket de A.
    let resp = control::request(&Paths::under(da.path()).control_socket(), &Request::Peers)
        .await
        .unwrap();
    let Response::Peers { peers } = resp else {
        panic!("réponse inattendue")
    };
    assert!(peers.iter().any(|p| p.instance_id == b.instance_id().as_str()));

    // Arrêt de B : A doit le voir partir (paquet mDNS « goodbye »).
    let b_id = b.instance_id().to_string();
    b.shutdown().await;
    let deadline = Instant::now() + Duration::from_secs(15);
    while a.peers().iter().any(|p| p.instance_id == b_id && p.online) {
        assert!(Instant::now() < deadline, "départ de B non détecté");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    a.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_instance_and_port_conflicts_are_explicit() {
    if skip() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let a = Engine::start(Paths::under(dir.path()), config(port)).await.unwrap();

    let again = Engine::start(Paths::under(dir.path()), config(free_port())).await;
    assert!(
        matches!(again, Err(EngineError::AlreadyRunning(_))),
        "{:?}",
        again.err()
    );

    let other = tempfile::tempdir().unwrap();
    let clash = Engine::start(Paths::under(other.path()), config(port)).await;
    assert!(
        matches!(clash, Err(EngineError::PortInUse(p)) if p == port),
        "{:?}",
        clash.err()
    );

    // Arrêt via le socket de contrôle.
    let sock = Paths::under(dir.path()).control_socket();
    assert_eq!(control::request(&sock, &Request::Shutdown).await.unwrap(), Response::Ok);
    tokio::time::timeout(Duration::from_secs(5), a.wait_for_shutdown_request())
        .await
        .unwrap();
    a.shutdown().await;
    assert!(!sock.exists());
    // Identité persistante : redémarrage avec le même identifiant.
    let id1 = hashi_security::Identity::load(&Paths::under(dir.path()).identity_file())
        .unwrap()
        .unwrap();
    let b = Engine::start(Paths::under(dir.path()), config(free_port()))
        .await
        .unwrap();
    assert_eq!(b.instance_id(), id1.id());
    b.shutdown().await;
}
