//! Intégration phase 5 : test de rappel (connexions entrantes), diagnostic, notifications.

use std::time::{Duration, Instant};

use hashi_core::config::Config;
use hashi_core::control::{Inbound, Request, Response};
use hashi_core::paths::Paths;
use hashi_engine::Engine;
use hashi_net::client::PeerConnection;
use hashi_security::{Identity, TlsIdentity};
use http::{Method, StatusCode};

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

async fn engine(dir: &std::path::Path) -> (Engine, u16) {
    let port = free_port();
    let cfg = Config {
        port,
        ..Config::default()
    };
    (Engine::start(Paths::under(dir), cfg).await.unwrap(), port)
}

async fn diagnostic(e: &Engine) -> hashi_core::control::Diagnostic {
    match e.request(Request::Diagnostic).await {
        Response::Diagnostic(d) => *d,
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reach_back_diagnostic_and_settings() {
    if skip() {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let (a, _) = engine(&t.path().join("a")).await;
    let (b, port_b) = engine(&t.path().join("b")).await;
    let idb = b.instance_id().clone();

    // Après la découverte, chaque moteur demande à l'autre de le rappeler : connexions entrantes vérifiées.
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let (da, db) = (diagnostic(&a).await, diagnostic(&b).await);
        if da.inbound == Inbound::Ok && db.inbound == Inbound::Ok {
            assert!(!da.report.contains(&da.status.hostname), "rapport anonymisé");
            assert!(!da.report.contains(a.instance_id().as_str()));
            assert!(!da.firewall.summary.is_empty());
            break;
        }
        assert!(
            Instant::now() < deadline,
            "rappel non vérifié : {:?} / {:?}",
            da.inbound,
            db.inbound
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    // Test manuel dans les deux sens (sans appairage : seule l'identité TLS compte).
    tokio::time::sleep(Duration::from_secs(10)).await; // fenêtre de limitation du rappel automatique
    match a
        .request(Request::TestConnectivity {
            instance_id: idb.to_string(),
        })
        .await
    {
        Response::Connectivity(c) => {
            assert!(c.outbound.is_ok(), "{c:?}");
            assert!(c.inbound.is_ok(), "{c:?}");
        }
        other => panic!("{other:?}"),
    }

    // Un client inconnu, non découvert par mDNS : rappel impossible, puis limitation.
    let dc = tempfile::tempdir().unwrap();
    let (cid, _) = Identity::load_or_create(&dc.path().join("k")).unwrap();
    let tls = TlsIdentity::new(&cid).unwrap();
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port_b));
    let conn = PeerConnection::connect(&tls, &idb, &[addr]).await.unwrap();
    let to = Duration::from_secs(15);
    let (s, _) = conn.call(Method::POST, "/v1/reach", None, to, 4096).await.unwrap();
    assert_eq!(s, StatusCode::CONFLICT, "non découvert : aucune conclusion");
    let (s, _) = conn.call(Method::POST, "/v1/reach", None, to, 4096).await.unwrap();
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);

    // Notifications : réglage enregistré dans config.toml.
    match b.request(Request::SetNotifications { enabled: false }).await {
        Response::Status(s) => assert!(!s.notifications),
        other => panic!("{other:?}"),
    }
    let saved = Config::load(&Paths::under(&t.path().join("b")).config_file()).unwrap();
    assert!(!saved.notifications);
    assert_eq!(
        saved.port,
        Config::default().port,
        "seul le réglage modifié est écrit, pas le port de test"
    );

    a.shutdown().await;
    b.shutdown().await;
}
