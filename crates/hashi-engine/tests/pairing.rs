//! Intégration phase 2 : appairage, autorisation par requête, révocation, requêtes malformées.
//! Deux moteurs réels sur la même machine (désactiver avec HASHI_SKIP_NET_TESTS=1).

use std::time::{Duration, Instant};

use hashi_core::config::Config;
use hashi_core::control::{Event, PairingRequest};
use hashi_core::paths::Paths;
use hashi_engine::Engine;
use hashi_net::client::PeerConnection;
use hashi_security::{Identity, InstanceId, TlsIdentity};
use http::{Method, StatusCode};
use tokio::sync::broadcast;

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

async fn engine(dir: &tempfile::TempDir) -> (Engine, u16) {
    let port = free_port();
    let cfg = Config {
        port,
        ..Config::default()
    };
    (Engine::start(Paths::under(dir.path()), cfg).await.unwrap(), port)
}

async fn wait_reachable(a: &Engine, b: &Engine) {
    let deadline = Instant::now() + Duration::from_secs(30);
    let sees = |e: &Engine, o: &Engine| {
        e.peers()
            .iter()
            .any(|p| p.instance_id == o.instance_id().as_str() && p.reachable)
    };
    while !(sees(a, b) && sees(b, a)) {
        assert!(Instant::now() < deadline, "découverte incomplète");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn next_event<F: Fn(&Event) -> bool>(rx: &mut broadcast::Receiver<Event>, f: F) -> Event {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let e = rx.recv().await.unwrap();
            if f(&e) {
                return e;
            }
        }
    })
    .await
    .expect("événement attendu non reçu")
}

async fn incoming_request(rx: &mut broadcast::Receiver<Event>) -> PairingRequest {
    match next_event(
        rx,
        |e| matches!(e, Event::PairingRequested { request } if request.incoming),
    )
    .await
    {
        Event::PairingRequested { request } => request,
        _ => unreachable!(),
    }
}

async fn finished(rx: &mut broadcast::Receiver<Event>, session: &str) -> (bool, String) {
    let s = session.to_owned();
    match next_event(
        rx,
        move |e| matches!(e, Event::PairingFinished { session, .. } if *session == s),
    )
    .await
    {
        Event::PairingFinished { success, message, .. } => (success, message),
        _ => unreachable!(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_authorization_and_revocation() {
    if skip() {
        return;
    }
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, _) = engine(&da).await;
    let (b, _) = engine(&db).await;
    wait_reachable(&a, &b).await;
    let (ida, idb) = (a.instance_id().clone(), b.instance_id().clone());

    // Machine découverte mais non autorisée : accès refusé.
    let err = a.check_peer(&idb).await.unwrap_err();
    assert!(err.contains("403"), "{err}");

    // Appairage : A initie, les deux machines affichent le même code, les deux acceptent.
    let (mut ea, mut eb) = (a.subscribe(), b.subscribe());
    let out = a.pair(&idb).await.unwrap();
    assert!(!out.incoming);
    let inc = incoming_request(&mut eb).await;
    assert_eq!(inc.session, out.session);
    assert_eq!(inc.code, out.code, "codes identiques des deux côtés");
    assert_eq!(inc.code.len(), 4);
    assert_eq!(inc.instance_id, ida.as_str());
    // B accepte avant A (cas où la confirmation de A termine la session côté B).
    b.respond_pairing(&inc.session, true).unwrap();
    a.respond_pairing(&out.session, true).unwrap();
    let (ok_a, msg_a) = finished(&mut ea, &out.session).await;
    let (ok_b, msg_b) = finished(&mut eb, &inc.session).await;
    assert!(ok_a && ok_b, "A: {msg_a} / B: {msg_b}");
    assert!(a.trusted().iter().any(|t| t.instance_id == idb.as_str()));
    assert!(b.trusted().iter().any(|t| t.instance_id == ida.as_str()));
    assert!(a.peers().iter().any(|p| p.instance_id == idb.as_str() && p.trusted));

    // Accès autorisé dans les deux sens.
    a.check_peer(&idb).await.unwrap();
    b.check_peer(&ida).await.unwrap();

    // Révocation par B : effet immédiat, y compris sur la connexion déjà ouverte par A.
    assert!(b.revoke(&ida).await.unwrap());
    assert!(!b.revoke(&ida).await.unwrap(), "révocation idempotente");
    let err = a.check_peer(&idb).await.unwrap_err();
    assert!(err.contains("403"), "{err}");
    // La révocation est unilatérale : A garde B, B ne garde plus A.
    assert!(a.trusted().iter().any(|t| t.instance_id == idb.as_str()));
    assert!(b.trusted().is_empty());

    // Persistance : le magasin de confiance de A survit au redémarrage.
    a.shutdown().await;
    let (a2, _) = engine(&da).await;
    assert!(a2.trusted().iter().any(|t| t.instance_id == idb.as_str()));
    a2.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_pairing_grants_nothing() {
    if skip() {
        return;
    }
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, _) = engine(&da).await;
    let (b, _) = engine(&db).await;
    wait_reachable(&a, &b).await;
    let idb = b.instance_id().clone();
    let (mut ea, mut eb) = (a.subscribe(), b.subscribe());
    let out = a.pair(&idb).await.unwrap();
    let inc = incoming_request(&mut eb).await;
    a.respond_pairing(&out.session, true).unwrap();
    b.respond_pairing(&inc.session, false).unwrap();
    let (ok_a, msg) = finished(&mut ea, &out.session).await;
    assert!(!ok_a);
    assert!(msg.contains("refusé"), "{msg}");
    let (ok_b, _) = finished(&mut eb, &inc.session).await;
    assert!(!ok_b);
    assert!(a.trusted().is_empty() && b.trusted().is_empty());
    assert!(a.check_peer(&idb).await.is_err());
    // Une décision ne peut pas être donnée deux fois.
    assert!(b.respond_pairing(&inc.session, true).is_err());
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hostile_client_requests_are_rejected() {
    if skip() {
        return;
    }
    let db = tempfile::tempdir().unwrap();
    let (b, port) = engine(&db).await;
    let idb: InstanceId = b.instance_id().clone();
    // Client inconnu avec sa propre identité, connecté en boucle locale.
    let dc = tempfile::tempdir().unwrap();
    let (cid, _) = Identity::load_or_create(&dc.path().join("k")).unwrap();
    let tls = TlsIdentity::new(&cid).unwrap();
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let conn = PeerConnection::connect(&tls, &idb, &[addr]).await.unwrap();
    let t = Duration::from_secs(5);
    let post = |path: &'static str, body: Vec<u8>| conn.call(Method::POST, path, Some(body), t, 4096);

    // Route protégée.
    let (s, _) = conn.call(Method::GET, "/v1/ping", None, t, 64).await.unwrap();
    assert_eq!(s, StatusCode::FORBIDDEN);
    // hello reste accessible et indique l'absence de confiance.
    let (s, body) = conn.call(Method::GET, "/v1/hello", None, t, 4096).await.unwrap();
    assert_eq!(s, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("\"trusts_you\":false"));
    // JSON invalide, champs inconnus, engagement mal formé, corps trop gros.
    assert!(post("/v1/pair/start", b"{".to_vec()).await.unwrap().0.is_client_error());
    assert!(
        post("/v1/pair/start", br#"{"commitment":"00","x":1}"#.to_vec())
            .await
            .unwrap()
            .0
            .is_client_error()
    );
    assert_eq!(
        post("/v1/pair/start", br#"{"commitment":"zz"}"#.to_vec())
            .await
            .unwrap()
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post("/v1/pair/start", vec![b' '; 8192]).await.unwrap().0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    // Session inconnue.
    let unknown = br#"{"session":"00000000000000000000000000000000","nonce":"00"}"#.to_vec();
    assert!(post("/v1/pair/reveal", unknown).await.unwrap().0.is_client_error());
    // Engagement incorrect : la révélation ne correspond pas.
    let commit = format!(r#"{{"commitment":"{}"}}"#, "ab".repeat(32));
    let (s, body) = post("/v1/pair/start", commit.clone().into_bytes()).await.unwrap();
    assert_eq!(s, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let session = v["session"].as_str().unwrap().to_owned();
    let reveal = format!(r#"{{"session":"{session}","nonce":"{}"}}"#, "cd".repeat(32));
    assert_eq!(
        post("/v1/pair/reveal", reveal.into_bytes()).await.unwrap().0,
        StatusCode::BAD_REQUEST
    );
    // Limitation des demandes d'appairage par adresse : 5 par fenêtre. Les requêtes mal formées
    // sont rejetées avant d'être comptées ; une demande valide a déjà été consommée.
    let mut statuses = Vec::new();
    for _ in 0..5 {
        statuses.push(post("/v1/pair/start", commit.clone().into_bytes()).await.unwrap().0);
    }
    assert_eq!(statuses.last(), Some(&StatusCode::TOO_MANY_REQUESTS), "{statuses:?}");
    assert!(b.trusted().is_empty());
    b.shutdown().await;
}
