//! Transport TLS de bout en bout sur la boucle locale.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::routing::{get, post};
use axum::{Extension, Router};
use hashi_net::client::PeerConnection;
use hashi_net::server::{ConnectionRegistry, PeerInfo, ServerLimits, ServerParams, serve};
use hashi_security::{Identity, TlsIdentity};
use http::{Method, StatusCode};
use tokio::net::TcpListener;
use tokio::sync::watch;

fn tls(dir: &tempfile::TempDir, name: &str) -> TlsIdentity {
    let (id, _) = Identity::load_or_create(&dir.path().join(name)).unwrap();
    TlsIdentity::new(&id).unwrap()
}

async fn start(server: &TlsIdentity) -> (SocketAddr, ConnectionRegistry, watch::Sender<bool>) {
    let router = Router::new()
        .route(
            "/who",
            get(|Extension(p): Extension<PeerInfo>| async move { p.id.to_string() }),
        )
        .route("/echo", post(|body: String| async move { body }))
        .layer(axum::extract::DefaultBodyLimit::max(1024));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let registry = ConnectionRegistry::default();
    let (stop, rx) = watch::channel(false);
    let params = ServerParams {
        tls: server.server_config().unwrap(),
        router,
        interfaces: Arc::new(RwLock::new(vec![])),
        registry: registry.clone(),
        limits: ServerLimits::default(),
    };
    tokio::spawn(serve(listener, params, rx));
    (addr, registry, stop)
}

const T: Duration = Duration::from_secs(5);

#[tokio::test]
async fn authenticated_request_and_identity_propagation() {
    let dir = tempfile::tempdir().unwrap();
    let (server, client) = (tls(&dir, "s"), tls(&dir, "c"));
    let (addr, _reg, _stop) = start(&server).await;
    let conn = PeerConnection::connect(&client, server.id(), &[addr]).await.unwrap();
    let (status, body) = conn.call(Method::GET, "/who", None, T, 1024).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        client.id().as_str().as_bytes(),
        "le serveur voit l'identité TLS du client"
    );
    // Plusieurs requêtes sur la même connexion HTTP/2.
    let (status, body) = conn
        .call(Method::POST, "/echo", Some(b"bonjour".to_vec()), T, 1024)
        .await
        .unwrap();
    assert_eq!((status, &body[..]), (StatusCode::OK, &b"bonjour"[..]));
}

#[tokio::test]
async fn unexpected_server_identity_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (server, client, other) = (tls(&dir, "s"), tls(&dir, "c"), tls(&dir, "o"));
    let (addr, _reg, _stop) = start(&server).await;
    let Err(err) = PeerConnection::connect(&client, other.id(), &[addr]).await else {
        panic!("connexion acceptée avec une identité inattendue");
    };
    assert!(err.to_string().contains("TLS"), "{err}");
}

#[tokio::test]
async fn limits_and_malformed_requests() {
    let dir = tempfile::tempdir().unwrap();
    let (server, client) = (tls(&dir, "s"), tls(&dir, "c"));
    let (addr, _reg, _stop) = start(&server).await;
    let conn = PeerConnection::connect(&client, server.id(), &[addr]).await.unwrap();
    let (status, _) = conn
        .call(Method::POST, "/echo", Some(vec![b'x'; 4096]), T, 1024)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let (status, _) = conn.call(Method::GET, "/absent", None, T, 1024).await.unwrap();
    assert_eq!(status, StatusCode::NOT_FOUND);
    let big = conn.call(Method::POST, "/echo", Some(vec![b'y'; 1000]), T, 10).await;
    assert!(big.is_err(), "réponse plus grande que la limite du client");
}

#[tokio::test]
async fn revocation_closes_open_connections() {
    let dir = tempfile::tempdir().unwrap();
    let (server, client) = (tls(&dir, "s"), tls(&dir, "c"));
    let (addr, registry, _stop) = start(&server).await;
    let conn = PeerConnection::connect(&client, server.id(), &[addr]).await.unwrap();
    conn.call(Method::GET, "/who", None, T, 1024).await.unwrap();
    assert_eq!(registry.count(client.id()), 1);
    assert_eq!(registry.close_peer(client.id()), 1);
    tokio::time::timeout(T, async {
        while !conn.is_closed() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("connexion toujours ouverte après révocation");
    assert!(conn.call(Method::GET, "/who", None, T, 1024).await.is_err());
}

#[tokio::test]
async fn plain_http_and_garbage_are_rejected() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir().unwrap();
    let server = tls(&dir, "s");
    let (addr, _reg, _stop) = start(&server).await;
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"GET /who HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    let mut buf = Vec::new();
    let n = tokio::time::timeout(T, tcp.read_to_end(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert!(
        !String::from_utf8_lossy(&buf[..n]).contains("HTTP/1.1 200"),
        "HTTP en clair servi"
    );
}
