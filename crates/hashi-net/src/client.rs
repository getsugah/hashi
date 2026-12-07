//! Client HTTPS vers un pair : TLS 1.3 mutuel épinglé sur l'identité attendue, HTTP/2.
//!
//! Aucun proxy, aucune redirection, aucune résolution DNS : seules les adresses issues de la
//! découverte locale sont utilisées.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hashi_security::tls::{ALPN_H2, SERVER_NAME};
use hashi_security::{InstanceId, TlsIdentity};
use http::{Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio_rustls::TlsConnector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("aucune adresse joignable")]
    NoAddress,
    #[error("connexion à {addr} : {message}")]
    Connect { addr: SocketAddr, message: String },
    #[error("configuration TLS : {0}")]
    Setup(#[from] hashi_security::tls::TlsSetupError),
    #[error("connexion interrompue ({0})")]
    Http(#[from] hyper::Error),
    #[error("requête invalide : {0}")]
    Request(#[from] http::Error),
    #[error("délai dépassé")]
    Timeout,
    #[error("réponse trop volumineuse ou illisible")]
    Body,
}

/// Corps de requête : complet (JSON) ou en flux ([`crate::body::ChannelBody`]).
pub type ReqBody = BoxBody<Bytes, std::io::Error>;

/// Corps complet.
pub fn full(data: impl Into<Bytes>) -> ReqBody {
    Full::new(data.into()).map_err(|never| match never {}).boxed()
}

/// URI d'une route de l'API d'un pair.
pub fn uri(path_and_query: &str) -> String {
    format!("https://{SERVER_NAME}{path_and_query}")
}

/// Connexion HTTP/2 ouverte vers un pair authentifié.
pub struct PeerConnection {
    sender: SendRequest<ReqBody>,
    close: Arc<Notify>,
    addr: SocketAddr,
}

impl Drop for PeerConnection {
    fn drop(&mut self) {
        self.close.notify_one();
    }
}

impl PeerConnection {
    /// Essaie les adresses dans l'ordre ; le certificat du pair doit porter l'identifiant `expected`.
    pub async fn connect(
        tls: &TlsIdentity,
        expected: &InstanceId,
        candidates: &[SocketAddr],
    ) -> Result<Self, ClientError> {
        let connector = TlsConnector::from(tls.client_config(expected)?);
        let mut last = ClientError::NoAddress;
        for &addr in candidates {
            match Self::connect_one(&connector, addr).await {
                Ok(c) => return Ok(c),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    async fn connect_one(connector: &TlsConnector, addr: SocketAddr) -> Result<Self, ClientError> {
        let err = |message: String| ClientError::Connect { addr, message };
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| err("délai dépassé".into()))?
            .map_err(|e| err(e.to_string()))?;
        let _ = tcp.set_nodelay(true);
        let name = ServerName::try_from(SERVER_NAME).expect("nom de serveur constant valide");
        let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(name, tcp))
            .await
            .map_err(|_| err("poignée de main TLS trop longue".into()))?
            .map_err(|e| err(format!("TLS : {e}")))?;
        if tls.get_ref().1.alpn_protocol() != Some(ALPN_H2) {
            return Err(err("protocole HTTP/2 non négocié".into()));
        }
        let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .keep_alive_interval(Some(Duration::from_secs(30)))
            .keep_alive_timeout(Duration::from_secs(20))
            .adaptive_window(true)
            .max_header_list_size(16 * 1024)
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|e| err(format!("HTTP/2 : {e}")))?;
        let close = Arc::new(Notify::new());
        let closed = Arc::clone(&close);
        tokio::spawn(async move {
            tokio::select! {
                r = conn => if let Err(e) = r { tracing::debug!(%addr, "connexion sortante terminée : {e}") },
                _ = closed.notified() => {}
            }
        });
        Ok(Self { sender, close, addr })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    /// Ferme la connexion immédiatement.
    pub fn close(&self) {
        self.close.notify_one();
    }

    /// Envoie une requête et lit la réponse entière, bornée à `max_response` octets.
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        timeout: Duration,
        max_response: usize,
    ) -> Result<(StatusCode, Bytes), ClientError> {
        let mut builder = Request::builder().method(method).uri(uri(path));
        if body.is_some() {
            builder = builder.header(http::header::CONTENT_TYPE, "application/json");
        }
        let req = builder.body(full(body.unwrap_or_default()))?;
        let fut = async move {
            let resp = self.send(req).await?;
            let status = resp.status();
            let bytes = Limited::new(resp.into_body(), max_response)
                .collect()
                .await
                .map_err(|_| ClientError::Body)?
                .to_bytes();
            Ok::<_, ClientError>((status, bytes))
        };
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| ClientError::Timeout)?
    }

    /// Envoie une requête quelconque (corps en flux possible) ; renvoie la réponse dès réception
    /// des en-têtes, corps à lire par l'appelant.
    pub async fn send(&self, req: Request<ReqBody>) -> Result<Response<Incoming>, ClientError> {
        let mut sender = self.sender.clone();
        sender.ready().await?;
        Ok(sender.send_request(req).await?)
    }
}
