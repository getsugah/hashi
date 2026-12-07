//! TLS 1.3 mutuel avec épinglage des identités.
//!
//! Chaque instance présente un certificat autosigné portant sa clé Ed25519 persistante.
//! Aucune autorité de certification n'intervient : l'identité est le condensat de la clé publique
//! (voir [`InstanceId`]). Les vérificateurs ci-dessous contrôlent :
//! - que la clé du certificat est une clé Ed25519 bien formée ;
//! - côté client, que son identifiant est exactement celui attendu (épinglage) ;
//! - les signatures de la poignée de main TLS 1.3 (preuve de possession de la clé privée),
//!   avec les fonctions de vérification du fournisseur `ring`.
//!
//! Les dates et noms du certificat sont ignorés : ils ne portent aucune information de confiance.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};

use crate::identity::{ED25519_SPKI_PREFIX, Identity, InstanceId};

/// Protocole applicatif négocié (HTTP/2 uniquement).
pub const ALPN_H2: &[u8] = b"h2";
/// Nom de serveur indiqué au client TLS ; il n'est pas utilisé pour la vérification.
pub const SERVER_NAME: &str = "hashi.invalid";

#[derive(Debug, thiserror::Error)]
pub enum TlsSetupError {
    #[error("certificat TLS : {0}")]
    Cert(#[from] rcgen::Error),
    #[error("configuration TLS : {0}")]
    Rustls(#[from] Error),
}

/// Certificat et clé de l'instance locale, prêts pour rustls.
#[derive(Clone)]
pub struct TlsIdentity {
    id: InstanceId,
    cert: CertificateDer<'static>,
    key_der: Arc<Vec<u8>>,
}

impl std::fmt::Debug for TlsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsIdentity")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl TlsIdentity {
    /// Génère le certificat autosigné de l'identité (à chaque démarrage : seule la clé est persistante).
    pub fn new(identity: &Identity) -> Result<Self, TlsSetupError> {
        let key_der = identity.pkcs8_der().to_vec();
        let pkcs8 = PrivatePkcs8KeyDer::from(key_der.as_slice());
        let key_pair = rcgen::KeyPair::try_from(&pkcs8)?;
        let mut params = rcgen::CertificateParams::new(vec![SERVER_NAME.to_owned()])?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, format!("hashi-{}", identity.id().short()));
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(4000, 1, 1);
        let cert = params.self_signed(&key_pair)?;
        Ok(Self {
            id: identity.id().clone(),
            cert: cert.der().clone(),
            key_der: Arc::new(key_der),
        })
    }

    pub fn id(&self) -> &InstanceId {
        &self.id
    }

    fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.as_slice().to_vec()))
    }

    /// Configuration serveur : certificat client obligatoire, accepté s'il est cryptographiquement
    /// valide ; l'autorisation se fait ensuite requête par requête selon l'identifiant.
    pub fn server_config(&self) -> Result<Arc<rustls::ServerConfig>, TlsSetupError> {
        let provider = provider();
        let verifier = Arc::new(AnyPeerClientVerifier {
            algs: provider.signature_verification_algorithms,
        });
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.cert.clone()], self.key())?;
        cfg.alpn_protocols = vec![ALPN_H2.to_vec()];
        cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        cfg.send_tls13_tickets = 0;
        Ok(Arc::new(cfg))
    }

    /// Configuration client épinglée sur l'identité `expected`.
    pub fn client_config(&self, expected: &InstanceId) -> Result<Arc<rustls::ClientConfig>, TlsSetupError> {
        let provider = provider();
        let verifier = Arc::new(PinnedServerVerifier {
            expected: expected.clone(),
            algs: provider.signature_verification_algorithms,
        });
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![self.cert.clone()], self.key())?;
        cfg.alpn_protocols = vec![ALPN_H2.to_vec()];
        cfg.resumption = rustls::client::Resumption::disabled();
        Ok(Arc::new(cfg))
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Identifiant porté par un certificat (clé Ed25519 uniquement).
pub fn id_from_cert(cert: &CertificateDer<'_>) -> Result<InstanceId, Error> {
    let parsed = ParsedCertificate::try_from(cert)?;
    let spki = parsed.subject_public_key_info();
    let spki = spki.as_ref();
    if spki.len() != ED25519_SPKI_PREFIX.len() + 32 || !spki.starts_with(&ED25519_SPKI_PREFIX) {
        return Err(Error::InvalidCertificate(CertificateError::BadEncoding));
    }
    let key: [u8; 32] = spki[ED25519_SPKI_PREFIX.len()..]
        .try_into()
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    Ok(InstanceId::from_public_key(&key))
}

/// Identifiant du pair d'une connexion établie.
pub fn peer_id(conn: &rustls::CommonState) -> Option<InstanceId> {
    conn.peer_certificates()?.first().and_then(|c| id_from_cert(c).ok())
}

fn tls12_refused() -> Error {
    Error::General("TLS 1.2 refusé : TLS 1.3 obligatoire".into())
}

#[derive(Debug)]
struct PinnedServerVerifier {
    expected: InstanceId,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if id_from_cert(end_entity)? == self.expected {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(tls12_refused())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[derive(Debug)]
struct AnyPeerClientVerifier {
    algs: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for AnyPeerClientVerifier {
    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        id_from_cert(end_entity).map(|_| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(tls12_refused())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn identity() -> (tempfile::TempDir, TlsIdentity) {
        let dir = tempfile::tempdir().unwrap();
        let (id, _) = Identity::load_or_create(&dir.path().join("k")).unwrap();
        (dir, TlsIdentity::new(&id).unwrap())
    }

    /// Poignée de main en mémoire. Retourne (identifiant vu par le serveur, identifiant vu par le client).
    async fn handshake(
        server: &TlsIdentity,
        client: &TlsIdentity,
        expected: &InstanceId,
        client_cfg: Option<Arc<rustls::ClientConfig>>,
    ) -> Result<(InstanceId, InstanceId), String> {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(server.server_config().unwrap());
        let connector = TlsConnector::from(client_cfg.unwrap_or_else(|| client.client_config(expected).unwrap()));
        let srv = tokio::spawn(async move {
            let mut s = acceptor.accept(a).await.map_err(|e| e.to_string())?;
            let peer = peer_id(s.get_ref().1).ok_or("pas de certificat client")?;
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
            s.write_all(b"pong").await.map_err(|e| e.to_string())?;
            s.flush().await.map_err(|e| e.to_string())?;
            Ok::<_, String>(peer)
        });
        let name = ServerName::try_from(SERVER_NAME).unwrap();
        let cli = async {
            let mut c = connector.connect(name, b).await.map_err(|e| e.to_string())?;
            let peer = peer_id(c.get_ref().1).ok_or("pas de certificat serveur")?;
            assert_eq!(c.get_ref().1.alpn_protocol(), Some(ALPN_H2));
            assert_eq!(c.get_ref().1.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
            c.write_all(b"ping").await.map_err(|e| e.to_string())?;
            let mut buf = [0u8; 4];
            c.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
            Ok::<_, String>(peer)
        };
        let client_seen = cli.await;
        let server_seen = srv.await.unwrap();
        // Erreur côté client en priorité : c'est elle qui décrit le refus du certificat.
        let client_seen = client_seen?;
        Ok((server_seen?, client_seen))
    }

    #[test]
    fn certificate_carries_the_instance_id() {
        let (_d, t) = identity();
        assert_eq!(id_from_cert(&t.cert).unwrap(), *t.id());
    }

    #[tokio::test]
    async fn mutual_authentication_with_pinning() {
        let (_d1, server) = identity();
        let (_d2, client) = identity();
        let (seen_by_server, seen_by_client) = handshake(&server, &client, server.id(), None).await.unwrap();
        assert_eq!(&seen_by_server, client.id());
        assert_eq!(&seen_by_client, server.id());
    }

    #[tokio::test]
    async fn wrong_server_identity_is_refused() {
        let (_d1, server) = identity();
        let (_d2, client) = identity();
        let (_d3, other) = identity();
        let err = handshake(&server, &client, other.id(), None).await.unwrap_err();
        assert!(err.to_lowercase().contains("certificate"), "{err}");
    }

    #[tokio::test]
    async fn client_without_certificate_is_refused() {
        let (_d1, server) = identity();
        let (_d2, client) = identity();
        let provider = provider();
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedServerVerifier {
                expected: server.id().clone(),
                algs: provider.signature_verification_algorithms,
            }))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![ALPN_H2.to_vec()];
        assert!(
            handshake(&server, &client, server.id(), Some(Arc::new(cfg)))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn stolen_certificate_without_private_key_is_refused() {
        // Un attaquant rejoue le certificat du vrai serveur avec sa propre clé : la signature de la
        // poignée de main ne peut pas être valide.
        let (_d1, real) = identity();
        let (_d2, attacker) = identity();
        let (_d3, client) = identity();
        let forged = TlsIdentity {
            id: real.id.clone(),
            cert: real.cert.clone(),
            key_der: attacker.key_der.clone(),
        };
        assert!(forged.server_config().is_err() || handshake(&forged, &client, real.id(), None).await.is_err());
    }
}
