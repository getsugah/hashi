//! Identité persistante d'une instance : paire de clés Ed25519.
//!
//! L'identifiant public est le SHA-256 de la SubjectPublicKeyInfo (RFC 8410), encodé en
//! base32 minuscule sans remplissage (52 caractères). Seul cet identifiant fait foi :
//! jamais le hostname ni l'adresse IP.

use std::fmt;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use hashi_core::fsutil::write_atomic;
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

/// Préfixe DER d'une SubjectPublicKeyInfo Ed25519 (RFC 8410), suivi des 32 octets de clé.
pub(crate) const ED25519_SPKI_PREFIX: [u8; 12] =
    [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error(transparent)]
    Core(#[from] hashi_core::Error),
    #[error("{context} : {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
    #[error("fichier d'identité corrompu ou illisible ({0}) ; il n'est pas remplacé automatiquement")]
    Corrupt(String),
    #[error("génération de la clé impossible")]
    Generation,
}

/// Identifiant public d'une instance.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InstanceId(String);

impl InstanceId {
    pub const LEN: usize = 52;

    pub fn from_public_key(public_key: &[u8; 32]) -> Self {
        let mut spki = Vec::with_capacity(44);
        spki.extend_from_slice(&ED25519_SPKI_PREFIX);
        spki.extend_from_slice(public_key);
        Self(base32_lower(digest(&SHA256, &spki).as_ref()))
    }

    /// Valide un identifiant reçu du réseau.
    pub fn parse(s: &str) -> Option<Self> {
        let valid = s.len() == Self::LEN
            && s.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
            // 256 bits sur 52 caractères : les 4 derniers bits sont du remplissage nul.
            && base32_value(s.as_bytes()[Self::LEN - 1]).is_some_and(|v| v & 0x0f == 0);
        valid.then(|| Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Forme courte (8 caractères) pour l'affichage et les noms mDNS.
    pub fn short(&self) -> &str {
        &self.0[..8]
    }
}

impl fmt::Display for InstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for InstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InstanceId({})", self.0)
    }
}

/// Identité locale. La clé privée n'est jamais affichée.
pub struct Identity {
    pkcs8: Vec<u8>,
    keypair: Ed25519KeyPair,
    public_key: [u8; 32],
    id: InstanceId,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity").field("id", &self.id).finish_non_exhaustive()
    }
}

impl Identity {
    /// Charge l'identité, ou la crée si le fichier n'existe pas. Retourne `(identité, créée)`.
    pub fn load_or_create(path: &Path) -> Result<(Self, bool), IdentityError> {
        if let Some(identity) = Self::load(path)? {
            return Ok((identity, false));
        }
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| IdentityError::Generation)?;
        if let Some(dir) = path.parent() {
            hashi_core::fsutil::ensure_private_dir(dir)?;
        }
        write_atomic(path, pkcs8.as_ref(), 0o600)?;
        let identity = Self::from_pkcs8(pkcs8.as_ref(), path)?;
        tracing::info!(id = %identity.id, "nouvelle identité créée");
        Ok((identity, true))
    }

    /// Charge l'identité existante, `None` si le fichier est absent.
    pub fn load(path: &Path) -> Result<Option<Self>, IdentityError> {
        let io = |context: &str, source| IdentityError::Io {
            context: format!("{context} {}", path.display()),
            source,
        };
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io("lecture de", e)),
        };
        if !meta.is_file() {
            return Err(IdentityError::Corrupt(format!(
                "{} n'est pas un fichier ordinaire",
                path.display()
            )));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            tracing::warn!(path = %path.display(), "droits trop ouverts sur la clé privée, restriction à 0600");
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| io("droits de", e))?;
        }
        let bytes = fs::read(path).map_err(|e| io("lecture de", e))?;
        Self::from_pkcs8(&bytes, path).map(Some)
    }

    fn from_pkcs8(bytes: &[u8], path: &Path) -> Result<Self, IdentityError> {
        let keypair =
            Ed25519KeyPair::from_pkcs8(bytes).map_err(|_| IdentityError::Corrupt(path.display().to_string()))?;
        let public_key: [u8; 32] = keypair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| IdentityError::Corrupt(path.display().to_string()))?;
        let id = InstanceId::from_public_key(&public_key);
        Ok(Self {
            pkcs8: bytes.to_vec(),
            keypair,
            public_key,
            id,
        })
    }

    pub fn id(&self) -> &InstanceId {
        &self.id
    }

    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// Clé privée PKCS#8 (DER), pour la configuration TLS uniquement.
    pub(crate) fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8
    }

    /// Signature Ed25519.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.keypair.sign(message).as_ref().to_vec()
    }
}

const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn base32_value(c: u8) -> Option<u8> {
    BASE32_ALPHABET.iter().position(|&a| a == c).map(|p| p as u8)
}

/// Base32 RFC 4648, alphabet minuscule, sans remplissage.
fn base32_lower(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_rfc4648_vectors() {
        // RFC 4648 §10 (en minuscules, sans « = »).
        assert_eq!(base32_lower(b""), "");
        assert_eq!(base32_lower(b"f"), "my");
        assert_eq!(base32_lower(b"fo"), "mzxq");
        assert_eq!(base32_lower(b"foo"), "mzxw6");
        assert_eq!(base32_lower(b"foob"), "mzxw6yq");
        assert_eq!(base32_lower(b"fooba"), "mzxw6ytb");
        assert_eq!(base32_lower(b"foobar"), "mzxw6ytboi");
    }

    #[test]
    fn identity_is_persistent_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data/identity.key");
        let (a, created) = Identity::load_or_create(&path).unwrap();
        assert!(created);
        let (b, created) = Identity::load_or_create(&path).unwrap();
        assert!(!created);
        assert_eq!(a.id(), b.id());
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!format!("{a:?}").contains("keypair"));
    }

    #[test]
    fn distinct_identities_have_distinct_ids() {
        let dir = tempfile::tempdir().unwrap();
        let (a, _) = Identity::load_or_create(&dir.path().join("a")).unwrap();
        let (b, _) = Identity::load_or_create(&dir.path().join("b")).unwrap();
        assert_ne!(a.id(), b.id());
    }

    #[test]
    fn instance_id_format_and_parse() {
        let dir = tempfile::tempdir().unwrap();
        let (a, _) = Identity::load_or_create(&dir.path().join("k")).unwrap();
        let s = a.id().as_str();
        assert_eq!(s.len(), InstanceId::LEN);
        assert_eq!(InstanceId::parse(s).as_ref(), Some(a.id()));
        assert_eq!(a.id().short(), &s[..8]);
        assert_eq!(InstanceId::from_public_key(a.public_key()), *a.id());
        // Rejets : longueur, majuscules, caractères hors alphabet, bits de remplissage non nuls.
        assert!(InstanceId::parse(&s[..51]).is_none());
        assert!(InstanceId::parse(&s.to_uppercase()).is_none());
        assert!(InstanceId::parse(&format!("{}1", &s[..51])).is_none());
        assert!(InstanceId::parse(&format!("{}b", &s[..51])).is_none());
        assert!(InstanceId::parse("../../etc/passwd").is_none());
    }

    #[test]
    fn corrupt_file_is_reported_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        write_atomic(&path, b"pas une cle", 0o600).unwrap();
        assert!(matches!(
            Identity::load_or_create(&path),
            Err(IdentityError::Corrupt(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), b"pas une cle");
    }

    #[test]
    fn loose_permissions_are_tightened() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        Identity::load_or_create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        Identity::load(&path).unwrap().unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
