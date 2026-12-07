//! Magasin des machines de confiance (`$XDG_DATA_HOME/hashi/trusted.toml`, 0600).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use hashi_core::fsutil::write_atomic;
use serde::{Deserialize, Serialize};

use crate::identity::InstanceId;

#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error(transparent)]
    Core(#[from] hashi_core::Error),
    #[error("lecture de {path} : {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("magasin de confiance invalide ({path}) : {message} ; il n'est pas remplacé automatiquement")]
    Invalid { path: String, message: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedPeer {
    pub name: String,
    /// Date d'appairage (secondes Unix).
    pub paired_at: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustFile {
    #[serde(default)]
    peer: Vec<TrustEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustEntry {
    id: String,
    name: String,
    paired_at: u64,
}

#[derive(Debug)]
pub struct TrustStore {
    path: PathBuf,
    peers: BTreeMap<InstanceId, TrustedPeer>,
}

impl TrustStore {
    pub fn load(path: &Path) -> Result<Self, TrustError> {
        let invalid = |message: String| TrustError::Invalid {
            path: path.display().to_string(),
            message,
        };
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(source) => {
                return Err(TrustError::Io {
                    path: path.display().to_string(),
                    source,
                });
            }
        };
        let file: TrustFile = toml::from_str(&text).map_err(|e| invalid(e.to_string()))?;
        let mut peers = BTreeMap::new();
        for e in file.peer {
            let id = InstanceId::parse(&e.id).ok_or_else(|| invalid(format!("identifiant invalide : {}", e.id)))?;
            peers.insert(
                id,
                TrustedPeer {
                    name: e.name,
                    paired_at: e.paired_at,
                },
            );
        }
        Ok(Self {
            path: path.to_path_buf(),
            peers,
        })
    }

    fn save(&self) -> Result<(), TrustError> {
        let file = TrustFile {
            peer: self
                .peers
                .iter()
                .map(|(id, p)| TrustEntry {
                    id: id.to_string(),
                    name: p.name.clone(),
                    paired_at: p.paired_at,
                })
                .collect(),
        };
        let text = toml::to_string_pretty(&file).map_err(|e| TrustError::Invalid {
            path: self.path.display().to_string(),
            message: e.to_string(),
        })?;
        write_atomic(&self.path, text.as_bytes(), 0o600)?;
        Ok(())
    }

    pub fn is_trusted(&self, id: &InstanceId) -> bool {
        self.peers.contains_key(id)
    }

    pub fn get(&self, id: &InstanceId) -> Option<&TrustedPeer> {
        self.peers.get(id)
    }

    pub fn list(&self) -> impl Iterator<Item = (&InstanceId, &TrustedPeer)> {
        self.peers.iter()
    }

    /// Ajoute (ou met à jour) une machine de confiance et enregistre immédiatement.
    pub fn add(&mut self, id: InstanceId, name: String) -> Result<(), TrustError> {
        let paired_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let previous = self.peers.insert(id.clone(), TrustedPeer { name, paired_at });
        if let Err(e) = self.save() {
            match previous {
                Some(p) => self.peers.insert(id, p),
                None => self.peers.remove(&id),
            };
            return Err(e);
        }
        Ok(())
    }

    /// Retire une machine ; `Ok(None)` si elle n'était pas de confiance.
    pub fn remove(&mut self, id: &InstanceId) -> Result<Option<TrustedPeer>, TrustError> {
        let Some(previous) = self.peers.remove(id) else {
            return Ok(None);
        };
        if let Err(e) = self.save() {
            self.peers.insert(id.clone(), previous);
            return Err(e);
        }
        Ok(Some(previous))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn id(c: char) -> InstanceId {
        InstanceId::parse(&format!("{}a", c.to_string().repeat(51))).unwrap()
    }

    #[test]
    fn add_remove_persist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trusted.toml");
        let mut t = TrustStore::load(&path).unwrap();
        assert!(!t.is_trusted(&id('b')));
        t.add(id('b'), "fedora1".into()).unwrap();
        t.add(id('c'), "portable".into()).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let mut t2 = TrustStore::load(&path).unwrap();
        assert!(t2.is_trusted(&id('b')));
        assert_eq!(t2.get(&id('c')).unwrap().name, "portable");
        assert_eq!(t2.remove(&id('b')).unwrap().unwrap().name, "fedora1");
        assert!(t2.remove(&id('b')).unwrap().is_none());
        let t3 = TrustStore::load(&path).unwrap();
        assert!(!t3.is_trusted(&id('b')));
        assert_eq!(t3.list().count(), 1);
    }

    #[test]
    fn invalid_file_is_reported_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trusted.toml");
        std::fs::write(&path, "[[peer]]\nid = \"../x\"\nname = \"x\"\npaired_at = 0\n").unwrap();
        assert!(matches!(TrustStore::load(&path), Err(TrustError::Invalid { .. })));
        assert!(std::fs::read_to_string(&path).unwrap().contains("../x"));
    }
}
