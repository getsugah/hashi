//! Configuration persistante (`config.toml`).

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::fsutil::write_atomic;
use crate::{DEFAULT_PORT, Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Port TCP du serveur Hashi.
    pub port: u16,
    pub network: NetworkConfig,
    /// Notifications du bureau (réception de fichiers, demandes d'association, pare-feu).
    pub notifications: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// Interfaces autorisées explicitement (même si elles sont exclues par défaut : VPN, bridge…).
    pub allowed_interfaces: Vec<String>,
    /// Interfaces refusées explicitement.
    pub denied_interfaces: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: DEFAULT_PORT,
            network: NetworkConfig::default(),
            notifications: true,
        }
    }
}

impl Config {
    /// Charge la configuration ; valeurs par défaut si le fichier n'existe pas.
    pub fn load(path: &Path) -> Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(Error::io(format!("lecture de {}", path.display()), e)),
        };
        let cfg: Self = toml::from_str(&text).map_err(|e| Error::Config {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        cfg.validate(path)?;
        Ok(cfg)
    }

    /// Applique les surcharges d'environnement (`HASHI_PORT`), non enregistrées.
    pub fn with_env_overrides(mut self) -> Result<Self> {
        if let Ok(v) = std::env::var("HASHI_PORT") {
            self.port = v.parse().ok().filter(|p| *p != 0).ok_or_else(|| Error::Config {
                path: "HASHI_PORT".into(),
                message: format!("port invalide : {v}"),
            })?;
        }
        Ok(self)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self).map_err(|e| Error::Config {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        write_atomic(path, text.as_bytes(), 0o600)
    }

    fn validate(&self, path: &Path) -> Result<()> {
        if self.port == 0 {
            return Err(Error::Config {
                path: path.display().to_string(),
                message: "le port doit être compris entre 1 et 65535".into(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_gives_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::load(&dir.path().join("absent.toml")).unwrap();
        assert_eq!(cfg, Config::default());
        assert_eq!(cfg.port, 29821);
    }

    #[test]
    fn roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.toml");
        let cfg = Config {
            port: 50000,
            network: NetworkConfig {
                allowed_interfaces: vec!["wg0".into()],
                denied_interfaces: vec![],
            },
            notifications: false,
        };
        cfg.save(&p).unwrap();
        assert_eq!(Config::load(&p).unwrap(), cfg);
    }

    #[test]
    fn partial_file_uses_defaults_and_rejects_unknown_or_zero() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.toml");
        std::fs::write(&p, "[network]\ndenied_interfaces = [\"eth1\"]\n").unwrap();
        let cfg = Config::load(&p).unwrap();
        assert_eq!(cfg.port, 29821);
        assert_eq!(cfg.network.denied_interfaces, vec!["eth1"]);
        std::fs::write(&p, "porte = 1\n").unwrap();
        assert!(Config::load(&p).is_err());
        std::fs::write(&p, "port = 0\n").unwrap();
        assert!(Config::load(&p).is_err());
    }
}
