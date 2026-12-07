//! Chemins XDG de Hashi.
//!
//! `HASHI_CONFIG_DIR` (tests, instances multiples) regroupe tout sous un même répertoire :
//! `<dir>/config`, `<dir>/data`, `<dir>/run`.

use std::path::{Path, PathBuf};

use crate::fsutil::ensure_private_dir;
use crate::{Error, Result};

#[derive(Debug, Clone)]
pub struct Paths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub runtime_dir: PathBuf,
}

impl Paths {
    /// Chemins déterminés par l'environnement (`HASHI_CONFIG_DIR` ou XDG).
    pub fn from_env() -> Result<Self> {
        if let Some(base) = std::env::var_os("HASHI_CONFIG_DIR").filter(|v| !v.is_empty()) {
            return Ok(Self::under(Path::new(&base)));
        }
        let dirs = directories::ProjectDirs::from("", "", "hashi").ok_or(Error::NoHome)?;
        let data_dir = dirs.data_dir().to_path_buf();
        // Sans XDG_RUNTIME_DIR (session sans systemd/elogind), repli dans le répertoire de données privé.
        let runtime_dir = dirs
            .runtime_dir()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| data_dir.join("run"));
        Ok(Self {
            config_dir: dirs.config_dir().to_path_buf(),
            data_dir,
            runtime_dir,
        })
    }

    /// Tous les chemins sous un répertoire de base.
    pub fn under(base: &Path) -> Self {
        Self {
            config_dir: base.join("config"),
            data_dir: base.join("data"),
            runtime_dir: base.join("run"),
        }
    }

    /// Crée les répertoires (0700).
    pub fn ensure(&self) -> Result<()> {
        for d in [&self.config_dir, &self.data_dir, &self.runtime_dir] {
            ensure_private_dir(d)?;
        }
        Ok(())
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    pub fn shares_file(&self) -> PathBuf {
        self.config_dir.join("shares.toml")
    }

    pub fn identity_file(&self) -> PathBuf {
        self.data_dir.join("identity.key")
    }

    pub fn trust_file(&self) -> PathBuf {
        self.data_dir.join("trusted.toml")
    }

    pub fn control_socket(&self) -> PathBuf {
        self.runtime_dir.join("ctl")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn under_groups_everything() {
        let p = Paths::under(Path::new("/tmp/h"));
        assert_eq!(p.config_file(), Path::new("/tmp/h/config/config.toml"));
        assert_eq!(p.identity_file(), Path::new("/tmp/h/data/identity.key"));
        assert_eq!(p.control_socket(), Path::new("/tmp/h/run/ctl"));
    }
}
