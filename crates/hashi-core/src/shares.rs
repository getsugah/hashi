//! Partages et dossier de réception (`shares.toml`).

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::fsutil::write_atomic;
use crate::{Error, Result};

/// Longueur maximale d'un nom de partage (caractères).
pub const MAX_SHARE_NAME: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SharesConfig {
    /// Dossier de réception ; `~/Hashi` si absent.
    pub inbox: Option<PathBuf>,
    #[serde(rename = "share")]
    pub shares: Vec<ShareConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareConfig {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    /// Lecture seule par défaut.
    #[serde(default)]
    pub writable: bool,
    #[serde(default = "enabled_default")]
    pub enabled: bool,
}

fn enabled_default() -> bool {
    true
}

impl SharesConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(Error::io(format!("lecture de {}", path.display()), e)),
        };
        toml::from_str(&text).map_err(|e| Error::Config {
            path: path.display().to_string(),
            message: e.to_string(),
        })
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self).map_err(|e| Error::Config {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        write_atomic(path, text.as_bytes(), 0o600)
    }

    /// Dossier de réception effectif.
    pub fn inbox_dir(&self) -> Result<PathBuf> {
        match &self.inbox {
            Some(p) => Ok(p.clone()),
            None => default_inbox(),
        }
    }

    /// Règles de cohérence. `private` : dossiers internes de Hashi (clé privée, configuration),
    /// qui ne doivent jamais être exposés.
    pub fn validate(&self, private: &[PathBuf]) -> std::result::Result<(), String> {
        let inbox = normalize(&self.inbox_dir().map_err(|e| e.to_string())?)?;
        if !inbox.is_absolute() {
            return Err("le dossier de réception doit être un chemin absolu".into());
        }
        let mut names = std::collections::HashSet::new();
        let mut ids = std::collections::HashSet::new();
        for s in &self.shares {
            let name = s.name.trim();
            if name.is_empty()
                || name.chars().count() > MAX_SHARE_NAME
                || name.chars().any(|c| c.is_control() || c == '/')
            {
                return Err(format!("nom de partage invalide : « {} »", s.name));
            }
            if !names.insert(name.to_lowercase()) {
                return Err(format!("deux partages portent le nom « {name} »"));
            }
            if s.id.is_empty() || !s.id.chars().all(|c| c.is_ascii_alphanumeric()) || !ids.insert(&s.id) {
                return Err(format!("identifiant de partage invalide ou en double : « {} »", s.id));
            }
            if !s.path.is_absolute() {
                return Err(format!("« {name} » : le chemin doit être absolu"));
            }
            let p = normalize(&s.path)?;
            if overlaps(&p, &inbox) {
                return Err(format!(
                    "« {name} » : un partage ne peut pas contenir le dossier de réception ({}) ni se trouver dedans",
                    inbox.display()
                ));
            }
            for d in private {
                if overlaps(&p, &normalize(d)?) {
                    return Err(format!(
                        "« {name} » : ce dossier contient les fichiers privés de Hashi ({})",
                        d.display()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Identifiant libre pour un nouveau partage.
    pub fn new_id(&self) -> String {
        (1..)
            .map(|n| format!("s{n}"))
            .find(|id| self.shares.iter().all(|s| &s.id != id))
            .expect("identifiant disponible")
    }
}

pub fn default_inbox() -> Result<PathBuf> {
    let dirs = directories::BaseDirs::new().ok_or(Error::NoHome)?;
    Ok(dirs.home_dir().join("Hashi"))
}

/// L'un des deux chemins contient-il l'autre ?
fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Forme canonique : liens résolus pour la partie existante, `.`/`..` réduits pour le reste.
fn normalize(p: &Path) -> std::result::Result<PathBuf, String> {
    let mut existing = p.to_path_buf();
    let mut rest = Vec::new();
    loop {
        match existing.canonicalize() {
            Ok(c) => {
                let mut out = c;
                for comp in rest.iter().rev() {
                    out.push(comp);
                }
                return Ok(out);
            }
            Err(_) => {
                let Some(name) = existing.file_name().map(ToOwned::to_owned) else {
                    // Aucun ancêtre existant : réduction lexicale seule.
                    let mut out = PathBuf::new();
                    for c in p.components() {
                        match c {
                            Component::ParentDir => {
                                out.pop();
                            }
                            Component::CurDir => {}
                            other => out.push(other),
                        }
                    }
                    return Ok(out);
                };
                if name == ".." {
                    return Err(format!("chemin ambigu : {}", p.display()));
                }
                rest.push(name);
                existing.pop();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn share(id: &str, name: &str, path: &Path) -> ShareConfig {
        ShareConfig {
            id: id.into(),
            name: name.into(),
            path: path.to_path_buf(),
            writable: false,
            enabled: true,
        }
    }

    #[test]
    fn validation_rules() {
        let t = tempfile::tempdir().unwrap();
        let base = t.path();
        std::fs::create_dir_all(base.join("docs/sub")).unwrap();
        std::fs::create_dir_all(base.join("priv")).unwrap();
        let private = vec![base.join("priv")];
        let mut c = SharesConfig {
            inbox: Some(base.join("Hashi")),
            shares: vec![share("s1", "Documents", &base.join("docs"))],
        };
        c.validate(&private).unwrap();

        // Dossier de réception dans un partage, et partage dans le dossier de réception.
        c.inbox = Some(base.join("docs/sub/Hashi"));
        assert!(c.validate(&private).unwrap_err().contains("réception"));
        c.inbox = Some(base.to_path_buf());
        assert!(c.validate(&private).is_err());
        c.inbox = Some(base.join("Hashi"));

        // Contournement par un lien symbolique : détecté après résolution.
        std::os::unix::fs::symlink(base.join("docs"), base.join("lien")).unwrap();
        c.inbox = Some(base.join("lien/Hashi"));
        assert!(c.validate(&private).is_err());
        c.inbox = Some(base.join("Hashi"));

        // Fichiers privés de Hashi.
        c.shares.push(share("s2", "Tout", base));
        assert!(c.validate(&private).is_err());
        c.shares.pop();
        c.shares.push(share("s2", "Clé", &base.join("priv")));
        assert!(c.validate(&private).unwrap_err().contains("privés"));
        c.shares.pop();

        // Noms et identifiants.
        c.shares.push(share("s2", "documents", &base.join("docs/sub")));
        assert!(c.validate(&private).unwrap_err().contains("nom"));
        c.shares[1].name = "Sous-dossier".into();
        c.validate(&private).unwrap();
        c.shares[1].id = "s1".into();
        assert!(c.validate(&private).is_err());
        c.shares[1].id = "s2".into();
        c.shares[1].name = " ".into();
        assert!(c.validate(&private).is_err());
        c.shares[1].name = "a/b".into();
        assert!(c.validate(&private).is_err(), "« / » réservé au chemin");
        assert_eq!(c.new_id(), "s3");
    }

    #[test]
    fn roundtrip_and_defaults() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("shares.toml");
        assert_eq!(SharesConfig::load(&f).unwrap(), SharesConfig::default());
        std::fs::write(
            &f,
            "[[share]]\nid = \"s1\"\nname = \"Photos\"\npath = \"/srv/photos\"\n",
        )
        .unwrap();
        let c = SharesConfig::load(&f).unwrap();
        assert!(!c.shares[0].writable, "lecture seule par défaut");
        assert!(c.shares[0].enabled);
        c.save(&f).unwrap();
        assert_eq!(SharesConfig::load(&f).unwrap(), c);
        std::fs::write(&f, "[[share]]\nid = \"s1\"\nname = \"x\"\npath = \"/\"\ninconnu = 1\n").unwrap();
        assert!(SharesConfig::load(&f).is_err());
    }
}
