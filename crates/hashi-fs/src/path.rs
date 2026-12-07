//! Chemins relatifs à la racine d'un partage, validés avant tout appel système.

use crate::error::{FsError, Result};

/// Longueur maximale d'un nom (octets), comme `NAME_MAX`.
pub const MAX_NAME_BYTES: usize = 255;
/// Longueur maximale d'un chemin relatif (octets), comme `PATH_MAX`.
pub const MAX_PATH_BYTES: usize = 4095;
const MAX_DEPTH: usize = 256;

/// Chemin relatif validé : segments non vides, sans `.`, `..`, `/` ni octet NUL.
/// La chaîne vide désigne la racine du partage.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RelPath {
    parts: Vec<String>,
}

impl RelPath {
    pub fn root() -> Self {
        Self::default()
    }

    pub fn parse(s: &str) -> Result<Self> {
        if s.is_empty() {
            return Ok(Self::root());
        }
        if s.len() > MAX_PATH_BYTES {
            return Err(FsError::InvalidPath("chemin trop long"));
        }
        if s.starts_with('/') {
            return Err(FsError::InvalidPath("chemin absolu"));
        }
        let parts: Vec<String> = s.split('/').map(str::to_owned).collect();
        if parts.len() > MAX_DEPTH {
            return Err(FsError::InvalidPath("arborescence trop profonde"));
        }
        for p in &parts {
            validate_name(p)?;
        }
        Ok(Self { parts })
    }

    pub fn is_root(&self) -> bool {
        self.parts.is_empty()
    }

    pub fn components(&self) -> &[String] {
        &self.parts
    }

    /// Dernier segment (absent pour la racine).
    pub fn name(&self) -> Option<&str> {
        self.parts.last().map(String::as_str)
    }

    pub fn parent(&self) -> Option<Self> {
        (!self.is_root()).then(|| Self {
            parts: self.parts[..self.parts.len() - 1].to_vec(),
        })
    }

    pub fn join(&self, name: &str) -> Result<Self> {
        validate_name(name)?;
        if self.parts.len() >= MAX_DEPTH {
            return Err(FsError::InvalidPath("arborescence trop profonde"));
        }
        let mut parts = self.parts.clone();
        parts.push(name.to_owned());
        let r = Self { parts };
        if r.to_string().len() > MAX_PATH_BYTES {
            return Err(FsError::InvalidPath("chemin trop long"));
        }
        Ok(r)
    }

    /// Ajoute tous les segments de `other`.
    pub fn join_all(&self, other: &Self) -> Result<Self> {
        other.parts.iter().try_fold(self.clone(), |acc, p| acc.join(p))
    }

    /// `self` est-il `other` ou l'un de ses descendants ?
    pub fn starts_with(&self, other: &Self) -> bool {
        self.parts.starts_with(&other.parts)
    }
}

impl std::fmt::Display for RelPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.parts.join("/"))
    }
}

pub(crate) fn validate_name(name: &str) -> Result<()> {
    match name {
        "" => Err(FsError::InvalidPath("segment vide")),
        "." | ".." => Err(FsError::InvalidPath("segment « . » ou « .. »")),
        n if n.len() > MAX_NAME_BYTES => Err(FsError::InvalidPath("nom trop long")),
        n if n.contains('\0') => Err(FsError::InvalidPath("octet NUL")),
        n if n.contains('/') => Err(FsError::InvalidPath("barre oblique dans un nom")),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_normal_and_unicode_paths() {
        assert!(RelPath::parse("").unwrap().is_root());
        let p = RelPath::parse("Photos/été 2026/日本 🌸.jpg").unwrap();
        assert_eq!(p.components().len(), 3);
        assert_eq!(p.name(), Some("日本 🌸.jpg"));
        assert_eq!(p.parent().unwrap().to_string(), "Photos/été 2026");
        assert_eq!(p.to_string(), "Photos/été 2026/日本 🌸.jpg");
        // Noms inhabituels mais valides sous Linux.
        for ok in ["...", ".cache", "a\\b", "..a", "a..", " ", "-rf", "%2e%2e"] {
            RelPath::parse(ok).unwrap_or_else(|e| panic!("{ok:?} : {e}"));
        }
    }

    #[test]
    fn rejects_traversal_and_malformed_paths() {
        for bad in [
            "..",
            "../etc/passwd",
            "a/../../b",
            "a/./b",
            ".",
            "/etc/passwd",
            "/",
            "a//b",
            "a/",
            "a\0b",
            "a/b\0",
        ] {
            assert!(RelPath::parse(bad).is_err(), "{bad:?} accepté");
        }
        assert!(RelPath::parse(&"x".repeat(256)).is_err());
        assert!(RelPath::parse(&"x".repeat(255)).is_ok());
        assert!(RelPath::parse(&vec!["a"; 300].join("/")).is_err());
        assert!(RelPath::parse(&"ab/".repeat(1400)).is_err());
        assert!(RelPath::root().join("..").is_err());
        assert!(RelPath::root().join("a/b").is_err());
    }

    #[test]
    fn prefix_relation() {
        let a = RelPath::parse("a/b").unwrap();
        assert!(RelPath::parse("a/b/c").unwrap().starts_with(&a));
        assert!(a.starts_with(&a));
        assert!(!RelPath::parse("a/bc").unwrap().starts_with(&a));
    }
}
