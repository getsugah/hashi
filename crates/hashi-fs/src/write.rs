//! Écriture sûre : fichier temporaire identifiable, BLAKE3 à la volée, renommage atomique.

use std::fs::File;
use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, RenameFlags, StatxFlags, Timespec, Timestamps};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::HASH_LEN;
use crate::error::{FsError, Result};
use crate::path::{MAX_NAME_BYTES, RelPath};
use crate::root::{Root, free_space, reserved};

/// Suffixe des fichiers incomplets.
pub const PARTIAL_SUFFIX: &str = ".hashi-part";
/// Marge conservée sur le disque en plus de la taille annoncée.
const SPACE_MARGIN: u64 = 16 * 1024 * 1024;
const MAX_CONFLICT_INDEX: u32 = 9999;

/// Conduite à tenir si le nom final existe déjà.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Conflict {
    /// « nom (2).ext », « nom (3).ext »…
    #[default]
    Rename,
    /// Échec sans rien modifier.
    Fail,
    /// Remplacement atomique d'un fichier existant (jamais d'un dossier).
    Overwrite,
}

/// Fichier en cours d'écriture. Supprimé automatiquement s'il n'est pas validé.
pub struct PartialFile {
    dir: OwnedFd,
    tmp: String,
    name: String,
    file: Option<File>,
    hasher: blake3::Hasher,
    written: u64,
    committed: bool,
}

impl Root {
    /// Prépare l'écriture de `rel` (le dossier parent doit exister).
    /// `expected` : taille annoncée, comparée à l'espace libre avant toute écriture.
    pub fn create_partial(&self, rel: &RelPath, expected: Option<u64>) -> Result<PartialFile> {
        let (dir, name) = self.parent(rel)?;
        PartialFile::create(dir, name, expected)
    }
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn random_tag() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = blake3::Hasher::new();
    h.update(&nanos.to_le_bytes());
    h.update(&COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    h.update(&std::process::id().to_le_bytes());
    h.finalize().to_hex()[..8].to_owned()
}

/// Tronque `s` à `max` octets au plus, sur une frontière de caractère.
fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl PartialFile {
    fn create(dir: OwnedFd, name: &str, expected: Option<u64>) -> Result<Self> {
        reserved(name)?;
        if let Some(n) = expected
            && n.saturating_add(SPACE_MARGIN) > free_space(dir.as_fd())?
        {
            return Err(FsError::NoSpace);
        }
        // « .<nom>.<aléa>.hashi-part » : 1 + nom + 1 + 8 + 11 octets.
        let prefix = truncate(name, MAX_NAME_BYTES - 1 - 1 - 8 - PARTIAL_SUFFIX.len());
        for _ in 0..16 {
            let tmp = format!(".{prefix}.{}{PARTIAL_SUFFIX}", random_tag());
            match rfs::openat(
                &dir,
                tmp.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o666),
            ) {
                Ok(fd) => {
                    return Ok(Self {
                        dir,
                        tmp,
                        name: name.to_owned(),
                        file: Some(File::from(fd)),
                        hasher: blake3::Hasher::new(),
                        written: 0,
                        committed: false,
                    });
                }
                Err(Errno::EXIST) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(FsError::Exists)
    }

    pub fn write(&mut self, buf: &[u8]) -> Result<()> {
        let f = self.file.as_mut().expect("fichier ouvert jusqu'à la validation");
        f.write_all(buf).map_err(|e| match e.raw_os_error() {
            Some(code) => FsError::from(Errno::from_raw_os_error(code)),
            None => FsError::Io(e),
        })?;
        self.hasher.update(buf);
        self.written += buf.len() as u64;
        Ok(())
    }

    pub fn written(&self) -> u64 {
        self.written
    }

    /// Condensat BLAKE3 des octets écrits jusqu'ici.
    pub fn hash(&self) -> [u8; HASH_LEN] {
        *self.hasher.finalize().as_bytes()
    }

    /// Nom temporaire (pour les journaux et les tests).
    pub fn temp_name(&self) -> &str {
        &self.tmp
    }

    /// Synchronise, applique la date de modification, puis donne au fichier son nom définitif.
    /// Retourne le nom final (différent du nom demandé en cas de renommage automatique).
    pub fn commit(mut self, mtime: Option<(i64, u32)>, conflict: Conflict) -> Result<String> {
        let file = self.file.take().expect("fichier ouvert jusqu'à la validation");
        file.sync_all()?;
        if let Some((sec, nsec)) = mtime
            && nsec < 1_000_000_000
        {
            let times = Timestamps {
                last_access: Timespec {
                    tv_sec: 0,
                    tv_nsec: rfs::UTIME_OMIT,
                },
                last_modification: Timespec {
                    tv_sec: sec,
                    tv_nsec: nsec.into(),
                },
            };
            // Préservation de la date « lorsque cela est possible » : un échec n'est pas bloquant.
            let _ = rfs::futimens(&file, &times);
        }
        drop(file);
        let name = self.name.clone();
        let final_name = match conflict {
            Conflict::Overwrite => {
                match rfs::statx(&self.dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW, StatxFlags::TYPE) {
                    Ok(st) if FileType::from_raw_mode(st.stx_mode.into()) == FileType::Directory => {
                        return Err(FsError::IsADirectory);
                    }
                    Ok(_) | Err(Errno::NOENT) => {}
                    Err(e) => return Err(e.into()),
                }
                rfs::renameat(&self.dir, self.tmp.as_str(), &self.dir, name.as_str())?;
                name
            }
            Conflict::Fail => {
                self.place(&name)?;
                name
            }
            Conflict::Rename => {
                let mut i = 1;
                loop {
                    let candidate = if i == 1 { name.clone() } else { conflict_name(&name, i) };
                    match self.place(&candidate) {
                        Ok(()) => break candidate,
                        Err(FsError::Exists) if i < MAX_CONFLICT_INDEX => i += 1,
                        Err(e) => return Err(e),
                    }
                }
            }
        };
        self.committed = true;
        // Durabilité du renommage.
        let _ = rfs::fsync(&self.dir);
        Ok(final_name)
    }

    /// Renommage sans remplacement ; replis pour les systèmes de fichiers sans RENAME_NOREPLACE.
    fn place(&self, target: &str) -> Result<()> {
        match rfs::renameat_with(&self.dir, self.tmp.as_str(), &self.dir, target, RenameFlags::NOREPLACE) {
            Ok(()) => return Ok(()),
            Err(Errno::INVAL | Errno::NOSYS) => {}
            Err(e) => return Err(e.into()),
        }
        // Lien physique : atomique et échoue si la cible existe.
        match rfs::linkat(&self.dir, self.tmp.as_str(), &self.dir, target, AtFlags::empty()) {
            Ok(()) => {
                let _ = rfs::unlinkat(&self.dir, self.tmp.as_str(), AtFlags::empty());
                return Ok(());
            }
            Err(Errno::PERM | Errno::OPNOTSUPP | Errno::MLINK) => {}
            Err(e) => return Err(e.into()),
        }
        // Dernier recours (FAT, exFAT…) : contrôle puis renommage.
        match rfs::statx(&self.dir, target, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::TYPE) {
            Ok(_) => Err(FsError::Exists),
            Err(Errno::NOENT) => Ok(rfs::renameat(&self.dir, self.tmp.as_str(), &self.dir, target)?),
            Err(e) => Err(e.into()),
        }
    }
}

impl std::fmt::Debug for PartialFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PartialFile")
            .field("tmp", &self.tmp)
            .field("name", &self.name)
            .field("written", &self.written)
            .finish_non_exhaustive()
    }
}

impl Drop for PartialFile {
    fn drop(&mut self) {
        if !self.committed {
            self.file.take();
            let _ = rfs::unlinkat(&self.dir, self.tmp.as_str(), AtFlags::empty());
        }
    }
}

/// « photo.jpg » → « photo (2).jpg » ; « .bashrc » → « .bashrc (2) ». Reste sous 255 octets.
pub fn conflict_name(name: &str, n: u32) -> String {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 && name.len() - i <= 32 => name.split_at(i),
        _ => (name, ""),
    };
    let suffix = format!(" ({n})");
    let stem = truncate(stem, MAX_NAME_BYTES - suffix.len() - ext.len());
    format!("{stem}{suffix}{ext}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_names() {
        assert_eq!(conflict_name("photo.jpg", 2), "photo (2).jpg");
        assert_eq!(conflict_name(".bashrc", 3), ".bashrc (3)");
        assert_eq!(conflict_name("README", 2), "README (2)");
        assert_eq!(conflict_name("a.tar.gz", 2), "a.tar (2).gz");
        let long = format!("{}.txt", "é".repeat(126));
        let c = conflict_name(&long, 9999);
        assert!(c.len() <= MAX_NAME_BYTES, "{}", c.len());
        assert!(c.ends_with(" (9999).txt"));
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate("ééé", 3), "é");
        assert_eq!(truncate("abc", 10), "abc");
    }
}
