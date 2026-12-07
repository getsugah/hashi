//! Petites opérations de fichiers sûres pour la configuration locale.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::{Error, Result};

/// Crée un répertoire privé (0700), parents compris. Resserre les droits s'il existe déjà.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| Error::io(format!("création de {}", path.display()), e))?;
    let meta = fs::metadata(path).map_err(|e| Error::io(format!("lecture de {}", path.display()), e))?;
    if meta.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| Error::io(format!("droits de {}", path.display()), e))?;
    }
    Ok(())
}

/// Écrit un fichier de façon atomique : fichier temporaire dans le même répertoire, `fsync`, renommage.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("fichier");
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let ctx = |what: &str| format!("{what} {}", tmp.display());
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .map_err(|e| Error::io(ctx("création de"), e))?;
        f.write_all(data).map_err(|e| Error::io(ctx("écriture de"), e))?;
        f.sync_all().map_err(|e| Error::io(ctx("synchronisation de"), e))?;
        fs::rename(&tmp, path).map_err(|e| Error::io(format!("renommage vers {}", path.display()), e))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_replaces_content_and_sets_mode() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.toml");
        write_atomic(&p, b"un", 0o600).unwrap();
        write_atomic(&p, b"deux", 0o600).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"deux");
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            1,
            "aucun fichier temporaire restant"
        );
    }

    #[test]
    fn private_dir_is_tightened() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x/y");
        ensure_private_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&p).unwrap();
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o700);
    }
}
