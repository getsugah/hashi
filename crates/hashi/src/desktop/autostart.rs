//! Démarrage automatique avec la session (XDG Autostart) : moteur seul, sans fenêtre.

use std::path::{Path, PathBuf};

/// `~/.config/autostart/hashi.desktop`
pub fn file() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|d| d.config_dir().join("autostart").join("hashi.desktop"))
}

/// Exécutable à lancer : l'AppImage si Hashi en est issu, sinon le binaire courant.
/// Dans une AppImage, le binaire courant vit dans un montage temporaire qui disparaît avec
/// le processus principal : les processus lancés séparément (moteur, fenêtre) passent par l'AppImage.
pub fn executable() -> Option<PathBuf> {
    std::env::var_os("APPIMAGE")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.is_file())
        .or_else(|| std::env::current_exe().ok())
}

/// Argument d'une ligne `Exec=` (spécification Desktop Entry : guillemets et échappements).
pub fn quote_exec(path: &Path) -> String {
    let mut s = String::from("\"");
    for c in path.display().to_string().chars() {
        match c {
            '"' | '`' | '$' | '\\' => {
                s.push('\\');
                s.push(c);
            }
            '%' => s.push_str("%%"),
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

pub fn desktop_entry(exe: &Path) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Hashi\n\
         Comment=Partage de fichiers en réseau local (arrière-plan)\n\
         Exec={} --background\n\
         Icon=hashi\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n",
        quote_exec(exe)
    )
}

pub fn is_enabled_at(path: &Path) -> bool {
    std::fs::read_to_string(path).is_ok_and(|t| !t.lines().any(|l| l.trim() == "Hidden=true"))
}

pub fn set_at(path: &Path, exe: &Path, enabled: bool) -> Result<(), String> {
    if enabled {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{} : {e}", dir.display()))?;
        }
        hashi_core::fsutil::write_atomic(path, desktop_entry(exe).as_bytes(), 0o644).map_err(|e| e.to_string())
    } else {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("{} : {e}", path.display())),
        }
    }
}

pub fn is_enabled() -> bool {
    file().is_some_and(|f| is_enabled_at(&f))
}

pub fn set(enabled: bool) -> Result<(), String> {
    let f = file().ok_or("dossier personnel introuvable")?;
    let exe = executable().ok_or("emplacement de Hashi introuvable")?;
    set_at(&f, &exe, enabled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_and_toggle() {
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("autostart/hashi.desktop");
        let exe = Path::new("/opt/mes apps/Hashi \"v1\" 100%.AppImage");
        assert!(!is_enabled_at(&f));
        set_at(&f, exe, true).unwrap();
        assert!(is_enabled_at(&f));
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(
            text.contains(r#"Exec="/opt/mes apps/Hashi \"v1\" 100%%.AppImage" --background"#),
            "{text}"
        );
        set_at(&f, exe, false).unwrap();
        assert!(!is_enabled_at(&f));
        set_at(&f, exe, false).unwrap();
        // Désactivation par l'environnement de bureau (Hidden=true) respectée.
        std::fs::write(&f, "[Desktop Entry]\nHidden=true\n").unwrap();
        assert!(!is_enabled_at(&f));
    }
}
