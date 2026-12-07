//! Préférences de l'interface (`ui.toml`), propres au processus graphique.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiSettings {
    /// 0 : système, 1 : clair, 2 : sombre.
    pub theme: u8,
    /// L'étape de premier lancement a été terminée ou ignorée.
    pub first_run_done: bool,
}

pub fn file(config_dir: &Path) -> PathBuf {
    config_dir.join("ui.toml")
}

impl UiSettings {
    /// Préférences enregistrées ; valeurs par défaut si le fichier est absent ou illisible.
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|t| toml::from_str::<Self>(&t).ok())
            .map(|mut s| {
                s.theme = s.theme.min(2);
                s
            })
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        hashi_core::fsutil::write_atomic(path, text.as_bytes(), 0o600).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tolerance() {
        let t = tempfile::tempdir().unwrap();
        let f = file(t.path());
        assert_eq!(UiSettings::load(&f), UiSettings::default());
        let s = UiSettings {
            theme: 2,
            first_run_done: true,
        };
        s.save(&f).unwrap();
        assert_eq!(UiSettings::load(&f), s);
        std::fs::write(&f, "theme = 9\n").unwrap();
        assert_eq!(UiSettings::load(&f).theme, 2);
        std::fs::write(&f, "n'importe quoi").unwrap();
        assert_eq!(UiSettings::load(&f), UiSettings::default());
    }
}
