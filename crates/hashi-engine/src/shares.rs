//! Partages actifs : configuration persistante et descripteurs racine ouverts.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hashi_core::control::{RemoteShare, ShareSummary};
use hashi_core::shares::{ShareConfig, SharesConfig};
use hashi_fs::Root;

pub(crate) struct Shares {
    cfg: SharesConfig,
    roots: HashMap<String, Arc<Root>>,
    errors: HashMap<String, String>,
    file: PathBuf,
    private: Vec<PathBuf>,
}

impl Shares {
    /// Charge `shares.toml`. Une configuration incohérente est signalée et laisse tous les partages
    /// inactifs (jamais d'exposition par défaut).
    pub fn load(file: PathBuf, private: Vec<PathBuf>) -> (Self, Option<String>) {
        let (cfg, problem) = match SharesConfig::load(&file) {
            Ok(c) => match c.validate(&private) {
                Ok(()) => (c, None),
                Err(e) => {
                    let msg = format!("partages désactivés, configuration incohérente : {e}");
                    let mut c = c;
                    c.shares.iter_mut().for_each(|s| s.enabled = false);
                    (c, Some(msg))
                }
            },
            Err(e) => (SharesConfig::default(), Some(format!("partages désactivés : {e}"))),
        };
        let mut s = Self {
            cfg,
            roots: HashMap::new(),
            errors: HashMap::new(),
            file,
            private,
        };
        s.activate_all();
        (s, problem)
    }

    fn activate_all(&mut self) {
        self.roots.clear();
        self.errors.clear();
        for share in &self.cfg.shares {
            if !share.enabled {
                continue;
            }
            match Root::open(&share.path) {
                Ok(r) => {
                    self.roots.insert(share.id.clone(), Arc::new(r));
                }
                Err(e) => {
                    tracing::warn!(name = %share.name, path = %share.path.display(), "partage inaccessible : {e}");
                    self.errors.insert(share.id.clone(), e.to_string());
                }
            }
        }
    }

    /// Racine d'un partage actif et droit d'écriture.
    pub fn root(&self, id: &str) -> Option<(Arc<Root>, bool)> {
        let share = self.cfg.shares.iter().find(|s| s.id == id && s.enabled)?;
        Some((Arc::clone(self.roots.get(id)?), share.writable))
    }

    /// Partages visibles par les machines de confiance.
    pub fn visible(&self) -> Vec<RemoteShare> {
        self.cfg
            .shares
            .iter()
            .filter(|s| s.enabled && self.roots.contains_key(&s.id))
            .map(|s| RemoteShare {
                id: s.id.clone(),
                name: s.name.clone(),
                writable: s.writable,
            })
            .collect()
    }

    pub fn summaries(&self) -> Vec<ShareSummary> {
        self.cfg
            .shares
            .iter()
            .map(|s| ShareSummary {
                id: s.id.clone(),
                name: s.name.clone(),
                path: s.path.display().to_string(),
                writable: s.writable,
                enabled: s.enabled,
                active: self.roots.contains_key(&s.id),
                error: self.errors.get(&s.id).cloned(),
            })
            .collect()
    }

    pub fn inbox(&self) -> Result<PathBuf, String> {
        self.cfg.inbox_dir().map_err(|e| e.to_string())
    }

    /// Applique une modification : validation, enregistrement atomique, puis réouverture des racines.
    fn apply(&mut self, f: impl FnOnce(&mut SharesConfig) -> Result<(), String>) -> Result<(), String> {
        let mut next = self.cfg.clone();
        f(&mut next)?;
        next.validate(&self.private)?;
        next.save(&self.file).map_err(|e| e.to_string())?;
        self.cfg = next;
        self.activate_all();
        Ok(())
    }

    pub fn add(&mut self, path: &Path, name: Option<String>, writable: bool) -> Result<String, String> {
        let path = path.canonicalize().map_err(|e| format!("{} : {e}", path.display()))?;
        if !path.is_dir() {
            return Err(format!("{} n'est pas un dossier", path.display()));
        }
        let name = name
            .filter(|n| !n.trim().is_empty())
            .or_else(|| path.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "Partage".into());
        let id = self.cfg.new_id();
        let new_id = id.clone();
        self.apply(|c| {
            c.shares.push(ShareConfig {
                id,
                name: name.trim().to_owned(),
                path,
                writable,
                enabled: true,
            });
            Ok(())
        })?;
        if let Some(e) = self.errors.get(&new_id) {
            return Err(format!("partage enregistré mais inaccessible : {e}"));
        }
        Ok(new_id)
    }

    pub fn update(
        &mut self,
        id: &str,
        name: Option<String>,
        writable: Option<bool>,
        enabled: Option<bool>,
    ) -> Result<(), String> {
        self.apply(|c| {
            let s = c
                .shares
                .iter_mut()
                .find(|s| s.id == id)
                .ok_or_else(|| format!("partage inconnu : {id}"))?;
            if let Some(n) = name {
                s.name = n.trim().to_owned();
            }
            if let Some(w) = writable {
                s.writable = w;
            }
            if let Some(e) = enabled {
                s.enabled = e;
            }
            Ok(())
        })
    }

    /// Retire le partage de la configuration ; le dossier et son contenu restent intacts.
    pub fn remove(&mut self, id: &str) -> Result<(), String> {
        self.apply(|c| {
            let before = c.shares.len();
            c.shares.retain(|s| s.id != id);
            if c.shares.len() == before {
                return Err(format!("partage inconnu : {id}"));
            }
            Ok(())
        })
    }

    pub fn set_inbox(&mut self, path: &Path) -> Result<(), String> {
        if !path.is_absolute() {
            return Err("le dossier de réception doit être un chemin absolu".into());
        }
        let p = path.to_path_buf();
        self.apply(|c| {
            c.inbox = Some(p);
            Ok(())
        })
    }

    /// Identifiant d'un partage désigné par son identifiant ou son nom.
    pub fn resolve_id(&self, key: &str) -> Option<String> {
        self.cfg
            .shares
            .iter()
            .find(|s| s.id == key)
            .or_else(|| self.cfg.shares.iter().find(|s| s.name.eq_ignore_ascii_case(key)))
            .map(|s| s.id.clone())
    }
}
