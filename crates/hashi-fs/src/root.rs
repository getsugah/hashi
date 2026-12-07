//! Racine d'un partage et résolution confinée.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, RenameFlags, ResolveFlags, StatxFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::error::{FsError, Result};
use crate::path::RelPath;
use crate::write::PARTIAL_SUFFIX;

/// `openat2` absent (noyau < 5.6 ou filtré) : repli définitif sur le parcours composant par composant.
static OPENAT2_MISSING: AtomicBool = AtomicBool::new(false);

/// Nombre maximal d'éléments renvoyés par un listage (borne mémoire).
pub const MAX_LIST_ENTRIES: usize = 200_000;
const MAX_DELETE_DEPTH: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Dir,
    /// Lien symbolique : affiché mais jamais suivi.
    Symlink,
    /// Fichier en cours d'écriture ou abandonné (`.hashi-part`).
    Partial,
    /// Périphérique, FIFO, socket.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    /// Date de modification (secondes depuis l'époque Unix).
    pub mtime: i64,
    pub mtime_nsec: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MountKey {
    Id(u64),
    Dev(u32, u32),
}

/// Racine d'un partage : descripteur `O_PATH` ouvert une fois pour toutes.
#[derive(Debug)]
pub struct Root {
    fd: OwnedFd,
    mount: MountKey,
    path: PathBuf,
    /// Tests : repli forcé pour le vérifier sur un noyau récent.
    force_walk: bool,
}

const STAT_MASK: StatxFlags = StatxFlags::TYPE.union(StatxFlags::SIZE).union(StatxFlags::MTIME);

impl Root {
    /// Ouvre la racine. Le chemin lui-même peut passer par des liens (choix de l'utilisateur) ;
    /// tout ce qui se trouve en dessous est confiné.
    pub fn open(path: &Path) -> Result<Self> {
        let fd = rfs::open(path, OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())?;
        let mount = mount_key(fd.as_fd())?;
        Ok(Self {
            fd,
            mount,
            path: path.to_path_buf(),
            force_walk: false,
        })
    }

    /// Comme [`Root::open`], mais sans `openat2` (tests du repli).
    #[doc(hidden)]
    pub fn open_without_openat2(path: &Path) -> Result<Self> {
        Ok(Self {
            force_walk: true,
            ..Self::open(path)?
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Ouvre `rel` sous la racine sans suivre aucun lien ni franchir de point de montage.
    pub(crate) fn resolve(&self, rel: &RelPath, flags: OFlags) -> Result<OwnedFd> {
        let flags = flags | OFlags::CLOEXEC;
        if !OPENAT2_MISSING.load(Ordering::Relaxed) && !self.force_walk {
            let p = if rel.is_root() { ".".to_owned() } else { rel.to_string() };
            let how =
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV;
            for _ in 0..8 {
                match rfs::openat2(&self.fd, p.as_str(), flags, Mode::empty(), how) {
                    Ok(fd) => return Ok(fd),
                    // Renommage concurrent détecté par le noyau : on recommence.
                    Err(Errno::AGAIN) => continue,
                    Err(Errno::NOSYS) => {
                        OPENAT2_MISSING.store(true, Ordering::Relaxed);
                        break;
                    }
                    Err(Errno::NOTDIR) => return Err(self.explain_notdir(rel)),
                    Err(e) => return Err(e.into()),
                }
            }
            if !OPENAT2_MISSING.load(Ordering::Relaxed) {
                return Err(FsError::Io(Errno::AGAIN.into()));
            }
        }
        self.walk(rel, flags)
    }

    /// Repli : un composant à la fois, `O_NOFOLLOW`, contrôle du point de montage à chaque étape.
    fn walk(&self, rel: &RelPath, flags: OFlags) -> Result<OwnedFd> {
        let parts = rel.components();
        let Some((last, dirs)) = parts.split_last() else {
            return Ok(rfs::openat(&self.fd, ".", flags, Mode::empty())?);
        };
        let mut cur = rfs::openat(
            &self.fd,
            ".",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        for comp in dirs {
            let next = rfs::openat(
                &cur,
                comp.as_str(),
                OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| step_error(cur.as_fd(), comp, e))?;
            self.check_mount(next.as_fd())?;
            cur = next;
        }
        let fd = rfs::openat(&cur, last.as_str(), flags | OFlags::NOFOLLOW, Mode::empty())
            .map_err(|e| step_error(cur.as_fd(), last, e))?;
        // Avec O_PATH, O_NOFOLLOW renvoie un descripteur sur le lien lui-même : refusé.
        if FileType::from_raw_mode(rfs::fstat(&fd)?.st_mode) == FileType::Symlink {
            return Err(FsError::Denied("lien symbolique"));
        }
        self.check_mount(fd.as_fd())?;
        Ok(fd)
    }

    fn check_mount(&self, fd: BorrowedFd<'_>) -> Result<()> {
        if mount_key(fd)? == self.mount {
            Ok(())
        } else {
            Err(FsError::Denied("hors du partage ou point de montage"))
        }
    }

    /// ENOTDIR pendant la résolution : un composant intermédiaire est-il un lien ?
    fn explain_notdir(&self, rel: &RelPath) -> FsError {
        if !self.force_walk {
            // Le parcours donne un diagnostic précis sans jamais suivre de lien.
            if let Err(e) = self.walk(rel, OFlags::PATH) {
                return e;
            }
        }
        FsError::NotADirectory
    }

    /// Dossier parent ouvert en lecture (utilisable pour `fsync`) et nom final.
    pub(crate) fn parent<'a>(&self, rel: &'a RelPath) -> Result<(OwnedFd, &'a str)> {
        let name = rel.name().ok_or(FsError::InvalidPath("racine du partage"))?;
        let parent = rel.parent().unwrap_or_default();
        let fd = self.resolve(&parent, OFlags::RDONLY | OFlags::DIRECTORY)?;
        Ok((fd, name))
    }

    pub fn stat(&self, rel: &RelPath) -> Result<Entry> {
        let fd = self.resolve(rel, OFlags::PATH)?;
        let st = rfs::statx(&fd, "", AtFlags::EMPTY_PATH, STAT_MASK)?;
        Ok(entry(rel.name().unwrap_or(""), &st))
    }

    /// Contenu d'un dossier, trié par nom. Les noms qui ne sont pas en UTF-8 sont ignorés.
    pub fn list(&self, rel: &RelPath) -> Result<Vec<Entry>> {
        let fd = self.resolve(rel, OFlags::RDONLY | OFlags::DIRECTORY)?;
        let mut dir = rfs::Dir::read_from(&fd)?;
        let mut out = Vec::new();
        while let Some(ent) = dir.read() {
            let ent = ent?;
            let raw = ent.file_name();
            if raw == c"." || raw == c".." {
                continue;
            }
            let Ok(name) = raw.to_str() else { continue };
            let st = match rfs::statx(&fd, raw, AtFlags::SYMLINK_NOFOLLOW, STAT_MASK) {
                Ok(st) => st,
                Err(Errno::NOENT) => continue,
                Err(e) => return Err(e.into()),
            };
            if out.len() >= MAX_LIST_ENTRIES {
                return Err(FsError::Denied("dossier trop volumineux pour être listé"));
            }
            out.push(entry(name, &st));
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Ouvre un fichier ordinaire en lecture.
    pub fn open_file(&self, rel: &RelPath) -> Result<(File, Entry)> {
        if rel.is_root() {
            return Err(FsError::IsADirectory);
        }
        // O_NONBLOCK : une FIFO ne bloque pas l'ouverture (elle est refusée juste après).
        let fd = self.resolve(rel, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY)?;
        let st = rfs::statx(&fd, "", AtFlags::EMPTY_PATH, STAT_MASK)?;
        let e = entry(rel.name().unwrap_or(""), &st);
        match e.kind {
            EntryKind::File | EntryKind::Partial => {}
            EntryKind::Dir => return Err(FsError::IsADirectory),
            _ => return Err(FsError::Denied("fichier spécial")),
        }
        // Retour au mode bloquant pour les lectures ordinaires.
        rfs::fcntl_setfl(&fd, OFlags::empty())?;
        Ok((File::from(fd), e))
    }

    pub fn mkdir(&self, rel: &RelPath) -> Result<()> {
        let (dir, name) = self.parent(rel)?;
        reserved(name)?;
        rfs::mkdirat(&dir, name, Mode::from_raw_mode(0o777))?;
        Ok(())
    }

    /// Crée `rel` et ses parents si besoin ; réussit si le dossier existe déjà.
    pub fn mkdir_all(&self, rel: &RelPath) -> Result<()> {
        let mut cur = RelPath::root();
        for comp in rel.components() {
            cur = cur.join(comp)?;
            match self.mkdir(&cur) {
                Ok(()) | Err(FsError::Exists) => {}
                Err(e) => return Err(e),
            }
        }
        // Vérifie qu'il s'agit bien d'un dossier (et pas d'un lien ou d'un fichier existant).
        self.resolve(rel, OFlags::PATH | OFlags::DIRECTORY).map(drop)
    }

    /// Renomme ou déplace dans le même partage, sans jamais remplacer une destination existante.
    pub fn rename(&self, from: &RelPath, to: &RelPath) -> Result<()> {
        if from.is_root() || to.is_root() {
            return Err(FsError::InvalidPath("racine du partage"));
        }
        if to.starts_with(from) {
            return Err(FsError::InvalidPath("déplacement d'un dossier dans lui-même"));
        }
        let (fdir, fname) = self.parent(from)?;
        let (tdir, tname) = self.parent(to)?;
        reserved(tname)?;
        match rfs::renameat_with(&fdir, fname, &tdir, tname, RenameFlags::NOREPLACE) {
            Ok(()) => Ok(()),
            // Système de fichiers sans RENAME_NOREPLACE : contrôle préalable (fenêtre de concurrence
            // résiduelle limitée à ces systèmes de fichiers).
            Err(Errno::INVAL | Errno::NOSYS) => {
                match rfs::statx(&tdir, tname, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::TYPE) {
                    Ok(_) => Err(FsError::Exists),
                    Err(Errno::NOENT) => Ok(rfs::renameat(&fdir, fname, &tdir, tname)?),
                    Err(e) => Err(e.into()),
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Supprime un fichier, un lien (pas sa cible) ou un dossier et son contenu.
    /// Ne suit aucun lien et ne franchit aucun point de montage.
    pub fn delete(&self, rel: &RelPath) -> Result<()> {
        let (dir, name) = self.parent(rel)?;
        let st = rfs::statx(&dir, name, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::TYPE)?;
        if FileType::from_raw_mode(st.stx_mode.into()) == FileType::Directory {
            let c = CString::new(name).map_err(|_| FsError::InvalidPath("octet NUL"))?;
            self.remove_tree(dir.as_fd(), &c, 0)
        } else {
            Ok(rfs::unlinkat(&dir, name, AtFlags::empty())?)
        }
    }

    fn remove_tree(&self, parent: BorrowedFd<'_>, name: &CStr, depth: usize) -> Result<()> {
        if depth > MAX_DELETE_DEPTH {
            return Err(FsError::InvalidPath("arborescence trop profonde"));
        }
        let fd = rfs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        self.check_mount(fd.as_fd())?;
        // Lecture complète avant suppression : on ne modifie pas un dossier en cours de lecture.
        let mut children = Vec::new();
        let mut dir = rfs::Dir::read_from(&fd)?;
        while let Some(ent) = dir.read() {
            let ent = ent?;
            let n = ent.file_name();
            if n == c"." || n == c".." {
                continue;
            }
            let is_dir = match ent.file_type() {
                FileType::Directory => true,
                FileType::Unknown => match rfs::statx(&fd, n, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::TYPE) {
                    Ok(st) => FileType::from_raw_mode(st.stx_mode.into()) == FileType::Directory,
                    Err(Errno::NOENT) => continue,
                    Err(e) => return Err(e.into()),
                },
                _ => false,
            };
            children.push((n.to_owned(), is_dir));
        }
        drop(dir);
        for (n, is_dir) in children {
            let r = if is_dir {
                self.remove_tree(fd.as_fd(), &n, depth + 1)
            } else {
                rfs::unlinkat(&fd, n.as_c_str(), AtFlags::empty()).map_err(FsError::from)
            };
            match r {
                Ok(()) | Err(FsError::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        drop(fd);
        Ok(rfs::unlinkat(parent, name, AtFlags::REMOVEDIR)?)
    }

    /// Espace libre (octets) pour l'utilisateur, sur le système de fichiers du partage.
    pub fn free_space(&self) -> Result<u64> {
        free_space(self.fd.as_fd())
    }
}

pub(crate) fn free_space(fd: BorrowedFd<'_>) -> Result<u64> {
    let st = rfs::fstatvfs(fd)?;
    Ok(st.f_bavail.saturating_mul(st.f_frsize))
}

/// Les noms `*.hashi-part` sont réservés aux fichiers incomplets.
pub(crate) fn reserved(name: &str) -> Result<()> {
    if name.ends_with(PARTIAL_SUFFIX) {
        Err(FsError::InvalidPath("suffixe réservé aux fichiers incomplets"))
    } else {
        Ok(())
    }
}

fn step_error(dir: BorrowedFd<'_>, name: &str, e: Errno) -> FsError {
    if matches!(e, Errno::NOTDIR | Errno::LOOP)
        && let Ok(st) = rfs::statx(dir, name, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::TYPE)
        && FileType::from_raw_mode(st.stx_mode.into()) == FileType::Symlink
    {
        return FsError::Denied("lien symbolique");
    }
    e.into()
}

fn mount_key(fd: BorrowedFd<'_>) -> Result<MountKey> {
    let st = rfs::statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)?;
    Ok(if st.stx_mask & StatxFlags::MNT_ID.bits() != 0 {
        MountKey::Id(st.stx_mnt_id)
    } else {
        MountKey::Dev(st.stx_dev_major, st.stx_dev_minor)
    })
}

fn entry(name: &str, st: &rfs::Statx) -> Entry {
    let kind = match FileType::from_raw_mode(st.stx_mode.into()) {
        FileType::RegularFile if name.ends_with(PARTIAL_SUFFIX) => EntryKind::Partial,
        FileType::RegularFile => EntryKind::File,
        FileType::Directory => EntryKind::Dir,
        FileType::Symlink => EntryKind::Symlink,
        _ => EntryKind::Other,
    };
    Entry {
        name: name.to_owned(),
        kind,
        size: if kind == EntryKind::Dir { 0 } else { st.stx_size },
        mtime: st.stx_mtime.tv_sec,
        mtime_nsec: st.stx_mtime.tv_nsec,
    }
}
