use rustix::io::Errno;

#[derive(Debug, thiserror::Error)]
pub enum FsError {
    #[error("chemin invalide : {0}")]
    InvalidPath(&'static str),
    #[error("introuvable")]
    NotFound,
    #[error("accès refusé : {0}")]
    Denied(&'static str),
    #[error("un élément portant ce nom existe déjà")]
    Exists,
    #[error("ce n'est pas un dossier")]
    NotADirectory,
    #[error("c'est un dossier")]
    IsADirectory,
    #[error("le dossier n'est pas vide")]
    NotEmpty,
    #[error("espace disque insuffisant")]
    NoSpace,
    #[error("erreur d'entrée-sortie : {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, FsError>;

impl From<Errno> for FsError {
    fn from(e: Errno) -> Self {
        match e {
            Errno::NOENT => Self::NotFound,
            // RESOLVE_NO_SYMLINKS, O_NOFOLLOW
            Errno::LOOP => Self::Denied("lien symbolique"),
            // RESOLVE_BENEATH, RESOLVE_NO_XDEV
            Errno::XDEV => Self::Denied("hors du partage ou point de montage"),
            Errno::ACCESS | Errno::PERM | Errno::ROFS => Self::Denied("permissions du système"),
            Errno::EXIST => Self::Exists,
            Errno::NOTDIR => Self::NotADirectory,
            Errno::ISDIR => Self::IsADirectory,
            Errno::NOTEMPTY => Self::NotEmpty,
            Errno::NOSPC | Errno::DQUOT => Self::NoSpace,
            Errno::NAMETOOLONG => Self::InvalidPath("nom trop long"),
            other => Self::Io(other.into()),
        }
    }
}
