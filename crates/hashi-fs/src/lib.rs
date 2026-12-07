//! Accès confiné aux dossiers partagés.
//!
//! Toutes les opérations partent d'un descripteur ouvert sur la racine du partage et sont
//! relatives à des descripteurs (`openat2`, `statx`, `renameat2`, `unlinkat`, `mkdirat`) :
//! aucun chemin absolu n'est reconstruit, ce qui élimine les situations de concurrence
//! entre vérification et utilisation.
//!
//! - Résolution par `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS |
//!   RESOLVE_NO_XDEV)`, avec repli composant par composant (`O_NOFOLLOW`) si le noyau ne le
//!   propose pas.
//! - Les liens symboliques ne sont jamais suivis et les points de montage ne sont jamais franchis.
//! - Écriture : fichier temporaire `.<nom>.<aléa>.hashi-part`, condensat BLAKE3 calculé à la
//!   volée, `fsync`, puis renommage atomique sans remplacement.

mod error;
mod path;
mod root;
mod write;

pub use error::{FsError, Result};
pub use path::{MAX_NAME_BYTES, MAX_PATH_BYTES, RelPath};
pub use root::{Entry, EntryKind, Root};
pub use write::{Conflict, PARTIAL_SUFFIX, PartialFile, conflict_name};

/// Longueur d'un condensat BLAKE3.
pub const HASH_LEN: usize = 32;
