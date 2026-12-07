//! Tests de sécurité du confinement, exécutés avec `openat2` puis avec le repli.

use std::fs;
use std::io::Read;
use std::os::unix::fs::symlink;
use std::path::Path;

use hashi_fs::{Conflict, EntryKind, FsError, RelPath, Root};

fn p(s: &str) -> RelPath {
    RelPath::parse(s).unwrap()
}

/// Exécute `f` pour les deux résolveurs.
fn both(f: impl Fn(&dyn Fn(&Path) -> Root)) {
    f(&|path| Root::open(path).unwrap());
    f(&|path| Root::open_without_openat2(path).unwrap());
}

/// Arborescence : `<tmp>/share` (partagé) et `<tmp>/outside` (secret).
fn setup() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let share = t.path().join("share");
    let outside = t.path().join("outside");
    fs::create_dir_all(share.join("sub")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret"), b"secret").unwrap();
    fs::write(share.join("sub/a.txt"), b"contenu").unwrap();
    symlink(&outside, share.join("ext_dir")).unwrap();
    symlink(outside.join("secret"), share.join("ext_file")).unwrap();
    symlink("sub", share.join("int_dir")).unwrap();
    symlink("../outside/secret", share.join("rel_escape")).unwrap();
    (t, share, outside)
}

fn denied<T: std::fmt::Debug>(r: Result<T, FsError>, what: &str) {
    match r {
        Err(FsError::Denied(_)) => {}
        other => panic!("{what} : refus attendu, obtenu {other:?}"),
    }
}

#[test]
fn symlinks_are_listed_but_never_followed() {
    both(|open| {
        let (_t, share, _o) = setup();
        let root = open(&share);
        let list = root.list(&RelPath::root()).unwrap();
        let kind = |n: &str| list.iter().find(|e| e.name == n).unwrap().kind;
        assert_eq!(kind("ext_dir"), EntryKind::Symlink);
        assert_eq!(kind("ext_file"), EntryKind::Symlink);
        assert_eq!(kind("int_dir"), EntryKind::Symlink);
        assert_eq!(kind("sub"), EntryKind::Dir);
        denied(root.open_file(&p("ext_file")), "lien vers un fichier extérieur");
        denied(root.open_file(&p("rel_escape")), "lien relatif sortant");
        denied(root.list(&p("ext_dir")), "lien vers un dossier extérieur");
        denied(root.open_file(&p("ext_dir/secret")), "lien intermédiaire extérieur");
        denied(root.open_file(&p("int_dir/a.txt")), "lien interne intermédiaire");
        denied(root.stat(&p("int_dir")), "lien interne final");
        denied(root.create_partial(&p("ext_dir/x"), None), "écriture à travers un lien");
        denied(root.mkdir(&p("ext_dir/x")), "mkdir à travers un lien");
        // Accès légitime.
        let (mut f, e) = root.open_file(&p("sub/a.txt")).unwrap();
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        assert_eq!((s.as_str(), e.size, e.kind), ("contenu", 7, EntryKind::File));
    });
}

#[test]
fn writing_onto_a_symlink_never_touches_its_target() {
    both(|open| {
        let (_t, share, outside) = setup();
        let root = open(&share);
        // Renommage automatique : le lien reste, le nouveau fichier prend un autre nom.
        let mut w = root.create_partial(&p("ext_file"), Some(3)).unwrap();
        w.write(b"new").unwrap();
        assert_eq!(w.commit(None, Conflict::Rename).unwrap(), "ext_file (2)");
        // Remplacement explicite : c'est le lien lui-même qui est remplacé.
        let mut w = root.create_partial(&p("ext_file"), None).unwrap();
        w.write(b"remplace").unwrap();
        w.commit(None, Conflict::Overwrite).unwrap();
        assert!(!fs::symlink_metadata(share.join("ext_file")).unwrap().is_symlink());
        assert_eq!(fs::read(outside.join("secret")).unwrap(), b"secret");
        // Suppression d'un lien : la cible reste.
        root.delete(&p("ext_dir")).unwrap();
        assert!(outside.join("secret").exists());
    });
}

#[test]
fn directory_swapped_for_symlink_during_write() {
    both(|open| {
        let (_t, share, outside) = setup();
        let root = open(&share);
        fs::create_dir(share.join("d")).unwrap();
        let mut w = root.create_partial(&p("d/f.txt"), None).unwrap();
        w.write(b"donnees").unwrap();
        // Attaque : le dossier est déplacé et remplacé par un lien vers l'extérieur.
        fs::rename(share.join("d"), share.join("d_old")).unwrap();
        symlink(&outside, share.join("d")).unwrap();
        w.commit(None, Conflict::Fail).unwrap();
        // L'écriture suit le dossier réellement ouvert, jamais le lien.
        assert_eq!(fs::read(share.join("d_old/f.txt")).unwrap(), b"donnees");
        assert!(!outside.join("f.txt").exists());
        denied(root.list(&p("d")), "lien posé pendant l'opération");
    });
}

#[test]
fn recursive_delete_stays_inside() {
    both(|open| {
        let (_t, share, outside) = setup();
        let root = open(&share);
        fs::create_dir_all(share.join("tree/a/b")).unwrap();
        fs::write(share.join("tree/a/b/f"), b"x").unwrap();
        symlink(&outside, share.join("tree/a/link")).unwrap();
        symlink(outside.join("secret"), share.join("tree/flink")).unwrap();
        root.delete(&p("tree")).unwrap();
        assert!(!share.join("tree").exists());
        assert_eq!(fs::read(outside.join("secret")).unwrap(), b"secret");
        assert!(matches!(root.delete(&RelPath::root()), Err(FsError::InvalidPath(_))));
    });
}

#[test]
fn mount_points_are_not_crossed() {
    // « / » contient toujours des points de montage (/proc, /sys, /dev).
    both(|open| {
        let root = open(Path::new("/"));
        for m in ["proc", "sys", "dev"] {
            if Path::new("/").join(m).exists() {
                denied(root.list(&p(m)), m);
            }
        }
        denied(root.open_file(&p("proc/self/environ")), "/proc/self/environ");
        // Les dossiers ordinaires du même système de fichiers restent accessibles.
        root.stat(&p("etc")).unwrap();
    });
}

#[test]
fn special_files_do_not_block() {
    both(|open| {
        let (_t, share, _o) = setup();
        let st = std::process::Command::new("mkfifo").arg(share.join("fifo")).status();
        if !st.is_ok_and(|s| s.success()) {
            return;
        }
        let root = open(&share);
        denied(root.open_file(&p("fifo")), "FIFO");
        assert_eq!(
            root.list(&RelPath::root())
                .unwrap()
                .iter()
                .find(|e| e.name == "fifo")
                .unwrap()
                .kind,
            EntryKind::Other
        );
        assert!(matches!(root.open_file(&p("sub")), Err(FsError::IsADirectory)));
    });
}

#[test]
fn atomic_write_hash_mtime_and_conflicts() {
    both(|open| {
        let (_t, share, _o) = setup();
        let root = open(&share);
        let data = vec![42u8; 300_000];
        let mut w = root.create_partial(&p("sub/a.txt"), Some(data.len() as u64)).unwrap();
        let tmp = w.temp_name().to_owned();
        assert!(tmp.starts_with(".a.txt.") && tmp.ends_with(".hashi-part"), "{tmp}");
        for c in data.chunks(65536) {
            w.write(c).unwrap();
        }
        // Le fichier incomplet est identifiable et ne remplace rien.
        let listed = root.list(&p("sub")).unwrap();
        assert_eq!(listed.iter().find(|e| e.name == tmp).unwrap().kind, EntryKind::Partial);
        assert_eq!(fs::read(share.join("sub/a.txt")).unwrap(), b"contenu");
        assert_eq!(w.hash(), *blake3::hash(&data).as_bytes());
        assert_eq!(w.written(), data.len() as u64);
        let name = w.commit(Some((1_600_000_000, 123_456_789)), Conflict::Rename).unwrap();
        assert_eq!(name, "a (2).txt");
        let e = root.stat(&p("sub/a (2).txt")).unwrap();
        assert_eq!((e.mtime, e.mtime_nsec, e.size), (1_600_000_000, 123_456_789, 300_000));
        assert!(!share.join("sub").join(&tmp).exists(), "temporaire renommé");

        // Échec sans écrasement.
        let mut w = root.create_partial(&p("sub/a.txt"), None).unwrap();
        w.write(b"x").unwrap();
        assert!(matches!(w.commit(None, Conflict::Fail), Err(FsError::Exists)));
        assert_eq!(fs::read(share.join("sub/a.txt")).unwrap(), b"contenu");
        // Écrasement explicite d'un fichier, jamais d'un dossier.
        let mut w = root.create_partial(&p("sub/a.txt"), None).unwrap();
        w.write(b"neuf").unwrap();
        w.commit(None, Conflict::Overwrite).unwrap();
        assert_eq!(fs::read(share.join("sub/a.txt")).unwrap(), b"neuf");
        let w = root.create_partial(&p("sub"), None).unwrap();
        assert!(matches!(
            w.commit(None, Conflict::Overwrite),
            Err(FsError::IsADirectory)
        ));

        // Abandon : aucun fichier temporaire ne reste.
        let mut w = root.create_partial(&p("sub/abandon.bin"), None).unwrap();
        w.write(b"partiel").unwrap();
        drop(w);
        let names: Vec<_> = root.list(&p("sub")).unwrap().into_iter().map(|e| e.name).collect();
        assert!(names.iter().all(|n| !n.ends_with(".hashi-part")), "{names:?}");
        assert!(!names.contains(&"abandon.bin".to_owned()));

        // Espace disque et noms réservés.
        assert!(matches!(
            root.create_partial(&p("sub/huge"), Some(u64::MAX)),
            Err(FsError::NoSpace)
        ));
        assert!(matches!(
            root.create_partial(&p("sub/x.hashi-part"), None),
            Err(FsError::InvalidPath(_))
        ));
        assert!(matches!(
            root.create_partial(&p("absent/x"), None),
            Err(FsError::NotFound)
        ));
    });
}

#[test]
fn unicode_and_limit_names() {
    both(|open| {
        let (_t, share, _o) = setup();
        let root = open(&share);
        let long = format!("{}.txt", "日".repeat(83)); // 249 + 4 = 253 octets
        for name in ["été 🌸.txt", "Ελληνικά", "名前", long.as_str(), " espace ", "-n"] {
            let mut w = root.create_partial(&p(name), None).unwrap();
            w.write(name.as_bytes()).unwrap();
            assert_eq!(w.commit(None, Conflict::Fail).unwrap(), name);
            let (mut f, _) = root.open_file(&p(name)).unwrap();
            let mut s = String::new();
            f.read_to_string(&mut s).unwrap();
            assert_eq!(s, name);
        }
        // Conflit sur un nom de longueur limite : le nom renommé reste valide.
        let mut w = root.create_partial(&p(&long), None).unwrap();
        w.write(b"2").unwrap();
        let renamed = w.commit(None, Conflict::Rename).unwrap();
        assert!(renamed.len() <= 255 && renamed.ends_with(" (2).txt"), "{renamed}");
    });
}

#[test]
fn mkdir_rename_delete() {
    both(|open| {
        let (_t, share, _o) = setup();
        let root = open(&share);
        root.mkdir(&p("nouveau")).unwrap();
        assert!(matches!(root.mkdir(&p("nouveau")), Err(FsError::Exists)));
        root.mkdir_all(&p("x/y/z")).unwrap();
        root.mkdir_all(&p("x/y/z")).unwrap();
        assert!(matches!(root.mkdir_all(&p("sub/a.txt/z")), Err(FsError::NotADirectory)));
        denied(root.mkdir_all(&p("int_dir/z")), "mkdir_all à travers un lien");
        // Renommage sans écrasement.
        assert!(matches!(root.rename(&p("nouveau"), &p("sub")), Err(FsError::Exists)));
        assert!(matches!(
            root.rename(&p("x"), &p("x/y/w")),
            Err(FsError::InvalidPath(_))
        ));
        root.rename(&p("sub/a.txt"), &p("x/y/b.txt")).unwrap();
        assert_eq!(fs::read(share.join("x/y/b.txt")).unwrap(), b"contenu");
        denied(
            root.rename(&p("x/y/b.txt"), &p("ext_dir/vol.txt")),
            "renommage vers l'extérieur",
        );
        assert!(matches!(
            root.rename(&RelPath::root(), &p("y")),
            Err(FsError::InvalidPath(_))
        ));
        root.delete(&p("x/y/b.txt")).unwrap();
        assert!(matches!(root.delete(&p("x/y/b.txt")), Err(FsError::NotFound)));
    });
}
