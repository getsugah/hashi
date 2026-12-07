//! Intégration phase 3 : partages, permissions côté serveur, transferts, dossier de réception,
//! requêtes hostiles d'une machine de confiance. Deux moteurs réels (HASHI_SKIP_NET_TESTS=1 pour ignorer).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use bytes::Bytes;
use hashi_core::config::Config;
use hashi_core::control::{Event, FileKind, Request, Response, TransferState, TransferSummary};
use hashi_core::paths::Paths;
use hashi_engine::Engine;
use hashi_net::body::{channel, hash_trailer};
use hashi_net::client::{PeerConnection, full, uri};
use hashi_security::{Identity, InstanceId, TlsIdentity};
use http::{Method, Request as HttpRequest, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Frame;
use tokio::sync::broadcast;

fn skip() -> bool {
    std::env::var_os("HASHI_SKIP_NET_TESTS").is_some()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("0.0.0.0:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn engine(dir: &Path) -> (Engine, u16) {
    let port = free_port();
    let cfg = Config {
        port,
        ..Config::default()
    };
    (Engine::start(Paths::under(dir), cfg).await.unwrap(), port)
}

async fn wait_until(what: &str, mut f: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !f().await {
        assert!(Instant::now() < deadline, "attente trop longue : {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn pair(a: &Engine, b: &Engine) {
    let (ida, idb) = (a.instance_id().clone(), b.instance_id().clone());
    wait_until("découverte", async || {
        let sees = |e: &Engine, o: &InstanceId| e.peers().iter().any(|p| p.instance_id == o.as_str() && p.reachable);
        sees(a, &idb) && sees(b, &ida)
    })
    .await;
    let mut eb = b.subscribe();
    let out = a.pair(&idb).await.unwrap();
    let inc = loop {
        if let Ok(Event::PairingRequested { request }) = eb.recv().await
            && request.incoming
        {
            break request;
        }
    };
    a.respond_pairing(&out.session, true).unwrap();
    b.respond_pairing(&inc.session, true).unwrap();
    wait_until("appairage", async || {
        a.trusted().iter().any(|t| t.instance_id == idb.as_str())
            && b.trusted().iter().any(|t| t.instance_id == ida.as_str())
    })
    .await;
}

async fn ok(e: &Engine, r: Request) -> Response {
    match e.request(r.clone()).await {
        Response::Error { message } => panic!("{r:?} : {message}"),
        resp => resp,
    }
}

async fn err(e: &Engine, r: Request) -> String {
    match e.request(r.clone()).await {
        Response::Error { message } => message,
        resp => panic!("{r:?} : erreur attendue, obtenu {resp:?}"),
    }
}

async fn transfer(e: &Engine, r: Request) -> TransferSummary {
    let Response::Transfer { id } = ok(e, r).await else {
        panic!("identifiant de transfert attendu")
    };
    let mut last = None;
    wait_until("fin du transfert", async || {
        let Response::Transfers { transfers } = e.request(Request::Transfers).await else {
            return false;
        };
        last = transfers.into_iter().find(|t| t.id == id);
        last.as_ref().is_some_and(|t| t.state.is_finished())
    })
    .await;
    last.unwrap()
}

fn tree(base: &Path) {
    fs::create_dir_all(base.join("Photos/été 2026/vide")).unwrap();
    fs::write(base.join("Photos/été 2026/plage 🌊.jpg"), vec![7u8; 1_500_000]).unwrap();
    fs::write(base.join("Photos/note.txt"), b"bonjour").unwrap();
    fs::write(base.join("seul.txt"), b"un fichier").unwrap();
    std::os::unix::fs::symlink("/etc", base.join("Photos/lien")).unwrap();
    // Date ancienne, à préserver.
    let f = fs::File::options().write(true).open(base.join("seul.txt")).unwrap();
    f.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_500_000_000))
        .unwrap();
}

fn same_tree(a: &Path, b: &Path) {
    for e in fs::read_dir(a).unwrap() {
        let e = e.unwrap();
        let (pa, pb) = (e.path(), b.join(e.file_name()));
        let ft = e.file_type().unwrap();
        if ft.is_dir() {
            assert!(pb.is_dir(), "{} manquant", pb.display());
            same_tree(&pa, &pb);
        } else if ft.is_file() {
            assert_eq!(fs::read(&pa).unwrap(), fs::read(&pb).unwrap(), "{}", pb.display());
            assert_eq!(
                fs::metadata(&pa).unwrap().mtime(),
                fs::metadata(&pb).unwrap().mtime(),
                "date de {}",
                pb.display()
            );
        } else {
            assert!(!pb.exists(), "lien transféré : {}", pb.display());
        }
    }
}

fn no_partials(dir: &Path) {
    for e in walk(dir) {
        assert!(!e.ends_with(".hashi-part"), "fichier incomplet restant : {e}");
    }
}

fn walk(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        out.push(e.path().display().to_string());
        if e.file_type().unwrap().is_dir() {
            out.extend(walk(&e.path()));
        }
    }
    out
}

async fn received(rx: &mut broadcast::Receiver<Event>) -> String {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(Event::FileReceived { path, .. }) = rx.recv().await {
                return path;
            }
        }
    })
    .await
    .expect("notification de réception")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shares_transfers_and_inbox() {
    if skip() {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let base = t.path();
    for d in ["a", "b", "ro", "rw", "dl", "src", "inbox"] {
        fs::create_dir_all(base.join(d)).unwrap();
    }
    tree(&base.join("ro"));
    tree(&base.join("src"));
    let (a, _) = engine(&base.join("a")).await;
    let (b, _) = engine(&base.join("b")).await;
    let (ida, idb) = (a.instance_id().as_str().to_owned(), b.instance_id().as_str().to_owned());

    // Configuration des partages de B.
    let p = |d: &str| base.join(d).display().to_string();
    ok(&b, Request::SetInbox { path: p("inbox") }).await;
    ok(
        &b,
        Request::ShareAdd {
            path: p("ro"),
            name: Some("Lecture".into()),
            writable: false,
        },
    )
    .await;
    ok(
        &b,
        Request::ShareAdd {
            path: p("rw"),
            name: Some("Dépôt".into()),
            writable: true,
        },
    )
    .await;
    // Refus : dossier contenant le dossier de réception, dossier privé de Hashi.
    assert!(
        err(
            &b,
            Request::ShareAdd {
                path: p(""),
                name: None,
                writable: false
            }
        )
        .await
        .contains("réception")
    );
    let private = err(
        &b,
        Request::ShareAdd {
            path: p("b"),
            name: None,
            writable: false,
        },
    )
    .await;
    assert!(private.contains("privés"), "{private}");
    let Response::Shares { shares, inbox } = ok(&b, Request::Shares).await else {
        panic!()
    };
    assert_eq!((shares.len(), inbox), (2, p("inbox")));
    assert!(shares.iter().all(|s| s.active));
    let (ro, rw) = (shares[0].id.clone(), shares[1].id.clone());

    // Machine non appairée : aucun accès.
    let wait = async || a.peers().iter().any(|x| x.instance_id == idb && x.reachable);
    wait_until("découverte", wait).await;
    assert!(
        err(
            &a,
            Request::RemoteShares {
                instance_id: idb.clone()
            }
        )
        .await
        .contains("403")
    );
    pair(&a, &b).await;

    // Consultation.
    let Response::RemoteShares { shares } = ok(
        &a,
        Request::RemoteShares {
            instance_id: idb.clone(),
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(shares.len(), 2);
    assert!(!shares[0].writable && shares[1].writable);
    let Response::Listing { entries } = ok(
        &a,
        Request::RemoteList {
            instance_id: idb.clone(),
            share: ro.clone(),
            path: "Photos".into(),
        },
    )
    .await
    else {
        panic!()
    };
    let kinds: Vec<_> = entries.iter().map(|e| (e.name.as_str(), e.kind)).collect();
    assert_eq!(
        kinds,
        [
            ("lien", FileKind::Symlink),
            ("note.txt", FileKind::File),
            ("été 2026", FileKind::Dir)
        ]
    );

    // Téléchargement d'un dossier complet et d'un fichier (date préservée, liens ignorés).
    let dl = |path: &str| Request::Download {
        instance_id: idb.clone(),
        share: ro.clone(),
        path: path.into(),
        dest: p("dl"),
    };
    let s = transfer(&a, dl("Photos")).await;
    assert_eq!(s.state, TransferState::Done, "{:?}", s.error);
    assert_eq!((s.files_done, s.files_total, s.bytes_done), (2, 2, 1_500_007));
    same_tree(&base.join("ro/Photos"), &base.join("dl/Photos"));
    assert!(base.join("dl/Photos/été 2026/vide").is_dir(), "dossier vide recréé");
    assert_eq!(transfer(&a, dl("seul.txt")).await.state, TransferState::Done);
    assert_eq!(fs::metadata(base.join("dl/seul.txt")).unwrap().mtime(), 1_500_000_000);
    // Conflit : renommage automatique, l'existant n'est jamais remplacé.
    assert_eq!(transfer(&a, dl("seul.txt")).await.state, TransferState::Done);
    assert!(base.join("dl/seul (2).txt").exists());
    let s = transfer(&a, dl("Photos/lien")).await;
    assert_eq!(s.state, TransferState::Failed);
    let e = s.error.unwrap();
    assert!(e.contains("403"), "{e}");

    // Écriture refusée sur un partage en lecture seule (appliqué par le serveur).
    let up = |share: &str, paths: Vec<String>| Request::Upload {
        instance_id: idb.clone(),
        share: share.into(),
        dir: String::new(),
        paths,
    };
    let s = transfer(&a, up(&ro, vec![p("src/seul.txt")])).await;
    assert_eq!(s.state, TransferState::Failed);
    assert!(s.error.unwrap().contains("lecture seule"));
    for r in [
        Request::RemoteMkdir {
            instance_id: idb.clone(),
            share: ro.clone(),
            path: "x".into(),
        },
        Request::RemoteDelete {
            instance_id: idb.clone(),
            share: ro.clone(),
            path: "seul.txt".into(),
        },
        Request::RemoteRename {
            instance_id: idb.clone(),
            share: ro.clone(),
            from: "seul.txt".into(),
            to: "y".into(),
        },
    ] {
        assert!(err(&a, r).await.contains("lecture seule"));
    }
    assert!(base.join("ro/seul.txt").exists());

    // Envoi d'un dossier et d'un fichier vers le partage en écriture, puis opérations distantes.
    let s = transfer(&a, up(&rw, vec![p("src/Photos"), p("src/seul.txt")])).await;
    assert_eq!(s.state, TransferState::Done, "{:?}", s.error);
    same_tree(&base.join("src/Photos"), &base.join("rw/Photos"));
    assert_eq!(fs::read(base.join("rw/seul.txt")).unwrap(), b"un fichier");
    let rq = |r: fn(String, String) -> Request| r(idb.clone(), rw.clone());
    ok(
        &a,
        rq(|i, s| Request::RemoteMkdir {
            instance_id: i,
            share: s,
            path: "Nouveau".into(),
        }),
    )
    .await;
    ok(
        &a,
        rq(|i, s| Request::RemoteRename {
            instance_id: i,
            share: s,
            from: "seul.txt".into(),
            to: "Nouveau/déplacé.txt".into(),
        }),
    )
    .await;
    assert!(base.join("rw/Nouveau/déplacé.txt").exists());
    assert!(
        err(
            &a,
            rq(|i, s| Request::RemoteRename {
                instance_id: i,
                share: s,
                from: "Nouveau".into(),
                to: "Photos".into()
            })
        )
        .await
        .contains("409")
    );
    ok(
        &a,
        rq(|i, s| Request::RemoteDelete {
            instance_id: i,
            share: s,
            path: "Photos".into(),
        }),
    )
    .await;
    assert!(!base.join("rw/Photos").exists());
    assert!(
        Path::new("/etc/hostname").exists() || Path::new("/etc").exists(),
        "cible du lien intacte"
    );

    // Envoi direct vers le dossier de réception : sous-dossier de l'expéditeur, jamais d'écrasement.
    let mut eb = b.subscribe();
    let send = || Request::Send {
        instance_id: idb.clone(),
        paths: vec![p("src/seul.txt")],
    };
    assert_eq!(transfer(&a, send()).await.state, TransferState::Done);
    let first = received(&mut eb).await;
    assert_eq!(transfer(&a, send()).await.state, TransferState::Done);
    let second = received(&mut eb).await;
    assert!(
        first.starts_with(&p("inbox")) && first.ends_with("/seul.txt"),
        "{first}"
    );
    assert!(second.ends_with("/seul (2).txt"), "{second}");
    assert_eq!(fs::read(&first).unwrap(), b"un fichier");
    let s = transfer(
        &a,
        Request::Send {
            instance_id: idb.clone(),
            paths: vec![p("src/Photos")],
        },
    )
    .await;
    assert_eq!(s.state, TransferState::Done, "{:?}", s.error);
    let sender_dir = Path::new(&first).parent().unwrap().to_path_buf();
    same_tree(&base.join("src/Photos"), &sender_dir.join("Photos"));

    // Annulation d'un gros envoi : aucun fichier incomplet ne reste chez B.
    let big = base.join("src/gros.bin");
    fs::File::create(&big).unwrap().set_len(4 << 30).unwrap();
    let Response::Transfer { id } = ok(&a, up(&rw, vec![big.display().to_string()])).await else {
        panic!()
    };
    wait_until("début du gros envoi", async || {
        let Response::Transfers { transfers } = a.request(Request::Transfers).await else {
            return false;
        };
        transfers.iter().any(|t| t.id == id && t.bytes_done > 0)
    })
    .await;
    ok(&a, Request::CancelTransfer { id }).await;
    wait_until("annulation", async || {
        let Response::Transfers { transfers } = a.request(Request::Transfers).await else {
            return false;
        };
        transfers
            .iter()
            .any(|t| t.id == id && t.state == TransferState::Cancelled)
    })
    .await;
    wait_until("nettoyage côté serveur", async || {
        walk(&base.join("rw")).iter().all(|e| !e.ends_with(".hashi-part"))
    })
    .await;
    assert!(!base.join("rw/gros.bin").exists());
    no_partials(&base.join("dl"));
    no_partials(&base.join("inbox"));

    // Partage désactivé : invisible et inaccessible.
    ok(
        &b,
        Request::ShareUpdate {
            id: "Lecture".into(),
            name: None,
            writable: None,
            enabled: Some(false),
        },
    )
    .await;
    let Response::RemoteShares { shares } = ok(
        &a,
        Request::RemoteShares {
            instance_id: idb.clone(),
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(shares.len(), 1);
    assert!(
        err(
            &a,
            Request::RemoteList {
                instance_id: idb.clone(),
                share: ro.clone(),
                path: String::new()
            }
        )
        .await
        .contains("404")
    );
    // Retrait d'un partage : le contenu reste.
    ok(&b, Request::ShareRemove { id: ro.clone() }).await;
    assert!(base.join("ro/seul.txt").exists());

    let _ = ida;
    a.shutdown().await;
    b.shutdown().await;
}

/// Requêtes forgées par une machine de confiance malveillante (identité de A, client brut).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_trusted_peer_is_confined() {
    if skip() {
        return;
    }
    let t = tempfile::tempdir().unwrap();
    let base = t.path();
    for d in ["a", "b", "ro", "rw", "inbox", "secret"] {
        fs::create_dir_all(base.join(d)).unwrap();
    }
    fs::write(base.join("secret/cle"), b"secret").unwrap();
    fs::write(base.join("ro/doc.txt"), b"doc").unwrap();
    std::os::unix::fs::symlink(base.join("secret"), base.join("rw/fuite")).unwrap();
    std::os::unix::fs::symlink(base.join("secret/cle"), base.join("rw/cle")).unwrap();
    let (a, _) = engine(&base.join("a")).await;
    let (b, port) = engine(&base.join("b")).await;
    let p = |d: &str| base.join(d).display().to_string();
    ok(&b, Request::SetInbox { path: p("inbox") }).await;
    ok(
        &b,
        Request::ShareAdd {
            path: p("ro"),
            name: Some("ro".into()),
            writable: false,
        },
    )
    .await;
    ok(
        &b,
        Request::ShareAdd {
            path: p("rw"),
            name: Some("rw".into()),
            writable: true,
        },
    )
    .await;
    pair(&a, &b).await;
    let idb = b.instance_id().clone();
    // Client brut portant l'identité de A (de confiance pour B).
    let (ida_key, _) = Identity::load_or_create(&Paths::under(&base.join("a")).identity_file()).unwrap();
    let tls = TlsIdentity::new(&ida_key).unwrap();
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let conn = PeerConnection::connect(&tls, &idb, &[addr]).await.unwrap();
    let to = Duration::from_secs(10);
    let get = async |path: &str| conn.call(Method::GET, path, None, to, 1 << 20).await.unwrap();

    // Traversée, chemins absolus, encodages, NUL, liens.
    for q in [
        "../secret/cle",
        "%2e%2e/secret/cle",
        "%2E%2E%2Fsecret%2Fcle",
        "/etc/passwd",
        "%2Fetc%2Fpasswd",
        "doc.txt%00",
        "a//b",
        "./doc.txt",
    ] {
        let (s, _) = get(&format!("/v1/shares/s1/file?path={q}")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{q}");
    }
    for q in ["fuite/cle", "cle", "fuite"] {
        let (s, body) = get(&format!("/v1/shares/s2/file?path={q}")).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{q} : {}", String::from_utf8_lossy(&body));
    }
    let (s, _) = get("/v1/shares/s2/list?path=fuite").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = get("/v1/shares/s9/list?path=").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = get("/v1/shares/s1/list?path=&extra=1").await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "paramètre inconnu");
    // Le dossier de réception n'est ni listable ni lisible.
    let (s, _) = get("/v1/inbox/file?path=x").await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);

    // Écritures malveillantes.
    let put = async |path: &str, data: &[u8], hash: Option<[u8; 32]>| {
        let (tx, body) = channel(4);
        tx.send(Ok(Frame::data(Bytes::copy_from_slice(data)))).await.unwrap();
        if let Some(h) = hash {
            tx.send(Ok(hash_trailer(&h))).await.unwrap();
        }
        drop(tx);
        let req = HttpRequest::put(uri(path)).body(body.boxed()).unwrap();
        let resp = conn.send(req).await.unwrap();
        let status = resp.status();
        let text = resp
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        (status, String::from_utf8_lossy(&text).into_owned())
    };
    let good = *blake3::hash(b"abc").as_bytes();
    let (s, m) = put("/v1/shares/s2/file?path=sans-condensat", b"abc", None).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{m}");
    let (s, m) = put("/v1/shares/s2/file?path=altere", b"abd", Some(good)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{m}");
    let (s, _) = put("/v1/shares/s2/file?path=tronque&size=10", b"abc", Some(good)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = put("/v1/shares/s2/file?path=trop&size=1", b"abc", Some(good)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = put("/v1/shares/s2/file?path=fuite/x", b"abc", Some(good)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "écriture à travers un lien");
    let (s, _) = put("/v1/shares/s2/file?path=x.hashi-part", b"abc", Some(good)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "nom réservé");
    let (s, _) = put("/v1/shares/s1/file?path=doc.txt&conflict=overwrite", b"abc", Some(good)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "partage en lecture seule");
    let (s, _) = put(
        "/v1/shares/s2/file?path=huge&size=18446744073709551615",
        b"abc",
        Some(good),
    )
    .await;
    assert_eq!(s, StatusCode::INSUFFICIENT_STORAGE);
    // Remplacement explicite d'un lien : le lien est remplacé, sa cible reste intacte.
    let (s, _) = put("/v1/shares/s2/file?path=cle&conflict=overwrite", b"abc", Some(good)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(fs::read(base.join("secret/cle")).unwrap(), b"secret");
    // Dossier de réception : écrasement impossible, traversée impossible.
    let (s, _) = put("/v1/inbox/file?path=r.txt&conflict=overwrite", b"abc", Some(good)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, m) = put("/v1/inbox/file?path=r.txt&conflict=overwrite", b"abc", Some(good)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(m.contains("r (2).txt"), "{m}");
    let (s, _) = put("/v1/inbox/file?path=../evade.txt", b"abc", Some(good)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(!base.join("evade.txt").exists());
    // Contrôle JSON des opérations.
    let post = async |path: &str, body: &str| {
        conn.call(Method::POST, path, Some(body.as_bytes().to_vec()), to, 4096)
            .await
            .unwrap()
            .0
    };
    assert_eq!(
        post("/v1/shares/s2/delete", r#"{"path":""}"#).await,
        StatusCode::BAD_REQUEST,
        "racine"
    );
    assert_eq!(
        post("/v1/shares/s2/delete", r#"{"path":"../secret"}"#).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post("/v1/shares/s2/rename", r#"{"from":"cle","to":"../../vol"}"#).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post("/v1/shares/s2/mkdir", r#"{"path":"fuite/d","parents":true}"#).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post("/v1/shares/s2/delete", r#"{"path":"fuite"}"#).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        fs::read(base.join("secret/cle")).unwrap(),
        b"secret",
        "suppression du lien seul"
    );
    no_partials(&base.join("rw"));
    no_partials(&base.join("inbox"));

    // Révocation : plus aucun accès.
    b.revoke(a.instance_id()).await.unwrap();
    let conn = PeerConnection::connect(&tls, &idb, &[addr]).await.unwrap();
    let (s, _) = conn.call(Method::GET, "/v1/shares", None, to, 4096).await.unwrap();
    assert_eq!(s, StatusCode::FORBIDDEN);
    let _ = full(Bytes::new());
    a.shutdown().await;
    b.shutdown().await;
}
