# Dépendances : faisabilité et licences

Relevé effectué le 2026-12-02 via l'API crates.io (dernière version stable publiée). Les dépendances transitives sont vérifiées par `cargo deny check` (`deny.toml`) : licences, sources et avis de sécurité conformes à la fin de la phase 1.

Licence du projet : **GPL-3.0-only**. Les licences MIT, Apache-2.0, ISC, BSD-3-Clause, CC0, Unlicense et Apache-2.0 WITH LLVM-exception sont compatibles avec GPLv3.

## Dépendances retenues

| Rôle | Crate | Version | Licence | Rust min. | Avis |
|---|---|---|---|---|---|
| Interface graphique | slint (+ slint-build) | 1.19.1 | GPL-3.0-only OR licences Slint | 1.95 | Retenu (option GPL-3.0). `default-features = false` : `backend-winit` (Wayland et X11), `renderer-femtovg` (OpenGL), `renderer-software` (repli sans OpenGL), `accessibility`. Pas de backend Qt. Textes marqués `@tr` pour les traductions futures. |
| Exécution asynchrone | tokio | 1.54.1 | MIT | 1.85 | Retenu. |
| Serveur HTTP | axum | 0.8.9 | MIT | 1.80 | Retenu (API HTTPS interne, pas WebDAV). |
| HTTP bas niveau | hyper | 1.13.0 | MIT | 1.63 | Serveur et client HTTP/2 sur TLS, utilisé directement. |
| Client HTTP | hyper (client HTTP/2) | 1.x | MIT | — | **Remplace reqwest** (phase 2) : contrôle direct des connexions par pair (révocation), trailers HTTP/2 pour la phase 3, une dépendance de moins. |
| Utilitaires HTTP | hyper-util, http, http-body-util, bytes, tower | — | MIT | — | Exécution tokio, corps bornés, routage. |
| TLS | rustls | 0.23.46 | Apache-2.0 OR ISC OR MIT | 1.71 | Retenu, TLS 1.3 uniquement, `default-features = false`, `ring`, `std`. |
| TLS async | tokio-rustls | 0.26.6 | MIT OR Apache-2.0 | 1.71 | Retenu, `default-features = false`, `ring`. |
| Primitives crypto | ring | 0.17.14 | Apache-2.0 AND ISC | 1.66 | Fournisseur rustls retenu. |
| Certificats | rcgen | 0.14.10 | MIT OR Apache-2.0 | 1.88 | Certificat autosigné Ed25519, `default-features = false`, `crypto`, `ring`. |
| Découverte | mdns-sd | 0.22.0 | Apache-2.0 OR MIT | 1.71 | Retenu. Pur Rust, sans Avahi. Cohabitation avec avahi-daemon sur UDP 5353 à valider. |
| Interfaces réseau | if-addrs | 0.15.0 | MIT OR BSD-3-Clause | — | Adresses et masques réels. |
| Changements réseau | if-addrs (`IfChangeNotifier`) | 0.15.0 | MIT OR BSD-3-Clause | — | Événements netlink ; `if-watch` n'est plus nécessaire. |
| Erreurs | thiserror | 2 | MIT OR Apache-2.0 | — | Types d'erreurs. |
| JSON | serde_json | 1 | MIT OR Apache-2.0 | — | API et socket de contrôle. |
| Journaux | tracing-subscriber | 0.3 | MIT | — | Sortie console du moteur (`HASHI_LOG`). |
| Système de fichiers | rustix | 1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 1.65 | `openat2`, `renameat2`, `statx`, `linkat`, `unlinkat`, `futimens`, hostname. Confinement de `hashi-fs` écrit directement dessus (phase 3). |
| Configuration XDG | directories | 6.0.0 | MIT OR Apache-2.0 | — | Retenu. |
| Sérialisation | serde / toml | 1.0.229 / 1.2.3 | MIT OR Apache-2.0 | 1.85 | Fichiers de configuration lisibles. |
| Intégrité | blake3 | 1.8.x | CC0-1.0 OR Apache-2.0 (…) | — | Condensat des transferts, calculé à la volée des deux côtés et transmis en trailer HTTP/2. |
| Paramètres d'URL | serde_urlencoded | 0.7 | MIT OR Apache-2.0 | — | Encodage des chemins dans les requêtes (déjà présent via axum). |
| Journalisation | tracing | 0.1.44 | MIT | 1.65 | Retenu, sortie locale uniquement. |
| Notifications | notify-rust | 4.19.0 | MIT OR Apache-2.0 | 1.89 | Utilisé en phase 5, dans le processus du moteur. D-Bus `org.freedesktop.Notifications`. |
| Zone de notification | ksni | 0.3.8 | Unlicense | 1.80 | Utilisé en phase 5, dans le processus du moteur. StatusNotifierItem (KDE, XFCE, GNOME avec extension). Facultatif à l'exécution. |
| D-Bus | zbus | 5.19 | MIT | — | Lecture de l'état de firewalld sur le bus système (`hashi-diag`), sans privilèges. Déjà présent via Slint (accessibilité) ; fonction `tokio`. |
| Icône (zone de notification) | png | 0.18 | MIT OR Apache-2.0 | — | Décodage de l'icône embarquée en ARGB pour StatusNotifierItem ; captures d'écran. |
| Sélecteur de fichiers | rfd | 0.18.0 | MIT | 1.92 | `default-features = false`, `xdg-portal` uniquement (sans GTK). Nécessite xdg-desktop-portal et un service de sélection de fichiers. |
| Dates locales | chrono | 0.4 | MIT OR Apache-2.0 | — | Affichage des dates dans l'explorateur (déjà présent via Slint). |
| Signaux | libc | 0.2 | MIT OR Apache-2.0 | — | SIGPIPE par défaut pour les commandes en ligne (`hashi peers \| head`). Déjà présente indirectement. |
| Captures (option) | png | 0.18 | MIT OR Apache-2.0 | — | Fonction `screenshots` seulement, hors binaire normal. |

## Écartées ou en attente

| Crate | Raison |
|---|---|
| aws-lc-rs (fournisseur rustls par défaut) | Compilation C plus lourde (cmake) et licences multiples. `ring` suffit pour TLS 1.3 + Ed25519. |
| cap-std 4.0.3 (Apache-2.0 WITH LLVM-exception…) | Écarté en phase 3 : `hashi-fs` utilise `rustix::fs::openat2` directement (environ 400 lignes, plus simple à auditer, contrôle explicite des liens et des points de montage). |
| spake2 0.4.0 | Dernière version en 2023. Ne convient qu'à un appairage par saisie de code, pas à la comparaison visuelle demandée. Gardé en réserve. |
| WebDAV, Samba, NFS, Avahi, SSH | Exclus par le cahier des charges. |

## Contraintes de toolchain

- **Slint 1.19 exige Rust ≥ 1.95.** Le rustc de Debian 13 (1.85) ne suffit pas, donc rustup est nécessaire sur le poste de développement. Version épinglée dans `rust-toolchain.toml`.
- Paquets système de compilation (Debian 13) : `build-essential pkg-config libfontconfig1-dev libxkbcommon-dev libwayland-dev libegl-dev`. Sur ce poste, tous sont installés (vérifié le 2026-12-02), avec Rust 1.100.1.
- Exécution (AppImage) : libxkbcommon, libwayland-client, libX11/libxcb, fontconfig, libEGL/libGL sont chargés dynamiquement et présents sur tout bureau Linux. Le moteur de rendu logiciel de Slint sert de repli sans GPU.
- glibc : construit sur Debian 13 ; le binaire exige GLIBC_2.38 (`fmod`/`fmodf`, nouvelle version de symbole sur x86_64 ; les symboles 2.39 de la bibliothèque standard sont facultatifs). Debian 13, Ubuntu 24.04+, Fedora 39+, Arch : compatibles d'après les symboles requis (testé sur Debian 13 et Fedora le 2026-12-07 ; autres distributions non testées).
- AppImage : runtime type 2 officiel (statique, FUSE 3 intégré, MIT), version `20251108` épinglée par SHA-256 dans `packaging/build-appimage.sh`. Sans FUSE : `--appimage-extract-and-run`.

## Installation de la toolchain (à exécuter par l'utilisateur)

```bash
sudo apt install build-essential pkg-config libfontconfig1-dev libxkbcommon-dev libwayland-dev libegl-dev
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
rustup component add rustfmt clippy
cargo install --locked cargo-deny
```
