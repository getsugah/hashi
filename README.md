# Hashi 橋

Partage de fichiers et de dossiers en réseau local, pour Linux. Pair à pair, chiffré, sans compte ni cloud.

**Installer. Lancer. Partager.**

> État : version 0.1.0 (AppImage x86_64, fichier desktop, AppStream) ; tests croisés Fedora ↔ Debian validés (2026-12-07), autres distributions et bureaux à tester.

## Captures

| Mes dossiers | Ordinateurs |
| --- | --- |
| ![Mes dossiers partagés](Captures/mes-dossiers.png) | ![Ordinateurs du réseau local](Captures/ordinateurs.png) |
| **Transferts** | **Paramètres** |
| ![Transferts](Captures/transferts.png) | ![Paramètres](Captures/parametres.png) |

## Fonctionnalités

- **Découverte automatique** des machines Hashi du réseau local (mDNS), sans configuration.
- **Appairage** une seule fois par machine, avec un code à 4 chiffres à comparer.
- **Chiffrement** TLS 1.3, identités Ed25519 épinglées, sans autorité centrale.
- **Partage de dossiers** en lecture seule par défaut, modifications autorisables dossier par dossier.
- **Envoi de fichiers** vers le dossier de réception (`~/Hashi`) d'une machine de confiance.
- **Diagnostic réseau** : vérification du pare-feu, commandes proposées, rapport anonymisé.
- **Rien ne sort du réseau local** : pas de compte, pas de cloud, pas de télémétrie.
- Interface graphique (Slint) et ligne de commande `hashi`.

## Installation (AppImage)

```bash
chmod +x Hashi-0.1.0-x86_64.AppImage
./Hashi-0.1.0-x86_64.AppImage            # fenêtre ; même commandes que hashi (ex. ./Hashi-….AppImage diag)
```

Aucune installation ni droits administrateur. Prérequis : Linux x86_64, glibc ≥ 2.38 (Debian 13, Ubuntu 24.04, Fedora 39 et plus récents), bureau Wayland ou X11. Le démarrage automatique (Paramètres) enregistre le chemin de l'AppImage : ne la déplacez pas ensuite, ou réactivez-le. Construction : `packaging/build-appimage.sh`.

## Compilation et essai

Prérequis : Rust (rustup, version épinglée dans `rust-toolchain.toml`).

```bash
cargo build --release -p hashi
./target/release/hashi                # fenêtre (lance le moteur si besoin)
./target/release/hashi --background   # moteur
./target/release/hashi peers --watch  # machines Hashi du réseau local
./target/release/hashi pair <machine> # appairage (code à 4 chiffres à comparer)
./target/release/hashi pairing        # sur l'autre machine : répondre aux demandes
./target/release/hashi trusted        # machines de confiance ; hashi revoke <machine>
./target/release/hashi share add ~/Documents [--rw]  # partager un dossier (lecture seule par défaut)
./target/release/hashi ls <machine> [partage/chemin] # parcourir les partages d'une machine de confiance
./target/release/hashi get <machine> <partage/chemin> [destination]
./target/release/hashi send <machine> <fichiers…>    # dépôt dans son dossier de réception (~/Hashi)
./target/release/hashi diag                          # pare-feu, commandes proposées, rapport anonymisé
./target/release/hashi help                          # toutes les commandes
./target/release/hashi quit
```

Tests : `cargo test --workspace` (`HASHI_SKIP_NET_TESTS=1` pour ignorer les tests mDNS).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Dépendances et licences](docs/DEPENDANCES.md)
- [Logo](assets/logo/README.md)

## Licence

GPL-3.0-only — voir [LICENSE](LICENSE).

*Hashi — Your files. Your network.*
