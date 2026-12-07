# Architecture de Hashi

Statut : **validée le 2026-12-02** (décisions 1 et 2 tranchées par l'utilisateur). Les crates `hashi-server` et `hashi-client` prévues initialement ont été intégrées à `hashi-net` (transport) et `hashi-engine` (routes), pour éviter des crates trop minces.

## 1. Vue d'ensemble

Un seul exécutable `hashi`, deux rôles :

```
┌──────────────────────────── hashi (processus moteur) ────────────────────────────┐
│ hashi-net        hashi-security        hashi-fs           hashi-diag             │
│ interfaces       identité Ed25519      partages           pare-feu               │
│ mDNS             TLS 1.3 mutuel        confinement fd     rapport                │
│ veille réseau    appairage / confiance transferts         test de connectivité   │
│        └──────────────┬──────────────────────┘                                   │
│        transport hashi-net : serveur et client HTTP/2 sur TLS (hyper)            │
│                        └──────── hashi-engine (orchestration, état, événements)  │
└───────────────────────────────────────────┬──────────────────────────────────────┘
                                            │ socket Unix $XDG_RUNTIME_DIR/hashi/ctl
                                  hashi-gui (Slint), zone de notification
```

**Décision 1 (validée) : deux processus.** Moteur et interface sont séparés, lancés depuis le même binaire (`hashi` = interface qui démarre le moteur si besoin, `hashi --background` = moteur seul). Implémenté en phase 4 : l'interface lance le moteur dans un groupe de processus distinct, communique uniquement par le socket de contrôle (requêtes et flux d'événements), se reconnecte s'il redémarre, et fermer la fenêtre laisse le moteur actif. Une seconde commande `hashi` n'ouvre pas de seconde fenêtre.
- Fermer la fenêtre libère la mémoire du rendu graphique ; le moteur en arrière-plan reste léger.
- Le démarrage automatique de session lance seulement le moteur, ce qui fonctionne sous GNOME sans zone de notification.
- « Quitter Hashi » arrête le moteur, ce qui distingue clairement la fermeture de la fenêtre de l'arrêt complet.
- Coût : un petit protocole local (JSON par lignes sur socket Unix, permissions 0600, vérification `SO_PEERCRED` de l'UID).


## 2. Crates du workspace

| Crate | Responsabilité | Dépend de |
|---|---|---|
| `hashi-core` | Types communs, configuration XDG, erreurs, identifiants, protocole de contrôle local | serde, toml, directories |
| `hashi-security` | Identité, certificats, vérificateurs TLS à épinglage, appairage, magasin de confiance | rustls, ring, rcgen |
| `hashi-net` | Interfaces filtrées (VPN, bridges, conteneurs), mDNS, surveillance des changements, transport HTTP/2 sur TLS (serveur avec limites et fermeture par pair, client épinglé) | mdns-sd, if-addrs, rustix, hyper, tokio-rustls, axum |
| `hashi-fs` | Partages, permissions, accès confiné, listage, lecture et écriture en streaming, renommage atomique | rustix, blake3 |
| `hashi-diag` | Détection des pare-feu, génération des commandes, rapport anonymisé | hashi-net |
| `hashi-engine` | Orchestration, routes de l'API HTTPS et contrôle d'accès, appairage, révocation, bus d'événements, socket de contrôle (phase 3 : file de transferts) | toutes les crates ci-dessus |
| `hashi` (bin) | Point d'entrée, interface Slint, zone de notification, notifications | slint, ksni, notify-rust, rfd |

Règle : seule la crate `hashi` dépend de Slint. Le moteur reste testable sans affichage.

## 3. Identité

- Au premier lancement : paire de clés Ed25519 générée par `ring`, puis certificat X.509 autosigné généré par `rcgen` (validité longue, CN = hostname, champ informatif seulement).
- **Identifiant d'instance** : SHA-256 de la SubjectPublicKeyInfo, encodé en base32 (52 caractères). Seul ce condensat fait foi ; le hostname et l'IP ne servent jamais d'identité.
- Stockage : `$XDG_DATA_HOME/hashi/identity.key` (0600, répertoire 0700). Jamais inclus dans le diagnostic.

## 4. Découverte (mDNS)

- Service `_hashi._tcp.local.`, nom d'instance `<hostname>-<8 premiers caractères de l'identifiant>` pour éviter les conflits de hostname.
- Enregistrement TXT : `id=<identifiant>`, `pv=1` (version du protocole), `name=<hostname>`. Le port est dans l'enregistrement SRV. Aucune information sur les partages.
- Annonce limitée aux interfaces autorisées. Exclusions par défaut, par nom et par type (`/sys/class/net/*/type`, présence de `bridge/`, `tun_flags`, driver `veth`) : `lo`, `tun*`, `tap*`, `wg*`, `tailscale*`, `zt*`, `virbr*`, `vmbr*`, `docker*`, `br-*`, `veth*`, `podman*`, `cni*`, `flannel*`, `lxcbr*`, `vnet*`.
- Changements réseau : événements netlink (`if-addrs::IfChangeNotifier`) qui déclenchent la mise à jour des adresses annoncées. La reprise après veille est détectée par un saut d'horloge monotone/boottime, puis provoque une nouvelle annonce et une nouvelle requête mDNS.
- Pair hors ligne : expiration TTL mDNS, ou échec de connexion répété.

## 5. Transport et authentification

Depuis la phase 2, tout passe en **HTTP/2 sur TLS 1.3 mutuel** (ALPN `h2`), côté serveur comme côté client (`hyper` direct, sans proxy, sans redirection ni résolution DNS). Les connexions venant d'adresses hors des sous-réseaux autorisés sont fermées avant la poignée de main TLS. Le certificat autosigné est régénéré à chaque démarrage à partir de la clé persistante ; seules la clé et son condensat font foi.

Limites du serveur : 128 connexions au total, 16 par adresse IP, poignée de main en 10 s au plus, 64 flux HTTP/2 simultanés, en-têtes de 16 Kio au plus, corps JSON de 4 Kio au plus, *keep-alive* HTTP/2 (30 s, délai de 20 s).

Points d'accès en phase 2 :

| Méthode | Route | Accès |
|---|---|---|
| GET | `/v1/hello` | toute instance authentifiée (identifiant, nom, versions, `trusts_you`) |
| POST | `/v1/pair/start`, `/reveal`, `/confirm`, `/wait` | toute instance authentifiée, avec limitation de débit |
| GET | `/v1/ping` | machines de confiance (test de connectivité) |


- HTTP/2 sur **TLS 1.3 uniquement**, authentification mutuelle par certificat.
- Les certificats autosignés sont vérifiés par **épinglage** : vérificateurs rustls personnalisés (`ServerCertVerifier` / `ClientCertVerifier`) qui contrôlent le condensat de la clé publique attendue **et** les signatures de la poignée de main avec les fonctions de vérification du fournisseur `ring`. La validation n'est jamais désactivée.
  - Client vers pair connu : l'identifiant attendu (issu du magasin de confiance ou du TXT mDNS) doit correspondre au certificat présenté. Sinon, la connexion est refusée.
  - Serveur : accepte tout certificat client cryptographiquement valide, puis **autorise chaque requête** selon l'identifiant du client et le magasin de confiance.
- Points d'accès sans confiance : `GET /v1/hello` (identifiant, nom, version) et `POST /v1/pair/*`. Tous les autres renvoient 403 si le pair n'est pas de confiance ou a été révoqué.

## 6. Appairage

Une simple comparaison d'un code court calculé sur les deux certificats est **vulnérable** : un attaquant en position d'interception choisit ses propres clés et peut en essayer des milliers jusqu'à obtenir des codes identiques des deux côtés.

Schéma retenu : **comparaison de chaînes courtes avec engagement préalable** (famille SAS-MCA de Vaudenay, utilisée par Bluetooth SSP « Numeric Comparison » et ZRTP). Ce n'est pas un protocole inventé. Il s'exécute dans le canal TLS mutuel :

1. A (initiateur) envoie `C = SHA-256("hashi-pair-v1" ‖ idA ‖ idB ‖ Na)`, où Na est un aléa de 256 bits.
2. B répond avec son aléa Nb.
3. A révèle Na. B vérifie C.
4. Chacun calcule `code = SHA-256("hashi-sas-v1" ‖ idA ‖ idB ‖ Na ‖ Nb) mod 10⁴`, sur **4 chiffres**, affiché en `1234`.
5. Chaque utilisateur confirme que les codes correspondent ; les deux confirmations sont nécessaires. L'identité du pair est alors enregistrée.

Les identifiants sont ceux **observés dans la session TLS**. Grâce à l'engagement, l'attaquant ne peut pas choisir ses valeurs en fonction du code : il n'a qu'**une chance sur 10 000 par tentative**, et chaque tentative est visible par l'utilisateur (demande d'appairage inattendue). Limites : une demande d'appairage en cours par pair, délai d'expiration de 2 minutes, refus temporaire après plusieurs échecs.

**Décision 2 (validée)** : comparaison visuelle d'un code à 4 chiffres. Une relecture sécurité externe de l'implémentation reste recommandée avant la publication.

Déroulement réel : start → reveal (B affiche le code) → décision locale de A → `confirm` → `wait` (décision de B). Chaque machine enregistre l'autre quand **les deux** utilisateurs ont accepté. Une session terminée est conservée jusqu'à son expiration, pour qu'une confirmation tardive reçoive le bon résultat.

Révocation : suppression du magasin de confiance, fermeture immédiate des connexions entrantes et sortantes de ce pair, abandon de ses demandes d'appairage. Elle est unilatérale : l'autre machine n'est pas prévenue, mais toutes ses requêtes protégées reçoivent 403.

## 7. API de fichiers (v1)

Toutes les routes exigent un pair de confiance. Les chemins sont des segments relatifs au partage, encodés en URL, et validés par `hashi-fs` (pas d'octet NUL, pas de `..`, pas de chemin absolu, pas de segment vide, longueur bornée).

| Méthode | Route | Permission |
|---|---|---|
| GET | `/v1/shares` | partages actifs visibles par ce pair |
| GET | `/v1/shares/{id}/list?path=`, `/stat?path=` | lecture |
| GET | `/v1/shares/{id}/file?path=` | lecture (flux, en-têtes `hashi-size` et `hashi-mtime`, trailer `hashi-blake3`) |
| PUT | `/v1/shares/{id}/file?path=&size=&mtime=&conflict=` | écriture (`conflict` : `rename` par défaut, `fail`, `overwrite`) |
| POST | `/v1/shares/{id}/mkdir`, `/rename`, `/delete` (JSON) | écriture |
| PUT | `/v1/inbox/file?path=&size=&mtime=` | pair de confiance (ajout uniquement, voir §7 bis) |
| POST | `/v1/inbox/mkdir` | pair de confiance (dossiers vides d'un envoi) |

Paramètres inconnus refusés (400). Codes d'erreur : 400 chemin invalide, 403 lien, point de montage ou lecture seule, 404 introuvable, 409 conflit, 422 intégrité (condensat absent ou faux, taille différente de l'annonce), 507 espace insuffisant. La reprise par `Range` n'est pas encore implémentée.

- **Dossiers complets** : le client parcourt l'arborescence et transfère fichier par fichier, sans archive côté serveur.
- **Intégrité** : BLAKE3 calculé à la volée pendant l'envoi et transmis en *trailer* HTTP/2 (`hashi-blake3`). Le récepteur calcule le même condensat pendant l'écriture et ne renomme le fichier qu'en cas de correspondance. Le chiffrement authentifié TLS protège déjà le transit ; BLAKE3 couvre en plus la lecture et l'écriture disque ainsi que les troncatures.
- **Écriture** : fichier temporaire `.<nom>.<aléa>.hashi-part` (créé en `O_EXCL | O_NOFOLLOW`), puis `fsync`, date de modification, `renameat2(RENAME_NOREPLACE)` et `fsync` du dossier. Repli sans `RENAME_NOREPLACE` : `linkat` (atomique), puis contrôle préalable sur les systèmes sans liens physiques (FAT, exFAT). Conflit : `rename` (« fichier (2).ext »), `fail` ou `overwrite` (sur confirmation explicite seulement ; remplace un fichier ou un lien, jamais un dossier, jamais la cible d'un lien). Un fichier temporaire est supprimé si le transfert échoue ou est annulé.
- **Transferts** (client, `hashi-engine::transfers`) : 3 transferts simultanés, les suivants en file d'attente ; inventaire des dossiers puis fichier par fichier ; progression, débit (moyenne glissante), temps restant, annulation ; historique des 50 derniers. Mémoire bornée : canaux de 8 blocs de 256 Kio entre le réseau et le disque, fenêtres HTTP/2 adaptatives.
- Ressources : nombre maximal de connexions et de flux, délais d'inactivité, taille des en-têtes et des requêtes de contrôle bornée, aucune limite sur le corps des fichiers mais vérification de l'espace disque libre avant l'écriture.

## 7 bis. Dossier de réception

Décision du 2026-12-02 : l'envoi direct vers une machine de confiance dépose les fichiers dans un dossier de réception dédié.

- Emplacement par défaut : `~/Hashi/`, créé à la première réception. Modifiable dans les paramètres.
- Il est **toujours distinct** des dossiers partagés. Hashi refuse un dossier de réception situé dans un partage, ou un partage qui contient le dossier de réception, pour que les autres machines ne puissent jamais lire les fichiers reçus.
- Un sous-dossier par expéditeur : `<réception>/<nom de la machine>/`, nom assaini et rendu unique par l'identifiant si deux machines portent le même nom.
- **Aucune confirmation** pour les machines de confiance. Une notification est affichée à la fin de la réception. Les machines non autorisées reçoivent 403.
- **Ajout uniquement** : l'expéditeur ne peut ni lister, ni lire, ni écraser, ni supprimer. Un conflit de nom est toujours résolu par renommage automatique (« nom (2).ext »).
- Mêmes garanties que les autres écritures : fichier `.hashi-part`, BLAKE3, renommage atomique `RENAME_NOREPLACE`, contrôle de l'espace libre, confinement par descripteur.
- Envoi de dossiers : l'arborescence est recréée sous le sous-dossier de l'expéditeur.

## 8. Confinement du système de fichiers

- Chaque partage actif conserve un descripteur `O_PATH | O_DIRECTORY` sur sa racine.
- Résolution par `openat2(root_fd, path, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV)` (Linux ≥ 5.6).
- Repli sans openat2 : parcours composant par composant avec `openat(O_NOFOLLOW | O_DIRECTORY)`.
- Les liens symboliques ne sont **jamais suivis**. Ils apparaissent dans le listage avec leur type, mais restent inaccessibles.
- Repli : chaque étape vérifie l'identifiant de montage (`statx` `STATX_MNT_ID`, à défaut le périphérique) ; avec `O_PATH`, un lien final est détecté par `fstat` et refusé. Les deux résolveurs passent les mêmes tests.
- Fichiers spéciaux (FIFO, périphériques, sockets) : listés, jamais ouverts (`O_NONBLOCK` à l'ouverture pour qu'une FIFO ne bloque pas).
- Noms non UTF-8 : ignorés au listage (limite connue). Noms `*.hashi-part` réservés.
- Partages refusés : dossier contenant le dossier de réception ou situé dedans, dossier contenant les fichiers internes de Hashi (clé privée, configuration) ou situé dedans. Comparaison après résolution des liens.
- Toutes les opérations (`statx`, `renameat2`, `unlinkat`, `mkdirat`) sont relatives aux descripteurs, ce qui élimine les situations de concurrence entre vérification et utilisation (TOCTOU).
- Suppression récursive : parcours par descripteurs, sans suivre les liens, et sans franchir les points de montage.

## 9. Pare-feu (lecture seule)

Ordre de détection, du plus spécifique au plus générique :

1. firewalld : `org.fedoraproject.FirewallD1` actif sur le bus système, puis zone de l'interface par D-Bus. Requête sans privilèges, sauf refus polkit.
2. UFW : unité `ufw.service` active et `/etc/ufw/ufw.conf` (`ENABLED=yes`). Les règles exigent root, donc l'état des règles reste « inconnu ».
3. nftables ou iptables seuls : unité active. Les règles ne sont pas lisibles sans `CAP_NET_ADMIN`, donc l'état reste « inconnu ».

« Pare-feu actif » et « blocage constaté » sont distincts : un blocage n'est affirmé qu'après l'échec d'un test de connectivité initié par un pair alors que le mDNS fonctionne.

Test de rappel (phase 5, crate `hashi-diag` et `hashi-engine::diag`) : quand une machine est vérifiée, le moteur lui envoie `POST /v1/reach` (toute instance authentifiée par TLS, une fois par 10 s et par machine). Elle ouvre alors une connexion TLS **neuve** vers les adresses annoncées par mDNS pour cette identité (jamais vers une adresse fournie dans la requête) et répond `reachable`. Un échec affirmé donne « blocage constaté » et une notification unique jusqu'au prochain changement de réseau ; une machine qui ne nous a pas encore découverts répond 409 (non concluant, nouvelle tentative). Le rapport de diagnostic est anonymisé : noms remplacés par « machine-A »…, parties hôtes des adresses masquées, aucun identifiant ni chemin. Les commandes proposées (ajout et retrait) utilisent le sous-réseau réel, l'interface, la zone, le port TCP et UDP 5353, en IPv4 et IPv6.

## 10. Configuration et état

```
$XDG_CONFIG_HOME/hashi/config.toml     port, interfaces (moteur)
$XDG_CONFIG_HOME/hashi/ui.toml         thème, premier lancement terminé (interface uniquement)
$XDG_DATA_HOME/hashi/engine.log        journal du moteur lancé par l'interface
$XDG_RUNTIME_DIR/hashi/gui             socket d'instance unique de la fenêtre (message « show <page> »)
$XDG_RUNTIME_DIR/hashi/hashi.png       icône des notifications (copie de l'icône embarquée)
$XDG_CONFIG_HOME/hashi/shares.toml     partages, permissions, état actif, dossier de réception
$XDG_DATA_HOME/hashi/identity.key      clé privée (0600)
$XDG_DATA_HOME/hashi/trusted.toml      pairs de confiance (identifiant, nom, date)
$XDG_STATE_HOME/hashi/history.toml     historique récent des transferts
$XDG_RUNTIME_DIR/hashi/ctl             socket de contrôle local
~/.config/autostart/hashi.desktop      démarrage automatique (si activé)
```

Écritures de configuration atomiques (fichier temporaire puis renommage). Variables `HASHI_CONFIG_DIR` et `HASHI_PORT` prévues pour les tests.
