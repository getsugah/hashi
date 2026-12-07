# Logo Hashi

Source validée : `source/hashi-logo-reference.jpg` (1254×1254, fournie le 2026-12-02).
Les SVG sont une vectorisation fidèle de cette image. Les dégradés blanc → bleu glacier sont recréés en SVG.

## Palette

| Rôle | Couleur |
|---|---|
| Bleu nuit (fond) | `#04132D` |
| Blanc | `#F6F5F2` |
| Bleu glacier | `#75BAF0` |
| Glacier clair (dégradés) | `#A9DDF9` |
| Variante claire : bleu | `#3A8FDB` |

## Fichiers

| Fichier | Usage |
|---|---|
| `svg/hashi-logo-dark.svg` | Logo complet sur fond bleu nuit (version de référence) |
| `svg/hashi-logo-light.svg` | Logo complet sur fond blanc (le blanc devient bleu nuit) |
| `svg/hashi-logo-transparent-*.svg` | Logo complet sans fond, pour fond sombre ou clair |
| `svg/hashi-symbol-dark-bg.svg`, `svg/hashi-symbol-light-bg.svg` | Symbole sans texte (interface, à propos) |
| `svg/hashi-symbol-mono.svg` | Monochrome en `currentColor`, croisements marqués par de fines coupures |
| `svg/hashi-symbolic.svg` | Icône symbolique GNOME/KDE (recolorée par le thème) |
| `svg/hashi-app-icon.svg` | Icône d'application (symbole sur carré arrondi bleu nuit) |
| `svg/hashi-app-icon-small.svg` | Variante ≤ 32 px : symbole agrandi, plus lisible |
| `../icons/hicolor/` | Arborescence d'icônes freedesktop prête à installer (16 → 512 px, scalable, symbolic) |
| `png/` | Exports PNG du logo et du symbole |

## Régénération

Outils : `resvg` et `vtracer` 0.6.5 (`cargo install --locked resvg vtracer@0.6.5`).

```bash
cd assets/logo/tools/logotool && cargo build --release
W=$(mktemp -d); O=$(mktemp -d)
./target/release/logotool ../../source/hashi-logo-reference.jpg "$W"
for n in sym-fg sym-blue sym-mono fade-bottom fade-center text; do
  vtracer --input "$W/$n.png" --output "$W/$n.svg" --colormode bw --mode spline \
    --filter_speckle 8 --corner_threshold 60 --segment_length 4 --splice_threshold 45 --path_precision 1
done
python3 ../compose.py "$W" "$O"   # SVG générés dans $O
```

Les PNG se produisent ensuite avec `resvg -w <taille> <fichier>.svg <sortie>.png`, en utilisant `hashi-app-icon-small.svg` pour les tailles ≤ 32 px.

Le nom d'icône `hashi` sera remplacé par l'identifiant d'application définitif (format DNS inversé) lors de l'intégration AppStream.
