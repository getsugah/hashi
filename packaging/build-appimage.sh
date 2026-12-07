#!/usr/bin/env bash
# Construit l'AppImage x86_64 de Hashi : target/appimage/Hashi-<version>-x86_64.AppImage
#
# Prérequis : rustup/cargo (toolchain épinglée), mksquashfs (squashfs-tools, avec zstd), curl, python3.
# Le runtime AppImage (type 2, statique, FUSE 3 intégré) est téléchargé une fois depuis le projet
# AppImage, à une version épinglée et vérifiée par SHA-256, puis réutilisé depuis target/appimage/.
# Aucune information de mise à jour n'est intégrée : Hashi ne contacte jamais Internet.
set -euo pipefail

RUNTIME_TAG=20251108
RUNTIME_SHA256=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d
APP_ID=org.hashi.Hashi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CARGO=${CARGO:-$(command -v cargo || echo "$HOME/.cargo/bin/cargo")}
OUT=$ROOT/target/appimage
APPDIR=$OUT/AppDir
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)
IMAGE=$OUT/Hashi-$VERSION-x86_64.AppImage

die() { echo "build-appimage : $*" >&2; exit 1; }
for t in mksquashfs curl python3 sha256sum; do
    command -v "$t" >/dev/null || die "outil manquant : $t"
done
[ "$(uname -m)" = x86_64 ] || die "construction prévue pour x86_64 uniquement"

echo "== Compilation (release, --locked)"
(cd "$ROOT" && "$CARGO" build --release --locked -p hashi)
BIN=$ROOT/target/release/hashi

echo "== Runtime AppImage $RUNTIME_TAG"
RUNTIME=$OUT/runtime-x86_64-$RUNTIME_TAG
mkdir -p "$OUT"
if [ ! -f "$RUNTIME" ]; then
    curl -fsSL --proto '=https' --tlsv1.2 -o "$RUNTIME.tmp" \
        "https://github.com/AppImage/type2-runtime/releases/download/$RUNTIME_TAG/runtime-x86_64"
    mv "$RUNTIME.tmp" "$RUNTIME"
fi
echo "$RUNTIME_SHA256  $RUNTIME" | sha256sum -c --quiet - || die "empreinte du runtime incorrecte : $RUNTIME"

echo "== AppDir"
rm -rf "$APPDIR"
install -Dm755 "$BIN" "$APPDIR/usr/bin/hashi"
install -Dm644 "$ROOT/packaging/$APP_ID.desktop" "$APPDIR/usr/share/applications/$APP_ID.desktop"
install -Dm644 "$ROOT/packaging/$APP_ID.metainfo.xml" "$APPDIR/usr/share/metainfo/$APP_ID.metainfo.xml"
(cd "$ROOT/assets/icons" && find hicolor -type f \( -name '*.png' -o -name '*.svg' \) -print0 |
    while IFS= read -r -d '' f; do install -Dm644 "$f" "$APPDIR/usr/share/icons/$f"; done)
install -Dm644 "$ROOT/LICENSE" "$APPDIR/usr/share/doc/hashi/LICENSE"
# Licences des bibliothèques Rust intégrées au binaire.
python3 "$ROOT/packaging/third-party.py" "$ROOT" "$CARGO" > "$APPDIR/usr/share/doc/hashi/THIRD-PARTY.txt"
# Racine de l'AppDir : fichier desktop, icône et point d'entrée.
cp "$APPDIR/usr/share/applications/$APP_ID.desktop" "$APPDIR/"
cp "$ROOT/assets/icons/hicolor/256x256/apps/hashi.png" "$APPDIR/hashi.png"
ln -s hashi.png "$APPDIR/.DirIcon"
ln -s usr/bin/hashi "$APPDIR/AppRun"

echo "== Image"
rm -f "$OUT/hashi.squashfs" "$IMAGE"
mksquashfs "$APPDIR" "$OUT/hashi.squashfs" -root-owned -noappend -no-xattrs \
    -comp zstd -Xcompression-level 19 -b 1M -quiet >/dev/null
cat "$RUNTIME" "$OUT/hashi.squashfs" > "$IMAGE"
chmod 755 "$IMAGE"
rm -f "$OUT/hashi.squashfs"
(cd "$OUT" && sha256sum "$(basename "$IMAGE")" > "$(basename "$IMAGE").sha256")
echo "== $IMAGE ($(du -h "$IMAGE" | cut -f1))"
