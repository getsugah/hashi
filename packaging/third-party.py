"""Licences des bibliothèques Rust intégrées au binaire `hashi`.

Usage : third-party.py <racine du dépôt> <cargo>
Écrit, pour chaque crate réellement liée au binaire (`cargo tree` : dépendances normales du
paquet `hashi` avec les fonctionnalités activées, hors macros procédurales et outils de
compilation), son nom, sa version, sa licence et le texte des fichiers de licence de la crate.
"""

import json
import pathlib
import subprocess
import sys

root_dir, cargo = pathlib.Path(sys.argv[1]).resolve(), sys.argv[2]
target = "x86_64-unknown-linux-gnu"
tree = subprocess.run(
    [cargo, "tree", "--locked", "-e", "normal,no-proc-macro", "-p", "hashi", "--target", target,
     "--prefix", "none", "-f", "{p}"],
    cwd=root_dir, check=True, capture_output=True, text=True).stdout
linked = set()
for line in tree.splitlines():
    parts = line.split()
    if len(parts) >= 2 and parts[1].startswith("v"):
        linked.add((parts[0], parts[1][1:]))
meta = json.loads(subprocess.run(
    [cargo, "metadata", "--locked", "--format-version", "1", "--filter-platform", target],
    cwd=root_dir, check=True, capture_output=True, text=True).stdout)

out = sys.stdout
crates = sorted((p for p in meta["packages"]
                 if p["source"] is not None and (p["name"], p["version"]) in linked),
                key=lambda p: (p["name"], p["version"]))
out.write("Hashi intègre les bibliothèques suivantes (%d), chacune sous sa propre licence.\n\n" % len(crates))
for p in crates:
    out.write("%-40s %-12s %s\n" % (p["name"], p["version"], p["license"] or p["license_file"] or "?"))

for p in crates:
    d = pathlib.Path(p["manifest_path"]).parent
    files = sorted(f for f in d.iterdir()
                   if f.is_file() and f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE")))
    if p["license_file"]:
        lf = d / p["license_file"]
        if lf.is_file() and lf not in files:
            files.append(lf)
    out.write("\n" + "#" * 78 + "\n%s %s — %s\n" % (p["name"], p["version"], p["license"] or "voir ci-dessous"))
    if p["authors"]:
        out.write("Auteurs : %s\n" % ", ".join(p["authors"]))
    if not files:
        ids = sorted({w.strip("()") for w in (p["license"] or "").replace("/", " OR ").split()
                      if w.strip("()") not in ("OR", "AND", "WITH", "")})
        out.write("Aucun fichier de licence fourni par la crate. Texte de référence : %s\n"
                  % ", ".join("https://spdx.org/licenses/%s.html" % i for i in ids))
    for f in files:
        out.write("\n--- %s ---\n" % f.name)
        out.write(f.read_text(encoding="utf-8", errors="replace").rstrip() + "\n")
