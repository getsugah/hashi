#!/usr/bin/env bash
# Mesures phase 6 : deux moteurs réels (processus séparés), repos puis transferts volumineux.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/release/hashi}
W=${W:-$ROOT/target/bench}  # sur disque : /tmp est souvent un tmpfs trop petit
SIZE=${SIZE:-4G}
rm -rf "$W"; mkdir -p "$W"
HZ=$(getconf CLK_TCK)

on() { local n=$1; shift; HASHI_CONFIG_DIR=$W/$n HASHI_PORT=$([ "$n" = a ] && echo 29881 || echo 29882) HOME=$W/home-$n "$@"; }
cpu() { awk '{print $14+$15}' /proc/$1/stat; }
rss() { awk '/VmRSS/{print $2}' /proc/$1/status; }
hwm() { awk '/VmHWM/{print $2}' /proc/$1/status; }
calc() { awk "BEGIN{printf \"%.1f\", $1}"; }
mib() { calc "$1/1024"; }

mkdir -p "$W/home-a" "$W/home-b"
on a setsid "$BIN" --background > "$W/a.log" 2>&1 &
on b setsid "$BIN" --background > "$W/b.log" 2>&1 &
sleep 2
PA=$(pgrep -f "^$BIN --background" | head -1); PB=$(pgrep -f "^$BIN --background" | tail -1)
# Associe PID ↔ moteur par le répertoire de configuration.
for p in $(pgrep -f "^$BIN --background"); do
    grep -qz "HASHI_CONFIG_DIR=$W/a" /proc/$p/environ && PA=$p
    grep -qz "HASHI_CONFIG_DIR=$W/b" /proc/$p/environ && PB=$p
done
IDB=$(on b "$BIN" identity | grep -o '[a-z2-7]\{52\}' | head -1)
echo "moteurs : a=$PA b=$PB, id b=${IDB:0:8}"

for i in $(seq 60); do on a "$BIN" peers 2>/dev/null | grep -q "${IDB:0:8}" && break; sleep 0.5; done
(yes o | on b "$BIN" pairing > "$W/pairing-b.log" 2>&1 &)
sleep 1
printf 'o\n' | on a "$BIN" pair "${IDB:0:8}" > "$W/pair-a.log" 2>&1
sleep 1
on a "$BIN" trusted | head -3

echo "== Repos (60 s)"
ca=$(cpu $PA); cb=$(cpu $PB); sleep 60
echo "CPU repos : a=$(calc "($(cpu $PA)-$ca)*100/$HZ/60") %  b=$(calc "($(cpu $PB)-$cb)*100/$HZ/60") %"
echo "RSS repos : a=$(mib $(rss $PA)) Mio  b=$(mib $(rss $PB)) Mio"

transfer() {  # $1 = libellé, $2… = chemins à envoyer
    local label=$1; shift
    local ca cb t0 t1 maxa=0 maxb=0
    ca=$(cpu $PA); cb=$(cpu $PB); t0=$(date +%s.%N)
    on a "$BIN" send "${IDB:0:8}" "$@" > "$W/send.log" 2>&1 &
    local sp=$!
    while kill -0 $sp 2>/dev/null; do
        local ra rb; ra=$(rss $PA); rb=$(rss $PB)
        [ "$ra" -gt $maxa ] && maxa=$ra; [ "$rb" -gt $maxb ] && maxb=$rb
        sleep 0.5
    done
    wait $sp; local rc=$?
    t1=$(date +%s.%N)
    local dt; dt=$(calc "$t1-$t0")
    LAST_DT=$dt
    echo "== $label : code $rc, $(printf %.1f "$dt") s"
    tail -2 "$W/send.log"
    echo "CPU (temps processeur / durée) : émetteur $(calc "($(cpu $PA)-$ca)*100/$HZ/$dt") %, récepteur $(calc "($(cpu $PB)-$cb)*100/$HZ/$dt") %"
    echo "RSS max échantillonné : émetteur $(mib $maxa) Mio, récepteur $(mib $maxb) Mio"
}

echo "== Préparation"
mkdir -p "$W/src/petits"
head -c "$SIZE" /dev/urandom > "$W/src/gros.bin"
for i in $(seq 2000); do head -c 8192 /dev/urandom > "$W/src/petits/f$i.dat"; done
BYTES=$(stat -c %s "$W/src/gros.bin")

transfer "Gros fichier ($SIZE)" "$W/src/gros.bin"
GOT=$(find "$W/home-b/Hashi" -name gros.bin | head -1)
echo "Débit : $(calc "$BYTES/1048576/$LAST_DT") Mio/s"
cmp "$W/src/gros.bin" "$GOT" && echo "Contenu identique (cmp)"
transfer "2000 petits fichiers (8 Kio)" "$W/src/petits"
echo "Petits fichiers reçus : $(find "$W/home-b/Hashi" -name 'f*.dat' | wc -l)"
diff -r "$W/src/petits" "$(dirname "$(find "$W/home-b/Hashi" -name f1.dat | head -1)")" && echo "Arborescence identique (diff -r)"
echo "Fichiers temporaires restants : $(find "$W/home-b" -name '*.hashi-part' | wc -l)"
echo "RSS max sur toute la durée (VmHWM) : a=$(mib $(hwm $PA)) Mio  b=$(mib $(hwm $PB)) Mio"
echo "RSS après transferts : a=$(mib $(rss $PA)) Mio  b=$(mib $(rss $PB)) Mio"

pkill -f "hashi pairing" ; on a "$BIN" quit >/dev/null; on b "$BIN" quit >/dev/null
sleep 2
pgrep -f "^$BIN --background" && echo "moteurs encore actifs !" || echo "moteurs arrêtés"
rm -rf "$W"
