#!/usr/bin/env bash
# Carga los datasets de test-2 (split-v2) desde el contenedor `workers`, de a uno:
# el estado de Drain3 es compartido. Los cortes son los de las fichas de
# entrenamiento/splits/split-v2.json.
#
# OJO: volver a correrlo DUPLICA los eventos en ClickHouse; por eso pide `--cargar`.
# Uso, desde la raíz del repo (Git Bash en Windows):
#
#   bash entrenamiento/herramientas/cargas_split_v2.sh --cargar <carpeta_de_logs>
#
# Requiere los crudos en entrenamiento/datos/raw/ y las bases levantadas.
set -u
if [ "${1:-}" != "--cargar" ] || [ -z "${2:-}" ]; then
  echo "uso: $0 --cargar <carpeta_de_logs>   (duplica test-2 si ya está cargado)" >&2
  exit 2
fi
LOG="$2"
export MSYS_NO_PATHCONV=1
R="$(pwd -W 2>/dev/null || pwd)"
mkdir -p "$LOG"
RAW=/app/entrenamiento/datos/raw
TEST2=2026-10-03T11:00:00+00:00
w() {
  local nombre=$1; shift
  echo "[$(date -u +%H:%M:%S)] inicio $nombre" >> "$LOG/_progreso.txt"
  docker compose run --rm --no-deps -T -v "$R/entrenamiento:/app/entrenamiento" \
    -v "$R/herramientas_dev:/app/herramientas_dev" workers "$@" > "$LOG/$nombre.log" 2>&1
  echo "[$(date -u +%H:%M:%S)] fin $nombre exit=$?" >> "$LOG/_progreso.txt"
}
nf() {  # nf <dataset> <archivo> <namespace> <offset> <limit> <since> <until>
  w "$1" python -m entrenamiento.datos.nf_bulk_load --path "$RAW/$2" --namespace "$3" --dataset "$1" \
    --offset "$4" --limit "$5" --since "$6" --until "$7" --rebase-time --rebase-end "$TEST2" --batch 4000
}
lanl() {  # lanl <source>
  w "lanl-$1-test2" python -m entrenamiento.datos.loaders.lanl --source "$1" --mode load \
    --path "$RAW/$1.txt.gz" --dataset "lanl-$1-test2" --since-seconds 2260000 --until-seconds 2560000 \
    --benign-sample 20 --rebase-end "$TEST2" --batch 4000
}
nf cse-cic-test2 NF-CICIDS2018-v3.csv cse-cic 16100000 300000 2018-03-01T12:00:00 2018-03-01T13:00:00
nf ton-iot-test2 NF-ToN-IoT-v3.csv ton-iot 25470000 30000 2019-04-29T01:00:00 2019-04-29T02:00:00
lanl auth
lanl proc
lanl flows
echo "[$(date -u +%H:%M:%S)] fin=ok" >> "$LOG/_progreso.txt"
