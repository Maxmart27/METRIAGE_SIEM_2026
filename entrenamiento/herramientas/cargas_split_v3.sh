#!/usr/bin/env bash
# Carga los cuatro sub-tramos de LANL que split-v3 suma a train, desde el contenedor
# `workers`, de a uno: el estado de Drain3 es compartido. Las tres fuentes de un
# sub-tramo llevan el mismo --rebase-end porque comparten ventana (ADR-23). Los cortes
# son los de las fichas de entrenamiento/splits/split-v3.json, que también traen los
# comandos de AIT-LDS v2. El test de split-v3 no se carga acá.
#
# OJO: volver a correrlo DUPLICA los eventos en ClickHouse; por eso pide `--cargar`.
# Uso, desde la raíz del repo (Git Bash en Windows):
#
#   bash entrenamiento/herramientas/cargas_split_v3.sh --cargar <carpeta_de_logs>
#
# Requiere los crudos en entrenamiento/datos/raw/ y las bases levantadas.
set -u
if [ "${1:-}" != "--cargar" ] || [ -z "${2:-}" ]; then
  echo "uso: $0 --cargar <carpeta_de_logs>   (duplica los sub-tramos si ya están cargados)" >&2
  exit 2
fi
LOG="$2"
export MSYS_NO_PATHCONV=1
R="$(pwd -W 2>/dev/null || pwd)"
mkdir -p "$LOG"
RAW=/app/entrenamiento/datos/raw
w() {
  local nombre=$1; shift
  echo "[$(date -u +%H:%M:%S)] inicio $nombre" >> "$LOG/_progreso.txt"
  docker compose run --rm --no-deps -T -v "$R/entrenamiento:/app/entrenamiento" \
    -v "$R/herramientas_dev:/app/herramientas_dev" workers "$@" > "$LOG/$nombre.log" 2>&1
  echo "[$(date -u +%H:%M:%S)] fin $nombre exit=$?" >> "$LOG/_progreso.txt"
}
lanl() {  # lanl <sub-tramo> <since> <until> <rebase-end>
  for s in auth proc flows; do
    w "lanl-$s-$1" python -m entrenamiento.datos.loaders.lanl --source "$s" --mode load \
      --path "$RAW/$s.txt.gz" --dataset "lanl-$s-$1" --since-seconds "$2" --until-seconds "$3" \
      --benign-sample 20 --rebase-end "$4" --batch 4000
  done
}
lanl t3 205000 240000 2026-10-13T12:00:00+00:00
lanl t4 455000 495000 2026-10-14T00:00:00+00:00
lanl t5 575000 640000 2026-10-14T20:00:00+00:00
lanl t6 825000 835000 2026-10-14T23:30:00+00:00
echo "[$(date -u +%H:%M:%S)] fin=ok" >> "$LOG/_progreso.txt"
