#!/usr/bin/env bash
# Cargas de test-3 del protocolo split-v3 (ronda AIT-LDS v2, S6): los 32 eventos de red
# team de LANL entre el test de split-v1 y test-2, en cuatro sub-tramos (el tramo flaco).
# Desde el contenedor `workers`, DE A UNA (el estado de Drain3 es compartido), con
# `lanl.py` como está, --benign-sample 20 (el de test-2) y el mismo --rebase-end para las
# tres fuentes de cada sub-tramo (ventanas conjuntas, ADR-23 (c)). Así se cargó el
# 21-oct-2026; los comandos y los cortes son los de las fichas del manifiesto
# (entrenamiento/splits/split-v3.json).
#
# fox (la parte de AIT de test-3) se carga desde el host con
# `entrenamiento.datos.loaders.ait --testbed fox --abrir-test`, como los otros dos
# testbeds; los comandos están en la ficha de cada dataset.
#
# Cargar no es leer: test-3 se carga en S6 sin correr `entrenamiento.evaluate
# --partition test` (decisión de S5). La única lectura queda para la ronda que la use.
#
# OJO: volver a correrlo DUPLICA los eventos en ClickHouse. Por eso pide
# confirmación explícita. Uso, desde la raíz del repo (Git Bash en Windows):
#
#   bash entrenamiento/herramientas/cargas_test3_v3.sh --cargar <carpeta_de_logs>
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
lanl test3a 1320000 1370000 2026-10-15T14:00:00+00:00
lanl test3b 1756000 1760000 2026-10-15T16:00:00+00:00
lanl test3c 1845000 1855000 2026-10-15T20:00:00+00:00
lanl test3d 1930000 1934000 2026-10-15T23:00:00+00:00
echo "[$(date -u +%H:%M:%S)] fin=ok" >> "$LOG/_progreso.txt"
