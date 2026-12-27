#!/bin/bash
# Aplica las migraciones pendientes de ClickHouse. Lo corre `clickhouse-init` en cada
# `docker compose up`, porque /docker-entrypoint-initdb.d sólo corre al crear el volumen.
#
# Cada archivo se registra en `siem.schema_migrations` y no se vuelve a ejecutar. Con el
# registro vacío corren todos en orden, incluso si el entrypoint ya los aplicó: por eso
# toda migración de ClickHouse tiene que ser idempotente.
#
# Vive en un subdirectorio porque el entrypoint del servidor ejecuta los *.sh de la raíz.
set -euo pipefail

CH=(clickhouse-client --host "${CLICKHOUSE_HOST:-clickhouse}" --port "${CLICKHOUSE_TCP_PORT:-9000}"
    --user "${CLICKHOUSE_USER}" --password "${CLICKHOUSE_PASSWORD}")

echo "== migraciones de ClickHouse =="

"${CH[@]}" --query "CREATE DATABASE IF NOT EXISTS siem"
"${CH[@]}" --query "
    CREATE TABLE IF NOT EXISTS siem.schema_migrations (
        filename   String,
        applied_at DateTime64(3, 'UTC') DEFAULT now64(3)
    ) ENGINE = MergeTree ORDER BY filename"

aplicadas=0
salteadas=0
for f in /migrations/*.sql; do
    base="$(basename "$f")"
    ya="$("${CH[@]}" --param_archivo="$base" \
        --query "SELECT count() FROM siem.schema_migrations WHERE filename = {archivo:String}")"
    if [ "$ya" != "0" ]; then
        echo "  ·  ${base} (ya aplicada)"
        salteadas=$((salteadas + 1))
        continue
    fi
    echo "  -> aplicando ${base}"
    "${CH[@]}" --multiquery < "$f"
    "${CH[@]}" --param_archivo="$base" \
        --query "INSERT INTO siem.schema_migrations (filename) SELECT {archivo:String}"
    aplicadas=$((aplicadas + 1))
done

echo "== listo: ${aplicadas} aplicada(s), ${salteadas} ya estaba(n) =="

# --- Cuentas de privilegio mínimo ---
# Una por clase de servicio. La contraseña llega por el entorno y se guarda como SHA-256.
# Sin contraseña la cuenta se borra y el servicio usa la dueña. Ninguna puede ALTER …
# DELETE o UPDATE: mutar evidencia queda para la cuenta dueña.
# `SHOW COLUMNS`: el cliente describe la tabla antes de insertar.
cuenta() {
    local usuario="$1" clave="$2"
    shift 2
    if [ -z "$clave" ]; then
        "${CH[@]}" --query "DROP USER IF EXISTS ${usuario}"
        echo "== cuenta ${usuario}: sin contraseña (el servicio usa la cuenta dueña) =="
        return
    fi
    local huella
    huella="$(printf '%s' "$clave" | sha256sum | cut -d' ' -f1)"
    "${CH[@]}" --query "CREATE USER IF NOT EXISTS ${usuario} IDENTIFIED WITH sha256_hash BY '${huella}'"
    "${CH[@]}" --query "ALTER USER ${usuario} IDENTIFIED WITH sha256_hash BY '${huella}'"
    "${CH[@]}" --query "REVOKE ALL ON *.* FROM ${usuario}"
    for permiso in "$@"; do
        "${CH[@]}" --query "GRANT ${permiso} TO ${usuario}"
    done
    echo "== cuenta ${usuario}: lista =="
}

# El worker pregunta qué eventos del lote ya están y si el lote tiene raíz, para que un
# reintento no duplique. Lee sólo esas columnas: ni el crudo, ni el sobre, ni las
# identidades.
cuenta siem_ingesta "${CLICKHOUSE_INGEST_PASSWORD:-}" \
    "INSERT, SHOW COLUMNS ON siem.events" \
    "SELECT(event_id, host, event_time, stream_id, batch_id, content_sha256) ON siem.events" \
    "INSERT, SHOW COLUMNS ON siem.evidence_batches" \
    "SELECT(batch_id) ON siem.evidence_batches" \
    "INSERT, SHOW COLUMNS ON siem.log_keys" \
    "INSERT, SHOW COLUMNS ON siem.ingest_descartes"
# La API del SOC copia a la bóveda al aprobarse una preservación: sólo INSERT. Una fila
# que no venga de un lote sellado no verifica.
cuenta siem_lectura "${CLICKHOUSE_READER_PASSWORD:-}" \
    "SELECT ON siem.*" \
    "INSERT ON siem.evidence_vault" \
    "INSERT ON siem.evidence_vault_batches" \
    "INSERT ON siem.evidence_vault_proofs"
