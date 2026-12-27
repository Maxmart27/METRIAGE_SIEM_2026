#!/bin/bash
# Aplica las migraciones pendientes de PostgreSQL. Lo corre `postgres-init` en cada
# `docker compose up`, porque /docker-entrypoint-initdb.d sólo corre al crear el volumen.
#
# Cada archivo se registra en `schema_migrations` y no se vuelve a ejecutar. Reaplicar todo
# en cada arranque haría renacer las cuentas sembradas que un operador haya borrado
# (`admin` incluida) y obligaría a que toda migración fuera idempotente.
#
# Si una migración falla no se registra y el script sale con error: los servicios que
# dependen de él no arrancan, en vez de servir sobre un esquema incompleto.

set -euo pipefail

export PGPASSWORD="${POSTGRES_PASSWORD}"
PSQL=(psql -h "${POSTGRES_HOST:-postgres}" -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" -v ON_ERROR_STOP=1)

echo "== migraciones de PostgreSQL =="

"${PSQL[@]}" -q -c "
    CREATE TABLE IF NOT EXISTS schema_migrations (
        filename   TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    COMMENT ON TABLE schema_migrations IS
        'Migraciones ya aplicadas. La llena db/postgres/apply_migrations.sh; '
        'una migración registrada acá no se vuelve a ejecutar nunca.';
"

aplicadas=0
salteadas=0

# El glob expande en orden lexicográfico, que es el orden de aplicación.
for f in /migrations/*.sql; do
    base="$(basename "$f")"

    if [ "$("${PSQL[@]}" -tAc "SELECT 1 FROM schema_migrations WHERE filename = '${base}'")" = "1" ]; then
        echo "  ·  ${base} (ya aplicada)"
        salteadas=$((salteadas + 1))
        continue
    fi

    echo "  -> aplicando ${base}"
    # Sin `-1`: varias migraciones abren su propio BEGIN/COMMIT, y anidado cerraría la
    # transacción externa. Cada archivo controla la suya.
    "${PSQL[@]}" -q -f "$f"
    "${PSQL[@]}" -q -c "INSERT INTO schema_migrations (filename) VALUES ('${base}')"
    aplicadas=$((aplicadas + 1))
done

echo "== listo: ${aplicadas} aplicada(s), ${salteadas} ya estaba(n) =="

# --- Rol de la aplicación (0018) ---
# La contraseña llega por el entorno y se aplica en cada `up`: rotarla es cambiar el .env y
# volver a levantar. Vacía, el rol queda sin login y los servicios usan la cuenta dueña.
# Por stdin y no con -c: psql sólo interpola `:'pw'` en lo que lee.
if [ "$("${PSQL[@]}" -tAc "SELECT 1 FROM pg_roles WHERE rolname = 'siem_app'")" = "1" ]; then
    if [ -n "${POSTGRES_APP_PASSWORD:-}" ]; then
        printf "ALTER ROLE siem_app LOGIN PASSWORD :'pw';\n" \
            | "${PSQL[@]}" -q -v pw="${POSTGRES_APP_PASSWORD}"
        echo "== rol siem_app: login habilitado (privilegio mínimo activo) =="
    else
        "${PSQL[@]}" -q -c "ALTER ROLE siem_app NOLOGIN PASSWORD NULL"
        echo "== rol siem_app: sin login (POSTGRES_APP_PASSWORD vacía) =="
    fi
fi
