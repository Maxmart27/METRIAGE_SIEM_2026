"""Genera el `.env` de un despliegue nuevo con secretos propios.

Uso, desde la raíz del repositorio y ANTES del primer `docker compose up`:

    python3 deploy/generar_env.py          # en Windows: python deploy/generar_env.py

Copia `.env.example` a `.env` si no existe y completa `SOC_JWT_SECRET`, `INGEST_API_KEY`
y las contraseñas de las bases y de las cuentas de privilegio mínimo.

No pisa un `.env` que ya tiene secretos: las contraseñas quedan fijadas en los volúmenes al
primer arranque y regenerarlas deja a los servicios sin acceso. `--forzar` los regenera
igual: sólo en un despliegue sin datos.

Sólo usa la biblioteca estándar (Python 3.10 o posterior).
"""

from __future__ import annotations

import argparse
import contextlib
import os
import pathlib
import re
import secrets
import shutil
import sys

RAIZ = pathlib.Path(__file__).resolve().parent.parent
ENV = RAIZ / ".env"
PLANTILLA = RAIZ / ".env.example"

#: Secreto → bytes aleatorios. En hexadecimal nunca empieza con «-», que `cypher-shell`
#: leería como una opción.
SECRETOS: dict[str, int] = {
    "SOC_JWT_SECRET": 32,  # 64 caracteres; la API exige al menos 32 bytes
    "INGEST_API_KEY": 24,
    "CLICKHOUSE_PASSWORD": 16,
    "POSTGRES_PASSWORD": 16,
    "REDIS_PASSWORD": 16,
    # cuentas de privilegio mínimo
    "POSTGRES_APP_PASSWORD": 16,
    "CLICKHOUSE_INGEST_PASSWORD": 16,
    "CLICKHOUSE_READER_PASSWORD": 16,
}


def _poner(texto: str, clave: str, valor: str) -> str:
    nuevo, n = re.subn(rf"^{clave}=.*$", f"{clave}={valor}", texto, flags=re.M)
    if n != 1:
        raise SystemExit(f"error: {clave} tiene que aparecer exactamente una vez en {ENV.name}")
    return nuevo


def _valor(texto: str, clave: str) -> str:
    m = re.search(rf"^{clave}=(.*)$", texto, flags=re.M)
    return m.group(1).strip() if m else ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--forzar",
        action="store_true",
        help="regenerar aunque el .env ya tenga secretos (sólo sin datos)",
    )
    args = parser.parse_args(argv)

    if not ENV.exists():
        if not PLANTILLA.exists():
            raise SystemExit(f"error: no existe {PLANTILLA}")
        shutil.copyfile(PLANTILLA, ENV)
        print(f"creado {ENV.name} desde {PLANTILLA.name}")

    texto = ENV.read_text(encoding="utf-8")
    if _valor(texto, "SOC_JWT_SECRET") and not args.forzar:
        print(
            f"{ENV.name} ya tiene secretos: no se tocan. Si las bases todavía no tienen "
            "datos y querés regenerarlos, usá --forzar.",
            file=sys.stderr,
        )
        return 1

    for clave, n in SECRETOS.items():
        texto = _poner(texto, clave, secrets.token_hex(n))
    neo4j = secrets.token_hex(16)
    texto = _poner(texto, "NEO4J_PASSWORD", neo4j)
    texto = _poner(texto, "NEO4J_AUTH", f"neo4j/{neo4j}")  # tiene que coincidir

    ENV.write_text(texto, encoding="utf-8", newline="\n")
    with contextlib.suppress(OSError):  # en Windows los permisos POSIX no aplican
        os.chmod(ENV, 0o600)
    print(f"listo: {ENV.name} con secretos nuevos ({len(SECRETOS) + 1} valores)")
    print("siguiente paso: docker compose --profile web build && docker compose --profile web up -d")
    return 0


if __name__ == "__main__":
    sys.exit(main())
