"""Replay de un dataset NF-* (CSV o Parquet) contra el gateway de ingesta.

Hace de agente de recolección en desarrollo: convierte cada flujo en un `Event` y lo envía
por `POST /events` a una tasa configurable. Los datasets no se versionan.

Ejemplos:
    python -m entrenamiento.datos.nf_replay --path entrenamiento/datos/raw/NF-UNSW-NB15-v3.csv --limit 100
    python -m entrenamiento.datos.nf_replay --path entrenamiento/datos/raw/NF-BoT-IoT.csv --rate 200 --gateway http://localhost:8000
"""

from __future__ import annotations

import argparse
import time
from pathlib import Path

from services.common.ingest_auth import ingest_headers
from services.common.schemas import nf_row_to_event

from entrenamiento.nfdata import iter_nf_rows, require_ip_columns


def replay(path: Path, gateway: str, limit: int | None, rate: float) -> int:
    """Envía los flujos de a uno y devuelve cuántos fallaron."""
    import httpx

    endpoint = gateway.rstrip("/") + "/events"
    delay = 1.0 / rate if rate > 0 else 0.0
    sent = 0
    errors = 0

    # el gateway exige `X-Ingest-Key` (INGEST_API_KEY del .env)
    with httpx.Client(timeout=10.0, headers=ingest_headers()) as client:
        for row in iter_nf_rows(path, limit):
            event = nf_row_to_event(row)
            try:
                resp = client.post(endpoint, json=event.model_dump(mode="json"))
                motivo = "" if resp.status_code == 202 else f"HTTP {resp.status_code}: {resp.text[:200]}"
            except httpx.HTTPError as exc:
                motivo = f"error de red: {exc}"
            if motivo:
                if not errors:  # sólo el primero: suele ser el mismo para todos
                    print(f"  ! {motivo}")
                errors += 1
            sent += 1
            if delay:
                time.sleep(delay)

    print(f"replay terminado: enviados={sent} errores={errors} → {endpoint}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay de NF-* al gateway de ingesta")
    parser.add_argument(
        "--path",
        "--csv",
        dest="path",
        type=Path,
        required=True,
        help="ruta al dataset NF-* (.csv o .parquet)",
    )
    parser.add_argument("--gateway", default="http://localhost:8000", help="URL del gateway")
    parser.add_argument("--limit", type=int, default=None, help="máximo de flujos a enviar")
    parser.add_argument("--rate", type=float, default=100.0, help="flujos por segundo")
    args = parser.parse_args()

    if not args.path.exists():
        parser.error(f"no existe el dataset: {args.path} (ver entrenamiento/datasets.md)")
    require_ip_columns(args.path)  # falla temprano si el dataset no trae IPs

    return 1 if replay(args.path, args.gateway, args.limit, args.rate) else 0


if __name__ == "__main__":
    raise SystemExit(main())
