"""Guarda y carga checkpoints del STGCN, y los registra y promueve en PostgreSQL.

`model_registry` apunta a la ruta del `.pt` y marca cuál está `promoted`, el que sirve la
inferencia. La promoción es una fila de la base, no parte del repositorio: el servicio
`model-init` del compose corre este CLI en cada `up`.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from services.common.logging import get_logger

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

    from models.stgcn import STGCN

log = get_logger("models.registry")


# Checkpoints (torch)
def save_checkpoint(model: STGCN, path: str | Path, meta: dict[str, Any] | None = None) -> Path:
    """Guarda pesos, arquitectura, contrato de entrada y metadatos en `path` (.pt).

    El contrato (normalización, esquema de features, clases de arista, agregación y prior)
    viaja en el archivo: servirlo con otro daría resultados equivocados sin ningún error.
    """
    import torch
    from services.inference.loader import FEATURE_NAMES, FEATURE_SCHEMA_VERSION

    from models.stgcn import CONV_GCN

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # El esquema sale del modelo, no del contrato vigente del loader.
    nombres = list(getattr(model, "feature_names", None) or FEATURE_NAMES)
    esquema = getattr(model, "feature_schema", None) or {
        "version": FEATURE_SCHEMA_VERSION,
        "names": nombres,
    }
    torch.save(
        {
            "state_dict": model.state_dict(),
            "in_features": model.in_features,
            "hidden": model.hidden,
            "self_weight": getattr(model, "self_weight", False),
            # sin default: todo modelo tiene que declararlo
            "input_norm": model.input_norm,
            "feature_names": nombres,
            # `{version, names}`: los nombres permiten decir qué columna no coincide (ADR-12)
            "feature_schema": esquema,
            # con nombre, para no aplicar un peso a otra clase; `None` = adyacencia unión
            "relations": list(model.relations) if getattr(model, "relations", None) else None,
            # agregación espacial del `GraphConv` (`gcn` o `gin`)
            "conv": getattr(model, "conv", CONV_GCN),
            # prior fijo opcional; cambia el logit sin agregar parámetros, así que sin esta
            # clave el `.pt` se cargaría sin error y puntuaría otra cosa
            "prior": getattr(model, "prior", None),
            "meta": meta or {},
        },
        path,
    )
    log.info("checkpoint guardado en %s", path)
    return path


def load_checkpoint(path: str | Path) -> STGCN:
    """Reconstruye un `STGCN` desde un checkpoint, con sus pesos y su contrato de entrada.

    Las claves ausentes toman el valor con el que se entrenaba ese formato: sin
    `input_norm`, la entrada va cruda (`INPUT_NORM_NONE`). Cargar no implica poder servir:
    eso lo decide `scoring.load_model` según el esquema de features (ADR-12).
    """
    import torch

    from models.stgcn import CONV_GCN, INPUT_NORM_NONE, STGCN

    ckpt = torch.load(path, map_location="cpu")
    # `or` y no un default de `get`: la clave puede estar presente con valor `None`.
    input_norm = ckpt.get("input_norm") or INPUT_NORM_NONE
    nombres = ckpt.get("feature_names")
    model = STGCN(
        in_features=ckpt["in_features"],
        hidden=ckpt["hidden"],
        # sin la clave, el modelo no tiene camino propio
        self_weight=ckpt.get("self_weight", False),
        input_norm=input_norm,
        # sin la clave, consume la adyacencia unión
        relations=ckpt.get("relations"),
        feature_names=nombres,
        # sin la clave, la agregación es `gcn`
        conv=ckpt.get("conv", CONV_GCN),
        # sin la clave, no hay prior
        prior=ckpt.get("prior"),
    )
    model.load_state_dict(ckpt["state_dict"])
    model.eval()
    esquema = ckpt.get("feature_schema")
    if esquema:
        model.feature_schema = esquema
        model.feature_names = list(esquema.get("names") or nombres or [])
    elif nombres:
        # Trae los nombres pero no la versión: la deduce `STGCN.__init__` de la lista.
        log.warning(
            "el checkpoint %s no trae `feature_schema`; se deriva de sus %d "
            "nombres de feature (versión %s)",
            path, len(nombres),
            (model.feature_schema or {}).get("version", "desconocida"),
        )
    # El XAI persiste esta versión en `explanations.model_version` (ADR-15). Un `.pt` sin
    # `meta.version` se nombra por su archivo.
    model.version = (ckpt.get("meta") or {}).get("version") or Path(path).stem
    log.info(
        "checkpoint cargado desde %s (in_features=%d, input_norm=%s, esquema=%s, "
        "relaciones=%s, conv=%s)",
        path, ckpt["in_features"], model.input_norm,
        (model.feature_schema or {}).get("version", "sin declarar"),
        len(model.relations) if model.relations else 1,
        model.conv,
    )
    return model


# Registro en PostgreSQL (asyncpg)
def _json_safe(value: Any) -> Any:
    """Reemplaza NaN e infinitos por `None`, recursivamente: `jsonb` los rechaza.

    Una métrica indefinida (ROC-AUC sin positivos) llega como NaN.
    """
    import math

    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return value


async def register_checkpoint(
    conn: asyncpg.Connection,
    version: str,
    path: str,
    metrics: dict[str, Any] | None = None,
    training_data_ref: str | None = None,
    promote: bool = False,
    name: str = "stgcn",
) -> int:
    """Inserta o actualiza una versión en `model_registry` y devuelve su id.

    Con `promote`, la marca como la servida y desmarca las demás del mismo `name`.
    """
    import json

    row = await conn.fetchrow(
        """
        INSERT INTO model_registry (name, version, path, metrics, training_data_ref, promoted)
        VALUES ($1, $2, $3, $4::jsonb, $5, $6)
        ON CONFLICT (name, version) DO UPDATE
            SET path = EXCLUDED.path,
                metrics = EXCLUDED.metrics,
                -- si se reusa una versión con otros datos, la referencia también
                -- tiene que actualizarse o queda mintiendo sobre el origen
                training_data_ref = EXCLUDED.training_data_ref
        RETURNING id
        """,
        name,
        version,
        path,
        json.dumps(_json_safe(metrics or {})),
        training_data_ref,
        promote,
    )
    model_id = row["id"]
    if promote:
        await conn.execute(
            "UPDATE model_registry SET promoted = (id = $1) WHERE name = $2", model_id, name
        )
    await _auditar_registro(conn, name, version, path, promote, metrics or {}, training_data_ref)
    return model_id


async def _auditar_registro(
    conn: asyncpg.Connection,
    name: str,
    version: str,
    path: str,
    promote: bool,
    metrics: dict[str, Any],
    training_data_ref: str | None,
) -> None:
    """Asienta en `audit_log` el registro o la promoción de un checkpoint.

    Promover cambia el modelo que puntúa la telemetría viva: es un cambio de configuración de
    un control de seguridad (ISO 27001 A.8.32, PCI DSS 6.5.1). Anota si se saltearon los gates.
    """
    import getpass

    from services.common.auditoria import registrar

    try:
        operador = getpass.getuser()
    except Exception:  # noqa: BLE001 - sin usuario de sistema (contenedor sin passwd)
        operador = "desconocido"
    await registrar(
        conn,
        f"cli:{operador}",
        "model.promoted" if promote else "model.registered",
        f"{name}:{version}",
        {
            "path": path,
            "training_data_ref": training_data_ref,
            "gates_bypassed": bool(metrics.get("gates_bypassed", False)),
        },
    )


async def get_promoted(conn: asyncpg.Connection, name: str = "stgcn") -> dict[str, Any] | None:
    """La fila del modelo promovido, con `metrics` deserializadas; `None` si no hay."""
    import json

    row = await conn.fetchrow(
        "SELECT id, version, path, promoted, metrics, training_data_ref "
        "FROM model_registry WHERE name=$1 AND promoted LIMIT 1",
        name,
    )
    if row is None:
        return None
    out = dict(row)
    raw = out.get("metrics")
    if isinstance(raw, str):
        try:
            out["metrics"] = json.loads(raw)
        except (TypeError, ValueError):
            out["metrics"] = {}
    return out


# CLI: registrar y promover un checkpoint ya entrenado
def _registrar_desde_cli(args) -> int:
    """Registra un `.pt` existente y, si pasa los gates, lo promueve.

    Es lo que corre `model-init` en cada `docker compose up`. Los gates corren por defecto
    sobre ventanas sintéticas deterministas: no hacen falta los datasets. Devuelve el código
    de salida: 0 bien, 1 argumentos inválidos, 2 promoción bloqueada.
    """
    import asyncio
    import json

    import torch
    from services.common.clients import connect_postgres

    from models.gates import run_gates

    ruta = Path(args.register)
    if not ruta.is_file():
        log.error("no existe el checkpoint: %s", ruta)
        return 1

    modelo = load_checkpoint(ruta)
    ckpt = torch.load(ruta, map_location="cpu")
    meta = ckpt.get("meta") or {}
    metricas = dict(meta.get("metrics") or {})
    version = args.version or meta.get("version")
    if not version:
        log.error("el checkpoint no trae `meta.version`: pasá --version")
        return 1

    print(f"checkpoint : {ruta}")
    print(f"versión    : {version}")
    # `modelo.input_norm` y no `ckpt[...]`: se informa la escala con la que se va a servir
    print(f"arquitectura: in_features={ckpt['in_features']} hidden={ckpt['hidden']} "
          f"self_weight={ckpt.get('self_weight', False)} conv={modelo.conv} "
          f"input_norm={modelo.input_norm}")
    print(f"esquema    : {(modelo.feature_schema or {}).get('version', 'sin declarar')} "
          f"({len(modelo.feature_names or [])} features) · "
          f"relaciones={list(modelo.relations) if modelo.relations else 'unión (1 canal)'}")
    if metricas:
        print("métricas   : " + " · ".join(f"{k}={v:.4f}" for k, v in metricas.items()
                                           if isinstance(v, (int, float))))

    # gates
    promover = args.promote
    if promover and args.gates != "off":
        if args.force_promote:
            log.warning("--force-promote: se saltean los gates de sanidad")
            metricas["gates_bypassed"] = True  # queda auditable en model_registry
        else:
            print("\n== gates de promoción ==")
            # Los gates de validación y de regresión necesitan un dataset: acá sólo informan,
            # y por eso este CLI no ofrece el modo `strict`.
            ok, _ = run_gates(
                modelo,
                str(ruta),
                metricas,
                val_stats=(0, 0, 0),
                promoted_metrics=None,
                samples=None,
                mode=args.gates,
            )
            if not ok:
                log.error("promoción BLOQUEADA por los gates; el checkpoint queda sin promover")
                return 2

    # registro
    async def _run() -> int:
        conn = await connect_postgres()
        try:
            return await register_checkpoint(
                conn,
                version=version,
                # ruta relativa POSIX: el contenedor monta ./models en /app/models
                path=ruta.as_posix(),
                metrics=metricas,
                training_data_ref=args.training_data_ref or meta.get("training_data_ref"),
                promote=promover,
            )
        finally:
            await conn.close()

    model_id = asyncio.run(_run())
    estado = "PROMOVIDO (servido por la inferencia)" if promover else "registrado sin promover"
    print(f"\nmodel_registry id={model_id} — {estado}")
    if promover:
        print("la inferencia y el XAI lo toman en su próxima pasada, sin reiniciar")
    if args.force_promote:
        print(json.dumps({"aviso": "gates salteados con --force-promote"}, ensure_ascii=False))
    return 0


if __name__ == "__main__":  # pragma: no cover
    import argparse
    import sys

    parser = argparse.ArgumentParser(
        description="Registra y promueve un checkpoint del STGCN ya entrenado."
    )
    parser.add_argument("--register", required=True, metavar="RUTA.pt")
    parser.add_argument("--version", help="por defecto, la de `meta.version` del .pt")
    parser.add_argument("--promote", action="store_true", help="marcarlo como el servido")
    parser.add_argument(
        "--gates",
        choices=["default", "off"],
        default="default",
        help="default: los nueve de diseño (signo, red chica, pilar; no necesitan dataset)",
    )
    parser.add_argument(
        "--force-promote",
        action="store_true",
        help="promueve salteando los gates (queda anotado en las métricas)",
    )
    parser.add_argument("--training-data-ref", help="con qué datos se entrenó")
    sys.exit(_registrar_desde_cli(parser.parse_args()))
