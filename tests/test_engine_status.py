"""`/settings` no puede afirmar que sirve un modelo que la inferencia rechaza (ADR-12).

`scoring.load_model` no sirve un checkpoint con otro esquema de features y cae al detector
determinista. El motor publica su veredicto en `inference_engine_status` y el router lo lee:
no lo recalcula, porque `soc_api` no tiene torch ni el `.pt`.

1. El motor: sirve, rechaza o no hay checkpoint, y `load_model()` coincide con el estado.
2. La pantalla sobre la fila publicada, incluidos «sin observación» y el dato viejo.
3. El contrato escritor↔lector contra el texto de la migración 0010.
4. El runner publica también sin actividad.
"""

from __future__ import annotations

import asyncio
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import torch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from models.registry import save_checkpoint  # noqa: E402
from models.stgcn import STGCN  # noqa: E402
from services.common.graph import REL_CHANNELS  # noqa: E402
from services.inference import scoring  # noqa: E402
from services.inference.loader import (  # noqa: E402
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    LEGACY_FEATURE_NAMES,
)
from services.soc_api.routers import settings as settings_router  # noqa: E402

MIGRACION = (
    Path(__file__).resolve().parents[1]
    / "db"
    / "postgres"
    / "migrations"
    / "0010_engine_status.sql"
)


# --- Fixtures ---
def _modelo_legacy() -> STGCN:
    """Un STGCN con el esquema legacy de 7 columnas, que se rechaza."""
    m = STGCN(in_features=len(LEGACY_FEATURE_NAMES), hidden=6, self_weight=True)
    m.eval()
    return m


def _modelo_vigente() -> STGCN:
    """Un STGCN del esquema vigente, que se sirve."""
    m = STGCN(
        in_features=len(FEATURE_NAMES), hidden=6, self_weight=True, relations=REL_CHANNELS
    )
    m.eval()
    return m


@pytest.fixture(autouse=True)
def _sin_cache_ni_registro(monkeypatch: pytest.MonkeyPatch):
    """Cada test arranca sin checkpoint cacheado y sin PostgreSQL alcanzable."""
    scoring._MODEL_CACHE.clear()
    monkeypatch.setattr(scoring, "_promoted_checkpoint_path", lambda: None)
    monkeypatch.setattr(scoring.settings, "stgcn_checkpoint", "")
    yield
    scoring._MODEL_CACHE.clear()


class ConnFalsa:
    """Conexión asyncpg mínima: devuelve filas fijas y captura lo que se escribe."""

    def __init__(self, soc=None, model=None, engine=None, rompe_engine: Exception | None = None):
        self.soc, self.model, self.engine = soc, model, engine
        self.rompe_engine = rompe_engine
        self.ejecutados: list[tuple] = []

    async def fetchrow(self, sql: str, *args):
        if "inference_engine_status" in sql:
            if self.rompe_engine is not None:
                raise self.rompe_engine
            return self.engine
        if "model_registry" in sql:
            return self.model
        return self.soc

    async def execute(self, sql: str, *args):
        self.ejecutados.append((sql, args))


def _pantalla(conn: ConnFalsa) -> dict:
    """`GET /settings` con esa conexión (el handler sólo necesita la conexión)."""
    return asyncio.run(settings_router.get_settings(conn=conn, _u=None))


def _fila_desde(estado: scoring.EstadoDelMotor, *, edad_seg: int = 0) -> dict:
    """La fila tal como la deja `publish_engine_status`, armada desde el `EstadoDelMotor`
    real para recorrer el camino motor → fila → pantalla."""
    return {
        "engine": estado.engine,
        "served": estado.served,
        "checkpoint": estado.checkpoint,
        "reason": estado.reason,
        "schema_version": estado.schema_version,
        "schema_columns": estado.schema_columns,
        "window_schema_version": estado.window_schema_version,
        "window_columns": estado.window_columns,
        "reporter": scoring.DEFAULT_REPORTER,
        "updated_at": datetime.now(UTC) - timedelta(seconds=edad_seg),
    }


# --- 1 · El motor: el veredicto y el motivo salen de la misma función ---
def test_checkpoint_de_otro_esquema_no_se_sirve_y_dice_por_que(monkeypatch, tmp_path) -> None:
    """El motivo tiene que quedar en el estado publicado, no sólo en el log."""
    ruta = tmp_path / "viejo.pt"
    save_checkpoint(_modelo_legacy(), ruta, meta={"version": "legacy"})
    monkeypatch.setattr(scoring.settings, "stgcn_checkpoint", str(ruta))

    model, estado = scoring.load_model_status()

    assert model is None
    assert estado.served is False
    assert estado.engine == scoring.ENGINE_BASELINE
    assert estado.checkpoint == str(ruta)
    assert estado.schema_columns == len(LEGACY_FEATURE_NAMES)
    assert estado.window_columns == len(FEATURE_NAMES)
    assert estado.window_schema_version == FEATURE_SCHEMA_VERSION
    # el motivo nombra las dos listas: con eso se decide si se reentrena o se descarta
    assert estado.reason is not None
    assert f"{len(LEGACY_FEATURE_NAMES)} columnas" in estado.reason
    assert f"{len(FEATURE_NAMES)} columnas" in estado.reason
    assert "novel_edges" in estado.reason


def test_checkpoint_del_esquema_vigente_se_sirve(monkeypatch, tmp_path) -> None:
    """El caso correcto informa `served`, sin motivo."""
    ruta = tmp_path / "vigente.pt"
    save_checkpoint(_modelo_vigente(), ruta, meta={"version": "multipilar"})
    monkeypatch.setattr(scoring.settings, "stgcn_checkpoint", str(ruta))

    model, estado = scoring.load_model_status()

    assert model is not None
    assert estado.served is True
    assert estado.engine == scoring.ENGINE_STGCN
    assert estado.reason is None
    assert estado.schema_version == FEATURE_SCHEMA_VERSION
    assert estado.schema_columns == len(FEATURE_NAMES)


def test_sin_checkpoint_se_distingue_de_un_checkpoint_rechazado() -> None:
    """Piden acciones distintas: entrenar y promover, o reentrenar con el esquema vigente."""
    model, estado = scoring.load_model_status()

    assert model is None
    assert estado.served is False
    assert estado.checkpoint is None, "no había ninguno: la ruta tiene que ser None"
    assert estado.schema_version is None and estado.schema_columns is None
    assert estado.reason is not None and "no hay checkpoint que servir" in estado.reason


def test_el_registro_que_apunta_a_un_archivo_ausente_lo_dice(monkeypatch, tmp_path) -> None:
    """Un promovido que no está en disco es un despliegue roto, no un arranque en frío."""
    fantasma = str(tmp_path / "no-existe.pt")
    monkeypatch.setattr(scoring, "_promoted_checkpoint_path", lambda: fantasma)

    _model, estado = scoring.load_model_status()

    assert estado.checkpoint is None
    assert estado.reason is not None and "no está en disco" in estado.reason
    assert fantasma in estado.reason


@pytest.mark.parametrize("contenido", ["texto", "truncado", "otras_claves"])
def test_un_checkpoint_ilegible_cae_al_baseline_y_dice_por_que(
    monkeypatch, tmp_path, contenido: str
) -> None:
    """Una copia a medias no puede dejar a la inferencia sin puntuar, ni quedar en la caché."""
    ruta = tmp_path / "roto.pt"
    save_checkpoint(_modelo_vigente(), ruta)
    sano = ruta.read_bytes()
    if contenido == "texto":
        ruta.write_text("esto no es un checkpoint", encoding="utf-8")
    elif contenido == "truncado":
        ruta.write_bytes(sano[: len(sano) // 2])
    else:
        ckpt = torch.load(ruta)
        ckpt["state_dict"] = {f"x.{k}": v for k, v in ckpt["state_dict"].items()}
        torch.save(ckpt, ruta)
    monkeypatch.setattr(scoring.settings, "stgcn_checkpoint", str(ruta))

    model, estado = scoring.load_model_status()

    assert model is None
    assert estado.engine == scoring.ENGINE_BASELINE and estado.served is False
    assert estado.checkpoint == str(ruta)
    assert estado.reason is not None and "no se pudo cargar" in estado.reason

    # al reponer el archivo se sirve en la pasada siguiente
    ruta.write_bytes(sano)
    assert scoring.load_model_status()[1].served is True


def test_un_error_ajeno_al_archivo_no_se_disfraza_de_checkpoint_roto(monkeypatch, tmp_path) -> None:
    ruta = tmp_path / "vigente.pt"
    save_checkpoint(_modelo_vigente(), ruta)
    monkeypatch.setattr(scoring.settings, "stgcn_checkpoint", str(ruta))

    def _sin_dependencia(_path):
        raise ImportError("falta una dependencia")

    monkeypatch.setattr("models.registry.load_checkpoint", _sin_dependencia)
    with pytest.raises(ImportError):
        scoring.load_model_status()


def test_si_no_se_puede_leer_el_registro_el_motivo_no_dice_que_no_hay_promovido(
    monkeypatch, caplog
) -> None:
    def _caido():
        raise ConnectionRefusedError("postgres caído")

    monkeypatch.setattr(scoring, "_promoted_checkpoint_path", _caido)
    monkeypatch.setattr(scoring.log, "propagate", True)
    with caplog.at_level("WARNING", logger=scoring.log.name):
        model, estado = scoring.load_model_status()

    assert model is None and estado.served is False
    assert "no se pudo leer model_registry" in estado.reason
    assert "no hay ninguno promovido" not in estado.reason
    assert "postgres caído" in caplog.text


def test_model_id_solo_nombra_al_promovido_si_fue_el_que_puntuo(monkeypatch, tmp_path) -> None:
    """`alerts.model_id` entra en la huella sellada: no puede atribuir el score a otro motor."""
    ruta = tmp_path / "vigente.pt"
    save_checkpoint(_modelo_vigente(), ruta)
    promovido = {"id": 7, "path": str(ruta)}

    _model, baseline = scoring.load_model_status()
    monkeypatch.setattr(scoring.settings, "stgcn_checkpoint", str(ruta))
    _model, servido = scoring.load_model_status()

    assert scoring._model_id_servido(promovido, servido) == 7
    assert scoring._model_id_servido(promovido, baseline) is None
    assert scoring._model_id_servido({"id": 8, "path": "otro.pt"}, servido) is None
    assert scoring._model_id_servido(None, servido) is None
    assert scoring._model_id_servido(promovido, None) is None


@pytest.mark.parametrize("vigente", [False, True])
def test_load_model_es_exactamente_el_veredicto_de_load_model_status(
    monkeypatch, tmp_path, vigente: bool
) -> None:
    """El que decide y el que informa son la misma función: si se separan en dos caminos,
    la pantalla y el motor podrían divergir."""
    ruta = tmp_path / "ckpt.pt"
    save_checkpoint(_modelo_vigente() if vigente else _modelo_legacy(), ruta)
    monkeypatch.setattr(scoring.settings, "stgcn_checkpoint", str(ruta))

    modelo_status, estado = scoring.load_model_status()
    modelo_plano = scoring.load_model()

    assert modelo_plano is modelo_status
    assert (modelo_plano is not None) is estado.served is vigente


def test_load_model_sin_checkpoint_sigue_devolviendo_none() -> None:
    """`load_model` devuelve el modelo o `None`, sin el estado."""
    assert scoring.load_model() is None


# --- 2 · La pantalla: lo que `/settings` afirma ---
def test_settings_dice_que_no_se_sirve_y_por_que(monkeypatch, tmp_path) -> None:
    """El registro marca promovido un checkpoint de otro esquema: la pantalla dice que no se
    sirve, con el mismo motivo que produjo la inferencia."""
    ruta = tmp_path / "viejo.pt"
    save_checkpoint(_modelo_legacy(), ruta, meta={"version": "legacy"})
    monkeypatch.setattr(scoring.settings, "stgcn_checkpoint", str(ruta))
    _model, estado = scoring.load_model_status()

    conn = ConnFalsa(
        model={
            "name": "stgcn",
            "version": "v3-tri-sw",
            "path": "models/checkpoints/stgcn-v3-tri-sw.pt",
            "metrics": {},
            "training_data_ref": "nf-unsw",
            "created_at": datetime.now(UTC),
        },
        engine=_fila_desde(estado),
    )

    salida = _pantalla(conn)

    # el registro se sigue mostrando: es la traza de qué se entrenó
    assert salida["model"]["version"] == "v3-tri-sw"
    # …pero la pantalla no lo llama «servido»
    assert salida["engine"]["served"] is False
    assert salida["engine"]["serving"] == scoring.ENGINE_BASELINE
    assert salida["engine"]["reason"] == estado.reason
    assert salida["engine"]["schema_columns"] == len(LEGACY_FEATURE_NAMES)
    assert salida["engine"]["window_columns"] == len(FEATURE_NAMES)
    assert salida["engine"]["stale"] is False


def test_settings_dice_que_si_cuando_el_esquema_es_el_vigente(monkeypatch, tmp_path) -> None:
    """Con un checkpoint del esquema vigente, dice que sí."""
    ruta = tmp_path / "vigente.pt"
    save_checkpoint(_modelo_vigente(), ruta)
    monkeypatch.setattr(scoring.settings, "stgcn_checkpoint", str(ruta))
    _model, estado = scoring.load_model_status()

    salida = _pantalla(ConnFalsa(engine=_fila_desde(estado)))

    assert salida["engine"]["served"] is True
    assert salida["engine"]["serving"] == scoring.ENGINE_STGCN
    assert salida["engine"]["reason"] is None


def test_sin_observacion_del_motor_no_afirma_que_se_sirve() -> None:
    """`served` va en `None`, no en `False`: la pantalla no afirma algo que no midió."""
    salida = _pantalla(ConnFalsa(model={
        "name": "stgcn",
        "version": "v3",
        "path": "models/checkpoints/v3.pt",
        "metrics": {},
        "training_data_ref": None,
        "created_at": datetime.now(UTC),
    }))

    motor = salida["engine"]
    assert motor["served"] is None
    assert motor["serving"] is None
    assert motor["stale"] is True
    assert motor["note"] and "todavía no reportó" in motor["note"]
    # y el registro sigue visible, sin que eso implique nada sobre el motor
    assert salida["model"]["version"] == "v3"


def test_una_observacion_vieja_se_marca_stale(monkeypatch) -> None:
    """Sin reportar durante varios intervalos, la inferencia puede estar caída."""
    monkeypatch.setattr(settings_router.app_settings, "inference_interval_sec", 60)
    _model, estado = scoring.load_model_status()

    fresca = _pantalla(ConnFalsa(engine=_fila_desde(estado, edad_seg=30)))
    vieja = _pantalla(ConnFalsa(engine=_fila_desde(estado, edad_seg=4000)))

    assert fresca["engine"]["stale"] is False
    assert vieja["engine"]["stale"] is True
    assert vieja["engine"]["age_sec"] >= 4000


def test_el_motor_sirviendo_otro_pt_que_el_promovido_se_marca(monkeypatch, tmp_path) -> None:
    """`STGCN_CHECKPOINT` tiene prioridad sobre el registro: el motor puede servir un
    checkpoint que la tabla no marca como promovido."""
    ruta = tmp_path / "otro.pt"
    save_checkpoint(_modelo_vigente(), ruta)
    monkeypatch.setattr(scoring.settings, "stgcn_checkpoint", str(ruta))
    _model, estado = scoring.load_model_status()

    conn = ConnFalsa(
        model={
            "name": "stgcn",
            "version": "v4",
            "path": "models/checkpoints/stgcn-v4.pt",
            "metrics": {},
            "training_data_ref": None,
            "created_at": datetime.now(UTC),
        },
        engine=_fila_desde(estado),
    )

    motor = _pantalla(conn)["engine"]
    assert motor["served"] is True
    assert motor["matches_promoted"] is False


def test_la_misma_ruta_con_otra_barra_no_es_una_discrepancia() -> None:
    """`model_registry` guarda rutas POSIX y el motor puede correr en Windows: sin
    normalizar, la pantalla daría una falsa discrepancia."""
    assert settings_router._misma_ruta("models\\checkpoints\\a.pt", "models/checkpoints/a.pt")
    assert settings_router._misma_ruta("./models/a.pt", "models/a.pt")
    assert settings_router._misma_ruta("models/a.pt", "models/b.pt") is False
    assert settings_router._misma_ruta(None, "models/a.pt") is None


def test_sin_la_migracion_no_se_cae_toda_la_pantalla() -> None:
    """Si falta la tabla se informa el motivo: el resto de `/settings` sigue funcionando."""
    conn = ConnFalsa(rompe_engine=RuntimeError("relation does not exist"))

    motor = _pantalla(conn)["engine"]
    assert motor["served"] is None
    assert motor["note"] and "0010" in motor["note"]


# --- 3 · El contrato escritor ↔ lector ---
def test_publish_engine_status_upsertea_la_fila_unica() -> None:
    """Una sola fila: es estado, no historial."""
    _model, estado = scoring.load_model_status()
    conn = ConnFalsa()

    asyncio.run(scoring.publish_engine_status(conn, estado))

    assert len(conn.ejecutados) == 1
    sql, args = conn.ejecutados[0]
    assert "INSERT INTO inference_engine_status" in sql
    assert "ON CONFLICT (id) DO UPDATE" in sql
    assert args[0] == estado.engine and args[1] is estado.served
    assert args[-1] == scoring.DEFAULT_REPORTER


def test_escritor_y_lector_nombran_las_columnas_de_la_migracion() -> None:
    """El motor escribe y la SOC API lee sin compartir código: lo único que los ata son los
    nombres de columna."""
    sql_migracion = MIGRACION.read_text(encoding="utf-8")
    declaradas = {
        linea.strip().split()[0]
        for linea in sql_migracion.splitlines()
        if linea.startswith("    ") and linea.strip() and not linea.strip().startswith(("-", "'"))
    }

    for columna in settings_router._ENGINE_FIELDS:
        assert columna in declaradas, f"el router lee `{columna}` y 0010 no la declara"
    for columna in ("engine", "served", "checkpoint", "reason", "reporter", "updated_at"):
        assert columna in scoring._ENGINE_STATUS_UPSERT, f"el motor no escribe `{columna}`"


def test_la_migracion_fija_una_sola_fila() -> None:
    """Sin el CHECK, un segundo reporter crearía una fila paralela y la pantalla leería
    cualquiera de las dos."""
    sql = MIGRACION.read_text(encoding="utf-8")
    assert "CHECK (id = 1)" in sql
    assert "CREATE TABLE IF NOT EXISTS inference_engine_status" in sql


# --- 4 · El runner publica siempre, también sin actividad ---
def test_el_runner_publica_aunque_la_ventana_este_vacia(monkeypatch) -> None:
    """`run_once` retorna temprano si la ventana no tiene nodos: el estado se publica antes,
    para que `/settings` no quede con el de la última ventana con tráfico."""
    from services.inference import runner

    publicados: list[scoring.EstadoDelMotor] = []
    monkeypatch.setattr(runner, "_publicar_estado", publicados.append)
    monkeypatch.setattr(
        "services.common.clients.get_neo4j_driver", lambda: SimpleNamespace(close=lambda: None)
    )
    monkeypatch.setattr(
        "services.common.clients.get_clickhouse_client",
        lambda: SimpleNamespace(close=lambda: None),
    )
    monkeypatch.setattr(
        "services.inference.loader.load_window",
        lambda *_a, **_k: SimpleNamespace(num_nodes=0),
    )

    assert runner.run_once(window_min=5) == 0
    assert len(publicados) == 1
    assert publicados[0].engine == scoring.ENGINE_BASELINE
