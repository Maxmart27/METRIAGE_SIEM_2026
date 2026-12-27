"""Base del sistema: mapeo de NF-* a `Event`, `docker-compose.yml`, scripts, cadencia de
inferencia y esquema de las cuatro bases.

Los tests `integration` comprueban conectividad y esquema, y se saltan si la base no es
alcanzable.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest
from services.common.config import Settings, non_overlapping_inference_windows
from services.common.schemas import Event, nf_row_to_event
from services.workers.templating import log_key_hash


# --- 1) Puros ---
def test_nf_row_mapping_basico() -> None:
    row = {
        "IPV4_SRC_ADDR": "10.0.0.1",
        "L4_SRC_PORT": "443",
        "IPV4_DST_ADDR": "10.0.0.2",
        "L4_DST_PORT": "51000",
        "PROTOCOL": "6",
        "IN_BYTES": "1200",
        "OUT_BYTES": "800",
        "Label": "1",
        "Attack": "Exploits",
    }
    ev = nf_row_to_event(row)
    assert isinstance(ev, Event)
    assert ev.src_ip == "10.0.0.1"
    assert ev.dst_ip == "10.0.0.2"
    assert ev.src_port == 443
    assert ev.dst_port == 51000
    assert ev.proto == "TCP"  # 6 → TCP
    assert ev.in_bytes == 1200
    assert ev.label == 1
    assert ev.attack == "Exploits"
    assert ev.raw_message.startswith("netflow proto=TCP")
    assert isinstance(ev.event_time, datetime)


def test_raw_message_estable_por_plantilla() -> None:
    # dos flujos del mismo tipo estructural → mismo raw_message → mismo hash
    base = {
        "PROTOCOL": "6",
        "L4_SRC_PORT": "443",
        "L4_DST_PORT": "51000",
        "IN_BYTES": "1200",
        "OUT_BYTES": "800",
    }
    a = nf_row_to_event({**base, "IPV4_SRC_ADDR": "10.0.0.1", "IPV4_DST_ADDR": "10.0.0.2"})
    b = nf_row_to_event({**base, "IPV4_SRC_ADDR": "10.9.9.9", "IPV4_DST_ADDR": "10.8.8.8"})
    assert a.raw_message == b.raw_message
    assert log_key_hash(a.raw_message) == log_key_hash(b.raw_message)
    assert len(log_key_hash(a.raw_message)) == 40


def test_log_key_hash_determinista() -> None:
    assert log_key_hash("abc") == log_key_hash("abc")
    assert log_key_hash("abc") != log_key_hash("abd")


def test_la_migracion_10_crea_log_keys_igual_que_01() -> None:
    """La 10 crea `log_keys` en los volúmenes cuya 01 no la trae. Tiene que ser la misma
    tabla que crea la 01, o un volumen viejo y uno nuevo divergen en silencio."""
    import re

    carpeta = Path(__file__).resolve().parents[1] / "db/clickhouse"

    def ddl(nombre: str) -> str:
        texto = (carpeta / nombre).read_text(encoding="utf-8")
        m = re.search(r"CREATE TABLE IF NOT EXISTS siem\.log_keys\b.*?;", texto, re.S)
        assert m, f"{nombre} no crea siem.log_keys"
        return " ".join(m.group(0).split())

    assert ddl("10_log_keys.sql") == ddl("01_schema.sql")


def test_los_scripts_de_shell_van_con_lf() -> None:
    """Con CRLF, bash lee `set -euo pipefail\\r` y el script falla. `apply_migrations.sh` se
    monta en `postgres-init`: si sale con error, `soc-api`, `inference`, `xai-nlg` y
    `graph-maintenance` no arrancan. Lo previene `*.sh text eol=lf` en `.gitattributes`.
    """
    raiz = Path(__file__).resolve().parents[1]
    con_crlf = [
        sh.relative_to(raiz).as_posix()
        for sh in raiz.rglob("*.sh")
        if ".git" not in sh.parts and "node_modules" not in sh.parts
        if b"\r\n" in sh.read_bytes()
    ]
    assert not con_crlf, (
        "estos scripts tienen CRLF y romperían el contenedor que los ejecuta: "
        f"{con_crlf}. Normalizá con `sed -i 's/\\r$//' <archivo>`."
    )


def _bloques_de_servicio_del_compose() -> dict[str, str]:
    """`{servicio: texto de su bloque}`, leyendo `docker-compose.yml` como texto para no
    depender de `pyyaml`. Un servicio es una clave con dos espacios de sangría."""
    import re

    raiz = Path(__file__).resolve().parents[1]
    texto = (raiz / "docker-compose.yml").read_text(encoding="utf-8")
    cuerpo = texto.split("\nservices:\n", 1)[1].split("\nvolumes:\n", 1)[0]
    bloques: dict[str, str] = {}
    actual: str | None = None
    for linea in cuerpo.splitlines():
        if m := re.match(r"^  ([A-Za-z0-9_-]+):\s*$", linea):
            actual = m.group(1)
            bloques[actual] = ""
        elif actual is not None:
            bloques[actual] += linea + "\n"
    return bloques


def test_las_bases_del_compose_vuelven_solas() -> None:
    """Las 4 bases llevan `restart: unless-stopped`: sin eso, tras reiniciar el host los
    servicios vuelven y ciclan contra bases apagadas. Los one-shot llevan `"no"`."""
    bloques = _bloques_de_servicio_del_compose()
    for base in ("clickhouse", "neo4j", "redis", "postgres"):
        assert "restart: unless-stopped" in bloques[base], (
            f"`{base}` sin `restart: unless-stopped`: tras un reinicio del host no vuelve"
        )
    for one_shot in ("neo4j-init", "postgres-init", "model-init"):
        assert 'restart: "no"' in bloques[one_shot], (
            f"`{one_shot}` es one-shot: con política de reinicio se re-ejecutaría en bucle"
        )


def test_los_servicios_esperan_a_los_init_de_sus_bases() -> None:
    """`clickhouse-init` crea las cuentas de lectura e ingesta; `neo4j-init`, la constraint de
    unicidad que necesita quien escribe en el grafo."""
    bloques = _bloques_de_servicio_del_compose()
    espera = "{}:\n        condition: service_completed_successfully"
    for servicio in ("soc-api", "workers", "inference", "xai-nlg", "graph-maintenance"):
        assert espera.format("clickhouse-init") in bloques[servicio], servicio
    for servicio in ("soc-api", "workers", "graph-maintenance"):
        assert espera.format("neo4j-init") in bloques[servicio], servicio


def test_el_paquete_lista_todos_los_servicios() -> None:
    import tomllib

    raiz = Path(__file__).resolve().parents[1]
    proyecto = tomllib.loads((raiz / "pyproject.toml").read_text(encoding="utf-8"))
    listados = set(proyecto["tool"]["setuptools"]["packages"])
    en_disco = {
        ".".join(p.parent.relative_to(raiz).parts) for p in (raiz / "services").rglob("__init__.py")
    }
    assert en_disco <= listados, sorted(en_disco - listados)


def test_model_init_promueve_el_checkpoint_de_la_tesis_sin_bloquear() -> None:
    """Una base nueva promueve sola el checkpoint del repo en vez de quedar sirviendo el
    detector determinista de arranque en frío."""
    import re

    raiz = Path(__file__).resolve().parents[1]
    bloques = _bloques_de_servicio_del_compose()
    init = bloques["model-init"]

    assert "dockerfile: services/inference/Dockerfile" in init, "necesita torch y los gates"
    assert "postgres-init:\n        condition: service_completed_successfully" in init
    assert "- ./models:/app/models" in init, "el mismo .pt que monta la inferencia"
    assert "--promote" in init and "--force-promote" not in init, "los gates corren siempre"
    assert '"$$STGCN_PROMOVER_AL_ARRANCAR"' in init, "lo lee el shell, no el compose al parsear"

    default = re.search(r"\$\{STGCN_PROMOVER_AL_ARRANCAR(:?-)([^}]*)\}", init)
    assert default is not None
    assert default.group(1) == "-", "con `:-`, definida y vacía no apagaría la promoción"
    assert (raiz / default.group(2)).is_file(), "el checkpoint por defecto está en el repo"
    ejemplo = dict(
        linea.split("=", 1)
        for linea in (raiz / ".env.example").read_text(encoding="utf-8").splitlines()
        if "=" in linea and not linea.lstrip().startswith("#")
    )
    assert ejemplo["STGCN_PROMOVER_AL_ARRANCAR"] == default.group(2)

    # Si un gate falla, la detección sigue con el detector determinista. No hace falta
    # esperarlo: la inferencia relee `model_registry` en cada pasada.
    for servicio in ("inference", "xai-nlg"):
        assert "model-init" not in bloques[servicio], f"`{servicio}` no espera a model-init"


# --- 1b) Cadencia de inferencia: el intervalo < la ventana ---
# `Settings()` lee el `.env` de la máquina: los tests pasan valores explícitos para medir el
# contrato del repo y no el despliegue local.
def test_los_defaults_del_repo_solapan_las_ventanas() -> None:
    """Con intervalo ≥ ventana, las ventanas quedan disjuntas: cada tramo se puntúa una sola
    vez y la deduplicación puede absorber una detección real en una alerta previa."""
    campos = Settings.model_fields
    cfg = Settings(
        inference_interval_sec=campos["inference_interval_sec"].default,
        inference_window=campos["inference_window"].default,
    )
    assert non_overlapping_inference_windows(cfg) is None


def test_el_env_example_tampoco_deriva() -> None:
    """`.env.example` es lo que copia un clon nuevo."""
    raiz = Path(__file__).resolve().parents[1]
    valores = dict(
        linea.split("=", 1)
        for linea in (raiz / ".env.example").read_text(encoding="utf-8").splitlines()
        if "=" in linea and not linea.lstrip().startswith("#")
    )
    cfg = Settings(
        inference_interval_sec=int(valores["INFERENCE_INTERVAL_SEC"]),
        inference_window=valores["INFERENCE_WINDOW"],
    )
    assert non_overlapping_inference_windows(cfg) is None, (
        f".env.example trae INFERENCE_INTERVAL_SEC={valores['INFERENCE_INTERVAL_SEC']} "
        f"contra una ventana de {valores['INFERENCE_WINDOW']}"
    )


@pytest.mark.parametrize("intervalo", [300, 301, 600])
def test_intervalo_mayor_o_igual_a_la_ventana_avisa(intervalo: int) -> None:
    """La igualdad también avisa: las ventanas se tocan en el borde y no comparten nada."""
    cfg = Settings(inference_interval_sec=intervalo, inference_window="5m")
    assert non_overlapping_inference_windows(cfg) == (intervalo, 300)


def test_un_intervalo_menor_no_avisa() -> None:
    cfg = Settings(inference_interval_sec=299, inference_window="5m")
    assert non_overlapping_inference_windows(cfg) is None


# --- 2) Integración (requiere las bases levantadas) ---
@pytest.mark.integration
def test_clickhouse_esquema() -> None:
    try:
        client = get_ch()
        tables = {r[0] for r in client.query("SHOW TABLES FROM siem").result_rows}
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"ClickHouse no alcanzable: {exc}")
    assert {"events", "log_keys", "node_time_features"} <= tables


@pytest.mark.integration
def test_neo4j_constraints() -> None:
    try:
        driver = get_neo4j()
        with driver.session() as s:
            names = {r["name"] for r in s.run("SHOW CONSTRAINTS")}
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"Neo4j no alcanzable: {exc}")
    finally:
        try:  # noqa: SIM105
            driver.close()
        except Exception:  # noqa: BLE001
            pass
    # `host_id`: ancla de ip/host; `activo_id_unique`: unicidad de la super-etiqueta del
    # ADR-10. Nada escribe `:User`, `:Device` ni `:Asset`: no llevan constraint.
    assert {"host_id", "activo_id_unique"} <= names
    assert not ({"user_id", "device_id", "asset_id"} & names)


@pytest.mark.integration
def test_postgres_tablas() -> None:
    import asyncio

    async def _run() -> set[str]:
        from services.common.clients import connect_postgres

        conn = await connect_postgres()
        try:
            rows = await conn.fetch(
                "SELECT table_name FROM information_schema.tables WHERE table_schema='public'"
            )
            return {r["table_name"] for r in rows}
        finally:
            await conn.close()

    try:
        tables = asyncio.run(_run())
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")
    assert {
        "users",
        "roles",
        "alerts",
        "alert_resolutions",
        "audit_log",
        "model_registry",
    } <= tables


@pytest.mark.integration
def test_redis_roundtrip() -> None:
    try:
        r = get_redis_client()
        r.set("smoke:key", b"ok")
        assert r.get("smoke:key") == b"ok"
        r.delete("smoke:key")
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"Redis no alcanzable: {exc}")


# --- Helpers de conexión (import perezoso para no cargar los clientes) ---
def get_ch():
    from services.common.clients import get_clickhouse_client

    return get_clickhouse_client()


def get_neo4j():
    from services.common.clients import get_neo4j_driver

    return get_neo4j_driver()


def get_redis_client():
    from services.common.clients import get_redis

    return get_redis()
