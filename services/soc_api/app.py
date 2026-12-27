"""API del SOC (FastAPI #2): alertas, grafo, explicaciones y feedback, con RBAC.

Está separada de la ingesta porque sus perfiles de carga y de seguridad son opuestos
(ADR-6). El `lifespan` abre las conexiones en `app.state` y los routers las piden a
`services.soc_api.deps`. Los endpoints están descritos en `docs/api.md`.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from services.common.auditoria import MiddlewareDeOrigen
from services.common.clients import (
    await_until_ready,
    get_clickhouse_client,
    get_neo4j_driver,
    get_postgres_pool,
)
from services.common.config import insecure_defaults, privilegio_minimo_pendiente, settings
from services.common.http_security import CabecerasDeSeguridad, opciones_de_documentacion
from services.common.logging import get_logger
from services.soc_api.routers import (
    alerts,
    audit,
    auth,
    backbone,
    dashboard,
    evidence,
    feedback,
    graph,
    logs,
    notifications,
    parties,
    playbooks,
    privacy,
    reports,
    sandbox,
    statuses,
    users,
)
from services.soc_api.routers import (
    settings as settings_router,
)
from services.soc_api.security import assert_jwt_secret_usable

log = get_logger("soc-api")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Valida los secretos y abre pool PostgreSQL + driver Neo4j (+ ClickHouse)."""
    # Bloqueante: con un secreto publicado, cualquiera puede firmarse un token de admin.
    assert_jwt_secret_usable()

    # Las credenciales de desarrollo de las bases sólo avisan: en local son válidas.
    if flojas := insecure_defaults():
        log.warning(
            "credenciales publicadas en uso (%s): válidas en local, hay que cambiarlas "
            "en cualquier despliegue compartido",
            ", ".join(flojas),
        )
    # El privilegio mínimo pendiente también avisa sin bloquear.
    if pendientes := privilegio_minimo_pendiente():
        log.warning(
            "privilegio mínimo sin configurar (%s): los servicios usan las cuentas "
            "dueñas de las bases y Redis no pide contraseña",
            ", ".join(pendientes),
        )
    # El sandbox borra los datos de un namespace: no debe quedar encendido tras la demo.
    if settings.soc_demo_sandbox_enabled:
        log.warning(
            "sandbox de demo HABILITADO (POST /admin/demo/seed|reset, namespaces: %s): "
            "apagalo con SOC_DEMO_SANDBOX_ENABLED=false cuando termine la demo",
            settings.soc_demo_namespaces,
        )

    # Tras un reinicio del host, la API puede levantar antes que las bases. El driver de
    # Neo4j es perezoso, así que su conexión se comprueba aparte.
    app.state.pg = await await_until_ready(
        lambda: get_postgres_pool(min_size=1, max_size=8), name="PostgreSQL"
    )
    app.state.neo4j = get_neo4j_driver()
    await await_until_ready(
        lambda: asyncio.to_thread(app.state.neo4j.verify_connectivity), name="Neo4j"
    )
    log.info(
        "soc-api conectada a PostgreSQL (%s) y Neo4j (%s)",
        settings.postgres_host,
        settings.neo4j_uri,
    )

    # ClickHouse es opcional: sin él, la búsqueda de logs responde 503 y las fichas van
    # sin conteos. `deps.get_clickhouse` reintenta abrirlo.
    try:
        app.state.clickhouse = get_clickhouse_client()
        log.info("soc-api conectada a ClickHouse (%s)", settings.clickhouse_host)
    except Exception as exc:  # noqa: BLE001
        app.state.clickhouse = None
        log.warning("ClickHouse no disponible (%s) — el panel de activo irá sin conteos", exc)

    try:
        yield
    finally:
        await app.state.pg.close()
        app.state.neo4j.close()
        if app.state.clickhouse is not None:
            app.state.clickhouse.close()


app = FastAPI(
    title="SIEM Cognitivo — SOC API",
    version="0.3.0",
    lifespan=lifespan,
    **opciones_de_documentacion(settings.api_docs_enabled),
)

# `nosniff` y `no-store` en toda respuesta: traen datos personales y evidencia.
app.add_middleware(CabecerasDeSeguridad)
# Origen de cada request (IP, IP declarada por el proxy, User-Agent) para `audit_log`.
app.add_middleware(MiddlewareDeOrigen)

# CORS para la SPA. Sin credenciales entre orígenes: el frontend autentica con
# `Authorization: Bearer`, no con cookies.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_origin],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(auth.router)
app.include_router(users.router)
app.include_router(alerts.router)
app.include_router(feedback.router)
app.include_router(graph.router)
app.include_router(dashboard.router)
app.include_router(logs.router)
app.include_router(statuses.router)
app.include_router(settings_router.router)
app.include_router(privacy.router)
app.include_router(parties.router)
app.include_router(audit.router)
app.include_router(evidence.router)
app.include_router(notifications.router)
app.include_router(playbooks.router)
app.include_router(reports.router)
app.include_router(sandbox.router)
app.include_router(backbone.router)


#: Plazo de cada sonda de `/health`, en segundos. Es menor que el `timeout` del
#: healthcheck del compose, para que la respuesta llegue aun con una base colgada.
SONDA_S = 3.0


@app.get("/health", tags=["health"])
async def health() -> dict:
    """Estado de la API y de sus conexiones a PostgreSQL y Neo4j.

    Responde 200 aun con una base caída (`"status": "degraded"`). Cada sonda tiene un
    plazo de 3 s.
    """
    pg_ok = neo4j_ok = False
    try:
        async with app.state.pg.acquire(timeout=SONDA_S) as conn:
            pg_ok = (await conn.fetchval("SELECT 1", timeout=SONDA_S)) == 1
    except Exception:  # noqa: BLE001
        pg_ok = False
    try:
        await asyncio.wait_for(
            asyncio.to_thread(app.state.neo4j.verify_connectivity), timeout=SONDA_S
        )
        neo4j_ok = True
    except Exception:  # noqa: BLE001
        neo4j_ok = False
    return {
        "status": "ok" if (pg_ok and neo4j_ok) else "degraded",
        "service": "soc-api",
        "postgres": "up" if pg_ok else "down",
        "neo4j": "up" if neo4j_ok else "down",
    }
