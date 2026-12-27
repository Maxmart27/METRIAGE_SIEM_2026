"""Router de playbooks: plantillas de respuesta y guía de pasos por alerta.

Las plantillas se leen con `alerts:read` y se editan con `playbooks:manage` (rol `lead`);
marcar un paso pide `alerts:write`. El primer paso marcado copia la plantilla para esa alerta
(`alert_playbooks`). Qué playbook le toca a cada una: `services.soc_api.playbooks`.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator, model_validator

from services.common.auditoria import registrar
from services.common.fusion import codigo
from services.soc_api import alcance
from services.soc_api.deps import get_pg
from services.soc_api.playbooks import (
    FASES,
    MAX_NOMBRE,
    MAX_PASOS,
    MAX_TEXTO,
    aplicables,
    armar_guia,
    normalizar_pasos,
    normalizar_tecnicas,
    pasos_de,
    tecnicas_de,
)
from services.soc_api.privacy import Masker, efectivo, registrar_alias
from services.soc_api.rbac import CurrentUser, masker_del_usuario, require_permission

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

router = APIRouter(tags=["playbooks"])

#: SQLSTATE de violación de unicidad: nombre repetido o un segundo genérico.
_UNIQUE_VIOLATION = "23505"


class PasoIn(BaseModel):
    key: str | None = Field(default=None, max_length=8)
    phase: str
    text: str = Field(max_length=2 * MAX_TEXTO)


class PlaybookIn(BaseModel):
    name: str = Field(min_length=1, max_length=MAX_NOMBRE)
    techniques: list[str] = Field(default_factory=list)
    is_generic: bool = False
    active: bool = True
    steps: list[PasoIn] = Field(min_length=1, max_length=MAX_PASOS)

    @field_validator("name")
    @classmethod
    def _nombre(cls, v: str) -> str:
        v = " ".join(v.split())
        if not v:
            raise ValueError("el nombre no puede estar vacío")
        return v

    @model_validator(mode="after")
    def _contenido(self) -> PlaybookIn:
        self.techniques = normalizar_tecnicas(self.techniques)
        if not self.is_generic and not self.techniques:
            raise ValueError(
                "nombrá al menos una técnica MITRE: sin técnicas sólo le toca a una alerta "
                "si es el genérico"
            )
        normalizar_pasos([p.model_dump() for p in self.steps])
        return self

    def pasos(self) -> list[dict]:
        return normalizar_pasos([p.model_dump() for p in self.steps])


class MarcaIn(BaseModel):
    done: bool = True
    #: la versión de la plantilla que el analista tenía en pantalla
    version: int = Field(ge=1)


_PLANTILLAS_SQL = """
SELECT p.id, p.name, p.techniques, p.is_generic, p.active, p.steps, p.version,
       p.updated_at, p.updated_by,
       (SELECT count(*) FROM alert_playbooks ap WHERE ap.playbook_id = p.id) AS uses
FROM playbooks p
ORDER BY p.is_generic, p.name
"""

_COPIA_SQL = (
    "SELECT playbook_id, version, name, steps FROM alert_playbooks "
    "WHERE alert_id = $1 AND playbook_id = $2"
)


def _plantilla(r) -> dict:
    return {
        "id": r["id"],
        "name": r["name"],
        "techniques": list(r["techniques"] or []),
        "is_generic": r["is_generic"],
        "active": r["active"],
        "steps": pasos_de(r["steps"]),
        "version": r["version"],
        "updated_at": r["updated_at"].isoformat() if r["updated_at"] else None,
        "updated_by": r["updated_by"],
        "uses": int(r["uses"] or 0),
    }


def _resumen(p: dict[str, Any]) -> dict:
    """Lo que se audita de una plantilla, sin los textos de los pasos."""
    return {
        "name": p["name"],
        "techniques": list(p.get("techniques") or []),
        "is_generic": p["is_generic"],
        "active": p["active"],
        "steps": len(pasos_de(p["steps"])),
        "version": p.get("version"),
    }


def _conflicto(exc: Exception) -> HTTPException | None:
    if getattr(exc, "sqlstate", None) != _UNIQUE_VIOLATION:
        return None
    if getattr(exc, "constraint_name", None) == "uq_playbooks_un_generico":
        return HTTPException(
            status_code=409, detail="ya hay un playbook genérico: desmarcá el otro primero"
        )
    return HTTPException(status_code=409, detail="ya existe un playbook con ese nombre")


# Plantillas
@router.get("/playbooks")
async def list_playbooks(
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("alerts:read")),
) -> dict:
    """Las plantillas, el genérico al final. `uses` dice en cuántas alertas se copió."""
    rows = await conn.fetch(_PLANTILLAS_SQL)
    return {"items": [_plantilla(r) for r in rows], "phases": list(FASES)}


@router.post("/playbooks", status_code=201)
async def create_playbook(
    body: PlaybookIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("playbooks:manage")),
) -> dict:
    pasos = body.pasos()
    try:
        pid = await conn.fetchval(
            """
            INSERT INTO playbooks (name, techniques, is_generic, active, steps, updated_by)
            VALUES ($1, $2::text[], $3, $4, $5::jsonb, $6)
            RETURNING id
            """,
            body.name,
            body.techniques,
            body.is_generic,
            body.active,
            json.dumps(pasos),
            user.username,
        )
    except Exception as exc:  # noqa: BLE001
        if (http := _conflicto(exc)) is not None:
            raise http from exc
        raise
    nuevo = {**body.model_dump(), "steps": pasos, "version": 1}
    await registrar(conn, user.username, "playbook.created", str(pid), _resumen(nuevo))
    return {"status": "ok", "id": pid, "version": 1}


@router.put("/playbooks/{playbook_id}")
async def update_playbook(
    playbook_id: int,
    body: PlaybookIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("playbooks:manage")),
) -> dict:
    """Reemplaza la plantilla y sube su versión.

    Las alertas que ya la copiaron conservan su copia.
    """
    pasos = body.pasos()
    async with conn.transaction():
        antes = await conn.fetchrow(
            "SELECT name, techniques, is_generic, active, steps, version FROM playbooks "
            "WHERE id = $1 FOR UPDATE",
            playbook_id,
        )
        if antes is None:
            raise HTTPException(status_code=404, detail="playbook no encontrado")
        try:
            version = await conn.fetchval(
                """
                UPDATE playbooks SET
                    name = $2, techniques = $3::text[], is_generic = $4, active = $5,
                    steps = $6::jsonb, version = version + 1,
                    updated_at = now(), updated_by = $7
                WHERE id = $1
                RETURNING version
                """,
                playbook_id,
                body.name,
                body.techniques,
                body.is_generic,
                body.active,
                json.dumps(pasos),
                user.username,
            )
        except Exception as exc:  # noqa: BLE001
            if (http := _conflicto(exc)) is not None:
                raise http from exc
            raise
        despues = {**body.model_dump(), "steps": pasos, "version": version}
        await registrar(
            conn,
            user.username,
            "playbook.updated",
            str(playbook_id),
            {"antes": _resumen(dict(antes)), "despues": _resumen(despues)},
        )
    return {"status": "ok", "id": playbook_id, "version": version}


@router.delete("/playbooks/{playbook_id}")
async def delete_playbook(
    playbook_id: int,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("playbooks:manage")),
) -> dict:
    """Borra una plantilla que ninguna alerta usó; si alguna la usó, 409 (se desactiva)."""
    usos = await conn.fetchval(
        "SELECT count(*) FROM alert_playbooks WHERE playbook_id = $1", playbook_id
    )
    if usos:
        raise HTTPException(
            status_code=409,
            detail=f"se usó en {usos} alerta(s): desactivalo en lugar de borrarlo",
        )
    nombre = await conn.fetchval(
        "DELETE FROM playbooks WHERE id = $1 RETURNING name", playbook_id
    )
    if nombre is None:
        raise HTTPException(status_code=404, detail="playbook no encontrado")
    await registrar(conn, user.username, "playbook.deleted", str(playbook_id), {"name": nombre})
    return {"status": "ok", "deleted": playbook_id}


# Guía de una alerta
_ALERTA_SQL = (
    "SELECT id, mitre, merged_into_id, target_nodes, target_edges FROM alerts WHERE id = $1"
)


def _json(valor, default):
    if valor is None:
        return default
    if isinstance(valor, (list, dict)):
        return valor
    try:
        return json.loads(valor)
    except (TypeError, ValueError):
        return default


async def _alerta(conn, user, alert_id: int):
    fila = await conn.fetchrow(_ALERTA_SQL, alert_id)
    if fila is None or not await alcance.alerta_en_alcance(conn, user, alert_id):
        raise HTTPException(status_code=404, detail="alerta no encontrada")
    return fila


@router.get("/alerts/{alert_id}/playbook")
async def alert_playbook(
    alert_id: int,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("alerts:read")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Los playbooks que le tocan a la alerta por técnica MITRE, con los pasos marcados.

    `editable` es `false` sin `alerts:write` o en una alerta absorbida, donde se trabaja en la
    principal. Los textos y los nombres salen según el rol.
    """
    masker = efectivo(masker)
    alerta = await _alerta(conn, user, alert_id)
    plantillas = await conn.fetch(_PLANTILLAS_SQL)
    copias = await conn.fetch(
        "SELECT playbook_id, version, name, steps FROM alert_playbooks WHERE alert_id = $1 "
        "ORDER BY frozen_at, playbook_id",
        alert_id,
    )
    marcas = await conn.fetch(
        """
        SELECT s.playbook_id, s.step_key, s.done_at, u.username, u.full_name, u.initials
        FROM alert_playbook_steps s
        JOIN users u ON u.id = s.done_by
        WHERE s.alert_id = $1
        """,
        alert_id,
    )
    guia = armar_guia(tecnicas_de(_json(alerta["mitre"], [])), plantillas, copias, marcas)

    if not masker.ve_todo:
        conocidas = list(_json(alerta["target_nodes"], []))
        for e in _json(alerta["target_edges"], []):
            conocidas += [e.get("src"), e.get("dst")]
        conocidas = [n for n in conocidas if n]
        for item in guia:
            for paso in item["steps"]:
                paso["text"] = masker.texto(paso["text"], conocidas)
                paso["done_by"] = masker.persona_soc(paso["done_by"], paso["done_by_initials"])
        await registrar_alias(conn, masker)

    absorbida = alerta["merged_into_id"]
    return {
        "alert_id": alert_id,
        "merged_into_id": absorbida,
        "editable": bool(user is None or user.can("alerts:write")) and absorbida is None,
        "phases": list(FASES),
        "items": guia,
    }


@router.post("/alerts/{alert_id}/playbook/{playbook_id}/steps/{step_key}")
async def mark_step(
    alert_id: int,
    playbook_id: int,
    step_key: str,
    body: MarcaIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("alerts:write")),
) -> dict:
    """Marca (`done=true`) o desmarca un paso. Es idempotente.

    La primera marca copia la plantilla, si sigue en la `version` que el analista tenía en
    pantalla; si no, 409 y hay que recargar. Una alerta absorbida también responde 409.
    """
    alerta = await _alerta(conn, user, alert_id)
    if alerta["merged_into_id"] is not None:
        raise HTTPException(
            status_code=409,
            detail=f"está fusionada en {codigo(alerta['merged_into_id'])}: la guía se sigue "
            "en la principal",
        )

    async with conn.transaction():
        copia = await conn.fetchrow(_COPIA_SQL, alert_id, playbook_id)
        if copia is None:
            if not body.done:  # sin copia no hay nada que desmarcar
                return _marca(alert_id, playbook_id, step_key, body.done, cambio=False)
            plantillas = await conn.fetch(_PLANTILLAS_SQL)
            tecnicas = tecnicas_de(_json(alerta["mitre"], []))
            plantilla = next(
                (p for p in aplicables(tecnicas, plantillas) if int(p["id"]) == playbook_id),
                None,
            )
            if plantilla is None:
                raise HTTPException(
                    status_code=404, detail="ese playbook no le toca a esta alerta"
                )
            if int(plantilla["version"]) != body.version:
                raise HTTPException(
                    status_code=409,
                    detail="el playbook cambió desde que abriste la guía: recargala",
                )
            await conn.execute(
                "INSERT INTO alert_playbooks (alert_id, playbook_id, version, name, steps) "
                "VALUES ($1, $2, $3, $4, $5::jsonb) ON CONFLICT DO NOTHING",
                alert_id,
                playbook_id,
                plantilla["version"],
                plantilla["name"],
                json.dumps(pasos_de(plantilla["steps"])),
            )
            copia = await conn.fetchrow(_COPIA_SQL, alert_id, playbook_id)

        paso = next((p for p in pasos_de(copia["steps"]) if p["key"] == step_key), None)
        if paso is None:
            raise HTTPException(status_code=404, detail="paso inexistente en este playbook")

        if body.done:
            cambio = await conn.fetchval(
                "INSERT INTO alert_playbook_steps (alert_id, playbook_id, step_key, done_by) "
                "VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING RETURNING step_key",
                alert_id,
                playbook_id,
                step_key,
                user.id,
            )
        else:
            cambio = await conn.fetchval(
                "DELETE FROM alert_playbook_steps "
                "WHERE alert_id = $1 AND playbook_id = $2 AND step_key = $3 RETURNING step_key",
                alert_id,
                playbook_id,
                step_key,
            )
        if cambio is not None:
            await registrar(
                conn,
                user.username,
                "playbook.step_done" if body.done else "playbook.step_undone",
                str(alert_id),
                {
                    "playbook_id": playbook_id,
                    "playbook": copia["name"],
                    "version": copia["version"],
                    "step": step_key,
                    "phase": paso["phase"],
                },
            )
    return _marca(alert_id, playbook_id, step_key, body.done, cambio=cambio is not None)


def _marca(alert_id: int, playbook_id: int, step_key: str, done: bool, *, cambio: bool) -> dict:
    return {
        "status": "ok",
        "alert_id": alert_id,
        "playbook_id": playbook_id,
        "step_key": step_key,
        "done": done,
        "changed": cambio,
    }
