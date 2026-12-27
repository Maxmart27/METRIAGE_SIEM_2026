"""Playbooks de respuesta por técnica MITRE: guía por alerta, copia fijada y permisos.

El router se prueba con un doble de PostgreSQL que despacha por sus constantes SQL. También
se valida la semilla de la migración 0025 y, como integración, el SQL contra PostgreSQL real.
"""

from __future__ import annotations

import asyncio
import copy
import inspect
import json
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from services.common.auditoria import SQL_REGISTRO
from services.soc_api import playbooks as pb
from services.soc_api.privacy import Masker
from services.soc_api.routers import playbooks as router

RAIZ = Path(__file__).resolve().parents[1]
MIGRACION = (RAIZ / "db/postgres/migrations/0025_fusion_y_playbooks.sql").read_text(
    encoding="utf-8"
)
_T = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)


def run(coro):
    return asyncio.run(coro)


def _norm(sql: str) -> str:
    return " ".join(sql.split())


def paso(key: str | None, phase: str, text: str) -> dict:
    return {"key": key, "phase": phase, "text": text}


def plantilla(pid: int, name: str, techniques: list[str], *, is_generic: bool = False,
              active: bool = True, version: int = 1, steps: list[dict] | None = None) -> dict:
    return {
        "id": pid, "name": name, "techniques": techniques, "is_generic": is_generic,
        "active": active, "version": version, "updated_at": _T, "updated_by": "seed",
        "steps": steps or [paso("s1", "contencion", f"Contener ({name})"),
                           paso("s2", "cierre", f"Cerrar ({name})")],
    }


# Qué playbook le toca a cada alerta
def test_una_tecnica_cubre_sus_subtecnicas_y_nada_mas():
    assert pb.cubre("T1021", "T1021")
    assert pb.cubre("T1021", "T1021.002")
    assert not pb.cubre("T1021", "T10210")
    assert not pb.cubre("T1021.002", "T1021")


def test_le_tocan_los_que_nombran_sus_tecnicas_y_si_no_el_generico():
    plantillas = [
        plantilla(1, "Movimiento lateral", ["T1021"]),
        plantilla(2, "Cuentas válidas", ["T1078"]),
        plantilla(3, "Inactivo", ["T1021"], active=False),
        plantilla(9, "Guía general", [], is_generic=True),
    ]
    assert [p["id"] for p in pb.aplicables(["T1021.002", "T1078"], plantillas)] == [1, 2]
    assert [p["id"] for p in pb.aplicables(["T9999"], plantillas)] == [9]
    assert [p["id"] for p in pb.aplicables([], plantillas)] == [9]
    sin_generico = [p for p in plantillas if not p["is_generic"]]
    assert pb.aplicables(["T9999"], sin_generico) == []


def test_las_tecnicas_se_normalizan_y_las_invalidas_se_rechazan():
    assert pb.normalizar_tecnicas([" t1021 ", "T1021", "T1078.001", ""]) == ["T1021", "T1078.001"]
    for mala in ("T12", "1021", "T1021.1", "T1021;DROP"):
        with pytest.raises(ValueError, match="técnica inválida"):
            pb.normalizar_tecnicas([mala])
    with pytest.raises(ValueError, match="a lo sumo"):
        pb.normalizar_tecnicas([f"T{1000 + i}" for i in range(pb.MAX_TECNICAS + 1)])


def test_los_pasos_conservan_su_clave_y_los_nuevos_reciben_la_siguiente():
    out = pb.normalizar_pasos([
        paso(None, "cierre", "  Registrar   el veredicto "),
        paso("s7", "contencion", "Aislar"),
        paso(None, "contencion", "Bloquear"),
        paso("s2", "investigacion", "Revisar"),
    ])
    assert out == [
        paso("s7", "contencion", "Aislar"),
        paso("s9", "contencion", "Bloquear"),
        paso("s2", "investigacion", "Revisar"),
        paso("s8", "cierre", "Registrar el veredicto"),
    ], "agrupados por fase, en el orden de llegada; los nuevos después de la mayor clave"


@pytest.mark.parametrize(
    ("pasos", "mensaje"),
    [
        ([], "entre 1 y"),
        ([paso(None, "recuperacion", "x")], "fase inválida"),
        ([paso(None, "cierre", "   ")], "vacío"),
        ([paso(None, "cierre", "x" * (pb.MAX_TEXTO + 1))], "a lo sumo"),
        ([paso("s1", "cierre", "a"), paso("s1", "cierre", "b")], "repetida"),
        ([paso(None, "cierre", "x")] * (pb.MAX_PASOS + 1), "entre 1 y"),
    ],
)
def test_pasos_invalidos(pasos, mensaje):
    with pytest.raises(ValueError, match=mensaje):
        pb.normalizar_pasos(pasos)


def test_la_guia_muestra_la_copia_avisa_si_la_plantilla_cambio_y_no_pierde_lo_hecho():
    plantillas = [
        plantilla(1, "Movimiento lateral", ["T1021"], version=3),
        plantilla(2, "Cuentas válidas", ["T1078"]),
    ]
    copias = [
        {"playbook_id": 1, "version": 2, "name": "Movimiento lateral",
         "steps": json.dumps([paso("s1", "contencion", "Texto de la versión 2")])},
        # no le toca por técnica, pero ya se marcó: la copia se sigue mostrando
        {"playbook_id": 2, "version": 1, "name": "Cuentas válidas",
         "steps": [paso("s1", "contencion", "Forzar cambio de clave")]},
    ]
    marcas = [{"playbook_id": 1, "step_key": "s1", "done_at": _T, "username": "ana",
               "full_name": "Ana Gómez", "initials": "AG"}]

    guia = pb.armar_guia(["T1021"], plantillas, copias, marcas)

    assert [g["playbook_id"] for g in guia] == [1, 2]
    lateral, cuentas = guia
    assert lateral["frozen"] and lateral["outdated"] and lateral["version"] == 2
    assert lateral["steps"][0]["text"] == "Texto de la versión 2", "la copia, no la plantilla"
    assert lateral["steps"][0]["done_by"] == "Ana Gómez" and (lateral["done"], lateral["total"]) == (1, 1)
    assert cuentas["frozen"] and not cuentas["outdated"] and cuentas["done"] == 0


# El router, con un doble de PostgreSQL
class _Unica(Exception):
    sqlstate = "23505"

    def __init__(self, constraint: str) -> None:
        super().__init__(constraint)
        self.constraint_name = constraint


class FakePg:
    def __init__(self) -> None:
        self.plantillas: dict[int, dict] = {
            1: plantilla(1, "Movimiento lateral", ["T1021"]),
            2: plantilla(2, "Cuentas válidas", ["T1078"]),
            9: plantilla(9, "Guía general", [], is_generic=True),
        }
        self.alertas: dict[int, dict] = {
            7: {"id": 7, "mitre": json.dumps([{"id": "T1021.002"}]), "merged_into_id": None,
                "target_nodes": '["usuario::jperez"]',
                "target_edges": '[{"src": "usuario::jperez", "dst": "host::WS-017"}]'},
            8: {"id": 8, "mitre": "[]", "merged_into_id": 7, "target_nodes": "[]",
                "target_edges": "[]"},
        }
        self.copias: dict[tuple[int, int], dict] = {}
        self.marcas: dict[tuple[int, int, str], dict] = {}
        self.usuarios = {4: {"username": "ana", "full_name": "Ana Gómez", "initials": "AG"}}
        self.auditoria: list[dict] = []
        self._id = 10

    def acciones(self) -> list[str]:
        return [x["action"] for x in self.auditoria]

    def _fila_plantilla(self, p: dict) -> dict:
        usos = sum(1 for (_, pid) in self.copias if pid == p["id"])
        return {**p, "steps": json.dumps(p["steps"]), "uses": usos}

    def transaction(self):
        pg = self

        class _Tx:
            async def __aenter__(self):
                self.foto = copy.deepcopy(
                    (pg.plantillas, pg.copias, pg.marcas, pg.auditoria)
                )
                return self

            async def __aexit__(self, exc_type, exc, tb):
                if exc_type is not None:
                    pg.plantillas, pg.copias, pg.marcas, pg.auditoria = self.foto
                return False

        return _Tx()

    async def fetch(self, sql: str, *args):
        s = _norm(sql)
        if sql == router._PLANTILLAS_SQL:
            orden = sorted(self.plantillas.values(), key=lambda p: (p["is_generic"], p["name"]))
            return [self._fila_plantilla(p) for p in orden]
        if "FROM alert_playbooks WHERE alert_id = $1" in s:
            return [{**c, "steps": json.dumps(c["steps"])}
                    for (aid, _), c in self.copias.items() if aid == args[0]]
        if "FROM alert_playbook_steps s" in s:
            return [{"playbook_id": pid, "step_key": key, "done_at": m["done_at"],
                     **self.usuarios[m["done_by"]]}
                    for (aid, pid, key), m in self.marcas.items() if aid == args[0]]
        raise AssertionError(f"fetch inesperado: {s[:90]}")

    async def fetchrow(self, sql: str, *args):
        s = _norm(sql)
        if sql == router._ALERTA_SQL:
            return self.alertas.get(args[0])
        if sql == router._COPIA_SQL:
            c = self.copias.get((args[0], args[1]))
            return None if c is None else {**c, "steps": json.dumps(c["steps"])}
        if s.startswith("SELECT name, techniques, is_generic, active, steps, version FROM playbooks"):
            assert "FOR UPDATE" in s
            p = self.plantillas.get(args[0])
            return None if p is None else {**p, "steps": json.dumps(p["steps"])}
        raise AssertionError(f"fetchrow inesperado: {s[:90]}")

    def _unicidad(self, pid: int | None, nombre: str, generico: bool) -> None:
        for p in self.plantillas.values():
            if p["id"] == pid:
                continue
            if p["name"] == nombre:
                raise _Unica("playbooks_name_key")
            if generico and p["is_generic"]:
                raise _Unica("uq_playbooks_un_generico")

    async def fetchval(self, sql: str, *args):
        s = _norm(sql)
        if s.startswith("INSERT INTO playbooks"):
            nombre, tecnicas, generico, activo, pasos, autor = args
            self._unicidad(None, nombre, generico)
            pid, self._id = self._id, self._id + 1
            self.plantillas[pid] = plantilla(pid, nombre, tecnicas, is_generic=generico,
                                             active=activo, steps=json.loads(pasos))
            return pid
        if s.startswith("UPDATE playbooks SET"):
            pid, nombre, tecnicas, generico, activo, pasos, autor = args
            self._unicidad(pid, nombre, generico)
            p = self.plantillas[pid]
            p.update(name=nombre, techniques=tecnicas, is_generic=generico, active=activo,
                     steps=json.loads(pasos), version=p["version"] + 1, updated_by=autor)
            return p["version"]
        if s == "SELECT count(*) FROM alert_playbooks WHERE playbook_id = $1":
            return sum(1 for (_, pid) in self.copias if pid == args[0])
        if s.startswith("DELETE FROM playbooks"):
            p = self.plantillas.pop(args[0], None)
            return None if p is None else p["name"]
        if s.startswith("INSERT INTO alert_playbook_steps"):
            clave = (args[0], args[1], args[2])
            if clave in self.marcas:
                return None
            self.marcas[clave] = {"done_by": args[3], "done_at": _T}
            return args[2]
        if s.startswith("DELETE FROM alert_playbook_steps"):
            return args[2] if self.marcas.pop((args[0], args[1], args[2]), None) else None
        raise AssertionError(f"fetchval inesperado: {s[:90]}")

    async def execute(self, sql: str, *args):
        s = _norm(sql)
        if sql == SQL_REGISTRO:
            self.auditoria.append({"actor": args[0], "action": args[1], "target": args[2],
                                   "payload": json.loads(args[3])})
        elif s.startswith("INSERT INTO alert_playbooks"):
            assert "ON CONFLICT DO NOTHING" in s
            self.copias.setdefault((args[0], args[1]), {
                "playbook_id": args[1], "version": args[2], "name": args[3],
                "steps": json.loads(args[4]),
            })
        elif "privacy_aliases" in s:
            pass
        else:
            raise AssertionError(f"execute inesperado: {s[:90]}")
        return "OK"


@dataclass
class _Yo:
    id: int
    username: str
    permisos: frozenset[str] = frozenset({"alerts:read", "alerts:write", "playbooks:manage"})
    restringido: bool = False

    def can(self, permiso: str) -> bool:
        return permiso in self.permisos


ANA = _Yo(4, "ana")


def guia(pg: FakePg, alert_id: int = 7, user: _Yo = ANA, masker=None) -> dict:
    kwargs = {"masker": masker} if masker is not None else {}
    return run(router.alert_playbook(alert_id, conn=pg, user=user, **kwargs))


def marcar(pg: FakePg, playbook_id: int, key: str, *, done: bool = True, version: int = 1,
           alert_id: int = 7) -> dict:
    return run(router.mark_step(alert_id, playbook_id, key,
                                router.MarcaIn(done=done, version=version), conn=pg, user=ANA))


def test_la_guia_de_una_alerta_sale_de_sus_tecnicas():
    out = guia(FakePg())
    assert [i["name"] for i in out["items"]] == ["Movimiento lateral"], "T1021 cubre T1021.002"
    assert out["editable"] and out["phases"] == list(pb.FASES)
    (item,) = out["items"]
    assert not item["frozen"] and (item["done"], item["total"]) == (0, 2)


def test_un_tercero_ve_la_guia_pero_no_la_edita():
    tercero = _Yo(5, "mssp", permisos=frozenset({"alerts:read"}))
    assert guia(FakePg(), user=tercero)["editable"] is False


def test_marcar_el_primer_paso_fija_la_copia_y_lo_audita():
    pg = FakePg()
    out = marcar(pg, 1, "s1")

    assert out["changed"] and (7, 1) in pg.copias and pg.copias[(7, 1)]["version"] == 1
    assert pg.acciones() == ["playbook.step_done"]
    assert pg.auditoria[0]["payload"] == {
        "playbook_id": 1, "playbook": "Movimiento lateral", "version": 1, "step": "s1",
        "phase": "contencion",
    }
    (item,) = guia(pg)["items"]
    assert item["frozen"] and item["steps"][0]["done"] and item["steps"][0]["done_by"] == "Ana Gómez"


def test_marcar_es_idempotente_y_desmarcar_lo_deja_en_la_auditoria():
    pg = FakePg()
    marcar(pg, 1, "s1")
    assert marcar(pg, 1, "s1")["changed"] is False
    assert marcar(pg, 1, "s1", done=False)["changed"] is True
    assert marcar(pg, 1, "s1", done=False)["changed"] is False
    assert pg.acciones() == ["playbook.step_done", "playbook.step_undone"]


def test_desmarcar_sin_nada_marcado_no_crea_la_copia():
    pg = FakePg()
    assert marcar(pg, 1, "s1", done=False)["changed"] is False
    assert pg.copias == {} and pg.auditoria == []


def test_si_el_lider_edito_la_plantilla_en_el_medio_hay_que_recargar():
    pg = FakePg()
    pg.plantillas[1]["version"] = 2
    with pytest.raises(HTTPException) as exc:
        marcar(pg, 1, "s1", version=1)
    assert exc.value.status_code == 409 and "recargala" in exc.value.detail
    assert pg.copias == {} and pg.marcas == {}


def test_editar_la_plantilla_no_cambia_lo_que_ya_se_hizo():
    pg = FakePg()
    marcar(pg, 1, "s1")
    nuevo = router.PlaybookIn(name="Movimiento lateral", techniques=["T1021"],
                              steps=[paso(None, "contencion", "Otro paso")])
    run(router.update_playbook(1, nuevo, conn=pg, user=ANA))

    (item,) = guia(pg)["items"]
    assert item["version"] == 1 and item["outdated"], "sigue con su copia y avisa"
    assert item["steps"][0]["text"] == "Contener (Movimiento lateral)"
    # la copia conserva sus claves: `s2` ya no está en la plantilla y se puede marcar
    assert marcar(pg, 1, "s2")["changed"]


@pytest.mark.parametrize(
    ("playbook_id", "key", "status"),
    [(2, "s1", 404), (9, "s1", 404), (1, "s99", 404), (77, "s1", 404)],
    ids=["no-le-toca", "generico-con-especifico", "paso-inexistente", "playbook-inexistente"],
)
def test_lo_que_no_se_puede_marcar(playbook_id, key, status):
    pg = FakePg()
    with pytest.raises(HTTPException) as exc:
        marcar(pg, playbook_id, key)
    assert exc.value.status_code == status
    assert pg.marcas == {} and pg.auditoria == []


def test_en_una_absorbida_la_guia_se_sigue_en_la_principal():
    pg = FakePg()
    out = guia(pg, alert_id=8)
    assert out["editable"] is False and out["merged_into_id"] == 7
    with pytest.raises(HTTPException) as exc:
        marcar(pg, 9, "s1", alert_id=8)
    assert exc.value.status_code == 409 and "INC-0007" in exc.value.detail


def test_fuera_de_alcance_responde_404():
    class _Restringido(FakePg):
        async def fetchval(self, sql, *args):
            if "FROM user_scopes" in sql:
                return None
            return await super().fetchval(sql, *args)

    restringido = _Yo(4, "ana", restringido=True)
    with pytest.raises(HTTPException) as exc:
        run(router.alert_playbook(7, conn=_Restringido(), user=restringido))
    assert exc.value.status_code == 404


def test_la_guia_sale_con_el_nivel_del_rol():
    pg = FakePg()
    pg.plantillas[1]["steps"] = [paso("s1", "contencion", "Bloquear a usuario::jperez")]
    marcar(pg, 1, "s1")
    masker = Masker(
        niveles={"usuario": "seudonimo", "host_usuario": "seudonimo", "personal_soc": "oculto"},
        clave=b"clave-de-prueba",
    )

    out = guia(pg, masker=masker)

    volcado = json.dumps(out, ensure_ascii=False)
    assert "jperez" not in volcado and "Ana Gómez" not in volcado
    assert out["items"][0]["steps"][0]["done_by"] == "AG"


# Plantillas
def nuevo(**over) -> router.PlaybookIn:
    datos = {"name": "Exfiltración", "techniques": ["t1041"],
             "steps": [paso(None, "contencion", "Cortar el canal"), paso(None, "cierre", "Registrar")]}
    datos.update(over)
    return router.PlaybookIn(**datos)


def test_crear_un_playbook_normaliza_y_lo_audita():
    pg = FakePg()
    out = run(router.create_playbook(nuevo(), conn=pg, user=ANA))

    creado = pg.plantillas[out["id"]]
    assert creado["techniques"] == ["T1041"]
    assert [p["key"] for p in creado["steps"]] == ["s1", "s2"]
    assert pg.acciones() == ["playbook.created"]
    assert pg.auditoria[0]["payload"]["steps"] == 2


@pytest.mark.parametrize(
    ("cuerpo", "mensaje"),
    [
        ({"name": "Movimiento lateral"}, "ya existe un playbook con ese nombre"),
        ({"is_generic": True, "techniques": []}, "ya hay un playbook genérico"),
    ],
)
def test_nombre_repetido_o_segundo_generico_es_409(cuerpo, mensaje):
    pg = FakePg()
    with pytest.raises(HTTPException) as exc:
        run(router.create_playbook(nuevo(**cuerpo), conn=pg, user=ANA))
    assert exc.value.status_code == 409 and mensaje in exc.value.detail


@pytest.mark.parametrize(
    "cuerpo",
    [
        {"techniques": []},                       # sin técnicas y no es el genérico
        {"techniques": ["exfil"]},                # formato inválido
        {"name": "   "},
        {"steps": []},
        {"steps": [paso(None, "otra", "x")]},
    ],
)
def test_un_playbook_invalido_es_422(cuerpo):
    with pytest.raises(ValidationError):
        nuevo(**cuerpo)


def test_editar_sube_la_version_y_audita_el_antes_y_el_despues():
    pg = FakePg()
    out = run(router.update_playbook(1, nuevo(name="Lateral", techniques=["T1021"]),
                                     conn=pg, user=ANA))
    assert out["version"] == 2
    (fila,) = pg.auditoria
    assert fila["action"] == "playbook.updated"
    assert fila["payload"]["antes"]["name"] == "Movimiento lateral"
    assert fila["payload"]["despues"] == {
        "name": "Lateral", "techniques": ["T1021"], "is_generic": False, "active": True,
        "steps": 2, "version": 2,
    }

    with pytest.raises(HTTPException) as exc:
        run(router.update_playbook(77, nuevo(), conn=pg, user=ANA))
    assert exc.value.status_code == 404


def test_un_playbook_usado_no_se_borra_se_desactiva():
    pg = FakePg()
    marcar(pg, 1, "s1")
    with pytest.raises(HTTPException) as exc:
        run(router.delete_playbook(1, conn=pg, user=ANA))
    assert exc.value.status_code == 409 and "desactivalo" in exc.value.detail

    assert run(router.delete_playbook(2, conn=pg, user=ANA))["deleted"] == 2
    assert 2 not in pg.plantillas and pg.acciones()[-1] == "playbook.deleted"
    with pytest.raises(HTTPException) as exc:
        run(router.delete_playbook(2, conn=pg, user=ANA))
    assert exc.value.status_code == 404


def test_el_listado_trae_los_usos_y_el_generico_al_final():
    pg = FakePg()
    marcar(pg, 1, "s1")
    out = run(router.list_playbooks(conn=pg, _u=ANA))
    assert [p["name"] for p in out["items"]][-1] == "Guía general"
    assert next(p for p in out["items"] if p["id"] == 1)["uses"] == 1


def test_cada_endpoint_pide_su_permiso():
    esperado = {
        router.list_playbooks: "alerts:read",
        router.create_playbook: "playbooks:manage",
        router.update_playbook: "playbooks:manage",
        router.delete_playbook: "playbooks:manage",
        router.alert_playbook: "alerts:read",
        router.mark_step: "alerts:write",
    }
    for endpoint, permiso in esperado.items():
        assert f'require_permission("{permiso}")' in inspect.getsource(endpoint), endpoint


def test_el_router_esta_montado_en_la_api():
    fuente = (RAIZ / "services/soc_api/app.py").read_text(encoding="utf-8")
    assert "app.include_router(playbooks.router)" in fuente


# La semilla de la migración
def _semilla() -> list[dict]:
    filas = re.findall(
        r"\('([^']+)', ARRAY\[([^\]]*)\](?:::text\[\])?, (TRUE|FALSE), '(\[.*?\])'::jsonb",
        MIGRACION,
        flags=re.S,
    )
    return [
        {"name": n, "techniques": re.findall(r"'(T[\d.]+)'", t), "is_generic": g == "TRUE",
         "active": True, "steps": json.loads(s)}
        for n, t, g, s in filas
    ]


def test_la_semilla_tiene_pasos_validos_y_un_solo_generico():
    semilla = _semilla()
    assert len(semilla) == 6
    assert sum(p["is_generic"] for p in semilla) == 1
    for p in semilla:
        assert pb.normalizar_pasos(p["steps"]) == sorted(
            p["steps"], key=lambda x: pb.FASES.index(x["phase"])
        ), p["name"]


def test_toda_tecnica_que_emite_la_inferencia_tiene_su_playbook():
    """Una técnica sin playbook específico caería en la guía general sin aviso."""
    from services.inference import mitre

    emitidas = {"T1021", "T1046"}
    emitidas |= {tid for tid, _ in mitre._PORT_TECHNIQUE.values()}
    emitidas |= {tid for tid, _ in mitre._REL_TECHNIQUE.values()}
    especificos = [p for p in _semilla() if not p["is_generic"]]
    for tecnica in sorted(emitidas):
        assert any(
            pb.cubre(t, tecnica) for p in especificos for t in p["techniques"]
        ), f"{tecnica} no tiene playbook"


def test_el_permiso_nuevo_es_del_lead():
    assert "('playbooks:manage'" in MIGRACION
    assert re.search(r"r\.name = 'lead' AND p\.name = 'playbooks:manage'", MIGRACION)


def test_las_fases_de_la_migracion_son_las_del_codigo():
    fases = {p["phase"] for s in _semilla() for p in s["steps"]}
    assert fases <= set(pb.FASES)


# Contra PostgreSQL real
@pytest.mark.integration
def test_playbooks_contra_postgres_real():
    """La semilla de 0025, la copia al marcar y los CHECK de las tablas, con SQL real."""
    run(_contra_postgres())


async def _contra_postgres() -> None:
    from services.common.clients import connect_postgres

    try:
        conn = await connect_postgres()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")

    sufijo = uuid.uuid4().hex[:8]
    tx = conn.transaction()
    await tx.start()
    try:
        uid = await conn.fetchval(
            "INSERT INTO users (username, email, password_hash) VALUES ($1, $2, 'x') RETURNING id",
            f"m02-{sufijo}", f"m02-{sufijo}@siem.local",
        )
        yo = _Yo(uid, f"m02-{sufijo}")
        alerta = await conn.fetchval(
            "INSERT INTO alerts (window_start, window_end, score, severity, title, mitre, "
            "target_nodes) VALUES (now(), now(), 0.9, 'high', 't', "
            "'[{\"id\": \"T1021.002\"}]', '[\"10.9.9.9\"]') RETURNING id"
        )

        out = await router.alert_playbook(alerta, conn=conn, user=yo)
        (item,) = out["items"]
        assert item["name"] == "Movimiento lateral" and not item["frozen"]
        primero = item["steps"][0]["key"]

        await router.mark_step(alerta, item["playbook_id"], primero,
                               router.MarcaIn(done=True, version=item["version"]),
                               conn=conn, user=yo)
        # el líder edita la plantilla: la alerta sigue con su copia
        await router.update_playbook(
            item["playbook_id"],
            router.PlaybookIn(name="Movimiento lateral", techniques=["T1021"],
                              steps=[paso(None, "contencion", "Paso nuevo")]),
            conn=conn, user=yo,
        )
        (item,) = (await router.alert_playbook(alerta, conn=conn, user=yo))["items"]
        assert item["frozen"] and item["outdated"] and item["done"] == 1
        assert item["steps"][0]["text"] != "Paso nuevo"

        # un segundo genérico lo rechaza el índice único parcial
        with pytest.raises(HTTPException) as exc:
            async with conn.transaction():
                await router.create_playbook(
                    router.PlaybookIn(name=f"Otro genérico {sufijo}", is_generic=True,
                                      steps=[paso(None, "cierre", "x")]),
                    conn=conn, user=yo,
                )
        assert exc.value.status_code == 409

        # un playbook usado no se borra
        with pytest.raises(HTTPException) as exc:
            await router.delete_playbook(item["playbook_id"], conn=conn, user=yo)
        assert exc.value.status_code == 409
    finally:
        await tx.rollback()
        await conn.close()
