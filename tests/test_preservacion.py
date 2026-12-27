"""Preservación legal y paquete pericial (ADR-26).

El verificador autónomo debe calcular igual que el sistema y detectar cada alteración del
paquete. La prueba de integración recorre pedir → aprobar → sellar → exportar → verificar
contra PostgreSQL y ClickHouse reales.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import importlib.util
import io
import json
import sys
import uuid
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException
from services.common import audit_chain, merkle, paquete, sellos, streams
from services.common.schemas import Event
from services.common.streams import Procedencia, armar_sobre

pytest.importorskip("cryptography")

from services.evidence_sealer import claves as claves_mod  # noqa: E402
from services.evidence_sealer import sellador  # noqa: E402

_SCRIPT = Path(paquete.__file__).with_name("verificar_paquete.py")


def _verificador():
    spec = importlib.util.spec_from_file_location("verificar_paquete_aislado", _SCRIPT)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


VP = _verificador()


# El ZIP
def test_el_zip_lleva_verificador_leeme_y_un_manifiesto_que_cierra() -> None:
    datos, huella_manifiesto = paquete.armar_zip(
        "preservacion-7", {"eventos.jsonl": b'{"a":1}\n', "claves/k.pem": b"PEM"},
        hold_id=7, case_ref="Causa 123/2026", generado_por="jefe",
    )
    with zipfile.ZipFile(io.BytesIO(datos)) as z:
        nombres = set(z.namelist())
        assert {"preservacion-7/LEEME.txt", "preservacion-7/verificar_paquete.py",
                "preservacion-7/MANIFIESTO.sha256", "preservacion-7/claves/k.pem"} <= nombres
        manifiesto = z.read("preservacion-7/MANIFIESTO.sha256")
        assert hashlib.sha256(manifiesto).hexdigest() == huella_manifiesto
        for linea in manifiesto.decode().splitlines():
            h, nombre = linea.split(maxsplit=1)
            assert hashlib.sha256(z.read(f"preservacion-7/{nombre}")).hexdigest() == h
        assert "Causa 123/2026" in z.read("preservacion-7/LEEME.txt").decode()
        assert z.read("preservacion-7/verificar_paquete.py") == _SCRIPT.read_bytes()


def test_el_verificador_autonomo_no_importa_nada_del_sistema() -> None:
    texto = _SCRIPT.read_text(encoding="utf-8")
    assert "from services" not in texto and "import services" not in texto


# El verificador autónomo calcula como la librería
@pytest.mark.parametrize("n", [1, 2, 3, 6, 13, 64, 65])
def test_el_verificador_autonomo_calcula_como_la_libreria(n: int) -> None:
    hojas = [hashlib.sha256(f"{n}-{i}".encode()).digest() for i in range(n)]
    assert VP.raiz(hojas) == merkle.raiz(hojas)
    for i in range(n):
        camino = merkle.prueba(hojas, i)
        assert VP.verificar_inclusion(hojas[i], i, n, camino, merkle.raiz(hojas))
        assert not VP.verificar_inclusion(b"x", i, n, camino, merkle.raiz(hojas))


# Un paquete armado a mano
def _paquete_sintetico(tmp_path: Path) -> tuple[Path, claves_mod.ClaveDelSellador]:
    clave = claves_mod.cargar(str(claves_mod.generar(tmp_path / "clave")[0]))
    t = datetime(2026, 10, 10, 12, 0, tzinfo=UTC)
    # eventos de un lote
    eventos = []
    for i in range(3):
        ev = Event(src_ip=f"10.9.0.{i}", dst_ip="10.9.0.254")
        sobre, huella = armar_sobre(ev, agente="ws-9", rol="agente", recibido=t)
        eventos.append({"event_id": str(uuid.uuid4()), "stream_id": f"5-{i}", "batch_id": "L1",
                        "content_sha256": huella, "envelope": sobre.decode()})
    hojas = [bytes.fromhex(e["content_sha256"]) for e in eventos]
    raiz_lote = merkle.raiz(hojas).hex()
    pruebas = [{"event_id": e["event_id"], "batch_id": "L1", "leaf_index": i, "tree_size": 3,
                "path": [p.hex() for p in merkle.prueba(hojas, i)], "merkle_root": raiz_lote}
               for i, e in enumerate(eventos)]
    # una decisión y la cadena de auditoría que la asienta
    canonica = '{"id": 41, "score": 0.9, "severity": "high"}'
    huella_decision = hashlib.sha256(canonica.encode()).hexdigest()
    filas, prev = [], "g" * 64
    for seq, (accion, payload) in enumerate(
        [("alert.created", {"score": 0.9}),
         ("evidence.alerts.insert", {"huella": huella_decision, "db_user": "siem"}),
         ("hold.requested", {"case_ref": "C-1"})], start=1,
    ):
        f = {"id": 900 + seq, "ts": t + timedelta(seconds=seq), "actor": "siem:inference",
             "action": accion, "target": "41", "payload": json.dumps(payload, sort_keys=True),
             "source_ip": None, "forwarded_for": None, "user_agent": None, "outcome": "success",
             "chain_seq": seq, "prev_hash": prev}
        f["canonica"] = audit_chain.forma_canonica(f)
        f["row_hash"] = audit_chain.huella_eslabon(prev, f["canonica"])
        prev = f["row_hash"]
        filas.append(f)
    hojas_aud = [bytes.fromhex(f["row_hash"]) for f in filas]
    decl = sellos.armar_declaracion(
        seq=1, desde=t, hasta=t + timedelta(minutes=1),
        auditoria={"desde": 1, "seq": 3, "huella": filas[-1]["row_hash"],
                   "raiz": merkle.raiz(hojas_aud).hex(), "genesis": "g" * 64},
        lotes=[("L1", raiz_lote)], anterior=None, clave=clave.key_id,
    )
    texto = sellos.canonico(decl)
    sello = {"seq": 1, "statement": texto.decode(), "statement_sha256": sellos.huella(texto),
             "prev_sha256": None, "key_id": clave.key_id,
             "signature": sellos.firmar(clave.privada, texto), "tsa_token": None}
    for i, f in enumerate(filas):
        f["prueba"] = {"sello": 1, "camino": [p.hex() for p in merkle.prueba(hojas_aud, i)]}

    def jsonl(xs):
        return "".join(json.dumps(x, default=str) + "\n" for x in xs).encode()

    archivos = {
        "retencion.json": b"{}",
        "eventos.jsonl": jsonl(eventos),
        "pruebas.jsonl": jsonl(pruebas),
        "lotes.jsonl": jsonl([{"batch_id": "L1", "merkle_root": raiz_lote, "events": 3}]),
        "sellos.jsonl": jsonl([sello]),
        "decisiones.jsonl": jsonl([{"tabla": "alerts", "id": "41", "canonica": canonica,
                                    "huella": huella_decision, "asiento": 2}]),
        "auditoria.jsonl": jsonl(filas),
        f"claves/{clave.key_id}.pem": clave.publica_pem.encode(),
    }
    datos, _ = paquete.armar_zip("p", archivos, hold_id=1, case_ref="C-1", generado_por="jefe")
    destino = tmp_path / "paquete"
    with zipfile.ZipFile(io.BytesIO(datos)) as z:
        z.extractall(destino)
    return destino / "p", clave


def _con_clave(carpeta: Path, clave) -> VP.Informe:
    return VP.verificar(carpeta, {clave.key_id: clave.publica_pem})


def test_un_paquete_integro_verifica(tmp_path: Path) -> None:
    carpeta, clave = _paquete_sintetico(tmp_path)
    inf = _con_clave(carpeta, clave)
    assert inf.problemas == [], inf.problemas
    assert any("3 anclada(s)" in o for o in inf.ok)


def _reescribir(carpeta: Path, nombre: str, cambio) -> None:
    ruta = carpeta / nombre
    filas = [json.loads(x) for x in ruta.read_text(encoding="utf-8").splitlines()]
    cambio(filas)
    ruta.write_text("".join(json.dumps(f) + "\n" for f in filas), encoding="utf-8")


@pytest.mark.parametrize(
    ("archivo", "cambio", "esperado"),
    [
        ("eventos.jsonl", lambda fs: fs[1].update(envelope=fs[1]["envelope"].replace("10.9", "10.8")),
         "el sobre no da su huella"),
        ("pruebas.jsonl", lambda fs: fs[0].update(leaf_index=2), "su prueba no lleva"),
        ("decisiones.jsonl", lambda fs: fs[0].update(canonica=fs[0]["canonica"].replace("0.9", "0.1")),
         "no da su huella"),
        ("auditoria.jsonl", lambda fs: fs[1].update(canonica=fs[1]["canonica"] + "x"),
         "no da su eslabón"),
    ],
)
def test_cada_alteracion_se_detecta(tmp_path: Path, archivo, cambio, esperado) -> None:
    carpeta, clave = _paquete_sintetico(tmp_path)
    _reescribir(carpeta, archivo, cambio)
    inf = _con_clave(carpeta, clave)
    assert any(esperado in p for p in inf.problemas), inf.problemas
    assert any(f"{archivo} no da su huella" in p for p in inf.problemas), "y el manifiesto lo ve"


def test_con_otra_clave_el_paquete_no_verifica(tmp_path: Path) -> None:
    carpeta, _ = _paquete_sintetico(tmp_path)
    otra = claves_mod.cargar(str(claves_mod.generar(tmp_path / "otra")[0]))
    inf = VP.verificar(carpeta, {otra.key_id: otra.publica_pem})
    assert any("no confiable" in p for p in inf.problemas)


def test_sin_clave_avisa_que_las_del_paquete_no_prueban_nada(tmp_path: Path) -> None:
    carpeta, _ = _paquete_sintetico(tmp_path)
    inf = VP.verificar(carpeta, {})
    assert inf.problemas == [] and any("acta de la ceremonia" in a for a in inf.avisos)


def test_quitar_el_sobre_de_un_evento_se_detecta(tmp_path: Path) -> None:
    """Sin el sobre, las columnas se podrían editar sin que nada las contradiga."""
    carpeta, clave = _paquete_sintetico(tmp_path)
    _reescribir(carpeta, "eventos.jsonl", lambda fs: fs[1].update(envelope="", src_ip="EDITADA"))
    assert any("le falta el sobre" in p for p in _con_clave(carpeta, clave).problemas)


def test_un_evento_que_entro_sin_sobre_es_un_aviso(tmp_path: Path) -> None:
    """La cola también lee mensajes sin sobre: su hoja en el árbol es la cadena vacía."""
    ev = {"event_id": "e", "batch_id": "L", "content_sha256": "", "envelope": ""}
    raiz = merkle.raiz([b""]).hex()
    for nombre, fila in {
        "eventos.jsonl": ev,
        "pruebas.jsonl": {"event_id": "e", "leaf_index": 0, "tree_size": 1, "path": []},
        "lotes.jsonl": {"batch_id": "L", "merkle_root": raiz},
    }.items():
        (tmp_path / nombre).write_text(json.dumps(fila) + "\n", encoding="utf-8")
    inf = VP.verificar(tmp_path, {})
    assert not any("evento e" in p for p in inf.problemas), inf.problemas
    assert any("sin sobre ni huella" in a for a in inf.avisos)


def test_el_id_de_clave_del_verificador_es_el_del_sellador(tmp_path: Path) -> None:
    clave = claves_mod.cargar(str(claves_mod.generar(tmp_path)[0]))
    assert VP.id_de_clave(clave.publica_pem) == clave.key_id
    with pytest.raises(ValueError, match="clave pública"):
        VP.id_de_clave("no es un PEM")


@pytest.mark.parametrize("con_clave", [True, False])
def test_sin_cryptography_lo_unico_que_falta_son_las_firmas(
    tmp_path: Path, monkeypatch, capsys, con_clave: bool
) -> None:
    carpeta, clave = _paquete_sintetico(tmp_path)
    acta = tmp_path / "acta.pem"
    acta.write_text(clave.publica_pem, encoding="ascii")
    argv = [str(carpeta)] + (["--clave", str(acta)] if con_clave else [])
    assert VP.main(argv) == 0
    assert "EL PAQUETE VERIFICA" in capsys.readouterr().out

    monkeypatch.setitem(sys.modules, "cryptography.exceptions", None)  # como si no estuviera
    assert VP.main(argv) == 3
    salida = capsys.readouterr().out
    assert "VERIFICACIÓN INCOMPLETA" in salida and "✗" not in salida
    assert "EL PAQUETE VERIFICA" not in salida

    _reescribir(carpeta, "pruebas.jsonl", lambda fs: fs[0].update(leaf_index=2))
    assert VP.main(argv) == 1, "una alteración pesa más que las firmas sin comprobar"


# La bóveda y la API, con dobles
def _sha(texto: str) -> str:
    return hashlib.sha256(texto.encode()).hexdigest()


class _Res:
    def __init__(self, filas: list, columnas: list[str] | None = None) -> None:
        self.result_rows = filas
        self.column_names = columnas or []


class FakeChBoveda:
    """ClickHouse de la bóveda: columnas, eventos por lote y lo ya copiado."""

    COLUMNAS = {
        "events": ["event_id", "event_time", "src_ip", "dst_ip", "batch_id", "stream_id",
                   "content_sha256", "pillar"],
        "evidence_vault": ["hold_id", "copied_at", "event_id", "event_time", "src_ip", "dst_ip",
                           "batch_id", "stream_id", "content_sha256"],
        "evidence_batches": ["batch_id", "merkle_root", "written_at", "eventos"],
        "evidence_vault_batches": ["hold_id", "batch_id", "merkle_root", "written_at"],
    }

    def __init__(self, lotes=None, raices=None, copiados=None, boveda=None) -> None:
        self.lotes = lotes or {}  # batch_id → [(stream_id, sha256 hex)] en cualquier orden
        self.raices = raices or {}  # batch_id → raíz guardada
        self.copiados = copiados or []  # [(event_id, batch_id, stream_id)]
        self.boveda = boveda or {}  # tabla → (columnas, filas)
        self.comandos: list[tuple[str, dict]] = []
        self.pruebas: list[list] = []

    def command(self, sql: str, parameters: dict) -> None:
        self.comandos.append((sql, parameters))

    def insert(self, tabla, filas, column_names) -> None:
        assert tabla == "siem.evidence_vault_proofs" and column_names[1] == "event_id"
        self.pruebas = filas

    def query(self, sql: str, parameters: dict):
        if "FROM system.columns" in sql:
            return _Res([[c] for c in self.COLUMNAS[parameters["t"]]])
        if sql.startswith("SELECT event_id, batch_id, stream_id FROM siem.evidence_vault FINAL"):
            return _Res(self.copiados)
        if "argMin(merkle_root" in sql:
            return _Res([[b, self.raices[b]] for b in parameters["b"] if b in self.raices])
        if "any(content_sha256)" in sql:
            return _Res(self.lotes[parameters["b"]])
        if sql.startswith("SELECT count() FROM siem.evidence_vault FINAL"):
            return _Res([[len(self.copiados)]])
        if sql.startswith("SELECT * FROM siem."):
            tabla = sql.split("siem.")[1].split()[0]
            columnas, filas = self.boveda.get(tabla, ([], []))
            return _Res(filas, columnas)
        raise AssertionError(f"query inesperada: {sql[:80]}")


_DESDE = datetime(2026, 10, 16, 10, 0, tzinfo=UTC)
_HASTA = datetime(2026, 10, 16, 11, 0, tzinfo=UTC)


def _boveda_con_dos_lotes() -> FakeChBoveda:
    """Lote A íntegro (sus hojas llegan desordenadas) y lote B con la raíz alterada."""
    hojas_a = [("10-0", _sha("a2")), ("9-0", _sha("a1")), ("10-1", _sha("a3"))]
    en_orden = [bytes.fromhex(h) for _, h in sorted(hojas_a, key=lambda r: streams.orden_de_cola(r[0]))]
    return FakeChBoveda(
        lotes={"A": hojas_a, "B": [("11-0", _sha("b1"))]},
        raices={"A": merkle.raiz(en_orden).hex(), "B": "00" * 32},
        copiados=[("ev-a2", "A", "10-0"), ("ev-a3", "A", "10-1"), ("ev-b1", "B", "11-0")],
    )


def test_la_boveda_copia_solo_columnas_comunes_y_prueba_cada_evento() -> None:
    from services.soc_api.preservacion import copiar_a_boveda

    ch = _boveda_con_dos_lotes()
    copia = copiar_a_boveda(ch, 7, ["10.0.0.1"], _DESDE, _HASTA)

    assert copia == {"eventos": 3, "lotes": 2, "pruebas": 3, "lotes_que_no_verifican": ["B"]}
    (sql_eventos, params), (sql_lotes, _) = ch.comandos
    assert "`pillar`" not in sql_eventos and "`hold_id`" not in sql_eventos.split("SELECT")[1]
    assert params == {"h": 7, "n": ["10.0.0.1"], "d": "2026-10-16 10:00:00.000",
                      "ha": "2026-10-16 11:00:00.000"}
    assert "`batch_id`, `merkle_root`, `written_at`" in sql_lotes
    # cada prueba verifica contra la raíz guardada, con el orden numérico de la cola
    for _, event_id, lote, indice, tamano, camino, raiz in ch.pruebas:
        if lote != "A":
            continue
        hoja = {"ev-a2": _sha("a2"), "ev-a3": _sha("a3")}[event_id]
        assert merkle.verificar(bytes.fromhex(hoja), indice, tamano,
                                [bytes.fromhex(p) for p in camino], bytes.fromhex(raiz))
    assert {(p[1], p[3]) for p in ch.pruebas if p[2] == "A"} == {("ev-a2", 1), ("ev-a3", 2)}


def test_una_preservacion_sin_eventos_no_inserta_pruebas() -> None:
    from services.soc_api.preservacion import copiar_a_boveda

    ch = FakeChBoveda()
    assert copiar_a_boveda(ch, 8, ["10.0.0.9"], _DESDE, _HASTA)["pruebas"] == 0
    assert ch.pruebas == []


class FakePgEvidencia:
    """`legal_holds`, `alerts`, sellos y auditoría, con lo que lee el paquete pericial."""

    def __init__(self) -> None:
        self.holds: dict[int, dict] = {}
        self.alertas = {
            31: {"id": 31, "target_nodes": json.dumps(["10.0.0.1"]),
                 "target_edges": [{"src": "10.0.0.1", "dst": "10.0.0.2"}, "basura"],
                 "window_start": _DESDE, "window_end": _HASTA},
        }
        self.en_alcance: set = {31, "10.0.0.1"}
        self.auditoria: list[dict] = []
        self.sentencias: list[str] = []
        self.en_tx = False

    def acciones(self) -> list[str]:
        return [a["action"] for a in self.auditoria]

    def nueva(self, **kw) -> dict:
        hid = len(self.holds) + 1
        h = {"id": hid, "case_ref": "Causa 1/2026", "reason": "pedido fiscal", "alert_ids": [31],
             "nodes": ["10.0.0.1"], "desde": _DESDE, "hasta": _HASTA, "state": "pending",
             "requested_by": 4, "requested_at": _DESDE, "decided_by": None, "decided_at": None,
             "decision_reason": None, "copied_events": None, "released_by": None,
             "released_at": None, "release_reason": None, "requested_by_name": "mtorres",
             "decided_by_name": None, "released_by_name": None}
        h.update(kw)
        self.holds[hid] = h
        return h

    def transaction(self, readonly: bool = False):
        pg = self

        class _Tx:
            async def __aenter__(self):
                self.foto = copy.deepcopy(pg.holds)
                pg.en_tx = True

            async def __aexit__(self, exc_type, *_):
                pg.en_tx = False
                if exc_type is not None:
                    pg.holds = self.foto
                return False

        return _Tx()

    def is_in_transaction(self) -> bool:
        return self.en_tx

    async def fetchrow(self, sql: str, *args):
        from services.soc_api.routers import evidence

        if "FROM evidence_seals ORDER BY seq DESC LIMIT 1" in sql:
            return {"seq": 2, "sealed_at": _HASTA, "hasta": _HASTA, "key_id": "k1",
                    "batches": 3, "audit_seq": 10, "tsa": True}
        if sql.startswith(evidence._SELECT + " WHERE h.id = $1"):
            h = self.holds.get(args[0])
            return None if h is None else dict(h)
        raise AssertionError(f"fetchrow inesperado: {sql[:80]}")

    async def fetchval(self, sql: str, *args):
        if sql == "SELECT count(*) FROM evidence_seals":
            return 2
        if "INSERT INTO legal_holds" in sql:
            case_ref, reason, alert_ids, nodes, desde, hasta, por = args
            return self.nueva(case_ref=case_ref, reason=reason, alert_ids=alert_ids, nodes=nodes,
                              desde=desde, hasta=hasta, requested_by=por)["id"]
        if "SELECT 1 FROM alerts a WHERE a.id = $1 AND" in sql:
            return 1 if args[0] in self.en_alcance else None
        if sql.startswith("SELECT 1 \nFROM alerts a"):
            return 1 if args[0] in self.en_alcance else None
        raise AssertionError(f"fetchval inesperado: {sql[:80]}")

    async def fetch(self, sql: str, *args):
        from services.soc_api import preservacion
        from services.soc_api.routers import evidence

        if sql.startswith("SELECT state, count(*)"):
            conteo: dict[str, int] = {}
            for h in self.holds.values():
                conteo[h["state"]] = conteo.get(h["state"], 0) + 1
            return [{"state": s, "n": n} for s, n in conteo.items()]
        if sql == evidence._SELECT + " ORDER BY h.id DESC LIMIT 200":
            return [dict(h) for _, h in sorted(self.holds.items(), reverse=True)]
        if "FROM alerts WHERE id = ANY($1::bigint[])" in sql:
            return [self.alertas[i] for i in args[0] if i in self.alertas]
        if "FROM alerts t" in sql:  # forma canónica de las decisiones
            assert self.en_tx, "la lectura canónica va dentro de una transacción"
            return [{"objeto": "31", "canonica": '{"id": 31, "severity": "high"}'}]
        if "FROM explanations t" in sql or "FROM alert_resolutions t" in sql:
            return []
        if sql == preservacion._SQL_AUDITORIA:
            assert args[3] == "1"
            return [self._fila_auditoria(5, "evidence.alerts.insert", "31"),
                    self._fila_auditoria(6, "hold.approved", "1")]
        if sql.startswith("SELECT seq, statement FROM evidence_seals"):
            return [{"seq": 1, "statement": json.dumps({"auditoria": {"desde": 1, "seq": 3}})},
                    {"seq": 2, "statement": json.dumps({"auditoria": {"desde": 1, "seq": 10}})}]
        if sql.startswith("SELECT row_hash FROM audit_log"):
            return [{"row_hash": _sha(f"fila-{i}")} for i in range(args[0], args[1] + 1)]
        if sql.startswith("SELECT seal_seq FROM evidence_sealed_batches"):
            assert args[0] == ["A"]
            return [{"seal_seq": 2}]
        if sql.startswith("SELECT seq, sealed_at, desde, hasta, statement"):
            assert args[0] == [1, 2] or args[0] == [2]
            return [{"seq": s, "sealed_at": _HASTA, "desde": _DESDE, "hasta": _HASTA,
                     "statement": "{}", "statement_sha256": "x", "prev_sha256": "y",
                     "key_id": "k1", "signature": "z", "tsa_token": None} for s in args[0]]
        if sql.startswith("SELECT key_id, public_key FROM evidence_keys"):
            return [{"key_id": "k1", "public_key": "-----BEGIN PUBLIC KEY-----"}]
        raise AssertionError(f"fetch inesperado: {sql[:80]}")

    @staticmethod
    def _fila_auditoria(seq: int, accion: str, objetivo: str) -> dict:
        return {"id": seq, "ts": _HASTA, "actor": "jefe", "action": accion, "target": objetivo,
                "payload": "{}", "source_ip": None, "forwarded_for": None, "user_agent": None,
                "outcome": "success", "chain_seq": seq, "prev_hash": "0" * 64,
                "row_hash": _sha(f"fila-{seq}")}

    async def execute(self, sql: str, *args):
        from services.common.auditoria import SQL_REGISTRO

        self.sentencias.append(sql)
        if sql == SQL_REGISTRO:
            self.auditoria.append({"actor": args[0], "action": args[1], "target": args[2],
                                   "payload": json.loads(args[3])})
        elif "SET state = 'active'" in sql:
            self.holds[args[0]].update(state="active", decided_by=args[1],
                                       decision_reason=args[2], copied_events=args[3])
        elif "SET state = 'rejected'" in sql:
            self.holds[args[0]].update(state="rejected", decided_by=args[1],
                                       decision_reason=args[2])
        elif "SET state = 'released'" in sql:
            self.holds[args[0]].update(state="released", released_by=args[1],
                                       release_reason=args[2])
        elif not sql.startswith("SET LOCAL"):
            raise AssertionError(f"execute inesperado: {sql[:80]}")
        return "OK"


def _quien(**kw):
    from services.soc_api.rbac import CurrentUser

    base = {"id": 9, "username": "jefe", "segment": None,
            "permissions": {"evidence:hold", "evidence:approve"}}
    return CurrentUser(**{**base, **kw})


PIDE = _quien(id=4, username="mtorres", permissions={"evidence:hold"})
APRUEBA = _quien()


def _pedido(**kw):
    from services.soc_api.routers.evidence import HoldIn

    base = {"case_ref": " Causa 1/2026 ", "reason": "pedido del fiscal de turno", "alert_ids": [31]}
    return HoldIn(**{**base, **kw})


def test_pedir_una_preservacion_toma_los_activos_y_la_ventana_de_las_alertas() -> None:
    from services.soc_api.preservacion import MARGEN
    from services.soc_api.routers import evidence

    pg = FakePgEvidencia()
    out = asyncio.run(evidence.request_hold(_pedido(nodes=[" 10.0.0.7 ", ""]), conn=pg, user=PIDE))

    assert out["state"] == "pending" and out["case_ref"] == "Causa 1/2026"
    assert out["nodes"] == ["10.0.0.1", "10.0.0.2", "10.0.0.7"]
    assert (out["desde"], out["hasta"]) == (_DESDE - MARGEN, _HASTA + MARGEN)
    assert pg.acciones() == ["hold.requested"]


@pytest.mark.parametrize(
    ("pedido", "codigo", "texto"),
    [
        ({"alert_ids": []}, 422, "alguna alerta o algún activo"),
        ({"alert_ids": [31, 99]}, 404, "alerta no encontrada: 99"),
        ({"alert_ids": [], "nodes": ["10.0.0.1"]}, 422, "el rango (desde/hasta) es obligatorio"),
        ({"desde": _HASTA, "hasta": _DESDE}, 422, "termina antes de empezar"),
    ],
    ids=["vacio", "alerta_inexistente", "sin_rango", "rango_invertido"],
)
def test_pedidos_invalidos_no_crean_nada(pedido, codigo, texto) -> None:
    from services.soc_api.routers import evidence

    pg = FakePgEvidencia()
    pg.en_alcance |= {99}
    with pytest.raises(HTTPException) as exc:
        asyncio.run(evidence.request_hold(_pedido(**pedido), conn=pg, user=PIDE))
    assert exc.value.status_code == codigo and texto in exc.value.detail
    assert pg.holds == {}


@pytest.mark.parametrize(("pedido", "texto"), [
    ({"alert_ids": [40]}, "alerta no encontrada: 40"),
    ({"alert_ids": [], "nodes": ["10.9.9.9"]}, "activo no encontrado: 10.9.9.9"),
])
def test_con_alcance_solo_se_preserva_lo_propio(pedido, texto) -> None:
    from services.soc_api.routers import evidence

    with pytest.raises(HTTPException) as exc:
        asyncio.run(evidence.request_hold(_pedido(**pedido), conn=FakePgEvidencia(),
                                          user=_quien(id=4, restringido=True)))
    assert (exc.value.status_code, exc.value.detail) == (404, texto)


@pytest.mark.parametrize(("metodo", "ruta"), [
    ("GET", "/evidence/holds"),
    ("POST", "/evidence/holds/1/approve"),
    ("POST", "/evidence/holds/1/reject"),
    ("POST", "/evidence/holds/1/release"),
    ("GET", "/evidence/holds/1/package"),
])
def test_con_alcance_no_se_ven_ni_se_deciden_las_preservaciones(metodo, ruta) -> None:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from services.soc_api import deps, rbac
    from services.soc_api.routers import evidence

    pg = FakePgEvidencia()
    pg.nueva()

    async def _pg():
        yield pg

    app = FastAPI()
    app.include_router(evidence.router)
    app.dependency_overrides[deps.get_pg] = _pg
    app.dependency_overrides[deps.get_clickhouse] = lambda: _boveda_con_dos_lotes()
    app.dependency_overrides[rbac.current_user] = lambda: _quien(restringido=True)

    cuerpo = {"json": {"reason": "motivo"}} if metodo == "POST" else {}
    r = TestClient(app).request(metodo, ruta, **cuerpo)
    assert r.status_code == 403 and "alcance" in r.json()["detail"]
    assert pg.holds[1]["state"] == "pending" and pg.acciones() == ["authz.denied"]


def test_aprobar_copia_a_la_boveda_y_la_deja_activa() -> None:
    from services.soc_api.routers import evidence

    pg = FakePgEvidencia()
    pg.nueva()
    out = asyncio.run(evidence.approve_hold(1, evidence.DecisionIn(reason="  "), conn=pg,
                                            clickhouse=_boveda_con_dos_lotes(), user=APRUEBA))
    assert out["state"] == "active" and out["copied_events"] == 3
    assert out["decision_reason"] is None
    assert out["copia"]["lotes_que_no_verifican"] == ["B"]
    assert pg.acciones() == ["hold.approved"]


@pytest.mark.parametrize(
    ("estado", "usuario", "codigo", "texto"),
    [
        ("active", APRUEBA, 409, "ya está active"),
        ("pending", _quien(id=4), 403, "cuatro ojos"),
        ("pending", _quien(party_id=3), 403, "personal interno"),
    ],
    ids=["ya_decidida", "quien_la_pidio", "tercero"],
)
def test_cuatro_ojos_para_decidir(estado, usuario, codigo, texto) -> None:
    from services.soc_api.routers import evidence

    pg = FakePgEvidencia()
    pg.nueva(state=estado)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(evidence.approve_hold(1, None, conn=pg, clickhouse=FakeChBoveda(),
                                          user=usuario))
    assert exc.value.status_code == codigo and texto in exc.value.detail
    with pytest.raises(HTTPException):
        asyncio.run(evidence.reject_hold(1, evidence.DecisionIn(reason="x"), conn=pg,
                                         user=usuario))


def test_si_la_copia_falla_la_preservacion_sigue_pendiente(monkeypatch) -> None:
    from services.soc_api.routers import evidence

    def _caida(*_a):
        raise ConnectionError("clickhouse caído")

    monkeypatch.setattr(evidence, "copiar_a_boveda", _caida)
    pg = FakePgEvidencia()
    pg.nueva()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(evidence.approve_hold(1, None, conn=pg, clickhouse=FakeChBoveda(),
                                          user=APRUEBA))
    assert exc.value.status_code == 502 and "sigue pendiente" in exc.value.detail
    assert pg.holds[1]["state"] == "pending" and pg.auditoria == []


def test_sin_clickhouse_no_hay_boveda() -> None:
    from services.soc_api.routers import evidence

    pg = FakePgEvidencia()
    pg.nueva(state="active")
    for llamada in (evidence.approve_hold(1, None, conn=pg, clickhouse=None, user=APRUEBA),
                    evidence.hold_package(1, conn=pg, clickhouse=None, user=APRUEBA)):
        with pytest.raises(HTTPException) as exc:
            asyncio.run(llamada)
        assert exc.value.status_code == 503


def test_rechazar_exige_motivo_y_lo_deja_en_la_auditoria() -> None:
    from services.soc_api.routers import evidence

    pg = FakePgEvidencia()
    pg.nueva()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(evidence.reject_hold(1, evidence.DecisionIn(reason=" "), conn=pg,
                                         user=APRUEBA))
    assert exc.value.status_code == 422
    out = asyncio.run(evidence.reject_hold(1, evidence.DecisionIn(reason="sin causa"), conn=pg,
                                           user=APRUEBA))
    assert out["state"] == "rejected" and pg.auditoria[-1]["payload"] == {"motivo": "sin causa"}


def test_solo_se_libera_una_activa_y_con_motivo() -> None:
    from services.soc_api.routers import evidence

    pg = FakePgEvidencia()
    pg.nueva()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(evidence.release_hold(1, evidence.DecisionIn(reason="cerró la causa"),
                                          conn=pg, user=APRUEBA))
    assert exc.value.status_code == 409
    pg.holds[1]["state"] = "active"
    out = asyncio.run(evidence.release_hold(1, evidence.DecisionIn(reason="cerró la causa"),
                                            conn=pg, user=APRUEBA))
    assert out["state"] == "released" and pg.acciones() == ["hold.released"]


def test_una_preservacion_inexistente_es_404() -> None:
    from services.soc_api.routers import evidence

    with pytest.raises(HTTPException) as exc:
        asyncio.run(evidence.release_hold(5, evidence.DecisionIn(reason="x"),
                                          conn=FakePgEvidencia(), user=APRUEBA))
    assert exc.value.status_code == 404


def test_estado_y_listado_de_preservaciones() -> None:
    from services.soc_api.routers import evidence

    pg = FakePgEvidencia()
    pg.nueva()
    pg.nueva(state="active", alert_ids=None, nodes=None)
    estado = asyncio.run(evidence.evidence_status(conn=pg, _u=APRUEBA))
    assert estado["ultimo_sello"]["seq"] == 2 and estado["sellos"] == 2
    assert estado["preservaciones"] == {"pending": 1, "active": 1}
    items = asyncio.run(evidence.list_holds(conn=pg, _u=APRUEBA))["items"]
    assert [h["id"] for h in items] == [2, 1] and items[0]["alert_ids"] == []


def test_el_paquete_pericial_junta_boveda_decisiones_auditoria_y_sellos() -> None:
    from services.soc_api.routers import evidence

    pg = FakePgEvidencia()
    pg.nueva(state="released")
    ch = FakeChBoveda(boveda={
        "evidence_vault": (["event_id", "event_time"], [["ev-a2", _DESDE]]),
        "evidence_vault_proofs": (["event_id", "path"], [["ev-a2", ["ab"]]]),
        "evidence_vault_batches": (["batch_id", "merkle_root"], [["A", "cd"]]),
    })

    resp = asyncio.run(evidence.hold_package(1, conn=pg, clickhouse=ch, user=APRUEBA))

    assert resp.media_type == "application/zip"
    with zipfile.ZipFile(io.BytesIO(resp.body)) as z:
        nombres = set(z.namelist())
        decisiones = [json.loads(x) for x in
                      z.read("preservacion-1/decisiones.jsonl").decode().splitlines()]
        auditoria = [json.loads(x) for x in
                     z.read("preservacion-1/auditoria.jsonl").decode().splitlines()]
        manifiesto = z.read("preservacion-1/MANIFIESTO.sha256")
    assert {"preservacion-1/eventos.jsonl", "preservacion-1/claves/k1.pem",
            "preservacion-1/sellos.jsonl"} <= nombres
    [decision] = decisiones
    assert decision["asiento"] == 5, "la decisión apunta a la fila de auditoría que la asentó"
    assert decision["huella"] == _sha(decision["canonica"])
    assert {f["prueba"]["sello"] for f in auditoria} == {2}, "el sello 1 no las cubre"
    assert resp.headers["X-Manifiesto-SHA256"] == hashlib.sha256(manifiesto).hexdigest()
    assert pg.auditoria[-1]["action"] == "hold.package_exported"
    assert "SET LOCAL timezone = 'UTC'" in pg.sentencias


def test_una_preservacion_pendiente_no_tiene_paquete() -> None:
    from services.soc_api.routers import evidence

    pg = FakePgEvidencia()
    pg.nueva()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(evidence.hold_package(1, conn=pg, clickhouse=FakeChBoveda(), user=APRUEBA))
    assert exc.value.status_code == 409


def test_las_decisiones_se_leen_en_la_transaccion_en_curso_si_la_hay() -> None:
    from services.soc_api import preservacion

    pg = FakePgEvidencia()
    pg.en_tx = True
    out = asyncio.run(preservacion._decisiones(pg, [31]))
    assert [d["id"] for d in out["alerts"]] == ["31"]
    assert asyncio.run(preservacion._pruebas_de_auditoria(pg, [])) == ({}, set())


@pytest.mark.parametrize(("valor", "esperado"), [(None, []), ("no-json", []), ('["a"]', ["a"])])
def test_la_carga_de_jsonb_tolera_lo_que_venga(valor, esperado) -> None:
    from services.soc_api.preservacion import _cargar

    assert _cargar(valor) == esperado


# Contra PostgreSQL y ClickHouse reales
@pytest.mark.integration
def test_preservar_aprobar_sellar_exportar_y_verificar(tmp_path: Path) -> None:
    asyncio.run(_real(tmp_path))


async def _real(tmp_path: Path) -> None:
    from services.common.clients import connect_postgres, get_clickhouse_client
    from services.soc_api.rbac import CurrentUser
    from services.soc_api.routers import evidence
    from services.workers import sinks

    try:
        conn = await connect_postgres()
        ch = get_clickhouse_client()
        ch.query("SELECT 1")
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"bases no alcanzables: {exc}")
    if not await conn.fetchval("SELECT to_regclass('legal_holds') IS NOT NULL"):
        await conn.close()
        pytest.skip("falta la migración 0023 (docker compose up -d postgres-init)")
    if not ch.query("EXISTS TABLE siem.evidence_vault").result_rows[0][0]:
        pytest.skip("falta la migración 09 de ClickHouse (docker compose up -d clickhouse-init)")

    marca = uuid.uuid4().hex[:6]
    nodo = f"10.233.{int(marca[:2], 16)}.{int(marca[2:4], 16)}"
    ahora = datetime.now(UTC)
    base = int(ahora.timestamp() * 1000)
    ps, eventos = [], []
    for i in range(4):
        ev = Event(src_ip=nodo, dst_ip=f"10.233.0.{i + 1}", event_time=ahora,
                   raw_message=f"b4-{marca}-{i}")
        sobre, huella = armar_sobre(ev, agente="ws-b4", rol="agente", recibido=ahora)
        ps.append(Procedencia(f"{base}-{i}", "ws-b4", "agente", ahora, huella, sobre))
        eventos.append(ev)
    lote = sinks.resumen_de_lote(ps)
    hold_id = None
    clave = claves_mod.cargar(str(claves_mod.generar(tmp_path / "clave")[0]))
    tx = conn.transaction()
    await tx.start()
    try:
        sinks.write_events(ch, eventos, ["h" * 40] * 4, ps)
        pide = await conn.fetchval(
            "INSERT INTO users (username, password_hash) VALUES ($1, 'x') RETURNING id",
            f"pide-{marca}")
        aprueba = await conn.fetchval(
            "INSERT INTO users (username, password_hash) VALUES ($1, 'x') RETURNING id",
            f"aprueba-{marca}")
        alerta = await conn.fetchval(
            "INSERT INTO alerts (window_start, window_end, score, severity, title, target_nodes) "
            "VALUES ($1, $2, 0.95, 'critical', 'b4', $3::jsonb) RETURNING id",
            ahora - timedelta(minutes=5), ahora + timedelta(minutes=1), json.dumps([nodo]),
        )
        u_pide = CurrentUser(id=pide, username=f"pide-{marca}", segment=None,
                             permissions={"evidence:hold"})
        u_aprueba = CurrentUser(id=aprueba, username=f"aprueba-{marca}", segment=None,
                                permissions={"evidence:approve"})

        hold = await evidence.request_hold(
            evidence.HoldIn(case_ref=f"Causa {marca}", reason="preservar para la fiscalía",
                            alert_ids=[alerta]),
            conn=conn, user=u_pide,
        )
        hold_id = hold["id"]
        assert hold["state"] == "pending" and nodo in hold["nodes"]

        mismo = CurrentUser(id=pide, username="x", segment=None, permissions={"evidence:approve"})
        with pytest.raises(HTTPException) as exc:
            await evidence.approve_hold(hold_id, None, conn=conn, clickhouse=ch, user=mismo)
        assert exc.value.status_code == 403, "quien pide no aprueba"

        aprobada = await evidence.approve_hold(hold_id, None, conn=conn, clickhouse=ch,
                                               user=u_aprueba)
        assert aprobada["state"] == "active" and aprobada["copia"]["eventos"] == 4
        assert aprobada["copia"]["lotes_que_no_verifican"] == []

        # el sellador cubre el lote y las filas de auditoría anteriores
        await sellador.registrar_clave(conn, clave)
        decl = await sellador.sellar_una_epoca(
            conn, ch, clave, ahora=sellador.reloj_de_clickhouse(ch) + timedelta(minutes=1))
        assert any(b == lote["batch_id"] for b, _ in decl["lotes"])

        resp = await evidence.hold_package(hold_id, conn=conn, clickhouse=ch, user=u_aprueba)
        destino = tmp_path / "paquete"
        with zipfile.ZipFile(io.BytesIO(resp.body)) as z:
            z.extractall(destino)
        carpeta = destino / f"preservacion-{hold_id}"
        inf = VP.verificar(carpeta, {clave.key_id: clave.publica_pem})
        # puede haber sellos de otras corridas, firmados con otra clave: se ignoran
        propios = [p for p in inf.problemas if "no confiable" not in p]
        assert propios == [], propios
        decisiones = (carpeta / "decisiones.jsonl").read_text(encoding="utf-8")
        assert f'"id": "{alerta}"' in decisiones
        assert not any("todavía sin sellar" in a for a in inf.avisos), inf.avisos

        liberada = await evidence.release_hold(
            hold_id, evidence.DecisionIn(reason="la causa se archivó"), conn=conn, user=u_aprueba)
        assert liberada["state"] == "released"
        with pytest.raises(Exception, match="no se borra|permission denied"):
            await conn.execute("DELETE FROM legal_holds WHERE id = $1", hold_id)
    finally:
        await tx.rollback()
        await conn.close()
        for tabla, col in (("siem.events", "batch_id"), ("siem.evidence_batches", "batch_id")):
            ch.command(f"ALTER TABLE {tabla} DELETE WHERE {col} = %(b)s",
                       parameters={"b": lote["batch_id"]}, settings={"mutations_sync": 2})
        if hold_id is not None:
            for tabla in ("evidence_vault", "evidence_vault_batches", "evidence_vault_proofs"):
                ch.command(f"ALTER TABLE siem.{tabla} DELETE WHERE hold_id = %(h)s",
                           parameters={"h": hold_id}, settings={"mutations_sync": 2})


def test_el_perito_lo_corre_como_programa(tmp_path: Path) -> None:
    import subprocess
    import sys

    carpeta, clave = _paquete_sintetico(tmp_path)
    pem = tmp_path / "acta.pub.pem"
    pem.write_text(clave.publica_pem, encoding="ascii")
    corrida = subprocess.run(
        [sys.executable, "-I", "-X", "utf8", str(carpeta / "verificar_paquete.py"), str(carpeta),
         "--clave", str(pem)],
        capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    assert corrida.returncode == 0, corrida.stdout + corrida.stderr
    assert "EL PAQUETE VERIFICA" in corrida.stdout
    (carpeta / "lotes.jsonl").write_text("", encoding="utf-8")
    corrida = subprocess.run(
        [sys.executable, "-I", "-X", "utf8", str(carpeta / "verificar_paquete.py"), str(carpeta),
         "--clave", str(pem)],
        capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    assert corrida.returncode == 1 and "NO VERIFICA" in corrida.stdout
