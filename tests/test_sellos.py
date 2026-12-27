"""Sellos de época de la cadena de custodia (ADR-26).

Protege que alterar, borrar o refirmar un sello se detecte, que la TSA sea siempre interna,
que el sellador no repita lotes ni se frene si la TSA cae, y que la copia WORM se escriba una
sola vez. La prueba `integration` sella una época contra PostgreSQL y ClickHouse reales.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from services.common import custodia, merkle, sellos, tsa
from services.evidence_sealer import claves as claves_mod
from services.evidence_sealer import sellador

cryptography = pytest.importorskip("cryptography")


def _clave(tmp_path: Path, nombre: str = "a") -> claves_mod.ClaveDelSellador:
    privada, _, _ = claves_mod.generar(tmp_path / nombre)
    return claves_mod.cargar(str(privada))


def _eslabon(i: int) -> str:
    return f"{i - 100:064x}" if i > 100 else f"{i:064x}"


def _raiz_de(i: int) -> str:
    return merkle.raiz([bytes.fromhex(_eslabon(i))]).hex()


def _cadena(clave, n: int = 3, *, lotes=None) -> list[dict]:
    """`n` sellos válidos encadenados, como filas de `evidence_seals`."""
    filas, anterior = [], None
    t0 = datetime(2026, 10, 10, 12, 0, tzinfo=UTC)
    for i in range(1, n + 1):
        decl = sellos.armar_declaracion(
            seq=i, desde=t0 + timedelta(minutes=i - 1), hasta=t0 + timedelta(minutes=i),
            auditoria={"desde": 100 + i, "seq": 100 + i, "huella": f"{i:064x}",
                       "raiz": _raiz_de(100 + i), "genesis": "g" * 64},
            lotes=(lotes or {}).get(i, []), anterior=anterior, clave=clave.key_id,
        )
        texto = sellos.canonico(decl)
        fila = {
            "seq": i, "statement": texto.decode(), "statement_sha256": sellos.huella(texto),
            "prev_sha256": anterior, "key_id": clave.key_id,
            "signature": sellos.firmar(clave.privada, texto), "tsa_token": None,
            "hasta": t0 + timedelta(minutes=i),
        }
        filas.append(fila)
        anterior = fila["statement_sha256"]
    return filas


# Declaración, firma y cadena
def test_la_forma_canonica_no_depende_del_orden_de_las_claves() -> None:
    assert sellos.canonico({"b": 1, "a": "ñ"}) == sellos.canonico({"a": "ñ", "b": 1})
    assert sellos.canonico({"a": [1, 2]}) == b'{"a":[1,2]}'


def test_la_declaracion_ordena_los_lotes_y_formatea_la_hora_en_utc() -> None:
    d = sellos.armar_declaracion(
        seq=1, desde=datetime(2026, 1, 1, tzinfo=UTC),
        hasta=datetime(2026, 1, 1, 0, 1, 0, 123456, tzinfo=UTC),
        auditoria=None, lotes=[("b", "2"), ("a", "1")], anterior=None, clave="k",
    )
    assert d["lotes"] == [["a", "1"], ["b", "2"]]
    assert d["hasta"] == "2026-01-01T00:01:00.123Z" and d["auditoria"] is None
    d = sellos.armar_declaracion(
        seq=2, desde=datetime(2026, 1, 1, tzinfo=UTC), hasta=datetime(2026, 1, 2, tzinfo=UTC),
        auditoria={"desde": 5, "seq": 9, "huella": "h", "raiz": "r", "genesis": "g", "x": 1},
        lotes=[], anterior="a", clave="k",
    )
    assert d["auditoria"] == {"desde": 5, "seq": 9, "huella": "h", "raiz": "r", "genesis": "g"}


def test_una_cadena_valida_verifica(tmp_path: Path) -> None:
    clave = _clave(tmp_path)
    filas = _cadena(clave)
    assert sellos.verificar_sellos(filas, {clave.key_id: clave.publica_pem}) == []


def test_editar_una_declaracion_se_detecta_aunque_se_recalcule_su_huella(tmp_path: Path) -> None:
    clave = _clave(tmp_path)
    filas = _cadena(clave)
    decl = json.loads(filas[1]["statement"])
    decl["auditoria"]["huella"] = "f" * 64
    texto = sellos.canonico(decl)
    filas[1] = {**filas[1], "statement": texto.decode()}
    problemas = sellos.verificar_sellos(filas, {clave.key_id: clave.publica_pem})
    assert any("no da su huella" in p for p in problemas)
    filas[1]["statement_sha256"] = sellos.huella(texto)  # quien edita recalcula la huella…
    problemas = sellos.verificar_sellos(filas, {clave.key_id: clave.publica_pem})
    assert any("firma no verifica" in p for p in problemas)  # …pero no puede firmar
    assert any("sello 3: no encadena" in p for p in problemas)


def test_la_auditoria_sellada_tiene_que_ser_contigua(tmp_path: Path) -> None:
    clave = _clave(tmp_path)
    filas, anterior = [], None
    for i, (desde, seq) in enumerate([(1, 10), (14, 20)], start=1):
        decl = sellos.armar_declaracion(
            seq=i, desde=datetime(2026, 1, 1, tzinfo=UTC),
            hasta=datetime(2026, 1, 1, 0, i, tzinfo=UTC),
            auditoria={"desde": desde, "seq": seq, "huella": "h", "raiz": "r", "genesis": "g"},
            lotes=[], anterior=anterior, clave=clave.key_id,
        )
        texto = sellos.canonico(decl)
        filas.append({"seq": i, "statement": texto.decode(), "statement_sha256": sellos.huella(texto),
                      "prev_sha256": anterior, "key_id": clave.key_id,
                      "signature": sellos.firmar(clave.privada, texto)})
        anterior = filas[-1]["statement_sha256"]
    problemas = sellos.verificar_sellos(filas, {clave.key_id: clave.publica_pem})
    assert problemas == [
        "sello 2: la auditoría sellada no continúa la del sello anterior "
        "(empieza en 14, la anterior terminó en 10)"
    ]


def test_un_sello_borrado_deja_un_hueco(tmp_path: Path) -> None:
    clave = _clave(tmp_path)
    filas = _cadena(clave)
    problemas = sellos.verificar_sellos([filas[0], filas[2]], {clave.key_id: clave.publica_pem})
    assert any("falta el 2" in p for p in problemas)


def test_una_cadena_refirmada_con_otra_clave_no_es_confiable(tmp_path: Path) -> None:
    """Quien controla la base puede refirmar todo con su clave: la verificación confía en las
    claves del acta, no en las de la base."""
    legitima, impostora = _clave(tmp_path, "a"), _clave(tmp_path, "b")
    filas = _cadena(impostora)
    problemas = sellos.verificar_sellos(filas, {legitima.key_id: legitima.publica_pem})
    assert problemas and all("no confiable" in p for p in problemas)


def test_lo_sellado_tiene_que_seguir_siendo_lo_de_hoy(tmp_path: Path) -> None:
    clave = _clave(tmp_path)
    filas = _cadena(clave, lotes={2: [("lote-x", "aa" * 32)]})
    confiables = {clave.key_id: clave.publica_pem}
    eslabones = {101: _eslabon(101), 102: "otro", 103: _eslabon(103)}
    problemas = sellos.verificar_sellos(
        filas, confiables, huella_de_eslabon=eslabones.get,
        raiz_de_lote={"lote-x": "bb" * 32}.get,
    )
    assert any("eslabón 102 de audit_log cambió" in p for p in problemas)
    assert any("raíz del lote lote-x cambió" in p for p in problemas)
    # una fila reescrita en medio de la época: la raíz sellada no coincide
    problemas = sellos.verificar_sellos(
        filas, confiables,
        raiz_de_auditoria=lambda d, s: _raiz_de(d) if d != 102 else "00" * 32,
    )
    assert problemas == ["sello 2: las filas 102–102 de audit_log no son las selladas"]
    # un lote vencido (TTL) no es una alteración
    assert sellos.verificar_sellos(
        filas, confiables, huella_de_eslabon={i: _eslabon(i) for i in (101, 102, 103)}.get,
        raiz_de_auditoria=lambda d, s: _raiz_de(d), raiz_de_lote={}.get,
    ) == []
    assert sellos.lotes_sellados(filas) == {"lote-x": 2}


class _PGSellos:
    """Una base con sellos y sin auditoría, para `custodia.verificar_sellos`."""

    def __init__(self, filas) -> None:
        self.filas = filas

    async def fetch(self, sql: str, *args):
        if "FROM evidence_seals" in sql:
            return self.filas
        assert "FROM audit_log" in sql
        return [{"chain_seq": i, "row_hash": f"{i - 100:064x}"} for i in range(101, args[0] + 1)]


class _CHSinLotes:
    def query(self, sql: str, parameters=None):
        return type("R", (), {"result_rows": []})()


def test_un_lote_sellado_que_falta_antes_de_vencer_es_un_hallazgo(tmp_path: Path) -> None:
    """Borrar los eventos y también la fila del lote se detecta por el sello."""
    clave = _clave(tmp_path)
    filas = _cadena(clave, lotes={1: [("l1", "aa" * 32)], 2: [("l2", "bb" * 32)]})

    def problemas(ahora: datetime) -> list[str]:
        h, _ = asyncio.run(custodia.verificar_sellos(
            _PGSellos(filas), _CHSinLotes(), {clave.key_id: clave.publica_pem}, ahora=ahora))
        return h.problemas

    sellado = filas[1]["hasta"]
    esperado = [f"sello {i}: el lote l{i} ya no existe y todavía no vencía" for i in (1, 2)]
    assert problemas(sellado + timedelta(days=30)) == esperado
    assert problemas(sellado + timedelta(days=362)) == esperado
    assert problemas(sellado + timedelta(days=364)) == [], "a punto de vencer: cuenta como vencido"
    assert problemas(sellado + timedelta(days=400)) == []


def test_un_lote_vence_segun_su_sello_firmado(tmp_path: Path) -> None:
    filas = _cadena(_clave(tmp_path), lotes={1: [("l1", "aa" * 32)], 3: [("l3", "bb" * 32)]})
    corte = filas[1]["hasta"]
    assert sellos.lotes_vencidos(filas, corte) == {"l1"}
    assert sellos.lotes_vencidos(filas, corte - timedelta(days=1)) == set()


def test_una_epoca_larga_no_acusa_a_un_lote_que_pudo_vencer(tmp_path: Path) -> None:
    """Tras una caída del sellador la época dura días: vale el comienzo, no el final."""
    clave = _clave(tmp_path)
    t = datetime(2026, 1, 1, tzinfo=UTC)
    texto = sellos.canonico(sellos.armar_declaracion(
        seq=2, desde=t, hasta=t + timedelta(days=60), auditoria=None, lotes=[("l", "aa" * 32)],
        anterior="p", clave=clave.key_id))
    fila = {"seq": 2, "statement": texto.decode(), "statement_sha256": sellos.huella(texto),
            "prev_sha256": "p", "key_id": clave.key_id,
            "signature": sellos.firmar(clave.privada, texto)}

    def ausentes(corte: datetime) -> list[str]:
        return [p for p in sellos.verificar_sellos(
            [fila], {clave.key_id: clave.publica_pem}, raiz_de_lote={}.get,
            lotes_vigentes_desde=corte) if "ya no existe" in p]

    assert ausentes(t - timedelta(days=1))
    assert ausentes(t + timedelta(days=30)) == []


# RFC 3161
def test_el_pedido_es_un_timestampreq_der_valido() -> None:
    digest = bytes(range(32))
    der = tsa.pedido(digest, nonce=0x1234)
    etiqueta, cuerpo, fin = tsa._leer(der)
    assert etiqueta == 0x30 and fin == len(der)
    etiqueta, version, pos = tsa._leer(cuerpo)
    assert (etiqueta, version) == (0x02, b"\x01")
    etiqueta, imprint, pos = tsa._leer(cuerpo, pos)
    assert etiqueta == 0x30 and imprint.endswith(b"\x04\x20" + digest)
    assert imprint.startswith(bytes.fromhex("300d06096086480165030402010500"))
    etiqueta, nonce, pos = tsa._leer(cuerpo, pos)
    assert (etiqueta, int.from_bytes(nonce, "big")) == (0x02, 0x1234)
    assert cuerpo[pos:] == b"\x01\x01\xff", "certReq TRUE"


@pytest.mark.parametrize("n", [0, 1, 127, 128, 255, 256, 2**63 - 1])
def test_los_enteros_der_son_minimos_y_positivos(n: int) -> None:
    der = tsa.entero(n)
    _, valor, _ = tsa._leer(der)
    assert int.from_bytes(valor, "big", signed=True) == n
    assert len(valor) == 1 or not (valor[0] == 0 and valor[1] < 0x80)


def _respuesta(estado: int, contenido: bytes = b"") -> bytes:
    info = tsa._tlv(0x30, tsa.entero(estado))
    return tsa._tlv(0x30, info + tsa._tlv(0x30, contenido))


def test_una_respuesta_vale_si_esta_concedida_y_corresponde() -> None:
    digest = b"\x07" * 32
    buena = _respuesta(0, digest + tsa.entero(99))
    assert tsa.corresponde(buena, digest, 99)
    assert not tsa.corresponde(buena, digest, 98), "otro nonce"
    assert not tsa.corresponde(buena, b"\x08" * 32, 99), "otra huella"
    assert not tsa.corresponde(_respuesta(2, digest + tsa.entero(99)), digest, 99), "rechazada"
    assert not tsa.corresponde(buena[:10], digest, 99), "truncada"


def test_la_tsa_tiene_que_ser_interna() -> None:
    def resolver(tabla):
        return lambda host: tabla[host]

    r = resolver({"tsa.corp": ["10.20.0.5"], "tsa.pub": ["8.8.8.8"], "mixta": ["10.0.0.1", "1.1.1.1"],
                  "local": ["127.0.0.1", "::1"]})
    assert tsa.es_interna("http://tsa.corp/tsr", r)
    assert tsa.es_interna("https://local:8443/", r)
    assert not tsa.es_interna("http://tsa.pub/tsr", r)
    assert not tsa.es_interna("http://mixta/", r), "todas las direcciones, no alguna"
    assert not tsa.es_interna("ftp://tsa.corp/", r)

    def falla(host):
        raise OSError("sin DNS")

    assert not tsa.es_interna("http://tsa.corp/", falla)


# Claves
def test_la_clave_se_genera_una_vez_y_se_carga_igual(tmp_path: Path) -> None:
    privada, publica, key_id = claves_mod.generar(tmp_path)
    cargada = claves_mod.cargar(str(privada))
    assert cargada.key_id == key_id == sellos.id_de_clave(publica.read_text())
    if sys.platform != "win32":
        assert oct(os.stat(privada).st_mode & 0o777) == "0o600"
    with pytest.raises(FileExistsError):
        claves_mod.generar(tmp_path)


@pytest.mark.skipif(sys.platform == "win32", reason="permisos POSIX")
def test_la_clave_privada_nace_con_permisos_0600(tmp_path: Path, monkeypatch) -> None:
    """Un `chmod` posterior deja un instante en que otro usuario puede leerla."""
    monkeypatch.setattr(claves_mod.os, "chmod", lambda *a, **k: None)
    previo = os.umask(0o022)
    try:
        privada, _, _ = claves_mod.generar(tmp_path)
    finally:
        os.umask(previo)
    assert os.stat(privada).st_mode & 0o777 == 0o600


def test_la_clave_cifrada_pide_su_frase(tmp_path: Path) -> None:
    privada, _, key_id = claves_mod.generar(tmp_path, frase="larga y secreta")
    assert claves_mod.cargar(str(privada), "larga y secreta").key_id == key_id
    with pytest.raises((TypeError, ValueError)):
        claves_mod.cargar(str(privada))


def test_sin_clave_no_hay_sellador() -> None:
    with pytest.raises(RuntimeError, match="EVIDENCE_SIGNING_KEY_FILE"):
        claves_mod.cargar("")


# El sellador, con dobles
class _CH:
    def __init__(self, ahora: datetime) -> None:
        self.ahora = ahora
        self.lotes: list[tuple[str, str, datetime]] = []

    def query(self, sql: str, parameters=None):
        if "now64" in sql:
            return type("R", (), {"result_rows": [[self.ahora]]})()
        desde = datetime.strptime(parameters["d"], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=UTC)
        hasta = datetime.strptime(parameters["h"], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=UTC)
        filas = [[b, r] for b, r, t in self.lotes if desde <= t < hasta]
        return type("R", (), {"result_rows": filas})()


class _Tx:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _PG:
    def __init__(self) -> None:
        self.sellos: list[dict] = []
        self.sellados: dict[str, int] = {}
        self.cadena = {i: f"{i:064x}" for i in range(1, 11)}
        self.genesis = "e" * 64

    @property
    def cabeza(self) -> dict:
        ultimo = max(self.cadena)
        return {"last_seq": ultimo, "last_hash": self.cadena[ultimo], "genesis_hash": self.genesis}

    def transaction(self):
        return _Tx()

    async def fetchrow(self, sql: str, *args):
        if "FROM evidence_seals" in sql:
            return self.sellos[-1] if self.sellos else None
        if "FROM audit_chain_head" in sql:
            return self.cabeza
        raise AssertionError(sql)

    async def fetch(self, sql: str, *args):
        if "FROM evidence_sealed_batches" in sql:
            return [{"batch_id": b} for b in args[0] if b in self.sellados]
        if "FROM audit_log" in sql:
            desde, hasta = args
            return [{"row_hash": self.cadena[i]} for i in sorted(self.cadena) if desde < i <= hasta]
        raise AssertionError(sql)

    async def execute(self, sql: str, *args):
        assert "INSERT INTO evidence_seals" in sql
        (seq, desde, hasta, a_seq, a_hash, n, texto, h, prev, key_id, firma, token) = args
        self.sellos.append({"seq": seq, "hasta": hasta, "statement": texto, "statement_sha256": h,
                            "prev_sha256": prev, "audit_seq": a_seq, "key_id": key_id,
                            "signature": firma, "tsa_token": token})

    async def executemany(self, sql: str, filas):
        for batch_id, seq in filas:
            self.sellados.setdefault(batch_id, seq)


def test_el_sellador_sella_lo_nuevo_y_no_repite(tmp_path: Path, monkeypatch) -> None:
    clave = _clave(tmp_path)
    t = datetime(2026, 10, 10, 12, 0, tzinfo=UTC)
    ch, pg = _CH(t), _PG()
    ch.lotes = [("l1", "11" * 32, t - timedelta(minutes=3)), ("l2", "22" * 32, t - timedelta(minutes=2))]

    d1 = asyncio.run(sellador.sellar_una_epoca(pg, ch, clave))
    assert d1["seq"] == 1 and [b for b, _ in d1["lotes"]] == ["l1", "l2"]
    raiz = merkle.raiz([bytes.fromhex(pg.cadena[i]) for i in range(1, 11)]).hex()
    assert d1["anterior"] is None and d1["auditoria"] == {
        "desde": 1, "seq": 10, "huella": pg.cadena[10], "raiz": raiz, "genesis": "e" * 64}

    ch.ahora = t + timedelta(minutes=1)
    assert asyncio.run(sellador.sellar_una_epoca(pg, ch, clave)) is None, "época vacía"

    ch.lotes.append(("l3", "33" * 32, t + timedelta(seconds=10)))
    ch.ahora = t + timedelta(minutes=2)
    d2 = asyncio.run(sellador.sellar_una_epoca(pg, ch, clave))
    assert d2["seq"] == 2 and [b for b, _ in d2["lotes"]] == ["l3"], "l1 y l2 ya estaban"
    assert d2["anterior"] == pg.sellos[0]["statement_sha256"]
    assert d2["auditoria"]["desde"] == 11 and d2["auditoria"]["seq"] == 10, "época sin auditoría"

    pg.cadena.update({11: "ab" * 32, 12: "cd" * 32})
    ch.ahora = t + timedelta(minutes=3)
    d3 = asyncio.run(sellador.sellar_una_epoca(pg, ch, clave))
    assert d3["lotes"] == [] and (d3["auditoria"]["desde"], d3["auditoria"]["seq"]) == (11, 12)

    def raiz_de_auditoria(desde: int, seq: int) -> str:
        return merkle.raiz([bytes.fromhex(pg.cadena[i]) for i in range(desde, seq + 1)]).hex()

    assert sellos.verificar_sellos(
        pg.sellos, {clave.key_id: clave.publica_pem},
        huella_de_eslabon=pg.cadena.get, raiz_de_auditoria=raiz_de_auditoria,
    ) == []


def test_si_la_tsa_se_cae_igual_se_sella(tmp_path: Path, monkeypatch) -> None:
    clave = _clave(tmp_path)
    t = datetime(2026, 10, 10, 12, 0, tzinfo=UTC)
    ch, pg = _CH(t), _PG()

    def caida(url, digest, **kw):
        raise OSError("TSA caída")

    monkeypatch.setattr(sellador.tsa, "sellar", caida)
    d = asyncio.run(sellador.sellar_una_epoca(pg, ch, clave, tsa_url="http://10.0.0.9/tsr"))
    assert d is not None and pg.sellos[0]["tsa_token"] is None


def test_un_token_de_la_tsa_se_guarda_y_se_verifica(tmp_path: Path, monkeypatch) -> None:
    clave = _clave(tmp_path)
    t = datetime(2026, 10, 10, 12, 0, tzinfo=UTC)
    ch, pg = _CH(t), _PG()
    monkeypatch.setattr(sellador.tsa, "sellar", lambda url, digest, **kw: _respuesta(0, digest))
    asyncio.run(sellador.sellar_una_epoca(pg, ch, clave, tsa_url="http://10.0.0.9/tsr"))
    assert custodia.tokens_tsa(pg.sellos) == []
    otro = dict(pg.sellos[0], tsa_token=base64.b64encode(_respuesta(0, b"\x01" * 32)).decode())
    assert custodia.tokens_tsa([otro]), "un token de otra declaración no vale"


# Copia WORM
def test_la_copia_worm_se_escribe_una_sola_vez(tmp_path: Path) -> None:
    ruta = tmp_path / "x.json"
    assert sellador.escribir_una_vez(ruta, b"1")
    assert not sellador.escribir_una_vez(ruta, b"2")
    assert ruta.read_bytes() == b"1"


class _PGDia:
    def __init__(self, filas) -> None:
        self.filas = filas

    async def fetch(self, sql: str, *args):
        if "DISTINCT" in sql:
            return [{"dia": d} for d in sorted({f["hasta"].date() for f in self.filas
                                                if f["hasta"] < args[0]})]
        return [f for f in self.filas if args[0] <= f["hasta"] < args[1]]


def test_la_cabeza_del_dia_va_al_worm_y_el_verificador_la_cruza(tmp_path: Path) -> None:
    clave = _clave(tmp_path)
    filas = _cadena(clave, 3)
    dia = filas[0]["hasta"].date()
    ruta = asyncio.run(sellador.cerrar_dia_en_worm(_PGDia(filas), str(tmp_path), dia))
    assert ruta is not None and asyncio.run(
        sellador.cerrar_dia_en_worm(_PGDia(filas), str(tmp_path), dia)) is None
    copia = json.loads(ruta.read_text(encoding="utf-8"))
    assert copia["sellos"] == 3 and copia["ultimo"]["seq"] == 3
    por_seq = {f["seq"]: f for f in filas}
    assert custodia.comparar_worm([copia], por_seq) == []
    assert custodia.comparar_worm([copia], {1: filas[0], 2: filas[1]}), "borrado de la base"
    alterado = {**por_seq, 3: {**filas[2], "signature": "AAAA"}}
    assert custodia.comparar_worm([copia], alterado), "refirmado en la base"


def test_el_worm_recupera_los_dias_en_que_el_sellador_no_corrio(tmp_path: Path) -> None:
    clave = _clave(tmp_path)
    worm = tmp_path / "worm"
    worm.mkdir()
    filas = _cadena(clave, 4)
    for i, dias in enumerate((0, 1, 5, 6)):  # del 12 al 14 no hubo sellos
        filas[i]["hasta"] += timedelta(days=dias)
    pg, hoy = _PGDia(filas), filas[3]["hasta"].date()

    asyncio.run(sellador.cerrar_dia_en_worm(pg, str(worm), filas[0]["hasta"].date()))
    copias = [json.loads(f.read_text("utf-8")) for f in worm.glob("sellos-*.json")]
    assert custodia.dias_sin_copia(copias, filas, hoy) == ["2026-10-11", "2026-10-15"]

    rutas = asyncio.run(sellador.copiar_dias_pendientes(pg, str(worm), hoy))
    assert [r.name for r in rutas] == ["sellos-2026-10-11.json", "sellos-2026-10-15.json"]
    copias = [json.loads(f.read_text("utf-8")) for f in worm.glob("sellos-*.json")]
    assert custodia.dias_sin_copia(copias, filas, hoy) == [], "el día en curso no cuenta"
    assert asyncio.run(sellador.copiar_dias_pendientes(pg, str(worm), hoy)) == []


def test_el_verificador_avisa_los_dias_sin_copia_en_el_worm(tmp_path: Path) -> None:
    clave = _clave(tmp_path)
    worm = tmp_path / "worm"
    worm.mkdir()
    filas = _cadena(clave, 2)
    filas[1]["hasta"] += timedelta(days=1)
    asyncio.run(sellador.cerrar_dia_en_worm(_PGDia(filas), str(worm), filas[0]["hasta"].date()))
    h, avisos = asyncio.run(custodia.verificar_sellos(
        _PGSellos(filas), None, {clave.key_id: clave.publica_pem}, str(worm),
        ahora=filas[1]["hasta"] + timedelta(days=1)))
    assert h.ok, h.problemas
    assert avisos == ["WORM: 1 día(s) con sellos y sin copia: 2026-10-11"]


# Contra PostgreSQL y ClickHouse reales
@pytest.mark.integration
def test_una_epoca_sellada_contra_las_bases_reales_verifica(tmp_path: Path) -> None:
    asyncio.run(_real(tmp_path))


async def _real(tmp_path: Path) -> None:
    from services.common.clients import connect_postgres, get_clickhouse_client

    try:
        conn = await connect_postgres()
        ch = get_clickhouse_client()
        ch.query("SELECT 1")
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"bases no alcanzables: {exc}")
    if not await conn.fetchval("SELECT to_regclass('evidence_seals') IS NOT NULL"):
        await conn.close()
        pytest.skip("falta la migración 0022 (docker compose up -d postgres-init)")
    clave = _clave(tmp_path)
    tx = conn.transaction()
    await tx.start()
    try:
        await sellador.registrar_clave(conn, clave)
        previos = await conn.fetchval("SELECT count(*) FROM evidence_seals")
        decl = await sellador.sellar_una_epoca(conn, ch, clave)
        assert decl is not None and decl["seq"] == previos + 1
        h, _ = await custodia.verificar_sellos(conn, ch, {clave.key_id: clave.publica_pem})
        # puede haber sellos previos de otra clave: sólo interesa el de esta corrida
        propios = [p for p in h.problemas if f"sello {decl['seq']}:" in p]
        assert propios == [], propios
        with pytest.raises(Exception, match="sólo agregar|permission denied"):
            await conn.execute("DELETE FROM evidence_seals WHERE seq = $1", decl["seq"])
    finally:
        await tx.rollback()
        await conn.close()
