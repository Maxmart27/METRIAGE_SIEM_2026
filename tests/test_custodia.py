"""Cadena de custodia (ADR-26): Merkle por lote y huella de decisiones.

1. El árbol reproduce los vectores de RFC 6962 y sus pruebas fallan ante cualquier cambio.
2. La raíz de un lote no depende del orden en que el worker escribió los eventos.
3. El verificador encuentra lo alterado, lo que falta y lo que sobra.
4. PostgreSQL: el trigger de 0021 asienta lo mismo que recalcula el verificador, y un
   cambio con el trigger apagado se ve.
5. ClickHouse: un lote escrito por el worker verifica, y alterado no.
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from services.common import custodia, merkle
from services.common.schemas import Event
from services.common.streams import Procedencia, armar_sobre, orden_de_cola
from services.workers import sinks

# Vectores de RFC 6962 (los del árbol de prueba de Certificate Transparency).
HOJAS_RFC = [
    b"",
    b"\x00",
    b"\x10",
    b"\x20\x21",
    b"\x30\x31",
    b"\x40\x41\x42\x43",
    b"\x50\x51\x52\x53\x54\x55\x56\x57",
    b"\x60\x61\x62\x63\x64\x65\x66\x67\x68\x69\x6a\x6b\x6c\x6d\x6e\x6f",
]
RAICES_RFC = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]


# --- 1) Merkle ---
@pytest.mark.parametrize("n", range(1, 9))
def test_la_raiz_reproduce_los_vectores_de_rfc_6962(n: int) -> None:
    assert merkle.raiz(HOJAS_RFC[:n]).hex() == RAICES_RFC[n - 1]


def test_un_arbol_vacio_tiene_la_raiz_de_la_cadena_vacia() -> None:
    assert merkle.raiz([]) == hashlib.sha256(b"").digest()


@pytest.mark.parametrize("n", [1, 2, 3, 5, 7, 8, 9, 16, 17, 31, 128])
def test_cada_hoja_se_prueba_con_su_camino(n: int) -> None:
    hojas = [hashlib.sha256(str(i).encode()).digest() for i in range(n)]
    raiz = merkle.raiz(hojas)
    for i, hoja in enumerate(hojas):
        camino = merkle.prueba(hojas, i)
        assert len(camino) <= max(1, n - 1).bit_length()
        assert merkle.verificar(hoja, i, n, camino, raiz)


def test_una_prueba_no_sirve_para_otra_hoja_otro_lugar_u_otro_tamano() -> None:
    hojas = [bytes([i]) * 4 for i in range(7)]
    raiz = merkle.raiz(hojas)
    camino = merkle.prueba(hojas, 3)
    assert not merkle.verificar(b"otra", 3, 7, camino, raiz)
    assert not merkle.verificar(hojas[3], 4, 7, camino, raiz)
    # Un tamaño con otra forma de camino no verifica. Para 5…8 hojas el camino de la hoja 3
    # tiene la misma forma: ahí lo que ata la prueba es la raíz sellada.
    assert not merkle.verificar(hojas[3], 3, 4, camino, raiz)
    assert not merkle.verificar(hojas[3], 3, 7, camino[:-1], raiz)
    assert not merkle.verificar(hojas[3], 9, 7, camino, raiz)


def test_una_hoja_no_se_hace_pasar_por_un_nodo() -> None:
    """Separación de dominio: la raíz de dos hojas no es la hoja de su concatenación."""
    a, b = merkle.hash_hoja(b"a"), merkle.hash_hoja(b"b")
    assert merkle.raiz([b"a", b"b"]) != merkle.hash_hoja(a + b)


# --- 2) Lote del worker ---
def _procedencia(stream_id: str, n: int) -> Procedencia:
    ev = Event(src_ip=f"10.0.0.{n}", dst_ip="10.0.0.254")
    sobre, huella = armar_sobre(ev, agente="ws-1", rol="agente", recibido=datetime.now(UTC))
    return Procedencia(stream_id, "ws-1", "agente", datetime.now(UTC), huella, sobre)


def test_la_raiz_del_lote_va_en_orden_de_cola_no_de_escritura() -> None:
    ps = [_procedencia(s, i) for i, s in enumerate(["9-0", "10-0", "10-1"])]
    a = sinks.resumen_de_lote(ps)
    b = sinks.resumen_de_lote(list(reversed(ps)))
    assert a == b
    assert a["first_stream_id"] == "9-0" and a["last_stream_id"] == "10-1"
    assert a["merkle_root"] == merkle.raiz([bytes.fromhex(p.huella) for p in ps]).hex()


def test_el_mismo_lote_reprocesado_da_el_mismo_id() -> None:
    ps = [_procedencia("1-0", 1), _procedencia("1-1", 2)]
    assert sinks.resumen_de_lote(ps)["batch_id"] == sinks.resumen_de_lote(ps)["batch_id"]
    otro = sinks.resumen_de_lote(ps[:1])["batch_id"]
    assert otro != sinks.resumen_de_lote(ps)["batch_id"]


def test_el_orden_de_cola_es_numerico() -> None:
    assert sorted(["10-0", "9-5", "9-10"], key=orden_de_cola) == ["9-5", "9-10", "10-0"]


# --- 3) El verificador, puro ---
def _lote(n: int = 3):
    hojas = {f"5-{i}": hashlib.sha256(f"ev{i}".encode()).hexdigest() for i in range(n)}
    raiz = merkle.raiz([bytes.fromhex(hojas[s]) for s in sorted(hojas, key=orden_de_cola)])
    eventos = [("L", s, h, True) for s, h in hojas.items()]
    return {"L": (raiz.hex(), n)}, eventos


def test_un_lote_intacto_verifica_aunque_haya_un_reproceso() -> None:
    raices, eventos = _lote()
    h = custodia.comparar_lotes(raices, eventos + [eventos[0]])
    assert h.ok and h.revisados == 1


def test_un_evento_alterado_borrado_o_agregado_cambia_la_raiz() -> None:
    raices, eventos = _lote()
    alterado = [(*eventos[0][:2], "00" * 32, True), *eventos[1:]]
    assert not custodia.comparar_lotes(raices, alterado).ok
    assert not custodia.comparar_lotes(raices, eventos[1:]).ok
    assert not custodia.comparar_lotes(raices, [*eventos, ("L", "6-0", "11" * 32, True)]).ok


def test_un_sobre_que_ya_no_da_su_huella_y_un_lote_sin_raiz_se_reportan() -> None:
    raices, eventos = _lote()
    h = custodia.comparar_lotes(raices, [(*eventos[0][:3], False), *eventos[1:]])
    assert any("sobre" in p for p in h.problemas)
    h = custodia.comparar_lotes({}, eventos)
    assert any("no tiene raíz" in p for p in h.problemas)


def test_un_lote_vencido_a_medio_borrar_no_es_una_alteracion() -> None:
    """Los eventos y su lote vencen por separado: puede faltar una parte de cualquiera."""
    raices, eventos = _lote()
    assert custodia.comparar_lotes(raices, eventos[1:], vencidos={"L"}).ok
    assert custodia.comparar_lotes({}, eventos, vencidos={"L"}).ok
    assert not custodia.comparar_lotes(raices, eventos[1:], vencidos={"otro"}).ok
    # el sobre de lo que queda se sigue revisando
    assert not custodia.comparar_lotes(raices, [(*eventos[0][:3], False)], vencidos={"L"}).ok


def test_la_retencion_del_verificador_es_la_de_clickhouse() -> None:
    sql = (Path(__file__).resolve().parents[1] / "db/clickhouse/08_lotes.sql").read_text("utf-8")
    assert f"INTERVAL {custodia.RETENCION.days} DAY" in sql


def _asiento(objeto, op, huella=None, tabla="alerts"):
    return {"objeto": objeto, "action": f"evidence.{tabla}.{op}", "huella": huella}


def test_el_estado_asentado_es_el_ultimo_y_un_truncate_borra_lo_anterior() -> None:
    estado = custodia.estado_asentado([
        _asiento("1", "baseline", "a"), _asiento("1", "update", "b"), _asiento("2", "insert", "c"),
    ])
    assert estado == {"1": ("update", "b"), "2": ("insert", "c")}
    estado = custodia.estado_asentado([
        _asiento("1", "insert", "a"), _asiento(None, "truncate"), _asiento("3", "insert", "d"),
    ])
    assert estado == {"1": ("delete", None), "3": ("insert", "d")}


def test_comparar_decisiones_encuentra_cada_caso() -> None:
    estado = {"1": ("update", "b"), "2": ("insert", "c"), "3": ("delete", None), "4": ("insert", "e")}
    actuales = {"1": "b", "2": "x", "3": "z", "5": "y"}
    h = custodia.comparar_decisiones("alerts", estado, actuales)
    texto = " | ".join(h.problemas)
    assert "alerts 2: alterada" in texto
    assert "alerts 3: existe sin asiento" in texto, "revivida por fuera del trigger"
    assert "alerts 5: existe sin asiento" in texto
    assert "alerts 4: borrada sin asiento" in texto
    assert "alerts 1" not in texto
    assert len(h.problemas) == 4


# --- 4) Contra PostgreSQL real ---
@pytest.mark.integration
def test_el_trigger_asienta_lo_que_el_verificador_recalcula() -> None:
    asyncio.run(_pg())


async def _pg() -> None:
    from services.common.clients import connect_postgres

    try:
        conn = await connect_postgres(duena=True)
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")
    if not await conn.fetchval("SELECT to_regclass('evidencia_columnas') IS NOT NULL"):
        await conn.close()
        pytest.skip("falta la migración 0021 (docker compose up -d postgres-init)")
    tx = conn.transaction()
    await tx.start()
    try:
        aid = await conn.fetchval(
            "INSERT INTO alerts (window_start, window_end, score, severity, title, target_nodes) "
            "VALUES (now() - interval '5 minutes', now(), 0.123456789, 'high', 'b2', "
            "'[\"10.77.0.1\"]'::jsonb) RETURNING id"
        )

        async def asientos() -> list:
            return await conn.fetch(
                "SELECT action, payload->>'huella' AS huella, actor FROM audit_log "
                "WHERE action LIKE 'evidence.alerts.%' AND target = $1 ORDER BY chain_seq",
                str(aid),
            )

        res = await custodia.verificar_decisiones(conn)
        assert res["alerts"].ok, res["alerts"].problemas
        primero = await asientos()
        assert [a["action"] for a in primero] == ["evidence.alerts.insert"]
        assert primero[0]["actor"].startswith("siem:"), "el servicio queda nombrado"

        # el flujo de trabajo no es decisión: no se asienta
        await conn.execute("UPDATE alerts SET status = 'resolved' WHERE id = $1", aid)
        assert len(await asientos()) == 1
        # la decisión sí
        await conn.execute("UPDATE alerts SET score = 0.9 WHERE id = $1", aid)
        assert [a["action"] for a in await asientos()][-1] == "evidence.alerts.update"
        assert (await custodia.verificar_decisiones(conn))["alerts"].ok

        # con el trigger apagado el cambio no se asienta… y el verificador lo ve
        await conn.execute("ALTER TABLE alerts DISABLE TRIGGER alerts_evidencia")
        await conn.execute("UPDATE alerts SET title = 'reescrita' WHERE id = $1", aid)
        await conn.execute("ALTER TABLE alerts ENABLE ALWAYS TRIGGER alerts_evidencia")
        h = (await custodia.verificar_decisiones(conn))["alerts"]
        assert any(f"alerts {aid}: alterada" in p for p in h.problemas), h.problemas

        # un borrado con trigger queda asentado como tal
        await conn.execute("DELETE FROM alerts WHERE id = $1", aid)
        assert (await asientos())[-1]["action"] == "evidence.alerts.delete"
        h = (await custodia.verificar_decisiones(conn))["alerts"]
        assert not any(f"alerts {aid}:" in p for p in h.problemas)
    finally:
        await tx.rollback()
        await conn.close()


# --- 5) Contra ClickHouse real ---
@pytest.mark.integration
def test_un_lote_escrito_por_el_worker_verifica_y_alterado_no() -> None:
    from services.common.clients import get_clickhouse_client

    try:
        ch = get_clickhouse_client()
        ch.query("SELECT 1")
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"ClickHouse no alcanzable: {exc}")
    if not ch.query("EXISTS TABLE siem.evidence_batches").result_rows[0][0]:
        pytest.skip("falta la migración 08 de ClickHouse (docker compose up -d clickhouse-init)")

    marca = uuid.uuid4().hex[:8]
    base = int(datetime.now(UTC).timestamp() * 1000)
    ps = [_procedencia(f"{base}-{i}", i) for i in range(5)]
    eventos = [
        Event(src_ip=f"10.66.{i}.1", dst_ip="10.66.0.254", raw_message=f"b2-{marca}-{i}")
        for i in range(5)
    ]
    lote = sinks.resumen_de_lote(ps)
    try:
        sinks.write_events(ch, eventos, ["h" * 40] * 5, ps)
        h = custodia.verificar_lotes(ch, batch_ids=[lote["batch_id"]])
        assert h.ok and h.revisados == 1, h.problemas
        ch.command(
            "ALTER TABLE siem.events UPDATE content_sha256 = repeat('0', 64) "
            "WHERE batch_id = %(b)s AND stream_id = %(s)s",
            parameters={"b": lote["batch_id"], "s": ps[2].stream_id},
            settings={"mutations_sync": 2},
        )
        h = custodia.verificar_lotes(ch, batch_ids=[lote["batch_id"]])
        assert not h.ok and any("raíz no coincide" in p for p in h.problemas), h.problemas
    finally:
        for tabla in ("siem.events", "siem.evidence_batches"):
            ch.command(
                f"ALTER TABLE {tabla} DELETE WHERE batch_id = %(b)s",
                parameters={"b": lote["batch_id"]},
                settings={"mutations_sync": 2},
            )
