"""`GET /logs/search`, la pantalla «Búsqueda» sobre `siem.events`.

1. Ningún valor del usuario entra al SQL: todo viaja como parámetro del servidor.
2. `label` y `attack`, la verdad de terreno de los datasets, no salen.
3. El histograma es denso (también las barras vacías) y su suma es el total.
4. Bordes: 503 sin ClickHouse, 422 por rango invertido o demasiados activos, 504 por timeout.

Puros: un cliente falso registra las consultas.
"""

from __future__ import annotations

import asyncio
import sys
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from services.soc_api.routers import logs  # noqa: E402

INICIO = datetime(2026, 10, 4, 7, 0, 0, tzinfo=UTC)
FIN = datetime(2026, 10, 4, 7, 5, 0, tzinfo=UTC)


class ClienteFalso:
    """Imita `clickhouse_connect`: registra cada consulta y responde por orden."""

    def __init__(self, histograma=(), filas=(), plantillas=()):
        self.consultas: list[tuple[str, dict]] = []
        self._histograma = list(histograma)
        self._filas = list(filas)
        self._plantillas = list(plantillas)

    def query(self, sql, parameters=None, settings=None):
        self.consultas.append((sql, parameters or {}))
        if "GROUP BY b" in sql:
            return SimpleNamespace(result_rows=self._histograma, column_names=("b", "n"))
        if "siem.log_keys" in sql:
            return SimpleNamespace(result_rows=self._plantillas, column_names=("h", "template"))
        return SimpleNamespace(result_rows=self._filas, column_names=_nombres())


def _nombres() -> tuple[str, ...]:
    """Nombres de columna como los devuelve ClickHouse: el alias, sin backticks."""
    return tuple(
        c.split(" AS ")[-1].strip().strip("`")
        for c in logs._COLUMNS.replace("\n", " ").split(",")
        if c.strip()
    )


def _fila(**campos) -> tuple:
    base = {
        "event_id": "a0998e85-2142-420f-9707-aea076063f4c",
        "event_time": datetime(2026, 10, 4, 7, 1, 0),  # naive: el cliente puede devolverlo así
        "ingest_time": datetime(2026, 10, 4, 7, 1, 5, tzinfo=UTC),
        "host": "WS-CONTA-014",
        "user": "",
        "src_ip": "10.20.1.14",
        "src_port": 49877,
        "dst_ip": "10.20.0.10",
        "dst_port": 88,
        "proto": "TCP",
        "event_type": "netflow",
        "action": "",
        "outcome": "unknown",
        "pillar": "network",
        "dataset": "",
        "in_bytes": 185,
        "out_bytes": 1052,
        "raw_message": "netflow proto=TCP sport=49877 dport=88",
        "log_key_hash": "4e099f39161a378a7378383d3c01421356d7676b",
    }
    base.update(campos)
    return tuple(base[c] for c in _nombres())


def _buscar(cliente, **kw):
    params = {
        "start": INICIO, "end": FIN, "q": None, "node": [], "pillar": None,
        "outcome": None, "origin": None, "limit": 100, "offset": 0,
    }
    params.update(kw)
    return asyncio.run(logs.search_logs(**params, clickhouse=cliente, _u=None))


# --- 1. Parámetros de servidor, nunca interpolación ---
def test_el_texto_libre_viaja_como_parametro() -> None:
    malicioso = "x' OR 1=1 --"
    where, params = logs.build_where(logs.LogFilters(start=INICIO, end=FIN, q=malicioso))
    assert malicioso not in where
    assert params["q"] == malicioso
    assert "{q:String}" in where


def test_cada_activo_es_un_parametro_y_matchea_origen_o_destino() -> None:
    nodos = ("10.20.1.14", "usuario:demo:u.soporte")
    where, params = logs.build_where(logs.LogFilters(start=INICIO, end=FIN, nodes=nodos))
    for i, nodo in enumerate(nodos):
        assert params[f"n{i}"] == nodo
        assert f"src_ip = {{n{i}:String}} OR dst_ip = {{n{i}:String}}" in where
        assert nodo not in where


def test_el_rango_es_cerrado_y_en_utc() -> None:
    menos3 = datetime(2026, 10, 4, 1, 0, 0, tzinfo=timezone(timedelta(hours=-3)))
    where, params = logs.build_where(logs.LogFilters(start=menos3, end=FIN))
    assert params["start"] == "2026-10-04 04:00:00.000"
    assert params["end"] == "2026-10-04 07:05:00.000"
    assert "event_time >= " in where and "event_time <= " in where


@pytest.mark.parametrize(
    ("origin", "clausula"), [("live", "dataset = ''"), ("corpus", "dataset != ''")]
)
def test_el_origen_separa_vivo_de_corpus(origin: str, clausula: str) -> None:
    where, _ = logs.build_where(logs.LogFilters(start=INICIO, end=FIN, origin=origin))
    assert clausula in where


def test_sin_filtros_solo_queda_el_rango() -> None:
    where, params = logs.build_where(logs.LogFilters(start=INICIO, end=FIN))
    assert set(params) == {"start", "end"}
    assert "pillar" not in where and "dataset" not in where


# --- 2. La verdad de terreno no sale ---
def test_no_se_devuelven_label_ni_attack() -> None:
    columnas = set(_nombres())
    assert "label" not in columnas
    assert "attack" not in columnas


# --- 3. Histograma denso, total = suma ---
@pytest.mark.parametrize(
    ("segundos", "paso"),
    [(60, 1), (300, 5), (540, 10), (3600, 60), (86_400, 1800), (7 * 86_400, 3 * 3600)],
)
def test_el_paso_del_histograma_deja_a_lo_sumo_60_barras(segundos: int, paso: int) -> None:
    assert logs.bucket_step(segundos) == paso
    assert segundos / paso <= logs.TARGET_BUCKETS


def test_el_histograma_rellena_huecos_y_suma_el_total() -> None:
    # 5 min → paso de 5 s → 61 intervalos (el fin es inclusivo)
    cliente = ClienteFalso(histograma=[(0, 3), (10, 4)], filas=[_fila()])
    r = _buscar(cliente)
    barras = r["histogram"]["buckets"]
    assert r["histogram"]["step_seconds"] == 5
    assert len(barras) == 61
    assert barras[0] == {"t": INICIO.isoformat(), "count": 3}
    assert barras[10]["count"] == 4
    assert sum(b["count"] for b in barras) == r["total"] == 7


def test_las_fechas_salen_con_zona_y_la_plantilla_se_adjunta() -> None:
    h = "4e099f39161a378a7378383d3c01421356d7676b"
    cliente = ClienteFalso(
        histograma=[(0, 1)], filas=[_fila()], plantillas=[(h, "netflow <*> sport=<NUM>")]
    )
    item = _buscar(cliente)["items"][0]
    assert item["event_time"] == "2026-10-04T07:01:00+00:00"
    assert item["template"] == "netflow <*> sport=<NUM>"
    assert item["user"] == ""


def test_un_log_key_vacio_no_es_un_hash() -> None:
    cliente = ClienteFalso(histograma=[(0, 1)], filas=[_fila(log_key_hash="\x00" * 40)])
    item = _buscar(cliente)["items"][0]
    assert item["log_key_hash"] is None
    assert item["template"] is None
    assert not any("siem.log_keys" in sql for sql, _ in cliente.consultas)


def test_sin_resultados_no_pide_la_pagina() -> None:
    cliente = ClienteFalso(histograma=[])
    r = _buscar(cliente, q="nada")
    assert r["total"] == 0 and r["items"] == []
    assert len(cliente.consultas) == 1  # sólo el histograma


# --- 4. Bordes ---
def test_sin_clickhouse_responde_503() -> None:
    with pytest.raises(HTTPException) as e:
        _buscar(None)
    assert e.value.status_code == 503


def test_rango_invertido_responde_422() -> None:
    with pytest.raises(HTTPException) as e:
        _buscar(ClienteFalso(), start=FIN, end=INICIO)
    assert e.value.status_code == 422


def test_demasiados_activos_responde_422() -> None:
    nodos = [f"10.0.0.{i}" for i in range(logs.MAX_NODES + 1)]
    with pytest.raises(HTTPException) as e:
        _buscar(ClienteFalso(), node=nodos)
    assert e.value.status_code == 422


def test_los_activos_repetidos_o_vacios_se_descartan() -> None:
    cliente = ClienteFalso(histograma=[])
    _buscar(cliente, node=["10.20.1.14", " 10.20.1.14 ", ""])
    _, params = cliente.consultas[0]
    assert params["n0"] == "10.20.1.14"
    assert "n1" not in params


def test_sin_rango_busca_las_ultimas_24_horas() -> None:
    r = _buscar(ClienteFalso(histograma=[]), start=None, end=None)
    inicio = datetime.fromisoformat(r["start"])
    fin = datetime.fromisoformat(r["end"])
    assert fin - inicio == logs.DEFAULT_SPAN


def test_el_timeout_de_clickhouse_es_un_504_con_consejo() -> None:
    class Lento(ClienteFalso):
        def query(self, sql, parameters=None, settings=None):
            raise RuntimeError("Code: 159. DB::Exception: Timeout exceeded: elapsed 30 s")

    with pytest.raises(HTTPException) as e:
        _buscar(Lento())
    assert e.value.status_code == 504
    assert "acotá" in e.value.detail
