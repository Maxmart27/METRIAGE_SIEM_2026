"""`nf_bulk_load` carga un tramo acotado de NF-*.

`[--since, --until)` va en tiempo nativo y no corta la lectura, porque las filas no vienen
ordenadas; `--rebase-end` ancla el final del tramo; `--dry-run` cuenta sin abrir ninguna base.
"""
from __future__ import annotations

import argparse
import importlib.util
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[2]
BASE = datetime(2018, 2, 14, 12, 0, tzinfo=UTC)


def _modulo():
    spec = importlib.util.spec_from_file_location("nf_bulk_load", RAIZ / "entrenamiento" / "datos" / "nf_bulk_load.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["nf_bulk_load"] = mod
    spec.loader.exec_module(mod)
    return mod


def _csv(tmp_path) -> Path:
    """Seis flujos a 0, 10, 20, 30, 40 y 50 min de BASE; el de 30 min es ataque.
    El de 20 min va al final del archivo: las filas no están ordenadas."""
    minutos = [0, 10, 30, 40, 50, 20]
    lineas = [
        "IPV4_SRC_ADDR,IPV4_DST_ADDR,PROTOCOL,IN_BYTES,OUT_BYTES,"
        "FLOW_START_MILLISECONDS,Label,Attack"
    ]
    for i, m in enumerate(minutos):
        ms = int((BASE + timedelta(minutes=m)).timestamp() * 1000)
        lab, att = (1, "Infilteration") if m == 30 else (0, "Benign")
        lineas.append(f"172.31.0.{i},172.31.1.{i},6,100,200,{ms},{lab},{att}")
    ruta = tmp_path / "nf.csv"
    ruta.write_text("\n".join(lineas) + "\n", encoding="utf-8")
    return ruta


def _no_abrir_bases(monkeypatch) -> None:
    def _prohibido(*a, **k):
        raise AssertionError("--dry-run no puede abrir ninguna base")

    for nombre in ("get_clickhouse_client", "get_neo4j_driver", "get_redis"):
        monkeypatch.setattr(f"services.common.clients.{nombre}", _prohibido)


def test_el_tramo_es_since_inclusivo_until_exclusivo(tmp_path, monkeypatch) -> None:
    mod = _modulo()
    _no_abrir_bases(monkeypatch)
    res = mod.bulk_load(
        _csv(tmp_path), None, 2, False, 0.0,
        since=BASE + timedelta(minutes=10), until=BASE + timedelta(minutes=40),
        dataset="cse-cic-val", dry_run=True,
    )
    # entran 10, 20 y 30; 0 queda antes; 40 (= until, exclusivo) y 50, después
    assert res["flujos"] == 3 and res["ataques"] == 1
    assert res["descartados_antes"] == 1 and res["descartados_despues"] == 2
    assert res["t_min"] == (BASE + timedelta(minutes=10)).isoformat()
    assert res["t_max"] == (BASE + timedelta(minutes=30)).isoformat()


def test_la_fila_desordenada_no_corta_la_lectura(tmp_path, monkeypatch) -> None:
    """El flujo de 20 min está al final del archivo y pertenece al tramo."""
    mod = _modulo()
    _no_abrir_bases(monkeypatch)
    res = mod.bulk_load(
        _csv(tmp_path), None, 10, False, 0.0,
        since=BASE + timedelta(minutes=15), until=BASE + timedelta(minutes=25),
        dry_run=True,
    )
    assert res["flujos"] == 1 and res["t_min"] == (BASE + timedelta(minutes=20)).isoformat()


def test_rebase_end_hace_caer_el_final_del_tramo_en_el_ancla(tmp_path) -> None:
    mod = _modulo()
    ancla = "2026-10-02T10:00:00+00:00"
    args = argparse.Namespace(
        path=_csv(tmp_path), since=(BASE + timedelta(minutes=10)).isoformat(),
        until=(BASE + timedelta(minutes=40)).isoformat(), since_baseline_frac=None,
        rebase_time=True, rebase_end=ancla, scan_limit=100,
    )
    since, shift = mod._resolve_time(args, argparse.ArgumentParser())
    assert since == BASE + timedelta(minutes=10)
    assert BASE + timedelta(minutes=40) + shift == datetime(2026, 10, 2, 10, 0, tzinfo=UTC)


def test_un_iso_sin_zona_se_toma_como_utc() -> None:
    mod = _modulo()
    assert mod.parse_utc("2018-02-14T12:00:00") == BASE
    assert mod.parse_utc("2018-02-14T09:00:00-03:00") == BASE


def test_rebase_end_sin_rebase_time_se_rechaza(tmp_path) -> None:
    mod = _modulo()
    args = argparse.Namespace(
        path=_csv(tmp_path), since=None, until=None, since_baseline_frac=None,
        rebase_time=False, rebase_end="2026-10-02T10:00:00", scan_limit=100,
    )
    with pytest.raises(SystemExit):
        mod._resolve_time(args, argparse.ArgumentParser())


# El período de baseline como dataset propio
def test_solo_benignos_descarta_los_ataques(tmp_path, monkeypatch) -> None:
    mod = _modulo()
    _no_abrir_bases(monkeypatch)
    res = mod.bulk_load(_csv(tmp_path), None, 10, False, 0.0, dry_run=True, solo_benignos=True)
    assert res["flujos"] == 5 and res["ataques"] == 0 and res["ataques_descartados"] == 1


def test_until_baseline_frac_es_el_complemento_de_since(tmp_path) -> None:
    """Rango 0–50 min al 30 %: el baseline es [0, 15) y el rebase ancla ahí su final."""
    mod = _modulo()
    ancla = "2026-10-01T00:00:00+00:00"
    args = argparse.Namespace(
        path=_csv(tmp_path), since=None, until=None, since_baseline_frac=None,
        until_baseline_frac=0.3, rebase_time=True, rebase_end=ancla, scan_limit=100,
    )
    since, shift = mod._resolve_time(args, argparse.ArgumentParser())
    corte = BASE + timedelta(minutes=15)
    assert since is None
    assert mod.parse_utc(args.until) == corte
    assert corte + shift == datetime(2026, 10, 1, tzinfo=UTC), "el final del baseline cae en el ancla"

    res = mod.bulk_load(_csv(tmp_path), None, 10, False, 0.0, until=corte, dry_run=True)
    assert res["flujos"] == 2, "0 y 10 min: los mismos que `--since-baseline-frac 0.3` descarta"


# Fechas, códigos de salida y bases
def _csv_v2(tmp_path) -> Path:
    """Un NF-*-v2: sin columna de tiempo."""
    ruta = tmp_path / "v2.csv"
    ruta.write_text("IPV4_SRC_ADDR,IPV4_DST_ADDR,PROTOCOL,IN_BYTES,OUT_BYTES,Label,Attack\n"
                    "10.0.0.1,10.0.0.2,6,100,200,0,Benign\n", encoding="utf-8")
    return ruta


@pytest.mark.parametrize("corte", [{"since": "2030-01-01"}, {"until": "2010-01-01"}])
def test_un_corte_por_fecha_sin_columna_de_tiempo_se_rechaza(tmp_path, capsys, corte) -> None:
    """Sin tiempo no se descarta ninguna fila: el corte parecería aplicado y no lo estaría."""
    args = argparse.Namespace(
        path=_csv_v2(tmp_path), since_baseline_frac=None, rebase_time=False, rebase_end=None,
        scan_limit=100, **{"since": None, "until": None, **corte},
    )
    with pytest.raises(SystemExit):
        _modulo()._resolve_time(args, argparse.ArgumentParser())
    assert "columna temporal" in capsys.readouterr().err


def test_el_corte_del_seed_sin_zona_se_toma_como_utc(tmp_path) -> None:
    from entrenamiento.datos import seed_backbone as sb

    args = argparse.Namespace(
        path=_csv(tmp_path), no_cutoff=False, seed_rows=None, limit=None,
        baseline_until="2018-02-14T12:15:00",
    )
    limite, corte = sb._resolve_cutoff(args, argparse.ArgumentParser())
    assert len(sb.collect_benign_pairs(args.path, limite, until=corte)) == 2, "0 y 10 min"


@pytest.fixture
def _hora_argentina(monkeypatch):
    import time

    if not hasattr(time, "tzset"):
        pytest.skip("sin time.tzset en esta plataforma")
    monkeypatch.setenv("TZ", "America/Argentina/Buenos_Aires")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_rebase_end_sin_zona_es_utc_en_todos_los_loaders(monkeypatch, _hora_argentina) -> None:
    """Leído como hora local, los datos caerían corridos tres horas sin aviso."""
    from entrenamiento.datos.loaders import csic, lanl

    ancla = datetime(2026, 10, 8, tzinfo=UTC)
    visto: dict = {}
    monkeypatch.setattr(lanl, "run_load", lambda *a, **k: visto.update(k))
    monkeypatch.setattr("sys.argv", ["lanl", "--source", "proc", "--path", "x", "--until-seconds",
                                     "1000", "--rebase-end", "2026-10-08T00:00:00"])
    assert lanl.main() == 0
    assert lanl.event_time(visto["origin"], 1000) == ancla

    monkeypatch.setattr(csic, "run_load", lambda *a, **k: visto.update(k))
    monkeypatch.setattr("sys.argv", ["csic", "--path", "x", "--offset", "1",
                                     "--rebase-end", "2026-10-08T00:00:00"])
    assert csic.main() == 0
    assert visto["end"] == ancla


def test_el_replay_sale_con_1_y_dice_por_que_fallo(tmp_path, monkeypatch, capsys) -> None:
    import httpx

    from entrenamiento.datos import nf_replay

    codigo = [401]
    monkeypatch.setattr(httpx.Client, "post",
                        lambda self, url, json: httpx.Response(codigo[0], text="falta X-Ingest-Key"))
    monkeypatch.setattr("sys.argv", ["nf_replay", "--path", str(_csv(tmp_path)), "--rate", "0"])
    assert nf_replay.main() == 1
    salida = capsys.readouterr().out
    assert salida.count("HTTP 401: falta X-Ingest-Key") == 1 and "errores=6" in salida
    codigo[0] = 202
    assert nf_replay.main() == 0


@pytest.mark.parametrize("modulo", ["nf_bulk_load", "seed_backbone"])
def test_los_scripts_nf_redirigen_las_bases_antes_de_importar_la_configuracion(modulo) -> None:
    import subprocess

    guion = (
        "import sys, runpy, herramientas_dev.db_hosts as h;"
        "h.redirigir_bases_a_localhost = lambda: print('REDIRIGE',"
        " 'services.common.config' in sys.modules);"
        "sys.argv = ['x', '--help'];"
        f"runpy.run_module('entrenamiento.datos.{modulo}', run_name='__main__')"
    )
    r = subprocess.run([sys.executable, "-c", guion], cwd=RAIZ, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
    assert r.stdout.startswith("REDIRIGE False")
