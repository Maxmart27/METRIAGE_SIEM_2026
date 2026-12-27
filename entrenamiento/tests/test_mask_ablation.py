"""`entrenamiento.mask_ablation`: ¿las máscaras de pilar tienen al atacante bajo el umbral?
(ADR-23)

La escena es la primera ráfaga de eventos, se comparan tres variantes de la entrada y el
criterio sólo dispara si un atacante cruza el umbral únicamente con las máscaras apagadas.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

torch = pytest.importorskip("torch")

from services.inference.loader import FEATURE_NAMES  # noqa: E402

from entrenamiento import mask_ablation as ma  # noqa: E402
from entrenamiento.dataset import Sample  # noqa: E402

T0 = datetime(2026, 10, 3, 14, 0, tzinfo=UTC)


def _min(m: int) -> datetime:
    return T0 + timedelta(minutes=m)


def test_la_escena_y_el_replay_se_separan_por_ingesta() -> None:
    """Dos ráfagas de ingesta separadas unos 50 s son dos inyecciones."""
    s = timedelta(seconds=1)
    instantes = [_min(13) + 31 * s, _min(13) + 35 * s, _min(14) + 24 * s, _min(14) + 26 * s]
    grupos = ma.inyecciones(list(reversed(instantes)))
    assert grupos == [(instantes[0], instantes[1]), (instantes[2], instantes[3])]
    assert ma.inyecciones([]) == []


def test_las_ventanas_arrancan_despues_de_la_inyeccion() -> None:
    escena = (_min(13) + timedelta(seconds=31), _min(13) + timedelta(seconds=35))
    inicio, fin = ma.ventanas_de_la_escena(escena, ventana_s=300)
    assert inicio == _min(9), "la primera ventana termina el minuto siguiente: [14:09, 14:14)"
    arranques = []
    t = inicio
    while t < fin:  # el recorrido de `build_samples`
        arranques.append(t)
        t += timedelta(seconds=ma.PASO_DEL_RUNNER_S)
    assert arranques == [_min(9 + k) for k in range(5)], "cinco pasadas mientras la escena sigue adentro"


def test_las_variantes_apagan_solo_las_mascaras_de_p1_p2_p4() -> None:
    x = torch.ones((2, 3, len(FEATURE_NAMES)))
    cols = [FEATURE_NAMES.index(c) for c in ma.MASCARAS_ABLADAS]
    red = FEATURE_NAMES.index("mask_network")
    assert "mask_network" not in ma.MASCARAS_ABLADAS

    assert ma.variante(x, cols, None, "tal_cual") is x
    todos = ma.variante(x, cols, None, "mascaras_0_todos")
    assert float(todos[:, :, cols].sum()) == 0.0
    assert float(todos[:, :, red].sum()) == 2 * 3, "mask_network queda"
    assert float(x[:, :, cols].sum()) == 2 * 3 * 3, "la entrada original no se toca"

    vecinos = ma.variante(x, cols, 1, "mascaras_0_vecinos")
    assert float(vecinos[:, 1, cols].sum()) == 2 * 3, "el atacante conserva las suyas"
    assert float(vecinos[:, [0, 2], :][:, :, cols].sum()) == 0.0
    with pytest.raises(ValueError):
        ma.variante(x, cols, None, "mascaras_0_vecinos")


def _atacante(nodo: str, tal_cual: float, sin: float, ventanas: int = 3) -> ma.Atacante:
    a = ma.Atacante(nodo, ventanas=ventanas)
    a.por_variante["tal_cual"].ver(tal_cual, "w", 1, 10)
    a.por_variante["mascaras_0_todos"].ver(sin, "w", 1, 10)
    return a


def test_el_criterio_dispara_solo_si_las_mascaras_lo_tienen_abajo() -> None:
    dispara, motivos = ma.criterio(
        [_atacante("a", 0.95, 0.99), _atacante("b", 0.30, 0.91)], umbral=0.8
    )
    assert dispara is True and len(motivos) == 1 and motivos[0].startswith("b:")

    assert ma.criterio([_atacante("a", 0.95, 0.99)], 0.8) == (False, [])
    assert ma.criterio([_atacante("a", 0.30, 0.50)], 0.8)[0] is False, (
        "bajo el umbral en las dos: las máscaras no son lo que lo tiene abajo"
    )


def test_sin_el_atacante_en_la_escena_no_es_medible() -> None:
    dispara, motivos = ma.criterio([_atacante("a", 0.9, 0.9), _atacante("b", 0, 0, 0)], 0.8)
    assert dispara is None and "b" in motivos[0]
    assert ma.criterio([], 0.8)[0] is None


def test_medir_toma_el_maximo_por_atacante_y_variante() -> None:
    from models.stgcn import INPUT_NORM, STGCN

    torch.manual_seed(0)
    model = STGCN(in_features=len(FEATURE_NAMES), hidden=4, input_norm=INPUT_NORM)
    nodos = ["usuario:demo:u.soporte", "10.20.1.17", "url:demo:/x"]

    def _sample(m: int) -> Sample:
        x = torch.rand((5, len(nodos), len(FEATURE_NAMES)))
        return Sample(
            features=x, edge_index=torch.tensor([[0, 1], [1, 2]]), num_nodes=len(nodos),
            labels=torch.zeros(len(nodos)), node_ids=list(nodos), window_start=_min(m),
        )

    atacantes = ma.medir(model, [_sample(0), _sample(1)], ["10.20.1.17", "10.20.1.12"])
    por_nodo = {a.nodo: a for a in atacantes}
    assert por_nodo["10.20.1.17"].ventanas == 2
    assert por_nodo["10.20.1.12"].ventanas == 0, "ausente de la escena"
    mejor = por_nodo["10.20.1.17"].por_variante["tal_cual"]
    assert 0.0 <= mejor.score <= 1.0 and mejor.sujetos == 2, "el url: no es sujeto"
    r = ma.informe(atacantes, 0.8, {"checkpoint": "prueba"})
    assert r["criterio_adr23"]["dispara_a"] is None
    assert set(r["atacantes"]["10.20.1.17"]) == {"ventanas", *ma.VARIANTES}
    assert "NO MEDIBLE" in ma._texto(r)


# Cada pilar entra por separado: cada atacante tiene su escena
BACKBONE = {("host:demo:P4", "url:demo:home")}


def _ciclo() -> list[tuple[datetime, str, str]]:
    """Normal, identidad y su replay, web y su replay. El tráfico normal repite al de web."""
    normal = ("host:demo:P4", "url:demo:home")
    p1 = ("usuario:demo:P1", "host:demo:A")
    p4 = ("host:demo:P4", "url:demo:admin")
    return [
        (_min(m), *par)
        for m, pares in [(0, [normal]), (2, [normal, p1]), (3, [normal, p1]),
                         (10, [normal, p4]), (11, [normal, p4])]
        for par in pares
    ]


def test_cada_atacante_se_mide_en_la_inyeccion_que_estrena_su_novedad() -> None:
    nodos = ["usuario:demo:P1", "host:demo:P4", "host:demo:AUSENTE"]
    escenas, n = ma.escena_de_cada_atacante(_ciclo(), nodos, BACKBONE)
    assert n == 5
    assert escenas == {
        "usuario:demo:P1": ((_min(2), _min(2)), _min(3)),
        # su tráfico normal del minuto 0 está en el backbone: no es su escena
        "host:demo:P4": ((_min(10), _min(10)), _min(11)),
    }
    assert ma.escena_de_cada_atacante([], nodos, BACKBONE) == ({}, 0)


def test_sin_nodos_mide_a_los_atacantes_de_la_demo_cada_uno_en_su_escena(monkeypatch, capsys) -> None:
    pytest.importorskip("httpx")
    from demo.remota.demo_remota import CLIENTE_P4, HOST_P2, SOPORTE

    class _Cierra:
        def close(self) -> None:
            pass

    eventos = [(_min(2), SOPORTE, "host:demo:A"), (_min(8), HOST_P2, "proceso:demo:x"),
               (_min(14), CLIENTE_P4, "url:demo:admin")]
    monkeypatch.setattr("services.common.clients.get_neo4j_driver", lambda: _Cierra())
    monkeypatch.setattr("services.common.clients.get_clickhouse_client", lambda: _Cierra())
    monkeypatch.setattr("services.inference.loader.fetch_training_backbone", lambda d: set())
    monkeypatch.setattr("services.inference.scoring.load_model", lambda: object())
    monkeypatch.setattr(ma, "_ingestas_de_la_escena", lambda ch, nodos: eventos)
    rangos: list[tuple] = []

    def _build(neo4j, ch, inicio, fin, **kw):
        rangos.append((inicio, kw["ingested_before"]))
        return []

    monkeypatch.setattr("entrenamiento.dataset.build_samples", _build)
    monkeypatch.setattr(ma, "medir", lambda model, samples, nodos: [_atacante(n, 0.9, 0.9) for n in nodos])

    assert ma.main([]) == 0, "los tres son medibles y ninguno dispara"
    w = timedelta(seconds=ma.settings.inference_window_seconds)
    assert rangos == [
        (_min(3) - w, _min(8)), (_min(9) - w, _min(14)), (_min(15) - w, None),
    ]
    salida = capsys.readouterr().out
    assert all(f"escena de {n}" in salida for n in (SOPORTE, HOST_P2, CLIENTE_P4))
