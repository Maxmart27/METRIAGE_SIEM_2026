"""`python -m services.xai_nlg.audit`: cruce entre el gate de signo y la atribución (ADR-15).

La atribución es `(x − b)·∫∇f`. Para las novedades la referencia es el mínimo y el signo
esperado es el del gate; para `validated_frac` es el máximo y el signo se invierte. También se
fijan los códigos de salida: 0 = acuerdo, 1 = desacuerdo, 2 = nada que auditar.
"""

from __future__ import annotations

import pytest
from services.xai_nlg import audit


def _veredictos(atribuciones, direcciones) -> dict[str, str]:
    return {
        f.feature: f.veredicto
        for f in audit.cruzar(atribuciones, direcciones, min_sensibilidad=1e-3)
    }


DISENO = {  # un modelo que respeta el diseño: la novedad sube el score, lo validado lo baja
    "novel_edges": 2.0, "validated_frac": -1.5, "p1_failed_logins": 1.0,
    "p1_novel_auth": 1.0, "p2_novel_binaries": 1.0, "p3_novel_peers": 1.0,
    "p4_novel_objects": 1.0,
}


def test_el_lado_de_la_baseline() -> None:
    assert audit.lado_de_la_baseline("novel_edges") == 1
    assert audit.lado_de_la_baseline("p3_novel_peers") == 1
    assert audit.lado_de_la_baseline("validated_frac") == -1
    assert audit.lado_de_la_baseline("p1_failed_logins") is None


def test_un_modelo_sano_da_acuerdo_con_validated_frac_positiva() -> None:
    """La falta de validación sube el riesgo: su atribución es positiva aunque el gate diga que
    `validated_frac` baja el logit."""
    atrib = [{"novel_edges": 3.0, "validated_frac": 0.8, "p3_novel_peers": 1.2}]
    v = _veredictos(atrib, DISENO)
    assert v["novel_edges"] == audit.ACUERDO
    assert v["validated_frac"] == audit.ACUERDO
    assert v["p3_novel_peers"] == audit.ACUERDO


def test_validated_frac_negativa_con_gate_sano_es_desacuerdo() -> None:
    v = _veredictos([{"novel_edges": 1.0, "validated_frac": -0.5}], DISENO)
    assert v["validated_frac"] == audit.DESACUERDO


def test_novedad_negativa_con_gate_que_dice_sube_es_desacuerdo() -> None:
    """El gate dice que la novedad sube el score y la atribución media es negativa."""
    v = _veredictos([{"novel_edges": -2.0}, {"novel_edges": -1.0}], DISENO)
    assert v["novel_edges"] == audit.DESACUERDO


def test_si_el_gate_mide_el_signo_invertido_la_atribucion_tiene_que_acompanar() -> None:
    """Un modelo con la novedad invertida es coherente consigo mismo: lo rechaza el gate, no la
    auditoría."""
    direcciones = {**DISENO, "novel_edges": -2.0}
    assert _veredictos([{"novel_edges": -1.0}], direcciones)["novel_edges"] == audit.ACUERDO


def test_lo_que_la_baseline_no_pisa_no_cuenta_como_acuerdo() -> None:
    v = _veredictos([{"p1_failed_logins": 0.0, "novel_edges": 1.0}], DISENO)
    assert v["p1_failed_logins"] == audit.NO_MEDIBLE


def test_atribucion_nula_es_sin_evidencia() -> None:
    v = _veredictos([{"p2_novel_binaries": 0.0}], DISENO)
    assert v["p2_novel_binaries"] == audit.SIN_EVIDENCIA
    assert _veredictos([], DISENO)["novel_edges"] == audit.SIN_EVIDENCIA


def test_gate_insensible_no_decide() -> None:
    v = _veredictos([{"novel_edges": 1.0}], {**DISENO, "novel_edges": 1e-6})
    assert v["novel_edges"] == audit.GATE_INSENSIBLE


def test_resumen_de_fidelidad_promedia_por_bloque() -> None:
    params = [
        {"fidelity": {"aristas": {"fidelity_plus": 0.2, "fidelity_minus": 0.0,
                                  "fidelity_plus_logit": 1.0, "fidelity_minus_logit": 0.0,
                                  "sparsity": 0.5},
                      "features": {"fidelity_plus": 0.4, "fidelity_minus": 0.1,
                                   "fidelity_plus_logit": 2.0, "fidelity_minus_logit": 0.2,
                                   "sparsity": 0.9}}},
        {"fidelity": {"aristas": {"fidelity_plus": 0.4, "fidelity_minus": 0.2,
                                  "fidelity_plus_logit": 3.0, "fidelity_minus_logit": 1.0,
                                  "sparsity": 0.7},
                      "features": {}}},
        {},  # explicación sin fidelidad registrada
    ]
    r = audit.resumen_fidelidad(params)
    assert r["aristas"]["fidelity_plus"] == pytest.approx(0.3)
    assert r["aristas"]["alertas"] == 2.0
    assert r["features"]["sparsity"] == pytest.approx(0.9)
    assert r["features"]["alertas"] == 1.0


# Códigos de salida
class _Modelo:
    version = "t17-audit"


def _patch(monkeypatch, filas, direcciones=DISENO) -> None:
    async def _leer(version, last):
        assert version == "t17-audit"
        return filas

    monkeypatch.setattr(audit, "_leer_explicaciones", _leer)
    monkeypatch.setattr(audit, "medir_direcciones", lambda model: direcciones)
    monkeypatch.setattr("services.inference.scoring.load_model", lambda: _Modelo())
    monkeypatch.setattr("models.gates.gate_feature_sign", lambda model: [])


def test_sale_con_1_ante_un_desacuerdo(monkeypatch, capsys) -> None:
    _patch(monkeypatch, [({"novel_edges": -3.0}, {})])
    assert audit.main(["--last", "5"]) == 1
    assert "DESACUERDO en novel_edges" in capsys.readouterr().out


def test_sale_con_0_si_todo_acuerda(monkeypatch, capsys) -> None:
    _patch(monkeypatch, [({"novel_edges": 3.0, "validated_frac": 0.4}, {})])
    assert audit.main([]) == 0
    assert "DESACUERDO" not in capsys.readouterr().out


def test_sale_con_2_sin_explicaciones(monkeypatch) -> None:
    _patch(monkeypatch, [])
    assert audit.main([]) == 2


def test_sale_con_2_en_cold_start(monkeypatch) -> None:
    monkeypatch.setattr("services.inference.scoring.load_model", lambda: None)
    assert audit.main([]) == 2


def test_las_direcciones_salen_de_la_ventana_del_gate() -> None:
    """Sobre un STGCN real, `medir_direcciones` da la dirección del gate en su ventana."""
    torch = pytest.importorskip("torch")
    from models.gates import feature_direction, synthetic_window
    from models.stgcn import STGCN
    from services.inference.loader import FEATURE_NAMES

    torch.manual_seed(0)
    model = STGCN(in_features=len(FEATURE_NAMES), hidden=8, self_weight=True)
    d = audit.medir_direcciones(model)
    assert set(d) == set(audit._PERTURBACION)
    x, adj = synthetic_window()
    for feature, delta in audit._PERTURBACION.items():
        assert d[feature] == pytest.approx(feature_direction(model, x, adj, feature, delta))
    # otra ventana da otros valores: la igualdad de arriba identifica a la del gate
    otra, adj_otra = synthetic_window(seed=8)
    assert d["novel_edges"] != pytest.approx(
        feature_direction(model, otra, adj_otra, "novel_edges",
                          audit._PERTURBACION["novel_edges"])
    )
