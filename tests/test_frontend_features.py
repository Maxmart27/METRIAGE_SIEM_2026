"""Las etiquetas de features del frontend cubren las mismas columnas que el NLG y el esquema.

Una columna sin etiqueta en `frontend/src/lib/features.ts` no falla: la barra muestra el
nombre crudo. El `.ts` se lee como texto porque estos tests no corren Node.
"""

from __future__ import annotations

import re
from pathlib import Path

from services.inference.loader import FEATURE_NAMES
from services.xai_nlg.nlg import _FEATURE_LABELS

TS = Path(__file__).resolve().parents[1] / "frontend" / "src" / "lib" / "features.ts"


def _claves_ts() -> list[str]:
    texto = TS.read_text(encoding="utf-8")
    cuerpo = texto.split("export const FEATURE_LABELS", 1)[1].split("};", 1)[0]
    return re.findall(r"^\s*([a-z0-9_]+):\s*\"", cuerpo, flags=re.MULTILINE)


def test_las_claves_del_frontend_son_las_del_esquema() -> None:
    claves = _claves_ts()
    assert len(claves) == len(set(claves)), "clave repetida en features.ts"
    assert set(claves) == set(FEATURE_NAMES), (
        f"faltan en features.ts: {sorted(set(FEATURE_NAMES) - set(claves))}; "
        f"sobran: {sorted(set(claves) - set(FEATURE_NAMES))}"
    )


def test_las_claves_del_frontend_son_las_del_nlg() -> None:
    assert set(_claves_ts()) == set(_FEATURE_LABELS)


def test_el_panel_usa_la_tabla_unica() -> None:
    """`ShapBars` importa la tabla y no declara una propia."""
    shap = TS.parents[1] / "components" / "ShapBars.tsx"
    texto = shap.read_text(encoding="utf-8")
    assert "@/lib/features" in texto
    assert "const LABELS" not in texto
