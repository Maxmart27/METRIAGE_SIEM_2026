# `entrenamiento/` — entrenamiento y evaluación del STGCN (offline)

Todo lo que hace falta para reconstruir el corpus con datasets públicos, entrenar, elegir y
medir un checkpoint. **El sistema no lo necesita para funcionar**: ningún servicio lo importa y
ningún Dockerfile lo copia (lo fija `tests/test_carpetas_de_desarrollo.py`).

| qué | dónde |
|---|---|
| Runbook, protocolo, resultados de cada ronda | [`training.md`](training.md) |
| Entrenamiento | `train.py` (`python -m entrenamiento.train`) |
| Evaluación de un tramo (val o test, una vez) | `evaluate.py` |
| Protocolo de partición y manifiestos | `splits.py`, `splits/` (`split-v1.json`, `split-v2.json`, `split-v3.json` —el vigente—, `test-usage.jsonl`) |
| Muestras desde ClickHouse | `dataset.py` |
| Mediciones de fuga y de criterio | `mask_leak.py`, `identity_leak.py`, `mask_ablation.py` |
| Informes que citan `training.md` y los ADR | `reportes/` |
| Celdas y umbral por pilar, cargas de los tramos y scripts de los informes de `reportes/` | `herramientas/` |
| Carga de datasets (LANL, CSIC, AIT-LDS v2, NF-\*) | `datos/` (crudos en `datos/raw/`, fuera de git) |
| Tests | `tests/` |

**No se editan a mano:** `splits/*.json` y `splits/test-usage.jsonl` (su sha256 está grabado en los
checkpoints, en `model_registry` y en el log de lecturas de test) ni los JSON de `reportes/` (son la
evidencia de cada número citado; guardan las rutas que tenían al medirse).

**Depende de** `services/` y `models/` (el sistema), de `herramientas_dev/` (las cargas desde el
host) y, para los criterios (d) y (e) de una ronda de modelo, de `demo/` (la demo en 86/86 y la escena
que mide `mask_ablation.py`).

**Entrega sin entrenamiento:** se borra esta carpeta entera. Lo único que el sistema necesita de
un entrenamiento es el checkpoint promovido en `models/checkpoints/` (fuera de git), registrado
con `python -m models.registry --register … --promote`.
