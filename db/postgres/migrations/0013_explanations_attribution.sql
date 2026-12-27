-- PostgreSQL 0013: atribución de features con Integrated Gradients (ADR-15).
--
-- Cada explicación guarda dos bloques:
--   subgraph y features   GNNExplainer (ADR-5). `features` es la magnitud de la máscara,
--                         sin signo
--   feature_attribution   Integrated Gradients, con signo y derivada del modelo. Suma
--                         logit − baseline_logit, y la brecha queda en `params`
--
-- `method`, `params` y `model_version` dicen con qué se produjo. `method` NULL marca las
-- filas anteriores a esta migración, cuyo signo no salía del modelo.

ALTER TABLE explanations
    ADD COLUMN IF NOT EXISTS method              TEXT,
    ADD COLUMN IF NOT EXISTS params              JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS model_version       TEXT,
    ADD COLUMN IF NOT EXISTS feature_attribution JSONB NOT NULL DEFAULT '{}'::jsonb;

COMMENT ON COLUMN explanations.features IS
    'Magnitud de la máscara de features de GNNExplainer (mask_importance), SIN signo. '
    'Antes de T-16 (method NULL) llevaba un signo declarado a mano, no medido.';
COMMENT ON COLUMN explanations.method IS
    'Método de la atribución por feature: integrated_gradients | unavailable (cold-start, '
    'sin modelo servido). NULL = explicación anterior a T-16.';
COMMENT ON COLUMN explanations.params IS
    'Parámetros y resultado de la atribución: pasos, regla, tolerancia, evaluaciones, '
    'baseline, completeness_gap, logit, baseline_logit, target_share. Reproducible bit a bit.';
COMMENT ON COLUMN explanations.model_version IS
    'Versión del checkpoint servido que se explicó (meta.version del .pt). NULL en cold-start.';
COMMENT ON COLUMN explanations.feature_attribution IS
    'Atribución firmada por feature (Integrated Gradients, ADR-15): suma logit − baseline_logit.';
