-- PostgreSQL 0012: veredicto reversible y auditado
-- (`services/soc_api/routers/feedback.py`, `POST /alerts/{id}/feedback/revert`).
--
-- Una resolución revertida no se borra: queda con `reverted_at` y sus lectores la ignoran
-- (política de feedback, detalle, ficha del nodo e indicadores).

ALTER TABLE alert_resolutions
    ADD COLUMN IF NOT EXISTS reverted_at     TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS reverted_by     INTEGER REFERENCES users(id),
    ADD COLUMN IF NOT EXISTS revert_reason   TEXT,
    -- pares que un `true_positive` marcó [:CONFIRMADO_MALICIOSO]: son los que el revert
    -- borra del grafo. `graduated_edges` guarda sólo los graduados al backbone.
    ADD COLUMN IF NOT EXISTS confirmed_edges JSONB NOT NULL DEFAULT '[]'::jsonb;

-- Revertir exige quién y por qué, también en el esquema.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'alert_resolutions_revert_con_razon'
    ) THEN
        ALTER TABLE alert_resolutions
            ADD CONSTRAINT alert_resolutions_revert_con_razon CHECK (
                reverted_at IS NULL
                OR (reverted_by IS NOT NULL AND length(btrim(coalesce(revert_reason, ''))) > 0)
            );
    END IF;
END $$;

-- Completa los `true_positive` existentes desde `audit_log`, para que se puedan revertir
-- en el grafo. Toma el asiento `alert.feedback` de la alerta más cercano en el tiempo.
UPDATE alert_resolutions r
SET confirmed_edges = coalesce((
    SELECT l.payload -> 'confirmed_edges'
    FROM audit_log l
    WHERE l.action = 'alert.feedback'
      AND l.target = r.alert_id::text
      AND l.payload ->> 'verdict' = 'true_positive'
      AND jsonb_typeof(l.payload -> 'confirmed_edges') = 'array'
    ORDER BY abs(extract(epoch FROM (l.ts - r.resolved_at)))
    LIMIT 1
), '[]'::jsonb)
WHERE r.verdict = 'true_positive'
  AND NOT r.auto
  AND r.confirmed_edges = '[]'::jsonb;

-- Los lectores filtran siempre por las resoluciones vigentes de una alerta.
CREATE INDEX IF NOT EXISTS idx_resolutions_vigentes
    ON alert_resolutions (alert_id) WHERE reverted_at IS NULL;

COMMENT ON COLUMN alert_resolutions.reverted_at IS
    'Cuándo se revirtió el veredicto (T-28). NULL = vigente. Una revertida no cuenta para '
    'el bucle de feedback, el detalle ni los KPIs.';
COMMENT ON COLUMN alert_resolutions.reverted_by IS
    'Quién lo revirtió: el autor de la resolución o un usuario con rol lead/admin.';
COMMENT ON COLUMN alert_resolutions.revert_reason IS
    'Por qué se revirtió. Obligatorio (CHECK alert_resolutions_revert_con_razon).';
COMMENT ON COLUMN alert_resolutions.confirmed_edges IS
    'Pares (src,dst) que el veredicto true_positive marcó [:CONFIRMADO_MALICIOSO]. '
    'Simétrico a graduated_edges (FP → [:MANTIENE_AUTORIZADO]); los dos son lo que el '
    'revert borra del grafo.';
