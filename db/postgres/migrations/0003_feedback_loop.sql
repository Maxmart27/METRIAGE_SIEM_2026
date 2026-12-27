-- PostgreSQL 0003: traza de las dos consecuencias del veredicto sobre las alertas
-- siguientes (`services/inference/scoring.py::apply_feedback_policy`).
--
--   falso positivo previo y sin novedad estructural: la alerta nace suprimida
--   amenaza confirmada previa: la alerta sube un escalón de severidad

-- La suprimida se guarda igual (auditoría e indicadores), pero nace en estado terminal
-- y no entra a la bandeja abierta.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS suppressed        BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS suppressed_reason TEXT;

-- Por qué la severidad no es la que correspondía por score.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS severity_reason   TEXT;

-- Alerta cuyo veredicto originó la decisión. ON DELETE SET NULL: borrar esa alerta no
-- debe bloquearse por las que la referencian.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS prior_alert_id    BIGINT
    REFERENCES alerts(id) ON DELETE SET NULL;

-- El listado por defecto sólo trae las no suprimidas.
CREATE INDEX IF NOT EXISTS idx_alerts_not_suppressed
    ON alerts (created_at DESC) WHERE NOT suppressed;
