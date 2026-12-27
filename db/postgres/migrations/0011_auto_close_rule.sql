-- PostgreSQL 0011: qué regla determinista cerró, o propuso cerrar, cada alerta
-- (`services/inference/scoring.py::persist_alerts`).
--
--   feedback_fp_sin_novedad  el activo tiene un falso positivo previo y ninguna conexión
--                            estructuralmente nueva. La alerta nace CERRADA y suprimida
--   severidad_auto_resuelta  su severidad está en `soc_settings.auto_resolve_severities`.
--                            La alerta queda ABIERTA con un cierre propuesto que tiene que
--                            revisar un analista
--
-- Se escribe al insertar y no se deriva al leer: cuando el analista revisa la propuesta,
-- las otras marcas cambian y ya no dicen qué regla actuó.

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS auto_close_rule TEXT;

-- `ADD CONSTRAINT` no acepta IF NOT EXISTS.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alerts_auto_close_rule_valida') THEN
        ALTER TABLE alerts ADD CONSTRAINT alerts_auto_close_rule_valida CHECK (
            auto_close_rule IS NULL
            OR auto_close_rule IN ('feedback_fp_sin_novedad', 'severidad_auto_resuelta')
        );
    END IF;
END $$;

-- Completa las existentes con la precedencia de `persist_alerts`: la supresión gana.
UPDATE alerts SET auto_close_rule = 'feedback_fp_sin_novedad'
WHERE suppressed AND auto_close_rule IS NULL;

-- La fila `auto` con veredicto `inconclusive` sólo la escribe la regla de severidad.
UPDATE alerts a SET auto_close_rule = 'severidad_auto_resuelta'
WHERE a.auto_close_rule IS NULL
  AND NOT a.suppressed
  AND EXISTS (
      SELECT 1 FROM alert_resolutions r
      WHERE r.alert_id = a.id AND r.auto AND r.verdict = 'inconclusive'
  );

COMMENT ON COLUMN alerts.auto_close_rule IS
    'Regla determinista que cerró la alerta (feedback_fp_sin_novedad: nace resolved) '
    'o que propuso cerrarla (severidad_auto_resuelta: queda open hasta que un analista '
    'la revisa). NULL = ninguna regla actuó. La escribe scoring.persist_alerts (T-27).';
