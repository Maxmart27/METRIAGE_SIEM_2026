-- PostgreSQL 0024: plazos de atención (SLA), escalación al líder y notificaciones.
--
--   SLA             la alerta nace con un plazo según su severidad. Lo detiene la primera
--                   acción humana: asignación, cambio de estado, veredicto o escalación. Si
--                   vence, `graph-maintenance` la marca y, con `sla_auto_escalate`, la escala
--   Escalación      una por alerta. El analista asignado sigue a cargo y un `lead` queda como
--                   corresponsable (`escalated_to`)
--   Notificaciones  guardan tipo, alerta y autor. El texto se arma al leerlas, enmascarado
--                   según el rol, así que acá no se copian datos personales
--
-- Las alertas existentes quedan sin plazo (`sla_deadline` NULL): aplicar la migración no
-- escala las que ya estaban abiertas.

BEGIN;

-- Plazos por severidad
-- Las cuatro severidades, cada una con minutos enteros ≥ 1. Es una función porque un CHECK
-- no admite subconsultas. El CASE fija el orden de evaluación: `jsonb_each` falla sobre
-- algo que no es un objeto.
CREATE OR REPLACE FUNCTION sla_minutos_validos(m jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE
        WHEN m IS NULL OR jsonb_typeof(m) <> 'object' THEN FALSE
        WHEN NOT (m ?& ARRAY['critical', 'high', 'medium', 'low']) THEN FALSE
        ELSE NOT EXISTS (
            SELECT 1 FROM jsonb_each(m) AS e(clave, valor)
            WHERE e.clave NOT IN ('critical', 'high', 'medium', 'low')
               OR CASE
                      WHEN jsonb_typeof(e.valor) <> 'number' THEN TRUE
                      ELSE (e.valor::text)::numeric < 1
                        OR (e.valor::text)::numeric <> trunc((e.valor::text)::numeric)
                  END
        )
    END
$$;

ALTER TABLE soc_settings ADD COLUMN IF NOT EXISTS sla_minutes_by_severity JSONB NOT NULL
    DEFAULT '{"critical": 15, "high": 60, "medium": 240, "low": 1440}'::jsonb;
ALTER TABLE soc_settings ADD COLUMN IF NOT EXISTS sla_auto_escalate BOOLEAN NOT NULL
    DEFAULT TRUE;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'soc_settings_sla_valido') THEN
        ALTER TABLE soc_settings ADD CONSTRAINT soc_settings_sla_valido
            CHECK (sla_minutos_validos(sla_minutes_by_severity));
    END IF;
END $$;

COMMENT ON COLUMN soc_settings.sla_minutes_by_severity IS
    'Minutos de atención por severidad: el reloj se detiene con la primera acción humana.';
COMMENT ON COLUMN soc_settings.sla_auto_escalate IS
    'Vencido el plazo sin respuesta, escalar al líder (además de marcar y notificar).';

-- Alertas: plazo y escalación
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS sla_deadline      TIMESTAMPTZ;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS sla_breached      BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS escalated_at      TIMESTAMPTZ;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS escalated_by      INTEGER REFERENCES users(id);
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS escalated_to      INTEGER REFERENCES users(id);
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS escalation_reason TEXT;

COMMENT ON COLUMN alerts.sla_deadline IS
    'Plazo de atención (creación + minutos de su severidad). NULL = sin SLA.';
COMMENT ON COLUMN alerts.escalated_by IS
    'Quién escaló. NULL con escalated_at presente = escalación automática por SLA.';
COMMENT ON COLUMN alerts.escalated_to IS
    'Líder corresponsable; el analista asignado sigue a cargo.';

-- Sólo las que todavía pueden vencer. Es el predicado de «sin respuesta humana» de
-- `services/maintenance/sla.py`, salvo el veredicto, que ya saca a la alerta de `open`.
CREATE INDEX IF NOT EXISTS idx_alerts_sla_pendiente ON alerts (sla_deadline)
    WHERE sla_deadline IS NOT NULL AND NOT sla_breached
      AND status = 'open' AND assigned_to IS NULL AND escalated_at IS NULL;

-- Notificaciones
CREATE TABLE IF NOT EXISTS notifications (
    id         BIGSERIAL   PRIMARY KEY,
    user_id    INTEGER     NOT NULL REFERENCES users(id),
    kind       TEXT        NOT NULL CHECK (kind IN ('escalation', 'sla_breach')),
    alert_id   BIGINT      NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    -- quién la originó; NULL = el sistema (SLA vencido)
    actor_id   INTEGER     REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    read_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_notifications_usuario
    ON notifications (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_sin_leer
    ON notifications (user_id) WHERE read_at IS NULL;

COMMENT ON TABLE notifications IS
    'Avisos dentro de la consola (escalaciones y SLA vencidos). Sin texto: se arma '
    'al leerlas, con el enmascaramiento del rol de quien las lee.';

-- Permiso
INSERT INTO permissions (name, description) VALUES
    ('settings:sla', 'Configurar los plazos de SLA por severidad y la escalación automática')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'lead' AND p.name = 'settings:sla'
ON CONFLICT DO NOTHING;

COMMIT;
