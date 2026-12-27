-- PostgreSQL 0023: preservación legal con doble aprobación (ADR-26, docs/custodia.md).
--
-- La telemetría vence al año. Una preservación la pide una persona (`evidence:hold`) y la
-- aprueba otra (`evidence:approve`). Al aprobarse, la API copia los eventos de esos activos y
-- ese rango a la bóveda de ClickHouse, sin vencimiento, con su prueba de inclusión en el lote.
--
--   pending → active (aprobada y copiada) | rejected
--   active  → released (liberada: la bóveda NO se borra, purgarla es otro procedimiento)
--
-- Un trigger impide borrarla, cambiar lo pedido o saltear una transición. El CHECK impide que
-- decida quien la pidió.

BEGIN;

CREATE TABLE IF NOT EXISTS legal_holds (
    id              BIGSERIAL   PRIMARY KEY,
    case_ref        TEXT        NOT NULL,
    reason          TEXT        NOT NULL,
    alert_ids       BIGINT[]    NOT NULL DEFAULT '{}',
    nodes           TEXT[]      NOT NULL DEFAULT '{}',
    desde           TIMESTAMPTZ NOT NULL,
    hasta           TIMESTAMPTZ NOT NULL,
    state           TEXT        NOT NULL DEFAULT 'pending',
    requested_by    INTEGER     NOT NULL REFERENCES users(id),
    requested_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_by      INTEGER     REFERENCES users(id),
    decided_at      TIMESTAMPTZ,
    decision_reason TEXT,
    copied_events   BIGINT,
    released_by     INTEGER     REFERENCES users(id),
    released_at     TIMESTAMPTZ,
    release_reason  TEXT,
    CONSTRAINT legal_holds_estado CHECK (state IN ('pending', 'active', 'rejected', 'released')),
    CONSTRAINT legal_holds_cuatro_ojos CHECK (decided_by IS NULL OR decided_by <> requested_by),
    CONSTRAINT legal_holds_rango CHECK (hasta > desde),
    CONSTRAINT legal_holds_objeto CHECK (cardinality(alert_ids) > 0 OR cardinality(nodes) > 0),
    CONSTRAINT legal_holds_decision CHECK (
        state = 'pending' OR (decided_by IS NOT NULL AND decided_at IS NOT NULL)),
    CONSTRAINT legal_holds_liberacion CHECK (
        state <> 'released' OR (released_by IS NOT NULL AND released_at IS NOT NULL
                                AND coalesce(release_reason, '') <> ''))
);
CREATE INDEX IF NOT EXISTS idx_legal_holds_estado ON legal_holds (state);

COMMENT ON TABLE legal_holds IS
    'Preservaciones legales (B4, ADR-26): lo que la bóveda de ClickHouse guarda sin '
    'vencimiento, para qué causa, quién lo pidió y quién lo aprobó.';

-- Transiciones y campos inmutables
CREATE OR REPLACE FUNCTION legal_holds_transicion() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'legal_holds: una preservación no se borra';
    END IF;
    IF NEW.case_ref IS DISTINCT FROM OLD.case_ref
       OR NEW.reason IS DISTINCT FROM OLD.reason
       OR NEW.alert_ids IS DISTINCT FROM OLD.alert_ids
       OR NEW.nodes IS DISTINCT FROM OLD.nodes
       OR NEW.desde IS DISTINCT FROM OLD.desde
       OR NEW.hasta IS DISTINCT FROM OLD.hasta
       OR NEW.requested_by IS DISTINCT FROM OLD.requested_by
       OR NEW.requested_at IS DISTINCT FROM OLD.requested_at THEN
        RAISE EXCEPTION 'legal_holds: qué se preserva y quién lo pidió no cambia';
    END IF;
    IF OLD.state <> 'pending' AND (
           NEW.decided_by IS DISTINCT FROM OLD.decided_by
        OR NEW.decided_at IS DISTINCT FROM OLD.decided_at
        OR NEW.decision_reason IS DISTINCT FROM OLD.decision_reason) THEN
        RAISE EXCEPTION 'legal_holds: una decisión tomada no cambia';
    END IF;
    IF NOT (
           (OLD.state = NEW.state AND NEW.state = 'active'
            AND OLD.copied_events IS NULL)                         -- registra la copia
        OR (OLD.state = 'pending' AND NEW.state IN ('active', 'rejected'))
        OR (OLD.state = 'active' AND NEW.state = 'released')) THEN
        RAISE EXCEPTION 'legal_holds: de % a % no es una transición válida', OLD.state, NEW.state;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS legal_holds_transicion ON legal_holds;
CREATE TRIGGER legal_holds_transicion BEFORE UPDATE OR DELETE ON legal_holds
    FOR EACH ROW EXECUTE FUNCTION legal_holds_transicion();
ALTER TABLE legal_holds ENABLE ALWAYS TRIGGER legal_holds_transicion;
DROP TRIGGER IF EXISTS legal_holds_sin_truncate ON legal_holds;
CREATE TRIGGER legal_holds_sin_truncate BEFORE TRUNCATE ON legal_holds
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_sin_truncate();
ALTER TABLE legal_holds ENABLE ALWAYS TRIGGER legal_holds_sin_truncate;

-- Permisos
INSERT INTO permissions (name, description) VALUES
    ('evidence:hold',    'Pedir la preservación legal de evidencia'),
    ('evidence:approve', 'Aprobar, rechazar o liberar una preservación y exportar su paquete pericial')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE (r.name IN ('analyst', 'lead') AND p.name = 'evidence:hold')
   OR (r.name = 'lead' AND p.name = 'evidence:approve')
ON CONFLICT DO NOTHING;

REVOKE DELETE, TRUNCATE ON legal_holds FROM siem_app;

COMMIT;
