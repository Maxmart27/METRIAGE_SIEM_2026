-- PostgreSQL 0019: qué datos personales ve cada rol (ADR-25).
--
-- El enmascaramiento es de presentación, en `services/soc_api/privacy.py`: la evidencia
-- guardada no se toca.
--
--   privacy_policy   rol × categoría → completo, parcial, seudonimo u oculto. Sin fila
--                    equivale a completo
--   privacy_aliases  seudónimos emitidos, para resolverlos cuando el frontend los devuelve
--   privacy_reveals  identidades reveladas con motivo y vencimiento
--   asset_metadata.infraestructura  el activo no identifica a una persona
--
-- La matriz inicial está en los INSERT de abajo.

BEGIN;

-- Permisos
INSERT INTO permissions (name, description) VALUES
    ('pii:reveal',    'Revelar una identidad enmascarada, con motivo (queda auditado)'),
    ('privacy:admin', 'Configurar qué datos personales ve cada rol'),
    ('alerts:export', 'Exportar incidentes a CSV (enmascarados según el rol)')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE (r.name = 'lead'    AND p.name IN ('pii:reveal', 'privacy:admin', 'alerts:export'))
   OR (r.name = 'analyst' AND p.name IN ('pii:reveal', 'alerts:export'))
ON CONFLICT DO NOTHING;

-- Política por rol
CREATE TABLE IF NOT EXISTS privacy_policy (
    role_id    INTEGER     NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    category   TEXT        NOT NULL,
    level      TEXT        NOT NULL,
    updated_by TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (role_id, category),
    CONSTRAINT privacy_policy_categoria CHECK (category IN (
        'usuario', 'host_usuario', 'host_infra', 'ip_interna', 'ip_externa', 'url',
        'proceso', 'linea_cruda', 'notas', 'personal_soc')),
    CONSTRAINT privacy_policy_nivel CHECK (level IN ('completo', 'parcial', 'seudonimo', 'oculto')),
    -- una identidad del grafo nunca se oculta del todo: el grafo necesita un id
    CONSTRAINT privacy_policy_entidad_visible CHECK (
        category IN ('linea_cruda', 'notas', 'personal_soc') OR level <> 'oculto'),
    CONSTRAINT privacy_policy_notas CHECK (category <> 'notas' OR level IN ('completo', 'oculto')),
    CONSTRAINT privacy_policy_linea CHECK (category <> 'linea_cruda' OR level <> 'seudonimo'),
    CONSTRAINT privacy_policy_personal CHECK (category <> 'personal_soc' OR level <> 'seudonimo')
);

COMMENT ON TABLE privacy_policy IS
    'Qué ve cada rol de cada categoría de dato personal . Sin fila = completo. '
    'Con varios roles rige el nivel más permisivo. La edita quien tiene privacy:admin.';

INSERT INTO privacy_policy (role_id, category, level, updated_by)
SELECT r.id, v.category, v.level, 'migracion:0019'
FROM roles r
JOIN (VALUES
    ('analyst', 'usuario',      'seudonimo'),
    ('analyst', 'host_usuario', 'seudonimo'),
    ('analyst', 'host_infra',   'completo'),
    ('analyst', 'ip_interna',   'completo'),
    ('analyst', 'ip_externa',   'completo'),
    ('analyst', 'linea_cruda',  'parcial'),
    ('analyst', 'notas',        'completo'),
    ('viewer',  'usuario',      'seudonimo'),
    ('viewer',  'host_usuario', 'seudonimo'),
    ('viewer',  'host_infra',   'completo'),
    ('viewer',  'ip_interna',   'parcial'),
    ('viewer',  'ip_externa',   'completo'),
    ('viewer',  'linea_cruda',  'oculto'),
    ('viewer',  'notas',        'oculto')
) AS v(role, category, level) ON v.role = r.name
ON CONFLICT (role_id, category) DO NOTHING;
-- admin y lead no llevan filas: ven todo.

-- Seudónimos emitidos
CREATE TABLE IF NOT EXISTS privacy_aliases (
    alias      TEXT        PRIMARY KEY,
    entity_id  TEXT        NOT NULL,
    category   TEXT        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Un valor parcial se resuelve por el cuerpo del seudónimo (`10.20.1.x#k3j9q2m7xa`)
CREATE INDEX IF NOT EXISTS idx_privacy_aliases_cuerpo
    ON privacy_aliases ((split_part(alias, '-', 2)));

COMMENT ON TABLE privacy_aliases IS
    'Seudónimos que emitió la SOC API → id real. Se puede vaciar en cualquier momento: '
    'los seudónimos son deterministas y se vuelven a registrar al mostrarse.';

-- Revelados con motivo
CREATE TABLE IF NOT EXISTS privacy_reveals (
    id         BIGSERIAL   PRIMARY KEY,
    user_id    INTEGER     NOT NULL REFERENCES users(id),
    alert_id   BIGINT      REFERENCES alerts(id) ON DELETE SET NULL,
    entity_id  TEXT        NOT NULL,
    alias      TEXT        NOT NULL,
    category   TEXT        NOT NULL,
    reason     TEXT        NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT privacy_reveals_con_motivo CHECK (length(btrim(reason)) > 0)
);
CREATE INDEX IF NOT EXISTS idx_privacy_reveals_vigentes
    ON privacy_reveals (user_id, expires_at);

COMMENT ON TABLE privacy_reveals IS
    'Identidades reveladas con motivo (pii:reveal). Vencen solas; cada una queda en '
    'audit_log (pii.reveal) y en el informe de revelados del Jefe de SOC.';

-- Activos de infraestructura
ALTER TABLE asset_metadata
    ADD COLUMN IF NOT EXISTS infraestructura BOOLEAN NOT NULL DEFAULT FALSE;

COMMENT ON COLUMN asset_metadata.infraestructura IS
    'El activo no identifica a una persona (servidor, DC): se ve en claro aunque el rol '
    'no vea hosts de usuario. Por defecto FALSE: un host sin marcar se presume personal.';

COMMIT;
