-- PostgreSQL 0020: personal tercerizado bajo control de la organización (ADR-27).
--
--   external_parties   el tercero y su DPA (vigencia, país desde donde opera)
--   users.*            tercero, vencimiento, versión de token (revocación) y MFA (TOTP)
--   access_scopes      qué alertas y activos ve: entornos, prefijos y severidad
--   verdict_proposals  sus veredictos, sin efecto hasta que los aprueba personal interno
--                      distinto de quien los propuso
--
-- También separa de `alerts:read` los permisos de grafo, telemetría y directorio. Los roles
-- existentes los reciben todos y conservan su acceso.

BEGIN;

-- Terceros y su DPA
CREATE TABLE IF NOT EXISTS external_parties (
    id             SERIAL      PRIMARY KEY,
    name           TEXT        NOT NULL UNIQUE,
    dpa_ref        TEXT        NOT NULL,
    dpa_valid_from DATE        NOT NULL,
    dpa_valid_to   DATE        NOT NULL,
    -- desde dónde opera: fuera del país es transferencia internacional (Ley 25.326, art. 12)
    country        TEXT,
    contact        TEXT,
    active         BOOLEAN     NOT NULL DEFAULT TRUE,
    created_by     TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT external_parties_vigencia CHECK (dpa_valid_to >= dpa_valid_from)
);

COMMENT ON TABLE external_parties IS
    'Terceros (MSSP, consultores) que operan bajo un DPA (ADR-27). Fuera de la vigencia '
    'del DPA, o inactivo, ninguno de sus usuarios entra.';

-- Cuentas
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS party_id          INTEGER REFERENCES external_parties(id),
    ADD COLUMN IF NOT EXISTS access_expires_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS token_version     INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS mfa_secret        TEXT,
    ADD COLUMN IF NOT EXISTS mfa_enabled       BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS mfa_last_step     BIGINT;

COMMENT ON COLUMN users.party_id IS 'Tercero al que pertenece (NULL = personal interno).';
COMMENT ON COLUMN users.access_expires_at IS 'Vencimiento de la cuenta (NULL = no vence).';
COMMENT ON COLUMN users.token_version IS
    'Versión de los JWT de la cuenta: subirla revoca todas sus sesiones en el acto '
    '(logout, cambio o reseteo de clave, baja). Hallazgo M-1.';
COMMENT ON COLUMN users.mfa_last_step IS
    'Último paso TOTP aceptado: un código no se puede usar dos veces.';

-- Alcances
CREATE TABLE IF NOT EXISTS access_scopes (
    id             SERIAL      PRIMARY KEY,
    name           TEXT        NOT NULL UNIQUE,
    environments   TEXT[]      NOT NULL DEFAULT '{}',
    asset_prefixes TEXT[]      NOT NULL DEFAULT '{}',
    min_severity   TEXT,
    description    TEXT,
    created_by     TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT access_scopes_severidad CHECK (
        min_severity IS NULL OR min_severity IN ('low', 'medium', 'high', 'critical'))
);

CREATE TABLE IF NOT EXISTS user_scopes (
    user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scope_id INTEGER NOT NULL REFERENCES access_scopes(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, scope_id)
);

COMMENT ON TABLE access_scopes IS
    'Qué alertas ve un usuario con alcance: entorno, prefijo de algún activo objetivo y '
    'severidad mínima (vacío = sin restricción en esa dimensión). Un usuario de un tercero '
    'sin alcance no ve nada.';

-- Veredictos propuestos (cuatro ojos)
-- Aparte de `alert_resolutions`, donde sólo entra lo que tiene efecto: la supresión, la
-- escalada, el MTTR y el revert no ven una propuesta.
CREATE TABLE IF NOT EXISTS verdict_proposals (
    id              BIGSERIAL     PRIMARY KEY,
    alert_id        BIGINT        NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    proposed_by     INTEGER       NOT NULL REFERENCES users(id),
    verdict         alert_verdict NOT NULL,
    notes           TEXT,
    retain          JSONB         NOT NULL DEFAULT '[]'::jsonb,
    state           TEXT          NOT NULL DEFAULT 'pending',
    decided_by      INTEGER       REFERENCES users(id),
    decided_at      TIMESTAMPTZ,
    decision_reason TEXT,
    created_at      TIMESTAMPTZ   NOT NULL DEFAULT now(),
    CONSTRAINT verdict_proposals_estado CHECK (state IN ('pending', 'approved', 'rejected')),
    CONSTRAINT verdict_proposals_cuatro_ojos CHECK (decided_by IS NULL OR decided_by <> proposed_by),
    CONSTRAINT verdict_proposals_decision CHECK (
        state = 'pending' OR (decided_by IS NOT NULL AND decided_at IS NOT NULL))
);
-- Una sola pendiente por persona y alerta: el segundo envío choca acá y la API da 409.
CREATE UNIQUE INDEX IF NOT EXISTS verdict_proposals_una_pendiente
    ON verdict_proposals (alert_id, proposed_by) WHERE state = 'pending';

ALTER TABLE alert_resolutions
    ADD COLUMN IF NOT EXISTS approved_by INTEGER REFERENCES users(id);
COMMENT ON COLUMN alert_resolutions.approved_by IS
    'Quién aprobó el veredicto propuesto por un tercero (ADR-27). NULL = veredicto directo.';

-- Permisos finos
INSERT INTO permissions (name, description) VALUES
    ('graph:read',       'Ver el grafo y las fichas de activos y conexiones'),
    ('logs:search',      'Buscar en la telemetría (pantalla Búsqueda)'),
    ('users:read',       'Ver el directorio del personal'),
    ('feedback:propose', 'Proponer un veredicto (sin efecto hasta su aprobación)'),
    ('feedback:approve', 'Aprobar o rechazar veredictos propuestos por terceros'),
    ('audit:read',       'Leer el registro de auditoría'),
    ('parties:admin',    'Administrar terceros, sus DPA y sus alcances')
ON CONFLICT (name) DO NOTHING;

INSERT INTO roles (name, description) VALUES
    ('mssp_analyst',     'Analista de un tercero (ADR-27): propone, no decide'),
    ('mssp_lead',        'Responsable de un tercero (ADR-27): propone y ve el directorio'),
    ('external_auditor', 'Auditor externo: auditoría y reportes, sin datos personales')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE (r.name IN ('lead', 'analyst', 'viewer')
       AND p.name IN ('graph:read', 'logs:search', 'users:read'))
   OR (r.name = 'lead' AND p.name IN ('feedback:approve', 'audit:read'))
   OR (r.name = 'mssp_analyst'
       AND p.name IN ('alerts:read', 'graph:read', 'logs:search', 'feedback:propose'))
   OR (r.name = 'mssp_lead'
       AND p.name IN ('alerts:read', 'graph:read', 'logs:search', 'feedback:propose',
                      'users:read'))
   OR (r.name = 'external_auditor' AND p.name IN ('audit:read', 'reports:read'))
ON CONFLICT DO NOTHING;

-- Qué ven los roles nuevos
INSERT INTO privacy_policy (role_id, category, level, updated_by)
SELECT r.id, v.category, v.level, 'migracion:0020'
FROM roles r
JOIN (VALUES
    ('mssp_analyst', 'usuario', 'seudonimo'), ('mssp_analyst', 'host_usuario', 'seudonimo'),
    ('mssp_analyst', 'host_infra', 'completo'), ('mssp_analyst', 'ip_interna', 'parcial'),
    ('mssp_analyst', 'ip_externa', 'completo'), ('mssp_analyst', 'url', 'completo'),
    ('mssp_analyst', 'proceso', 'completo'), ('mssp_analyst', 'linea_cruda', 'oculto'),
    ('mssp_analyst', 'notas', 'oculto'), ('mssp_analyst', 'personal_soc', 'parcial'),
    ('mssp_lead', 'usuario', 'seudonimo'), ('mssp_lead', 'host_usuario', 'seudonimo'),
    ('mssp_lead', 'host_infra', 'completo'), ('mssp_lead', 'ip_interna', 'parcial'),
    ('mssp_lead', 'ip_externa', 'completo'), ('mssp_lead', 'url', 'completo'),
    ('mssp_lead', 'proceso', 'completo'), ('mssp_lead', 'linea_cruda', 'oculto'),
    ('mssp_lead', 'notas', 'oculto'), ('mssp_lead', 'personal_soc', 'parcial'),
    ('external_auditor', 'usuario', 'seudonimo'), ('external_auditor', 'host_usuario', 'seudonimo'),
    ('external_auditor', 'host_infra', 'seudonimo'), ('external_auditor', 'ip_interna', 'seudonimo'),
    ('external_auditor', 'ip_externa', 'seudonimo'), ('external_auditor', 'url', 'seudonimo'),
    ('external_auditor', 'proceso', 'seudonimo'), ('external_auditor', 'linea_cruda', 'oculto'),
    ('external_auditor', 'notas', 'oculto'), ('external_auditor', 'personal_soc', 'oculto')
) AS v(role, category, level) ON v.role = r.name
ON CONFLICT (role_id, category) DO NOTHING;

COMMIT;
