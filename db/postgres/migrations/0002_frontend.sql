-- PostgreSQL 0002: datos que muestra la consola. Equipos, rol Jefe de SOC (lead), estados
-- de alerta configurables, columnas del incidente y ajustes del SOC.

-- Equipos
CREATE TABLE IF NOT EXISTS teams (
    id   SERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);
INSERT INTO teams (name) VALUES ('Alpha'), ('Bravo'), ('Charlie')
ON CONFLICT (name) DO NOTHING;

-- Usuarios: nombre visible, equipo e iniciales
ALTER TABLE users ADD COLUMN IF NOT EXISTS full_name TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS team_id   INTEGER REFERENCES teams(id);
ALTER TABLE users ADD COLUMN IF NOT EXISTS initials  TEXT;

-- Rol Jefe de SOC (lead) y permisos de dashboard y reportes
INSERT INTO roles (name, description) VALUES
    ('lead', 'Jefe / Líder de equipo SOC (visibilidad total + dashboard)')
ON CONFLICT (name) DO NOTHING;

INSERT INTO permissions (name, description) VALUES
    ('dashboard:read', 'Ver el dashboard operacional (solo líderes)'),
    ('reports:read',   'Ver y exportar reportes')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'lead'
  AND p.name IN ('alerts:read', 'alerts:write', 'feedback:write', 'dashboard:read', 'reports:read')
ON CONFLICT DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'analyst' AND p.name = 'reports:read'
ON CONFLICT DO NOTHING;

-- Cuentas de ejemplo. 0004 reemplaza el marcador de `password_hash`.
INSERT INTO users (username, email, password_hash, full_name, initials, segment, team_id)
SELECT v.username, v.email, 'dev-not-a-real-hash', v.full_name, v.initials, v.segment, t.id
FROM (VALUES
    ('mtorres', 'm.torres@siem.local', 'M. Torres', 'M', 'default', 'Alpha'),
    ('adiaz',   'a.diaz@siem.local',   'A. Díaz',   'A', 'default', 'Alpha'),
    ('rvega',   'r.vega@siem.local',   'R. Vega',   'R', 'default', 'Bravo'),
    ('lchen',   'l.chen@siem.local',   'L. Chen',   'L', 'default', 'Charlie'),
    ('pnovak',  'p.novak@siem.local',  'P. Novak',  'P', 'default', 'Bravo'),
    ('jefe',    'jefe@siem.local',     'Jefe de SOC', 'J', NULL,     'Alpha')
) AS v(username, email, full_name, initials, segment, team)
JOIN teams t ON t.name = v.team
ON CONFLICT (username) DO NOTHING;

-- Nombres visibles de las cuentas de 0001.
UPDATE users SET full_name = 'Administrador', initials = 'AD' WHERE username = 'admin' AND full_name IS NULL;
UPDATE users SET full_name = 'Analista',      initials = 'AN' WHERE username = 'analyst' AND full_name IS NULL;
UPDATE users SET full_name = 'Observador',    initials = 'OB' WHERE username = 'viewer' AND full_name IS NULL;

INSERT INTO user_roles (user_id, role_id)
SELECT u.id, r.id FROM users u, roles r
WHERE (u.username IN ('mtorres','adiaz','rvega','lchen','pnovak') AND r.name = 'analyst')
   OR (u.username = 'jefe' AND r.name = 'lead')
ON CONFLICT DO NOTHING;

-- Estados de alerta en una tabla y no en un enum: el SOC los edita desde `/statuses`.
CREATE TABLE IF NOT EXISTS alert_statuses (
    name        TEXT PRIMARY KEY,          -- clave usada en alerts.status
    display     TEXT NOT NULL,             -- etiqueta visible
    ordinal     INTEGER NOT NULL DEFAULT 0,-- orden en la UI
    is_terminal BOOLEAN NOT NULL DEFAULT FALSE  -- estado final
);
INSERT INTO alert_statuses (name, display, ordinal, is_terminal) VALUES
    ('open',          'OPEN',          10, FALSE),
    ('investigating', 'INVESTIGATING', 20, FALSE),
    ('containment',   'CONTAINMENT',   30, FALSE),
    ('in_progress',   'IN PROGRESS',   40, FALSE),
    ('resolved',      'RESOLVED',      50, TRUE)
ON CONFLICT (name) DO NOTHING;

-- `alerts.status` pasa de enum a texto con FK. Sólo si todavía es el enum: cambiar el
-- tipo reescribe la tabla entera bajo ACCESS EXCLUSIVE.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
         WHERE table_name = 'alerts' AND column_name = 'status'
           AND udt_name = 'alert_status'
    ) THEN
        ALTER TABLE alerts ALTER COLUMN status DROP DEFAULT;
        ALTER TABLE alerts ALTER COLUMN status TYPE TEXT USING status::text;
        -- antes del ADD CONSTRAINT: 'triaging' no existe en alert_statuses
        UPDATE alerts SET status = 'investigating' WHERE status = 'triaging';
        ALTER TABLE alerts ALTER COLUMN status SET DEFAULT 'open';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_alert_status') THEN
        ALTER TABLE alerts
            ADD CONSTRAINT fk_alert_status FOREIGN KEY (status) REFERENCES alert_statuses(name);
    END IF;
END $$;

DROP TYPE IF EXISTS alert_status;

-- Columnas del incidente
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS title                    TEXT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS description              TEXT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS environment              TEXT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS mitre                    JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS auto_resolution_proposed BOOLEAN NOT NULL DEFAULT FALSE;

-- Resoluciones propuestas por una regla, que revisa un analista
ALTER TABLE alert_resolutions ADD COLUMN IF NOT EXISTS auto     BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE alert_resolutions ADD COLUMN IF NOT EXISTS reviewed BOOLEAN NOT NULL DEFAULT FALSE;
-- La que escribe el sistema no tiene analista hasta que se revisa.
ALTER TABLE alert_resolutions ALTER COLUMN analyst_id DROP NOT NULL;

-- Ajustes del SOC, editables desde Configuración (una sola fila)
CREATE TABLE IF NOT EXISTS soc_settings (
    id                      INTEGER PRIMARY KEY DEFAULT 1,
    -- severidades con cierre propuesto: la alerta sigue abierta hasta que la revisa un analista
    auto_resolve_severities TEXT[] NOT NULL DEFAULT ARRAY['low'],
    default_environment     TEXT   NOT NULL DEFAULT 'corp-intranet',
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT soc_settings_single_row CHECK (id = 1)
);
INSERT INTO soc_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
