-- PostgreSQL 0001: plano de control del SOC. RBAC, ciclo de vida de alertas,
-- resoluciones, explicaciones, registro de modelos y auditoría de sólo agregar.
--
-- Cada migración la aplica una sola vez `postgres-init` (db/postgres/apply_migrations.sh),
-- que la registra en `schema_migrations`.

-- RBAC
CREATE TABLE IF NOT EXISTS roles (
    id          SERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT
);

CREATE TABLE IF NOT EXISTS permissions (
    id          SERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,          -- p.ej. 'alerts:read', 'feedback:write'
    description TEXT
);

CREATE TABLE IF NOT EXISTS users (
    id            SERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    email         TEXT UNIQUE,
    password_hash TEXT NOT NULL,
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    -- unidad del usuario, sólo informativa: el alcance lo dan los `access_scopes` (0020)
    segment       TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id       INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

-- Registro de modelos
CREATE TABLE IF NOT EXISTS model_registry (
    id              SERIAL PRIMARY KEY,
    name            TEXT NOT NULL DEFAULT 'stgcn',
    version         TEXT NOT NULL,
    path            TEXT NOT NULL,             -- ruta al checkpoint en models/
    metrics         JSONB NOT NULL DEFAULT '{}'::jsonb,
    training_data_ref TEXT,                    -- dataset/ventana usada
    promoted        BOOLEAN NOT NULL DEFAULT FALSE,   -- modelo servido actualmente
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (name, version)
);

-- Alertas. `CREATE TYPE` no acepta IF NOT EXISTS, por eso va envuelto.
-- 0002 reemplaza `alert_status` por la tabla `alert_statuses`.
DO $$ BEGIN
    CREATE TYPE alert_status AS ENUM ('open', 'triaging', 'resolved');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

DO $$ BEGIN
    CREATE TYPE alert_verdict AS ENUM ('true_positive', 'false_positive', 'inconclusive');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

CREATE TABLE IF NOT EXISTS alerts (
    id            BIGSERIAL PRIMARY KEY,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    window_start  TIMESTAMPTZ NOT NULL,
    window_end    TIMESTAMPTZ NOT NULL,
    score         DOUBLE PRECISION NOT NULL,        -- score del STGCN (>= umbral)
    severity      TEXT,
    status        alert_status NOT NULL DEFAULT 'open',
    -- nodos/aristas señalados por la inferencia (referencias a Neo4j/ClickHouse)
    target_nodes  JSONB NOT NULL DEFAULT '[]'::jsonb,
    target_edges  JSONB NOT NULL DEFAULT '[]'::jsonb,
    model_id      INTEGER REFERENCES model_registry(id),
    assigned_to   INTEGER REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_alerts_status  ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at);

-- Resoluciones de los analistas
CREATE TABLE IF NOT EXISTS alert_resolutions (
    id          BIGSERIAL PRIMARY KEY,
    alert_id    BIGINT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    analyst_id  INTEGER NOT NULL REFERENCES users(id),
    verdict     alert_verdict NOT NULL,
    notes       TEXT,
    -- falso positivo: pares (src, dst) graduados a [:MANTIENE_AUTORIZADO]
    graduated_edges JSONB NOT NULL DEFAULT '[]'::jsonb,
    resolved_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_resolutions_alert ON alert_resolutions(alert_id);

-- Explicaciones (XAI + NLG)
CREATE TABLE IF NOT EXISTS explanations (
    id           BIGSERIAL PRIMARY KEY,
    alert_id     BIGINT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    subgraph     JSONB NOT NULL DEFAULT '{}'::jsonb,   -- salida de GNNExplainer
    features     JSONB NOT NULL DEFAULT '{}'::jsonb,   -- features culpables
    nlg_text     TEXT NOT NULL,                        -- justificación determinista
    generated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_explanations_alert ON explanations(alert_id);

-- Auditoría de sólo agregar. 0017 la encadena y bloquea también TRUNCATE.
CREATE TABLE IF NOT EXISTS audit_log (
    id        BIGSERIAL PRIMARY KEY,
    ts        TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor     TEXT,                              -- usuario o servicio
    action    TEXT NOT NULL,
    target    TEXT,
    payload   JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE OR REPLACE FUNCTION audit_log_immutable()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_log es append-only: % no permitido', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_no_update ON audit_log;
CREATE TRIGGER trg_audit_no_update
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();

-- Roles y permisos iniciales
INSERT INTO roles (name, description) VALUES
    ('admin',   'Administrador del SIEM'),
    ('analyst', 'Analista del SOC (triaje + feedback)'),
    ('viewer',  'Solo lectura de alertas')
ON CONFLICT (name) DO NOTHING;

INSERT INTO permissions (name, description) VALUES
    ('alerts:read',    'Ver alertas y subgrafos'),
    ('alerts:write',   'Asignar/cambiar estado de alertas'),
    ('feedback:write', 'Registrar veredicto TP/FP'),
    ('admin:all',      'Administración total')
ON CONFLICT (name) DO NOTHING;

-- `admin:all` es el comodín de la API: equivale a todos los permisos.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE (r.name = 'admin'   AND p.name = 'admin:all')
   OR (r.name = 'analyst' AND p.name IN ('alerts:read', 'alerts:write', 'feedback:write'))
   OR (r.name = 'viewer'  AND p.name = 'alerts:read')
ON CONFLICT DO NOTHING;

-- Cuentas de ejemplo. El `password_hash` es un marcador que no valida ninguna clave:
-- 0004 y 0006 le ponen la contraseña inicial, que está publicada. Darlas de baja antes de
-- producción (docs/despliegue.md §3.5).
INSERT INTO users (username, email, password_hash, segment) VALUES
    ('admin',   'admin@siem.local',   'dev-not-a-real-hash', NULL),
    ('analyst', 'analyst@siem.local', 'dev-not-a-real-hash', 'default'),
    ('viewer',  'viewer@siem.local',  'dev-not-a-real-hash', 'default')
ON CONFLICT (username) DO NOTHING;

INSERT INTO user_roles (user_id, role_id)
SELECT u.id, r.id FROM users u, roles r
WHERE (u.username = 'admin'   AND r.name = 'admin')
   OR (u.username = 'analyst' AND r.name = 'analyst')
   OR (u.username = 'viewer'  AND r.name = 'viewer')
ON CONFLICT DO NOTHING;
