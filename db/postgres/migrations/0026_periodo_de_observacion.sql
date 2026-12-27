-- PostgreSQL 0026: período de observación y directorio, para armar el backbone de un
-- despliegue nuevo (ADR-29). Nada se siembra sin la aprobación de un administrador.
--
--   Períodos     globales o acotados (rangos CIDR, activos o ambos). Mientras están abiertos,
--                las alertas del alcance se retienen: estado `retained`, una por activo y día
--   Propuestas   al vencer, lo observado y lo del directorio que pasa los filtros. La del
--                directorio fuera de un período es una sola pendiente, que cada
--                sincronización completa
--   Lotes        lo aprobado. Es lo único de [:VALIDADO] que se puede revertir, por lote o por
--                par (`r.source` identifica el lote)
--   Directorio   cada sincronización LDAP/AD, sus pares usuario–host y el valor del AD por
--                campo en la ficha

BEGIN;

-- Períodos de observación
CREATE TABLE IF NOT EXISTS observation_periods (
    id              BIGSERIAL   PRIMARY KEY,
    -- alcance: los dos vacíos = período global
    scope_cidrs     TEXT[]      NOT NULL DEFAULT '{}',
    scope_assets    TEXT[]      NOT NULL DEFAULT '{}',
    status          TEXT        NOT NULL DEFAULT 'open'
                    CHECK (status IN ('open', 'in_review', 'approved', 'cancelled')),
    opened_by       INTEGER     REFERENCES users(id),
    opened_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    ends_at         TIMESTAMPTZ NOT NULL,
    -- cuándo se armó la propuesta (pasó a `in_review`)
    closed_at       TIMESTAMPTZ,
    cancelled_by    INTEGER     REFERENCES users(id),
    cancelled_at    TIMESTAMPTZ,
    cancel_reason   TEXT,
    -- cola de reevaluación: la escribe la aprobación y la toma la inferencia, que tiene el modelo
    reeval_status       TEXT CHECK (reeval_status IN ('pending', 'done', 'failed')),
    reeval_requested_at TIMESTAMPTZ,
    reeval_done_at      TIMESTAMPTZ,
    reeval_result       JSONB,
    reeval_error        TEXT,
    CONSTRAINT observation_periods_plazo CHECK (ends_at > opened_at)
);

CREATE INDEX IF NOT EXISTS idx_observation_periods_vivos
    ON observation_periods (status) WHERE status IN ('open', 'in_review');
CREATE INDEX IF NOT EXISTS idx_observation_periods_reeval
    ON observation_periods (reeval_requested_at) WHERE reeval_status = 'pending';

COMMENT ON TABLE observation_periods IS
    'Período de observación (T-38, ADR-29). Sólo un admin sin alcance lo abre o lo '
    'cancela. Dos períodos vivos nunca comparten un activo ni un rango (409 al abrir).';

-- Directorio LDAP/AD
CREATE TABLE IF NOT EXISTS directory_syncs (
    id            BIGSERIAL   PRIMARY KEY,
    started_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at   TIMESTAMPTZ,
    ok            BOOLEAN,
    error         TEXT,
    -- FALSE sólo con el flag de desarrollo prendido (`LDAP_PERMITIR_SIN_TLS`)
    tls           BOOLEAN     NOT NULL DEFAULT TRUE,
    users         INTEGER     NOT NULL DEFAULT 0,
    computers     INTEGER     NOT NULL DEFAULT 0,
    cards         INTEGER     NOT NULL DEFAULT 0,
    pairs         INTEGER     NOT NULL DEFAULT 0,
    new_pairs     INTEGER     NOT NULL DEFAULT 0
);

-- Pares usuario–host vigentes en el AD. Cada sincronización exitosa reemplaza el conjunto,
-- que se suma a la propuesta de un período.
CREATE TABLE IF NOT EXISTS directory_pairs (
    src      TEXT   NOT NULL,                 -- usuario::<sAMAccountName>
    dst      TEXT   NOT NULL,                 -- host::<nombre corto>
    via      TEXT   NOT NULL CHECK (via IN ('userWorkstations', 'managedBy')),
    sync_id  BIGINT NOT NULL REFERENCES directory_syncs(id),
    PRIMARY KEY (src, dst, via)
);

-- Propuestas
CREATE TABLE IF NOT EXISTS backbone_proposals (
    id           BIGSERIAL   PRIMARY KEY,
    -- `observation` la arma un período al vencer; `directory`, una sincronización
    origin       TEXT        NOT NULL CHECK (origin IN ('observation', 'directory')),
    period_id    BIGINT      REFERENCES observation_periods(id),
    status       TEXT        NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'approved', 'discarded')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- por origen y por clase: cuántos pares entran y cuántos se filtraron, y por qué
    summary      JSONB       NOT NULL DEFAULT '{}'::jsonb,
    approved_by  INTEGER     REFERENCES users(id),
    approved_at  TIMESTAMPTZ,
    CONSTRAINT backbone_proposals_origen CHECK (
        (origin = 'observation') = (period_id IS NOT NULL)
    )
);

-- Una sola propuesta del directorio pendiente.
CREATE UNIQUE INDEX IF NOT EXISTS uq_backbone_proposals_directorio_pendiente
    ON backbone_proposals (origin) WHERE origin = 'directory' AND status = 'pending';

CREATE TABLE IF NOT EXISTS backbone_proposal_pairs (
    proposal_id  BIGINT  NOT NULL REFERENCES backbone_proposals(id) ON DELETE CASCADE,
    -- el par no dirigido (a < b) es la clave; src → dst es como se escribe
    a            TEXT    NOT NULL,
    b            TEXT    NOT NULL,
    src          TEXT    NOT NULL,
    dst          TEXT    NOT NULL,
    origins      TEXT[]  NOT NULL,           -- observed | directory
    rels         TEXT[]  NOT NULL DEFAULT '{}',
    days         INTEGER NOT NULL DEFAULT 0,
    occurrences  INTEGER NOT NULL DEFAULT 0,
    sync_id      BIGINT  REFERENCES directory_syncs(id),
    -- lo fija la aprobación: por qué no entró
    excluded     TEXT    CHECK (excluded IN ('pair', 'asset', 'origin')),
    PRIMARY KEY (proposal_id, a, b),
    CONSTRAINT backbone_proposal_pairs_no_dirigido CHECK (a < b)
);

-- Lotes sembrados
CREATE TABLE IF NOT EXISTS seed_batches (
    id             BIGSERIAL   PRIMARY KEY,
    proposal_id    BIGINT      NOT NULL UNIQUE REFERENCES backbone_proposals(id),
    approved_by    INTEGER     REFERENCES users(id),
    approved_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    pairs          INTEGER     NOT NULL DEFAULT 0,
    excluded       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    reverted_at    TIMESTAMPTZ,
    reverted_by    INTEGER     REFERENCES users(id),
    revert_reason  TEXT
);

CREATE TABLE IF NOT EXISTS seed_batch_pairs (
    batch_id       BIGINT      NOT NULL REFERENCES seed_batches(id),
    a              TEXT        NOT NULL,
    b              TEXT        NOT NULL,
    src            TEXT        NOT NULL,
    dst            TEXT        NOT NULL,
    origins        TEXT[]      NOT NULL,
    reverted_at    TIMESTAMPTZ,
    reverted_by    INTEGER     REFERENCES users(id),
    revert_reason  TEXT,
    PRIMARY KEY (batch_id, a, b)
);

COMMENT ON TABLE seed_batches IS
    'Lo que un admin aprobó (T-38). Sus aristas llevan r.source = seed:t38:<id> y '
    'son las únicas [:VALIDADO] que se pueden revertir.';

-- Alertas retenidas
INSERT INTO alert_statuses (name, display, ordinal, is_terminal) VALUES
    ('retained', 'RETENIDA', 70, TRUE)
ON CONFLICT (name) DO UPDATE SET is_terminal = TRUE;

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS observation_period_id BIGINT
    REFERENCES observation_periods(id);
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS retained_day DATE;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS promoted_alert_id BIGINT
    REFERENCES alerts(id) ON DELETE SET NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_alerts_retenida_por_dia
    ON alerts (observation_period_id, dedup_key, retained_day)
    WHERE status = 'retained';

COMMENT ON COLUMN alerts.observation_period_id IS
    'Período que la retuvo (estado retained). Fuera de la bandeja, del SLA, de los KPIs '
    'y de la deduplicación de las vivas; no admite veredicto.';
COMMENT ON COLUMN alerts.promoted_alert_id IS
    'Alerta de la bandeja que nació de reevaluar esta retenida al aprobar el período.';

-- Ficha: el valor del AD por campo
ALTER TABLE asset_metadata ADD COLUMN IF NOT EXISTS ad_display_name TEXT;
ALTER TABLE asset_metadata ADD COLUMN IF NOT EXISTS ad_role         TEXT;
ALTER TABLE asset_metadata ADD COLUMN IF NOT EXISTS ad_owner        TEXT;
ALTER TABLE asset_metadata ADD COLUMN IF NOT EXISTS ad_dn           TEXT;
ALTER TABLE asset_metadata ADD COLUMN IF NOT EXISTS ad_synced_at    TIMESTAMPTZ;

COMMENT ON COLUMN asset_metadata.ad_display_name IS
    'Valor del directorio. display_name/role/owner son los del analista; donde cabe un '
    'solo valor gana el del AD (5b), y la ficha muestra los dos si difieren.';

-- Configuración
ALTER TABLE soc_settings
    ADD COLUMN IF NOT EXISTS observation_days            INTEGER NOT NULL DEFAULT 7,
    ADD COLUMN IF NOT EXISTS observation_min_days        INTEGER NOT NULL DEFAULT 2,
    ADD COLUMN IF NOT EXISTS observation_min_occurrences INTEGER NOT NULL DEFAULT 1,
    -- rangos propios que se suman a RFC 1918 como internos (p. ej. la DMZ pública)
    ADD COLUMN IF NOT EXISTS internal_ranges             TEXT[]  NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS directory_sync_hours        INTEGER NOT NULL DEFAULT 24,
    ADD COLUMN IF NOT EXISTS timezone                    TEXT    NOT NULL
        DEFAULT 'America/Argentina/Buenos_Aires';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'soc_settings_observacion_valida') THEN
        ALTER TABLE soc_settings ADD CONSTRAINT soc_settings_observacion_valida CHECK (
            observation_days >= 1 AND observation_min_days >= 1
            AND observation_min_occurrences >= 1 AND directory_sync_hours >= 1
        );
    END IF;
END $$;

COMMENT ON COLUMN soc_settings.timezone IS
    'Zona IANA en la que se corta el «día» de las retenidas y del filtro de días distintos.';

-- Permiso
INSERT INTO permissions (name, description) VALUES
    ('backbone:read', 'Ver períodos de observación, propuestas, lotes sembrados y retenidas')
ON CONFLICT (name) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'lead' AND p.name = 'backbone:read'
ON CONFLICT DO NOTHING;

COMMIT;
